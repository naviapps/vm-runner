//! Host-only GitHub CLI transport and complete queue observations.

use crate::{Check, HOST_ARCHIVE_PROTOCOL, config::repository_policy, github_policy};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const PAGE_SIZE: usize = 100;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const CHECK_INTERVAL: Duration = Duration::from_millis(20);
const INVALID: &str = "Invalid GitHub API snapshot";
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

pub(crate) type Result<T> = std::result::Result<T, Failure>;

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Failure {
    Http {
        method: String,
        endpoint: String,
        status: Option<u16>,
        returncode: i32,
    },
    PaginationChanged {
        endpoint: String,
        page: usize,
        reason: &'static str,
    },
    PaginationLimit,
    Cancelled,
    Timeout {
        message: String,
    },
    Policy {
        message: String,
    },
    Runtime {
        message: String,
    },
}

impl std::fmt::Display for Failure {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http {
                method,
                endpoint,
                status,
                returncode,
            } => write!(
                output,
                "GitHub {method} {endpoint} failed (HTTP {}, exit {returncode})",
                status.map_or_else(|| "None".into(), |status| status.to_string())
            ),
            Self::PaginationChanged {
                endpoint,
                page,
                reason,
            } => write!(
                output,
                "GitHub pagination {reason} for {endpoint} (page {page}); refusing an incomplete inventory"
            ),
            Self::PaginationLimit => write!(
                output,
                "GitHub pagination limit exceeded; refusing an incomplete inventory"
            ),
            Self::Cancelled => write!(output, "GitHub discovery cancelled"),
            Self::Timeout { message } | Self::Policy { message } | Self::Runtime { message } => {
                output.write_str(message)
            }
        }
    }
}

impl std::error::Error for Failure {}

impl Failure {
    pub(crate) fn runtime(message: impl Into<String>) -> Self {
        Self::Runtime {
            message: message.into(),
        }
    }
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key].as_str().ok_or_else(|| Failure::runtime(INVALID))
}

fn integer(value: &Value) -> Result<i64> {
    value.as_i64().ok_or_else(|| Failure::runtime(INVALID))
}

pub(crate) fn convert<T>(value: Check<T>) -> Result<T> {
    value.map_err(|error| Failure::Policy {
        message: error.to_string(),
    })
}

fn cancelled(cancel: &AtomicBool) -> bool {
    cancel.load(Ordering::Relaxed)
        || INTERRUPTED.load(Ordering::Relaxed)
        || crate::local_plan::cancelled()
}

extern "C" fn interrupted(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() -> Check<()> {
    INTERRUPTED.store(false, Ordering::Relaxed);
    // The helper owns its child process groups and reaps them before exiting.
    // The handler only sets a lock-free flag; workers observe it at each wait.
    unsafe {
        for signal in [libc::SIGTERM, libc::SIGINT] {
            if libc::signal(signal, interrupted as *const () as libc::sighandler_t) == libc::SIG_ERR
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
    }
    Ok(())
}

pub(crate) fn wait_delay(duration: Duration, cancel: &AtomicBool) -> Result<()> {
    let deadline = Instant::now() + duration;
    loop {
        if cancelled(cancel) {
            return Err(Failure::Cancelled);
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Ok(());
        };
        thread::sleep(remaining.min(CHECK_INTERVAL));
    }
}

fn terminate(child: &mut Child) {
    // Each gh invocation is its own process group. Reap even when the group
    // leader has exited and a descendant is still holding a capture pipe.
    if let Ok(pid) = i32::try_from(child.id()) {
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    let _ = child.wait();
}

struct Output {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

enum AttemptError {
    Timeout,
    Failure(Failure),
}

fn attempt(
    command: &mut Command,
    body: Option<Vec<u8>>,
    cancel: &AtomicBool,
) -> std::result::Result<Output, AttemptError> {
    if cancelled(cancel) {
        return Err(AttemptError::Failure(Failure::Cancelled));
    }
    let transport_error = || AttemptError::Failure(Failure::runtime("GitHub CLI transport failed"));
    let mut child = command
        .process_group(0)
        .stdin(if body.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| transport_error())?;
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let stdin = child.stdin.take();
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    thread::scope(|scope| {
        let stdout = scope.spawn(move || {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes).map(|_| bytes)
        });
        let stderr = scope.spawn(move || {
            let mut bytes = Vec::new();
            stderr.read_to_end(&mut bytes).map(|_| bytes)
        });
        let writer = scope.spawn(move || {
            // Like communicate(), a peer closing its input early is not a
            // transport failure when the command's own exit is available.
            if let (Some(mut stdin), Some(body)) = (stdin, body)
                && let Err(error) = stdin.write_all(&body)
                && error.kind() != std::io::ErrorKind::BrokenPipe
            {
                return Err(error);
            }
            Ok(())
        });
        loop {
            // Do not reap the process-group leader while descendants may still
            // hold its pipes: the PID must remain reserved until termination.
            if stdout.is_finished() && stderr.is_finished() && writer.is_finished() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        writer
                            .join()
                            .map_err(|_| transport_error())?
                            .map_err(|_| transport_error())?;
                        let stdout = stdout
                            .join()
                            .map_err(|_| transport_error())?
                            .map_err(|_| transport_error())?;
                        let stderr = stderr
                            .join()
                            .map_err(|_| transport_error())?
                            .map_err(|_| transport_error())?;
                        return Ok(Output {
                            status,
                            stdout,
                            stderr,
                        });
                    }
                    Ok(None) => {}
                    Err(_) => {
                        terminate(&mut child);
                        return Err(transport_error());
                    }
                }
            }
            if cancelled(cancel) {
                terminate(&mut child);
                return Err(AttemptError::Failure(Failure::Cancelled));
            }
            if Instant::now() >= deadline {
                terminate(&mut child);
                return Err(AttemptError::Timeout);
            }
            thread::sleep(CHECK_INTERVAL);
        }
    })
}

fn http_status(stderr: &[u8]) -> Option<u16> {
    stderr.windows(8).find_map(|part| {
        if &part[..5] == b"HTTP " && part[5..].iter().all(u8::is_ascii_digit) {
            std::str::from_utf8(&part[5..]).ok()?.parse().ok()
        } else {
            None
        }
    })
}

pub(crate) struct Client<'a> {
    executable: &'a str,
}

impl<'a> Client<'a> {
    pub(crate) fn new(executable: &'a str) -> Self {
        Self { executable }
    }

    pub(crate) fn request(
        &self,
        endpoint: &str,
        method: &str,
        body: Option<&Value>,
        missing_ok: bool,
        cancel: &AtomicBool,
    ) -> Result<Value> {
        let payload = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|_| Failure::runtime("Invalid GitHub request body"))?;
        for index in 0..if method == "GET" { 3 } else { 1 } {
            let mut command = Command::new(self.executable);
            command.args([
                "api",
                "--hostname",
                "github.com",
                "--method",
                method,
                "-H",
                "Accept: application/vnd.github+json",
                endpoint,
            ]);
            if payload.is_some() {
                command.args(["--input", "-"]);
            }
            match attempt(&mut command, payload.clone(), cancel) {
                Ok(output) if output.status.success() => {
                    if output.stdout.iter().all(u8::is_ascii_whitespace) {
                        return Ok(Value::Null);
                    }
                    return serde_json::from_slice(&output.stdout)
                        .map_err(|_| Failure::runtime("Invalid GitHub API response"));
                }
                Ok(output) => {
                    let status = http_status(&output.stderr);
                    if missing_ok && status == Some(404) {
                        return Ok(Value::Null);
                    }
                    if method == "GET"
                        && index < 2
                        && matches!(status, None | Some(429 | 500 | 502 | 503 | 504))
                    {
                        wait_delay(Duration::from_secs(index + 1), cancel)?;
                        continue;
                    }
                    // Never return the API body or stderr (they can contain JIT credentials).
                    return Err(Failure::Http {
                        method: method.into(),
                        endpoint: endpoint.into(),
                        status,
                        returncode: output
                            .status
                            .code()
                            .or_else(|| output.status.signal().map(|signal| -signal))
                            .unwrap_or(-1),
                    });
                }
                Err(AttemptError::Timeout) if method == "GET" && index < 2 => {
                    wait_delay(Duration::from_secs(index + 1), cancel)?;
                }
                Err(AttemptError::Timeout) => {
                    return Err(Failure::runtime(format!(
                        "GitHub {method} {endpoint} timed out"
                    )));
                }
                Err(AttemptError::Failure(error)) => return Err(error),
            }
        }
        unreachable!("every attempt returns or retries only while attempts remain")
    }

    pub(crate) fn page_batches(
        &self,
        endpoint: &str,
        key: &str,
        queue_discovery: bool,
        limit: usize,
        cancel: &AtomicBool,
        batches: &mut Vec<Value>,
    ) -> Result<()> {
        let separator = if endpoint.contains('?') { '&' } else { '?' };
        let mut count = 0usize;
        let mut expected = None;
        let mut seen = HashSet::new();
        for page in 1..=limit {
            let response = self.request(
                &format!("{endpoint}{separator}per_page={PAGE_SIZE}&page={page}"),
                "GET",
                None,
                false,
                cancel,
            )?;
            let items = response[key]
                .as_array()
                .ok_or_else(|| Failure::runtime(INVALID))?;
            count += items.len();
            let last_page = items.len() < PAGE_SIZE;
            if queue_discovery {
                let incomplete = |reason| Failure::PaginationChanged {
                    endpoint: endpoint.into(),
                    page,
                    reason,
                };
                if items.len() > PAGE_SIZE {
                    return Err(incomplete("exceeded the page size"));
                }
                let reported = response["total_count"]
                    .as_u64()
                    .and_then(|value| usize::try_from(value).ok())
                    .ok_or_else(|| incomplete("has an invalid total_count"))?;
                if expected.is_some_and(|value| value != reported) {
                    return Err(incomplete("total changed"));
                }
                expected = Some(reported);
                for item in items {
                    let identity = integer(&item["id"])?;
                    if !seen.insert(identity) {
                        return Err(incomplete("repeated an item"));
                    }
                }
                if count > reported {
                    return Err(incomplete("exceeded the reported total"));
                }
                if last_page && count < reported {
                    return Err(incomplete("truncated"));
                }
            } else if last_page && let Some(reported) = response.get("total_count") {
                let reported = reported.as_i64().ok_or_else(|| Failure::runtime(INVALID))?;
                if reported > 0 && (reported as u64) > count as u64 {
                    return Err(Failure::runtime(
                        "GitHub pagination truncated; refusing an incomplete inventory",
                    ));
                }
            }
            batches.push(Value::Array(items.clone()));
            if last_page || expected == Some(count) {
                return Ok(());
            }
        }
        Err(Failure::PaginationLimit)
    }

    fn pages(
        &self,
        endpoint: &str,
        key: &str,
        queue: bool,
        cancel: &AtomicBool,
    ) -> Result<Vec<Value>> {
        let mut batches = Vec::new();
        self.page_batches(endpoint, key, queue, 100, cancel, &mut batches)?;
        Ok(batches
            .into_iter()
            .flat_map(|batch| batch.as_array().expect("batch array").clone())
            .collect())
    }

    pub(crate) fn verify_repository(
        &self,
        repository: &str,
        expected: &Value,
        cancel: &AtomicBool,
    ) -> Result<()> {
        convert(repository_policy(expected))?;
        let actual = self.request(&format!("repos/{repository}"), "GET", None, false, cancel)?;
        if !convert(github_policy::repository_matches(
            repository, expected, &actual,
        ))? {
            return Err(Failure::runtime(format!(
                "Repository identity or configured trust boundary changed: {repository}"
            )));
        }
        Ok(())
    }

    fn queued_repository(
        &self,
        repository: &str,
        identity: &Value,
        cancel: &AtomicBool,
    ) -> Result<Vec<Candidate>> {
        let (branch, _, _) = convert(repository_policy(identity))?;
        let mut runs = Vec::new();
        for status in ["queued", "in_progress", "pending"] {
            let endpoint = format!(
                "repos/{repository}/actions/runs?status={status}&branch={}",
                query_value(branch)
            );
            runs.extend(self.pages(&endpoint, "workflow_runs", true, cancel)?);
        }
        if runs.is_empty() {
            return Ok(Vec::new());
        }
        let mut candidates = Vec::new();
        for index in convert(github_policy::select_runs(identity, &runs))? {
            let run = &runs[index];
            let endpoint = format!(
                "repos/{repository}/actions/runs/{}/attempts/{}/jobs",
                integer(&run["id"])?,
                integer(&run["run_attempt"])?
            );
            let jobs = self.pages(&endpoint, "jobs", true, cancel)?;
            for job in convert(github_policy::select_jobs(run, &jobs))? {
                integer(&jobs[job]["id"])?;
                candidates.push((repository.into(), run.clone(), jobs[job].clone()));
            }
        }
        if !candidates.is_empty() {
            self.verify_repository(repository, identity, cancel)?;
        }
        Ok(candidates)
    }

    fn scan_queue(&self, config: &Value) -> Result<Vec<Candidate>> {
        let repositories = config["repositories"]
            .as_object()
            .ok_or_else(|| Failure::runtime(INVALID))?
            .iter()
            .filter(|(_, value)| github_policy::truthy(&value["enabled"]))
            .collect::<Vec<_>>();
        let next = AtomicUsize::new(0);
        let cancel = AtomicBool::new(false);
        thread::scope(|scope| {
            let (sender, receiver) = mpsc::channel();
            for _ in 0..repositories.len().min(4) {
                let sender = sender.clone();
                let (repositories, next, cancel) = (&repositories, &next, &cancel);
                scope.spawn(move || {
                    while !cancelled(cancel) {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some((repository, identity)) = repositories.get(index) else {
                            break;
                        };
                        let result = self.queued_repository(repository, identity, cancel);
                        if result.is_err() {
                            cancel.store(true, Ordering::Relaxed);
                        }
                        if sender.send(result).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(sender);
            let mut candidates = Vec::new();
            let mut failure = None;
            for result in receiver {
                match result {
                    Ok(mut result) => candidates.append(&mut result),
                    Err(error) => retain_failure(&mut failure, error),
                }
            }
            if INTERRUPTED.load(Ordering::Relaxed) {
                return Err(Failure::Cancelled);
            }
            if let Some(error) = failure {
                return Err(error);
            }
            Ok(candidates)
        })
    }

    pub(crate) fn queued(&self, config: &Value) -> Result<Vec<Candidate>> {
        let mut candidates = match self.scan_queue(config) {
            Err(Failure::PaginationChanged { .. }) => self.scan_queue(config)?,
            result => result?,
        };
        fn key(candidate: &Candidate) -> (&str, i64, i64, &str) {
            (
                candidate.1["created_at"].as_str().unwrap_or(""),
                candidate.1["id"].as_i64().unwrap_or(0),
                candidate.2["id"].as_i64().unwrap_or(0),
                candidate.0.as_str(),
            )
        }
        candidates.sort_by(|left, right| key(left).cmp(&key(right)));
        Ok(candidates)
    }

    pub(crate) fn remove(
        &self,
        repository: &str,
        name: &str,
        runner_id: Option<i64>,
        cancel: &AtomicBool,
    ) -> Result<()> {
        let endpoint = format!("repos/{repository}/actions/runners");
        let runners = if let Some(id) = runner_id {
            let runner = self.request(&format!("{endpoint}/{id}"), "GET", None, true, cancel)?;
            if runner.is_null() {
                Vec::new()
            } else {
                vec![runner]
            }
        } else {
            self.pages(&endpoint, "runners", false, cancel)?
                .into_iter()
                .filter(|runner| runner["name"] == name)
                .collect()
        };
        for mut runner in runners {
            if runner["name"] != name {
                return Err(Failure::runtime(
                    "Runner identity changed; refusing deregistration",
                ));
            }
            for _ in 0..15 {
                if !github_policy::truthy(&runner["busy"]) {
                    break;
                }
                wait_delay(Duration::from_secs(2), cancel)?;
                runner = self.request(
                    &format!("{endpoint}/{}", integer(&runner["id"])?),
                    "GET",
                    None,
                    true,
                    cancel,
                )?;
                if runner.is_null() {
                    break;
                }
                if runner["name"] != name {
                    return Err(Failure::runtime(
                        "Runner identity changed during deregistration",
                    ));
                }
            }
            if runner.is_null() {
                continue;
            }
            if github_policy::truthy(&runner["busy"]) {
                return Err(Failure::runtime(
                    "Runner remains busy; keep this receipt for recovery",
                ));
            }
            self.request(
                &format!("{endpoint}/{}", integer(&runner["id"])?),
                "DELETE",
                None,
                true,
                cancel,
            )?;
        }
        Ok(())
    }
}

fn retain_failure(failure: &mut Option<Failure>, error: Failure) {
    // A concurrent, already observed fatal error wins over pagination churn.
    if !matches!(error, Failure::Cancelled)
        && (failure.is_none()
            || matches!(failure, Some(Failure::PaginationChanged { .. }))
                && !matches!(error, Failure::PaginationChanged { .. }))
    {
        *failure = Some(error);
    }
}

pub(crate) type Candidate = (String, Value, Value);

pub(crate) fn query_value(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(char::from(byte))
            }
            b' ' => encoded.push('+'),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn operation(request: &Value, batches: &mut Vec<Value>) -> Result<Value> {
    let client = Client::new(field(request, "executable")?);
    let cancel = &AtomicBool::new(false);
    let result = match field(request, "operation")? {
        "request" => client.request(field(request, "endpoint")?, field(request, "method")?, request.get("body").filter(|body| !body.is_null()), request["missing_ok"] == true, cancel)?,
        "pages" => {
            let limit = request["limit"].as_u64().and_then(|limit| usize::try_from(limit).ok()).ok_or_else(|| Failure::runtime(INVALID))?;
            client.page_batches(field(request, "endpoint")?, field(request, "key")?, request["queue_discovery"] == true, limit, cancel, batches)?;
            Value::Null
        }
        "verify_repository" => { client.verify_repository(field(request, "repository")?, &request["expected"], cancel)?; Value::Null }
        "queued" => json!(client.queued(&request["config"])?),
        "jit" => client.request(&format!("repos/{}/actions/runners/generate-jitconfig", field(request, "repository")?), "POST", Some(&json!({"name": request["name"], "runner_group_id": 1, "labels": request["labels"], "work_folder": request["work_folder"]})), false, cancel)?,
        "remove" => {
            let runner_id = request.get("runner_id").filter(|id| !id.is_null()).map(integer).transpose()?;
            client.remove(field(request, "repository")?, field(request, "name")?, runner_id, cancel)?;
            Value::Null
        }
        operation if operation.starts_with("controller-") => crate::controller_runtime::operation(operation, &client, request, cancel)?,
        _ => return Err(Failure::runtime("Unknown GitHub runtime operation")),
    };
    Ok(result)
}

pub(crate) fn command(input: impl Read, mut output: impl Write) -> Check<()> {
    install_signal_handlers()?;
    let request: Value =
        serde_json::from_reader(input).map_err(|_| "Invalid GitHub runtime request")?;
    if request["protocol"] != HOST_ARCHIVE_PROTOCOL {
        return Err("Incompatible host GitHub runtime protocol".into());
    }
    let mut batches = Vec::new();
    let response = match operation(&request, &mut batches) {
        Ok(value) => json!({"ok": true, "value": value, "batches": batches}),
        Err(error) => json!({"ok": false, "error": error, "batches": batches}),
    };
    serde_json::to_writer(&mut output, &response)?;
    writeln!(output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_fatal_error_takes_precedence_over_churn_and_cancellation() {
        let mut failure = None;
        retain_failure(
            &mut failure,
            Failure::PaginationChanged {
                endpoint: "repos/test/repo/actions/runs".into(),
                page: 1,
                reason: "truncated",
            },
        );
        retain_failure(&mut failure, Failure::Cancelled);
        retain_failure(
            &mut failure,
            Failure::Http {
                method: "GET".into(),
                endpoint: "repos/test/repo".into(),
                status: Some(403),
                returncode: 1,
            },
        );
        assert!(matches!(
            failure,
            Some(Failure::Http {
                status: Some(403),
                ..
            })
        ));
    }

    #[test]
    fn status_and_branch_are_extracted_without_echoing_api_payloads() {
        assert_eq!(
            http_status(b"response secret HTTP 503 stderr secret"),
            Some(503)
        );
        assert_eq!(http_status(b"no status"), None);
        assert_eq!(
            query_value("release/été+preview&ready#1"),
            "release%2F%C3%A9t%C3%A9%2Bpreview%26ready%231"
        );
    }
}
