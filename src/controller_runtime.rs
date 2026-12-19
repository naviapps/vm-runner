//! Hosted controller's GitHub effects and durable registration transitions.
//!
//! The provider owns the VM and its process identity; this module owns the
//! server-side job identity, cancellation, and the registration checkpoint.

use crate::github_policy::{self, truthy};
use crate::github_runtime::{Client, Failure, Result, convert, wait_delay};
use crate::{process_identity, receipt, state_inventory, state_journal};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) mod hosted;
mod inputs;
mod maintenance;
pub(crate) use hosted::{preflight, probe, recover, serve};
pub(crate) use maintenance::{hold_idle, queue_status};

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const INVALID: &str = "Invalid hosted controller receipt";

trait Api {
    fn request(&mut self, endpoint: &str, method: &str, missing_ok: bool) -> Result<Value>;
    fn wait(&mut self, duration: Duration) -> Result<()>;
}

struct NativeApi<'a> {
    client: &'a Client<'a>,
    cancel: &'a AtomicBool,
}

impl Api for NativeApi<'_> {
    fn request(&mut self, endpoint: &str, method: &str, missing_ok: bool) -> Result<Value> {
        self.client
            .request(endpoint, method, None, missing_ok, self.cancel)
    }

    fn wait(&mut self, duration: Duration) -> Result<()> {
        wait_delay(duration, self.cancel)
    }
}

fn positive(value: &Value) -> Option<i64> {
    value.as_i64().filter(|value| *value > 0)
}

fn text<'a>(value: &'a Value, message: &str) -> Result<&'a str> {
    value
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Failure::runtime(message))
}

fn repository(value: &Value) -> Result<&str> {
    let name = text(value, INVALID)?;
    let Some((owner, repository)) = name.split_once('/') else {
        return Err(Failure::runtime(INVALID));
    };
    let valid = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    };
    if !valid(owner) || !valid(repository) {
        return Err(Failure::runtime(INVALID));
    }
    Ok(name)
}

#[derive(Clone, Copy)]
struct JobIdentity<'a> {
    repository: &'a str,
    run: i64,
    attempt: i64,
    job: i64,
    runner: Option<i64>,
}

impl<'a> JobIdentity<'a> {
    fn read(receipt: &'a Value) -> Result<Self> {
        let invalid = || Failure::runtime(INVALID);
        let runner = match receipt.get("runnerID") {
            None | Some(Value::Null) => None,
            Some(value) => Some(positive(value).ok_or_else(invalid)?),
        };
        Ok(Self {
            repository: repository(&receipt["repository"])?,
            run: positive(&receipt["runID"]).ok_or_else(invalid)?,
            attempt: positive(&receipt["attempt"]).ok_or_else(invalid)?,
            job: positive(&receipt["jobID"]).ok_or_else(invalid)?,
            runner,
        })
    }

    fn run_endpoint(self) -> String {
        format!("repos/{}/actions/runs/{}", self.repository, self.run)
    }

    fn job_endpoint(self) -> String {
        format!("repos/{}/actions/jobs/{}", self.repository, self.job)
    }

    fn require_runner(self, job: &Value) -> Result<()> {
        if job.is_null() {
            return Ok(());
        }
        for (field, expected) in [
            ("id", self.job),
            ("run_id", self.run),
            ("run_attempt", self.attempt),
        ] {
            if let Some(observed) = job.get(field)
                && observed.as_i64() != Some(expected)
            {
                return Err(Failure::runtime(
                    "GitHub job identity changed; refusing cancellation",
                ));
            }
        }
        match job.get("runner_id") {
            None | Some(Value::Null) => Ok(()),
            Some(value) if value.as_i64() == Some(0) => Ok(()),
            Some(value) if positive(value).is_some() && value.as_i64() == self.runner => Ok(()),
            _ => Err(Failure::runtime(
                "Job moved to another runner; refusing cancellation",
            )),
        }
    }

    fn job_active(self, api: &mut impl Api) -> Result<bool> {
        let job = api.request(&self.job_endpoint(), "GET", true)?;
        if job.is_null() || text(&job["status"], "Invalid GitHub job status")? == "completed" {
            return Ok(false);
        }
        self.require_runner(&job)?;
        Ok(true)
    }

    fn wait_terminal(self, api: &mut impl Api, attempts: usize) -> Result<bool> {
        for _ in 0..attempts {
            api.wait(POLL_INTERVAL)?;
            if !self.job_active(api)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn cancel(self, api: &mut impl Api, action: &str) -> Result<bool> {
        match api.request(&format!("{}/{action}", self.run_endpoint()), "POST", false) {
            Ok(_) => Ok(true),
            Err(
                error @ Failure::Http {
                    status: Some(409), ..
                },
            ) => {
                // Refresh exactly the recorded run and job after a conflict. A
                // terminal job or a later attempt can settle the conflict, but
                // the mutation is never repeated.
                let current_run = api.request(&self.run_endpoint(), "GET", false)?;
                let current_job = api.request(&self.job_endpoint(), "GET", true)?;
                self.require_runner(&current_job)?;
                let attempt = positive(&current_run["run_attempt"])
                    .ok_or_else(|| Failure::runtime("Invalid GitHub run attempt"))?;
                if attempt > self.attempt
                    || (attempt == self.attempt
                        && (current_run["status"] == "completed"
                            || (!current_job.is_null() && current_job["status"] == "completed")))
                {
                    Ok(false)
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        }
    }

    fn cancel_owned(self, api: &mut impl Api, guest_stopped: bool) -> Result<()> {
        if !self.job_active(api)? {
            return Ok(());
        }
        let run = api.request(&self.run_endpoint(), "GET", false)?;
        if positive(&run["run_attempt"]) != Some(self.attempt)
            || text(&run["status"], "Invalid GitHub run status")? == "completed"
        {
            return Ok(());
        }
        if !self.cancel(api, "cancel")?
            || self.wait_terminal(api, if guest_stopped { 5 } else { 45 })?
        {
            return Ok(());
        }
        if !guest_stopped {
            return Err(Failure::Timeout {
                message: "Runner did not acknowledge graceful cancellation".into(),
            });
        }
        // Force cancellation is authorized only after the exact guest was
        // confirmed stopped. Re-observe both the attempt and runner ownership.
        let run = api.request(&self.run_endpoint(), "GET", false)?;
        if positive(&run["run_attempt"]) != Some(self.attempt) {
            return Ok(());
        }
        if text(&run["status"], "Invalid GitHub run status")? != "completed"
            && (!self.job_active(api)? || !self.cancel(api, "force-cancel")?)
        {
            return Ok(());
        }
        // Keep the receipt recoverable through the server's bounded five-minute
        // cancellation window when a lost worker cannot acknowledge it.
        if !self.wait_terminal(api, 165)? {
            return Err(Failure::Timeout {
                message: "GitHub did not finish cancellation; keep this receipt for recovery"
                    .into(),
            });
        }
        Ok(())
    }
}

pub(crate) fn cancel_owned_job(
    client: &Client<'_>,
    receipt: &Value,
    guest_stopped: bool,
    cancel: &AtomicBool,
) -> Result<()> {
    JobIdentity::read(receipt)?.cancel_owned(&mut NativeApi { client, cancel }, guest_stopped)
}

pub(crate) fn candidates(
    client: &Client<'_>,
    config: &Value,
) -> Result<Vec<(String, Value, Value, String)>> {
    let mut selected = Vec::new();
    for (repository, run, job) in client.queued(config)? {
        let profile = convert(github_policy::match_profile(
            config,
            &repository,
            &run,
            &job,
        ))?;
        if let Some(profile) = profile {
            selected.push((repository, run, job, profile.into()));
        }
    }
    Ok(selected)
}

fn terminal_evidence(api: &mut impl Api, receipt: &Value) -> Result<Option<Value>> {
    let head = receipt["headSHA"].as_str().unwrap_or_default();
    let owner = &receipt["owner"];
    if receipt["vmProfile"]["provider"] != "parallels"
        || receipt["state"] != "running"
        || !truthy(&owner["identity"])
        || !truthy(&receipt["registrationAttempted"])
        || !receipt::lower_hex(head, &[40])
    {
        return Ok(None);
    }
    let Ok(identity) = JobIdentity::read(receipt) else {
        return Ok(None);
    };
    let Some(runner) = identity.runner else {
        return Ok(None);
    };
    let job = api.request(&identity.job_endpoint(), "GET", true)?;
    for (key, expected) in [
        ("id", json!(identity.job)),
        ("run_id", json!(identity.run)),
        ("run_attempt", json!(identity.attempt)),
        ("head_sha", json!(head)),
        ("runner_id", json!(runner)),
        ("runner_name", receipt["name"].clone()),
        ("status", json!("completed")),
    ] {
        if job[key] != expected {
            return Ok(None);
        }
    }
    let run = api.request(&identity.run_endpoint(), "GET", false)?;
    if run["repository"]["id"] != receipt["repositoryID"]
        || run["id"] != identity.run
        || run["run_attempt"] != identity.attempt
        || run["head_sha"] != head
        || run["path"] != receipt["workflow"]
    {
        return Ok(None);
    }
    let Some(conclusion) = job["conclusion"]
        .as_str()
        .filter(|conclusion| !conclusion.is_empty())
    else {
        return Ok(None);
    };
    let Some(completed) = job["completed_at"]
        .as_str()
        .filter(|completed| !completed.is_empty())
    else {
        return Ok(None);
    };
    Ok(Some(json!({
        "outcome": conclusion,
        "githubConclusion": conclusion,
        "githubCompleted": completed,
    })))
}

pub(crate) fn recovery_evidence(
    client: &Client<'_>,
    config: &Value,
    expected: &Value,
    receipt: &Value,
    directory: &Path,
    cancel: &AtomicBool,
) -> Result<Option<Value>> {
    let fields = match terminal_evidence(&mut NativeApi { client, cancel }, receipt) {
        Ok(Some(fields)) => fields,
        Ok(None) => return Ok(None),
        Err(Failure::Cancelled) => return Err(Failure::Cancelled),
        // Optional server evidence must never prevent cleanup of an owned VM.
        Err(_) => return Ok(None),
    };
    let admitted = |field: &str, value: &Value| {
        expected[field]
            .as_array()
            .is_some_and(|allowed| allowed.contains(value))
    };
    let profile = receipt["profile"].as_str().unwrap_or_default();
    let collect = truthy(&expected["collect_artifacts"])
        && admitted("profiles", &receipt["profile"])
        && admitted("workflows", &receipt["workflow"])
        && config["profiles"][profile] == receipt["vmProfile"]
        && config["host"]["prlctl"] == receipt["host"]["prlctl"]
        && receipt.get("artifacts").is_none()
        && matches!(std::fs::symlink_metadata(directory.join("artifacts.zip")), Err(error) if error.kind() == std::io::ErrorKind::NotFound);
    Ok(Some(json!({"fields": fields, "collect": collect})))
}

fn valid_job_name(name: &str) -> bool {
    name.strip_prefix("vm-runner-")
        .is_some_and(|suffix| receipt::local_job_lease(name) == Some(suffix))
}

fn owner_alive(receipt: &Value) -> Result<bool> {
    let owner = &receipt["owner"];
    if !truthy(&owner["identity"]) {
        return Ok(false);
    }
    let identity = text(&owner["identity"], INVALID)?;
    let pid = positive(&owner["pid"]).ok_or_else(|| Failure::runtime(INVALID))?;
    match convert(process_identity::observe(
        &pid.to_string(),
        true,
        Some(Duration::from_secs(2)),
    ))? {
        process_identity::Observation::Identity(observed) => Ok(observed == identity),
        process_identity::Observation::Absent => Ok(false),
        _ => Err(Failure::runtime(
            "Recorded controller process identity could not be observed",
        )),
    }
}

pub(crate) fn recovery_inventory(directory: &Path) -> Result<Vec<(PathBuf, Value)>> {
    let receipts = convert(state_inventory::unfinished_actions(directory))?;
    for (path, receipt) in &receipts {
        let name = text(&receipt["name"], INVALID)?;
        if !valid_job_name(name)
            || path
                .parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                != Some(name)
        {
            return Err(Failure::runtime("Invalid recovery receipt"));
        }
        if owner_alive(receipt)? {
            return Err(Failure::runtime("Recorded controller is still alive"));
        }
    }
    Ok(receipts)
}

fn checkpoint(path: &Path, receipt: &Value) -> Result<()> {
    let mut body = serde_json::to_vec_pretty(receipt)
        .map_err(|_| Failure::runtime("Cannot encode controller receipt"))?;
    body.push(b'\n');
    state_journal::write_document(path, &body[..], std::fs::File::sync_all)
        .map_err(|error| Failure::runtime(error.to_string()))
}

fn unix_time() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

fn append_timing(
    receipt: &mut Value,
    started: f64,
    elapsed: Duration,
    succeeded: bool,
) -> Result<()> {
    let fields = receipt
        .as_object_mut()
        .ok_or_else(|| Failure::runtime(INVALID))?;
    let timings = fields.entry("timings").or_insert_with(|| json!([]));
    timings
        .as_array_mut()
        .ok_or_else(|| Failure::runtime(INVALID))?
        .push(json!({
            "name": "register", "started": started, "seconds": elapsed.as_secs_f64(),
            "status": if succeeded { "completed" } else { "failed" },
        }));
    Ok(())
}

/// Register only a rechecked queued job. Persist registration intent before the
/// irreversible JIT mutation, and its returned runner ID before releasing the
/// encoded configuration to the launch owner. The secret never enters a receipt.
pub(crate) fn register(
    client: &Client<'_>,
    config: &Value,
    run: &Value,
    job: &Value,
    name: &str,
    work_folder: &str,
    cancel: &AtomicBool,
) -> Result<Value> {
    if !valid_job_name(name) || work_folder.is_empty() || work_folder.contains('\0') {
        return Err(Failure::runtime(INVALID));
    }
    let state = Path::new(text(&config["host"]["state"], INVALID)?);
    let (path, mut receipt) = convert(state_inventory::unfinished_actions(state))?
        .into_iter()
        .find(|(path, receipt)| {
            receipt["name"] == name
                && path
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|name| name.to_str())
                    == Some(name)
        })
        .ok_or_else(|| Failure::runtime("No exact active controller receipt"))?;
    let secret = register_existing(
        client,
        config,
        run,
        job,
        name,
        work_folder,
        &path,
        &mut receipt,
        cancel,
    )?;
    Ok(json!({"receipt":receipt,"encodedJitConfig":secret}))
}

#[allow(clippy::too_many_arguments)]
fn register_existing(
    client: &Client<'_>,
    config: &Value,
    run: &Value,
    job: &Value,
    name: &str,
    work_folder: &str,
    path: &Path,
    receipt: &mut Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    if !valid_job_name(name) || work_folder.is_empty() || work_folder.contains('\0') {
        return Err(Failure::runtime(INVALID));
    }
    let owner_pid = positive(&receipt["owner"]["pid"]).ok_or_else(|| Failure::runtime(INVALID))?;
    // Only the native owner or its direct transport child may register this
    // receipt. An unrelated live controller is never authorization.
    if ![
        i64::from(std::process::id()),
        i64::from(rustix::process::Pid::as_raw(rustix::process::getppid())),
    ]
    .contains(&owner_pid)
        || !owner_alive(receipt)?
        || receipt["state"] != "booting"
        || truthy(&receipt["registrationAttempted"])
    {
        return Err(Failure::runtime(
            "Controller registration has no live unregistered owner",
        ));
    }
    let identity = JobIdentity::read(receipt)?;
    if run["id"] != identity.run
        || run["run_attempt"] != identity.attempt
        || run["head_sha"] != receipt["headSHA"]
        || run["path"] != receipt["workflow"]
        || job["id"] != identity.job
        || job["labels"] != receipt["labels"]
    {
        return Err(Failure::runtime(
            "Controller registration differs from the recorded job",
        ));
    }
    let expected = &config["repositories"][identity.repository];
    if expected["id"] != receipt["repositoryID"] || expected.is_null() {
        return Err(Failure::runtime(
            "Repository was removed from recovery scope",
        ));
    }
    client.verify_repository(identity.repository, expected, cancel)?;
    let current = client.request(&identity.job_endpoint(), "GET", None, false, cancel)?;
    if let Some(reason) = convert(github_policy::queued_job_reason(
        run,
        &current,
        Some(&job["id"]),
    ))? {
        receipt["outcome"] = json!("no-longer-queued");
        receipt["queueRejection"] = json!(reason);
        checkpoint(path, receipt)?;
        return Ok(Value::Null);
    }
    let endpoint = format!(
        "repos/{}/actions/runners/generate-jitconfig",
        identity.repository
    );
    let body = json!({"name":name, "runner_group_id":1, "labels":receipt["labels"], "work_folder":work_folder});
    receipt["state"] = json!("registering");
    receipt["registrationAttempted"] = json!(true);
    checkpoint(path, receipt)?;
    let started = unix_time();
    let clock = Instant::now();
    let registered = client.request(&endpoint, "POST", Some(&body), false, cancel);
    append_timing(receipt, started, clock.elapsed(), registered.is_ok())?;
    let mut registered = match registered {
        Ok(registered) => registered,
        Err(error) => {
            checkpoint(path, receipt)?;
            return Err(error);
        }
    };
    let runner = positive(&registered["runner"]["id"])
        .ok_or_else(|| Failure::runtime("Invalid GitHub runner registration"))?;
    // Keep recovery possible even if the response lacks a usable secret.
    receipt["runnerID"] = json!(runner);
    receipt["state"] = json!("running");
    checkpoint(path, receipt)?;
    let secret = registered
        .as_object_mut()
        .and_then(|value| value.remove("encoded_jit_config"))
        .filter(|value| value.as_str().is_some_and(|secret| !secret.is_empty()))
        .ok_or_else(|| {
            Failure::runtime("GitHub registration did not return a JIT configuration")
        })?;
    Ok(secret)
}

pub(crate) fn operation(
    operation: &str,
    client: &Client<'_>,
    request: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    match operation {
        "controller-cancel" => {
            cancel_owned_job(
                client,
                &request["receipt"],
                request["guest_stopped"] == true,
                cancel,
            )?;
            Ok(Value::Null)
        }
        "controller-candidates" => Ok(json!(candidates(client, &request["config"])?)),
        "controller-terminal-recovery" => Ok(json!(recovery_evidence(
            client,
            &request["config"],
            &request["expected"],
            &request["receipt"],
            Path::new(text(&request["directory"], INVALID)?),
            cancel
        )?)),
        "controller-recovery-inventory" => Ok(json!(recovery_inventory(Path::new(text(
            &request["directory"],
            INVALID
        )?))?)),
        "controller-register" => register(
            client,
            &request["config"],
            &request["run"],
            &request["job"],
            text(&request["name"], INVALID)?,
            text(&request["work_folder"], INVALID)?,
            cancel,
        ),
        _ => Err(Failure::runtime("Unknown hosted controller operation")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct Fixture {
        replies: VecDeque<Result<Value>>,
        requests: Vec<(String, String, bool)>,
        waits: Vec<Duration>,
    }

    impl Fixture {
        fn new(replies: impl IntoIterator<Item = Result<Value>>) -> Self {
            Self {
                replies: replies.into_iter().collect(),
                requests: Vec::new(),
                waits: Vec::new(),
            }
        }

        fn mutations(&self) -> Vec<&str> {
            self.requests
                .iter()
                .filter(|(_, method, _)| method == "POST")
                .map(|(path, _, _)| path.as_str())
                .collect()
        }
    }

    impl Api for Fixture {
        fn request(&mut self, endpoint: &str, method: &str, missing_ok: bool) -> Result<Value> {
            self.requests
                .push((endpoint.into(), method.into(), missing_ok));
            self.replies.pop_front().expect("unexpected GitHub request")
        }

        fn wait(&mut self, duration: Duration) -> Result<()> {
            self.waits.push(duration);
            Ok(())
        }
    }

    fn receipt() -> Value {
        json!({"repository":"test/repo","runID":1,"attempt":1,"jobID":2,"runnerID":3})
    }

    fn job(status: &str, runner: i64) -> Value {
        json!({"status":status,"runner_id":runner})
    }

    fn run(status: &str, attempt: i64) -> Value {
        json!({"status":status,"run_attempt":attempt})
    }

    fn error(status: u16) -> Failure {
        Failure::Http {
            method: "POST".into(),
            endpoint: "repos/test/repo/actions/runs/1/cancel".into(),
            status: Some(status),
            returncode: 1,
        }
    }

    fn cancel_path() -> &'static str {
        "repos/test/repo/actions/runs/1/cancel"
    }
    fn force_path() -> &'static str {
        "repos/test/repo/actions/runs/1/force-cancel"
    }

    #[test]
    fn cancellation_never_mutates_another_attempt_or_runner() {
        let receipt = receipt();
        let identity = JobIdentity::read(&receipt).unwrap();
        let mut rerun = Fixture::new([Ok(job("in_progress", 3)), Ok(run("in_progress", 2))]);
        identity.cancel_owned(&mut rerun, true).unwrap();
        assert!(rerun.mutations().is_empty());
        let mut foreign = Fixture::new([Ok(job("in_progress", 4))]);
        assert!(
            identity
                .cancel_owned(&mut foreign, false)
                .unwrap_err()
                .to_string()
                .contains("another runner")
        );
        assert!(foreign.mutations().is_empty());
    }

    fn force_prefix() -> Vec<Result<Value>> {
        let owned = job("in_progress", 3);
        let running = run("in_progress", 1);
        let mut replies = vec![Ok(owned.clone()), Ok(running.clone()), Ok(Value::Null)];
        replies.extend((0..5).map(|_| Ok(owned.clone())));
        replies.push(Ok(running));
        replies
    }

    #[test]
    fn force_cancel_requires_stopped_guest_same_attempt_and_same_runner() {
        let receipt = receipt();
        let identity = JobIdentity::read(&receipt).unwrap();
        let mut live = vec![
            Ok(job("in_progress", 3)),
            Ok(run("in_progress", 1)),
            Ok(Value::Null),
        ];
        live.extend((0..45).map(|_| Ok(job("in_progress", 3))));
        let mut live = Fixture::new(live);
        assert!(matches!(
            identity.cancel_owned(&mut live, false),
            Err(Failure::Timeout { .. })
        ));
        assert_eq!(live.waits.len(), 45);
        assert_eq!(live.mutations(), [cancel_path()]);
        for finished in [Value::Null, job("completed", 3)] {
            let mut replies = force_prefix();
            replies.push(Ok(finished));
            let mut completed = Fixture::new(replies);
            identity.cancel_owned(&mut completed, true).unwrap();
            assert_eq!(completed.mutations(), [cancel_path()]);
        }
        let mut foreign = force_prefix();
        foreign.push(Ok(job("in_progress", 4)));
        let mut foreign = Fixture::new(foreign);
        assert!(
            identity
                .cancel_owned(&mut foreign, true)
                .unwrap_err()
                .to_string()
                .contains("another runner")
        );
        assert_eq!(foreign.mutations(), [cancel_path()]);
        let mut stopped = force_prefix();
        stopped.extend([
            Ok(job("in_progress", 3)),
            Ok(Value::Null),
            Ok(job("completed", 3)),
        ]);
        let mut stopped = Fixture::new(stopped);
        identity.cancel_owned(&mut stopped, true).unwrap();
        assert_eq!(stopped.mutations(), [cancel_path(), force_path()]);
        assert_eq!(stopped.waits, vec![POLL_INTERVAL; 6]);
    }

    #[test]
    fn ownership_is_rechecked_on_every_poll_including_after_force_cancel() {
        let receipt = receipt();
        let identity = JobIdentity::read(&receipt).unwrap();
        for stopped in [false, true] {
            let mut early = Fixture::new([
                Ok(job("in_progress", 3)),
                Ok(run("in_progress", 1)),
                Ok(Value::Null),
                Ok(job("in_progress", 4)),
            ]);
            assert!(
                identity
                    .cancel_owned(&mut early, stopped)
                    .unwrap_err()
                    .to_string()
                    .contains("another runner")
            );
            assert_eq!(early.mutations(), [cancel_path()]);
        }
        let mut late = force_prefix();
        late.extend([
            Ok(job("in_progress", 3)),
            Ok(Value::Null),
            Ok(job("in_progress", 4)),
        ]);
        let mut late = Fixture::new(late);
        assert!(
            identity
                .cancel_owned(&mut late, true)
                .unwrap_err()
                .to_string()
                .contains("another runner")
        );
        assert_eq!(late.mutations(), [cancel_path(), force_path()]);
    }

    fn conflict(force: bool, status: u16, current_run: Value, current_job: Value) -> Fixture {
        let mut replies = if force {
            let mut replies = force_prefix();
            replies.push(Ok(job("in_progress", 3)));
            replies
        } else {
            vec![Ok(job("in_progress", 3)), Ok(run("in_progress", 1))]
        };
        replies.extend([Err(error(status)), Ok(current_run), Ok(current_job)]);
        Fixture::new(replies)
    }

    #[test]
    fn cancellation_conflicts_settle_only_exact_terminal_or_new_attempt() {
        let receipt = receipt();
        let identity = JobIdentity::read(&receipt).unwrap();
        for force in [false, true] {
            let expected = if force {
                vec![cancel_path(), force_path()]
            } else {
                vec![cancel_path()]
            };
            for (observed_run, observed_job) in [
                (run("in_progress", 1), job("completed", 3)),
                (run("completed", 1), job("in_progress", 3)),
                (run("in_progress", 2), job("in_progress", 3)),
            ] {
                let mut api = conflict(force, 409, observed_run, observed_job);
                identity.cancel_owned(&mut api, force).unwrap();
                assert_eq!(api.mutations(), expected);
                assert_eq!(
                    &api.requests[api.requests.len() - 2..],
                    &[
                        (identity.run_endpoint(), "GET".into(), false),
                        (identity.job_endpoint(), "GET".into(), true),
                    ]
                );
            }
            for observed_job in [job("in_progress", 3), Value::Null] {
                let mut api = conflict(force, 409, run("in_progress", 1), observed_job);
                assert!(matches!(
                    identity.cancel_owned(&mut api, force),
                    Err(Failure::Http {
                        status: Some(409),
                        ..
                    })
                ));
                assert_eq!(api.mutations(), expected);
            }
            for status in [403, 500, 503] {
                let mut api = conflict(force, status, run("completed", 1), job("completed", 3));
                assert!(
                    matches!(identity.cancel_owned(&mut api, force), Err(Failure::Http { status: Some(observed),.. }) if observed == status)
                );
                assert_eq!(api.mutations(), expected);
                assert_eq!(api.replies.len(), 2, "nonconflict must not be refreshed");
            }
            let mut foreign = conflict(force, 409, run("completed", 1), job("completed", 4));
            assert!(
                identity
                    .cancel_owned(&mut foreign, force)
                    .unwrap_err()
                    .to_string()
                    .contains("another runner")
            );
            assert_eq!(foreign.mutations(), expected);
        }
    }

    #[test]
    fn lost_worker_cancellation_keeps_bounded_server_propagation_window() {
        let receipt = receipt();
        let identity = JobIdentity::read(&receipt).unwrap();
        let mut replies = force_prefix();
        replies.extend([Ok(job("in_progress", 3)), Ok(Value::Null)]);
        replies.extend((0..165).map(|_| Ok(job("in_progress", 3))));
        let mut api = Fixture::new(replies);
        let error = identity.cancel_owned(&mut api, true).unwrap_err();
        assert!(matches!(error, Failure::Timeout { .. }));
        assert_eq!(api.waits.len(), 170);
        assert_eq!(api.mutations(), [cancel_path(), force_path()]);
    }
}
