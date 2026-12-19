//! Direct native local Windows provider for an explicitly designated Parallels machine.

mod guest;
pub(crate) mod hosted;
#[cfg(test)]
mod tests;
mod transfer;
mod transport;

use super::{Collection, GuestCommand, GuestPaths, Job, Provider, VerifiedInput};
use crate::{Check, archive, config, parallels_rpc, process_identity, windows_host_policy};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use transport::{Failure, Output};

const HELPER_LIMIT: u64 = 16 * 1024 * 1024;
const HELPER_PROTOCOL: u64 = 12;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
const SOURCE_TIMEOUT: Duration = Duration::from_secs(300);
const STOP_TIMEOUT: Duration = Duration::from_secs(180);
const STOP_PROBE: Duration = Duration::from_secs(15);
const CHUNK_BYTES: u64 = crate::archive_policy::WINDOWS_SOURCE_CHUNK_BYTES;
const ARTIFACT_CHUNK: u64 = crate::archive_writer::WINDOWS_ARTIFACT_CHUNK_BYTES;
const ARTIFACT_BATCH: u64 = crate::archive_writer::WINDOWS_ARTIFACT_CHUNKS_PER_REQUEST;

pub(crate) struct WindowsHelper {
    program: Vec<u8>,
    sha256: String,
}

pub(super) fn capture_helper(host: &Value, profile: &Value) -> Check<WindowsHelper> {
    config::windows_profile(
        host.as_object()
            .ok_or("Expected Windows host configuration")?,
        profile.as_object().ok_or("Expected Windows VM profile")?,
    )?;
    let path = host["windows_source_helper"]
        .as_str()
        .ok_or("Missing reviewed Windows source helper")?;
    let digest = host["windows_source_helper_sha256"]
        .as_str()
        .filter(|value| crate::receipt::lower_hex(value, &[64]))
        .ok_or("Missing reviewed Windows source helper SHA-256")?;
    if !Path::new(path).is_absolute() {
        return Err("Windows source helper must be absolute".into());
    }
    let mut program = Vec::new();
    let captured =
        archive::capture_windows_helper(Path::new(path), HELPER_LIMIT, digest, &mut program)?;
    if captured != json!({"bytes": program.len(), "sha256": digest}) {
        return Err("Invalid Windows source helper capture receipt".into());
    }
    Ok(WindowsHelper {
        program,
        sha256: digest.to_owned(),
    })
}

struct Windows {
    prlctl: PathBuf,
    environment: BTreeMap<String, String>,
    vm_id: String,
    vm_name: String,
    home: PathBuf,
    baseline: String,
    work_root: String,
    workspace_root: String,
    git: Option<String>,
    paths: GuestPaths,
    helper: Option<WindowsHelper>,
    initialized: bool,
}

fn text<'a>(value: &'a Value, key: &str) -> Check<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("Missing Windows {key}").into())
}

pub(super) fn provider(job: &Job, helper: Option<WindowsHelper>) -> Check<Box<dyn Provider>> {
    Ok(Box::new(make_provider(job, helper)?))
}

fn make_provider(job: &Job, helper: Option<WindowsHelper>) -> Check<Windows> {
    let host = job
        .host
        .as_object()
        .ok_or("Expected Windows host configuration")?;
    let profile = job
        .profile
        .as_object()
        .ok_or("Expected Windows VM profile")?;
    let paths = Value::Object(config::windows_profile(host, profile)?);
    let name = text(&job.receipt, "name")?;
    let lease = text(&job.receipt, "lease")?.to_owned();
    if crate::receipt::local_job_lease(name) != Some(lease.as_str()) {
        return Err("Invalid Windows local job lease".into());
    }
    let work_root = text(&paths, "work_root")?.to_owned();
    let workspace_root = text(&paths, "workspace_root")?.to_owned();
    let work = guest::join(&work_root, name);
    let workspace = guest::join(&workspace_root, name);
    let environment = ["PATH", "HOME", "TMPDIR"]
        .into_iter()
        .filter_map(|name| {
            std::env::var(name)
                .ok()
                .map(|value| (name.to_owned(), value))
        })
        .collect();
    Ok(Windows {
        prlctl: PathBuf::from(text(&job.host, "prlctl")?),
        environment,
        vm_id: text(&job.profile, "vm_id")?.to_owned(),
        vm_name: text(&job.profile, "vm_name")?.to_owned(),
        home: PathBuf::from(text(&job.profile, "home")?),
        baseline: text(&job.profile, "baseline")?.to_owned(),
        work_root,
        workspace_root,
        git: paths["git"].as_str().map(str::to_owned),
        paths: GuestPaths {
            workspace,
            artifacts: guest::join(&work, "artifacts"),
            work,
            tools_root: paths["tools_root"].as_str().map(str::to_owned),
            lease,
        },
        helper,
        initialized: false,
    })
}

fn failure<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a Failure> {
    error.downcast_ref::<Failure>()
}

fn transport_lost(error: &(dyn std::error::Error + 'static)) -> bool {
    failure(error).is_some_and(Failure::uncertain)
}

fn exit_code(error: &(dyn std::error::Error + 'static)) -> Option<i32> {
    failure(error).and_then(Failure::code)
}

fn deadline(timeout: f64) -> Check<Instant> {
    if !timeout.is_finite() || timeout <= 0.0 || timeout > 86_415.0 {
        return Err("Invalid Windows operation deadline".into());
    }
    Instant::now()
        .checked_add(Duration::try_from_secs_f64(timeout)?)
        .ok_or_else(|| "Invalid Windows operation deadline".into())
}

fn record_probe_failure(diagnostics: &mut Value, error: &Failure) {
    let mut stage = "unobserved";
    let stderr = error.stderr();
    if let Some(last) = stderr.iter().rposition(|byte| *byte == b'\n') {
        for line in stderr[..last].split(|byte| *byte == b'\n').rev() {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if let Some(rest) = line.strip_prefix(guest::PROBE_MARKER.as_bytes())
                && let Ok(name) = std::str::from_utf8(rest)
                && [
                    "desktop",
                    "workspace",
                    "os-cim",
                    "license-cim",
                    "result",
                    "complete",
                ]
                .contains(&name)
            {
                stage = name;
                break;
            }
        }
    }
    if diagnostics.get("failureStages").is_none() {
        diagnostics["failureStages"] = json!({});
    }
    let count = diagnostics["failureStages"][stage].as_u64().unwrap_or(0);
    diagnostics["failureStages"][stage] = json!(count + 1);
    if error.timeout() {
        diagnostics["timeoutCount"] = json!(diagnostics["timeoutCount"].as_u64().unwrap_or(0) + 1);
    } else if error.code() == Some(255) {
        diagnostics["exit255Count"] = json!(diagnostics["exit255Count"].as_u64().unwrap_or(0) + 1);
    }
}

impl Windows {
    fn command(&self) -> Command {
        let mut command = Command::new(&self.prlctl);
        command.env_clear().envs(&self.environment);
        command
    }

    fn run(
        &self,
        job: &mut Job,
        arguments: &[&str],
        until: Instant,
        capture: bool,
    ) -> Check<Output> {
        let mut command = self.command();
        command.args(arguments);
        Ok(transport::run(command, None, until, capture, &mut job.log)?)
    }

    fn details(&self, job: &mut Job, until: Instant) -> Check<Value> {
        let result = self.run(job, &["list", "-i", "-j", &self.vm_id], until, true)?;
        let mut values: Vec<Value> =
            serde_json::from_slice(&result.stdout).map_err(|_| "Invalid Parallels VM details")?;
        if values.len() != 1 || values[0]["ID"] != self.vm_id {
            return Err("Parallels VM identity changed".into());
        }
        Ok(values.pop().expect("one designated VM"))
    }

    fn identity(&self, details: &Value) -> Check<Value> {
        let home = fs::canonicalize(Path::new(text(details, "Home")?))
            .map_err(|_| "Designated CI machine name or home changed")?;
        if details["Name"] != self.vm_name
            || home
                != fs::canonicalize(&self.home)
                    .map_err(|_| "Designated CI machine name or home changed")?
        {
            return Err("Designated CI machine name or home changed".into());
        }
        let stat = home.metadata()?;
        Ok(
            json!({"id": self.vm_id, "path": home, "device": stat.dev(), "inode": stat.ino(), "name": self.vm_name, "baseline": self.baseline}),
        )
    }

    fn verify(&self, job: &mut Job, until: Instant) -> Check<Value> {
        let details = self.details(job, until)?;
        if self.identity(&details)? != job.receipt["vmIdentity"] {
            return Err("Windows CI machine ownership changed".into());
        }
        Ok(details)
    }

    fn require_stopped(details: &Value) -> Check<()> {
        if details["State"] != "stopped" {
            return Err("Windows CI VM must already be stopped; refusing a running machine".into());
        }
        Ok(())
    }

    fn baseline_snapshot(&self, job: &mut Job) -> Check<Value> {
        let bytes = self
            .run(
                job,
                &["snapshot-list", &self.vm_id, "-j"],
                Instant::now() + DEFAULT_TIMEOUT,
                true,
            )?
            .stdout;
        let snapshots = if bytes.iter().all(u8::is_ascii_whitespace) {
            json!({})
        } else {
            serde_json::from_slice(&bytes).map_err(|_| "Invalid Windows snapshot list")?
        };
        windows_host_policy::baseline_snapshot(
            &json!({"snapshots": snapshots, "baseline": self.baseline}),
        )
    }

    fn restore_baseline(&self, job: &mut Job) -> Check<Value> {
        Self::require_stopped(&self.verify(job, Instant::now() + DEFAULT_TIMEOUT)?)?;
        self.run(
            job,
            &[
                "snapshot-switch",
                &self.vm_id,
                "-i",
                &self.baseline,
                "--skip-resume",
            ],
            Instant::now() + DEFAULT_TIMEOUT,
            false,
        )?;
        let details = self.verify(job, Instant::now() + DEFAULT_TIMEOUT)?;
        if details["State"] != "stopped" {
            return Err("Windows baseline did not return to stopped state".into());
        }
        Ok(details)
    }

    fn recorded_process(
        job: &Job,
        strict: bool,
        until: Instant,
    ) -> Check<process_identity::Observation> {
        let process = &job.receipt["vmProcess"];
        let pid = process["pid"]
            .as_u64()
            .filter(|pid| *pid > 0)
            .ok_or("No owned Parallels process recorded; refusing baseline restoration")?;
        let observation = process_identity::observe(
            &pid.to_string(),
            strict,
            Some(transport::remaining(until)?),
        )?;
        if observation == process_identity::Observation::Timeout {
            return Err(Failure::Timeout { stderr: vec![] }.into());
        }
        if observation == process_identity::Observation::Unobservable {
            return Err("Recorded local job owner identity could not be observed".into());
        }
        Ok(observation)
    }

    fn require_running(&self, job: &mut Job, details: &Value, until: Instant) -> Check<()> {
        let identity = job.receipt["vmProcess"]["identity"]
            .as_str()
            .filter(|identity| !identity.is_empty())
            .ok_or("Windows VM process ownership changed; refusing local transport")?;
        if details["State"] != "running"
            || Self::recorded_process(job, false, until)?
                != process_identity::Observation::Identity(identity.to_owned())
        {
            return Err("Windows VM process ownership changed; refusing local transport".into());
        }
        Ok(())
    }

    fn powershell(
        &self,
        job: &mut Job,
        script: &str,
        payload: &[u8],
        until: Instant,
        capture: bool,
        running: bool,
    ) -> Check<Output> {
        let details = self.verify(job, until)?;
        if running {
            self.require_running(job, &details, until)?;
        }
        let command = parallels_rpc::guest_command(self.command(), &self.vm_id, true);
        let frame = transport::frame(script, payload);
        Ok(transport::run(
            command,
            Some(frame),
            until,
            capture,
            &mut job.log,
        )?)
    }

    fn locate_process(&self, job: &mut Job) -> Check<()> {
        let mut command = Command::new("/bin/ps");
        command.args(["-axo", "pid=,command="]);
        let result = transport::run(
            command,
            None,
            Instant::now() + DEFAULT_TIMEOUT,
            true,
            &mut job.log,
        )?;
        let expected = format!("--uuid {{{}}}", self.vm_id);
        let matches: Vec<u64> = String::from_utf8(result.stdout)?
            .lines()
            .filter(|line| line.contains("/prl_vm_app ") && line.contains(&expected))
            .filter_map(|line| line.split_whitespace().next()?.parse().ok())
            .collect();
        let [pid] = matches.as_slice() else {
            return Err("Started Parallels VM process could not be uniquely identified".into());
        };
        let process_identity::Observation::Identity(identity) =
            process_identity::observe(&pid.to_string(), true, Some(DEFAULT_TIMEOUT))?
        else {
            return Err("Started Parallels VM process exited before ownership was recorded".into());
        };
        job.receipt["vmProcess"] = json!({"pid": pid, "identity": identity});
        job.save()
    }

    fn readiness(&self, job: &mut Job) -> Check<()> {
        let mut script = guest::desktop_probe();
        script.push_str("Write-Output 'ready';");
        script.push_str(&guest::probe_marker("complete"));
        let until = deadline(job.profile["boot_timeout"].as_f64().unwrap_or(300.0))?;
        let mut diagnostics = json!({"exit255Count": 0, "recovered": false});
        let result = (|| {
            while Instant::now() < until {
                let attempt = (Instant::now() + Duration::from_secs(10)).min(until);
                match self.powershell(job, &script, b"", attempt, true, true) {
                    Ok(output) => {
                        let response = String::from_utf8(output.stdout)?;
                        if response.trim() != "ready" {
                            return Err("Unexpected Windows guest readiness response".into());
                        }
                        diagnostics["recovered"] = true.into();
                        return Ok(());
                    }
                    Err(error) => {
                        match failure(&*error) {
                            Some(Failure::Exit { .. } | Failure::Timeout { .. }) => {
                                record_probe_failure(&mut diagnostics, failure(&*error).unwrap())
                            }
                            _ => return Err(error),
                        }
                        transport::pause(Duration::from_secs(3), until)?;
                    }
                }
            }
            Err("Windows interactive guest control did not become ready".into())
        })();
        if diagnostics.get("failureStages").is_some() {
            job.receipt["windowsGuestReadinessTransport"] = diagnostics;
            job.save()?;
        }
        result
    }

    fn inspect(&self, job: &mut Job) -> Check<Value> {
        let script = guest::guest_info(&self.workspace_root, &self.work_root);
        let until = Instant::now() + STOP_TIMEOUT;
        let mut diagnostics = json!({"exit255Count": 0, "recovered": false});
        let result = (|| {
            for attempt in 0..3 {
                transport::remaining(until)?;
                match self.powershell(
                    job,
                    &script,
                    b"",
                    (Instant::now() + Duration::from_secs(90)).min(until),
                    true,
                    true,
                ) {
                    Ok(output) => {
                        diagnostics["recovered"] = true.into();
                        let value: Value = serde_json::from_slice(&output.stdout)
                            .map_err(|_| "Invalid Windows guest inspection response")?;
                        let build = job.profile["os_build"]
                            .as_u64()
                            .ok_or("Missing Windows profile OS build")?
                            .to_string();
                        if let Some(reason) = windows_host_policy::guest_mismatch(
                            &json!({"guest": value, "build": build}),
                        ) {
                            job.receipt["windowsGuestInspectionProfileMismatch"] = reason.into();
                            return Err("Windows native, licensed, interactive baseline does not match its profile".into());
                        }
                        return Ok(value);
                    }
                    Err(error) => {
                        if let Some(transport) = failure(&*error) {
                            record_probe_failure(&mut diagnostics, transport);
                        }
                        if !transport_lost(&*error) || attempt == 2 {
                            return Err(error);
                        }
                        transport::pause(Duration::from_secs(3), until)?;
                    }
                }
            }
            unreachable!("bounded guest inspection attempts")
        })();
        if diagnostics.get("failureStages").is_some() {
            job.receipt["windowsGuestInspectionTransport"] = diagnostics;
            job.save()?;
        }
        result
    }

    fn observe_stopped(&self, job: &mut Job) -> Check<()> {
        let identity = job.receipt["vmProcess"]["identity"]
            .as_str()
            .filter(|identity| !identity.is_empty())
            .ok_or("No owned Parallels process recorded; refusing baseline restoration")?
            .to_owned();
        let until = Instant::now() + STOP_TIMEOUT;
        while Instant::now() < until {
            let detail = self.verify(job, (Instant::now() + STOP_PROBE).min(until));
            let observed = match detail {
                Ok(detail) => {
                    match Self::recorded_process(
                        job,
                        true,
                        (Instant::now() + STOP_PROBE).min(until),
                    ) {
                        Ok(observation) => Some((detail, observation)),
                        Err(error) if failure(&*error).is_some_and(Failure::timeout) => None,
                        Err(error) => return Err(error),
                    }
                }
                Err(error) if failure(&*error).is_some_and(Failure::timeout) => None,
                Err(error) => return Err(error),
            };
            if let Some((detail, observation)) = observed {
                match observation {
                    process_identity::Observation::Identity(ref actual) if actual != &identity => {
                        return Err(
                            "Parallels process ownership changed; refusing baseline restoration"
                                .into(),
                        );
                    }
                    process_identity::Observation::Absent
                        if detail["State"] == "stopped" && Instant::now() < until =>
                    {
                        return Ok(());
                    }
                    _ => {}
                }
            }
            transport::pause(Duration::from_secs(1), until)?;
        }
        Err("Could not observe the owned Windows VM and process stopped".into())
    }

    fn stop_owned(&self, job: &mut Job, details: &Value) -> Check<bool> {
        let recorded = job.receipt["vmProcess"]
            .as_object()
            .is_some_and(|value| !value.is_empty());
        if job.receipt.get("windowsStopAttempt").is_some()
            || details["State"] == "stopping"
            || details["State"] == "stopped" && recorded
        {
            self.observe_stopped(job)?;
            return Ok(false);
        }
        if details["State"] == "stopped" {
            return Ok(false);
        }
        let identity = job.receipt["vmProcess"]["identity"]
            .as_str()
            .filter(|identity| !identity.is_empty())
            .ok_or("Parallels process ownership changed; refusing to stop it")?;
        if Self::recorded_process(job, false, Instant::now() + STOP_PROBE)?
            != process_identity::Observation::Identity(identity.to_owned())
        {
            return Err("Parallels process ownership changed; refusing to stop it".into());
        }
        let identity = identity.to_owned();
        job.receipt["windowsStopAttempt"] = json!({"outcome": "intent"});
        job.save()?;
        let details = self.verify(job, Instant::now() + DEFAULT_TIMEOUT)?;
        if details["State"] == "stopped" || details["State"] == "stopping" {
            self.observe_stopped(job)?;
            return Ok(false);
        }
        if Self::recorded_process(job, true, Instant::now() + STOP_PROBE)?
            != process_identity::Observation::Identity(identity)
        {
            return Err("Parallels process ownership changed; refusing to stop it".into());
        }
        let recovered = match self.run(
            job,
            &["stop", &self.vm_id, "--kill"],
            Instant::now() + DEFAULT_TIMEOUT,
            false,
        ) {
            Ok(_) => {
                job.receipt["windowsStopAttempt"]["outcome"] = "returned".into();
                false
            }
            Err(error) => match failure(&*error) {
                Some(Failure::Timeout { .. }) => {
                    job.receipt["windowsStopAttempt"] =
                        json!({"outcome": "timeout", "timeoutSeconds": DEFAULT_TIMEOUT.as_secs()});
                    true
                }
                Some(Failure::Exit { code, .. }) => {
                    job.receipt["windowsStopAttempt"] =
                        json!({"outcome": "exit", "exitStatus": code});
                    job.save()?;
                    return Err(error);
                }
                Some(Failure::Interrupted) => {
                    job.receipt["windowsStopAttempt"]["outcome"] = "interrupted".into();
                    job.save()?;
                    return Err(error);
                }
                _ => {
                    job.receipt["windowsStopAttempt"]["outcome"] = "os-error".into();
                    job.save()?;
                    return Err(error);
                }
            },
        };
        job.save()?;
        self.observe_stopped(job)?;
        Ok(recovered)
    }
}

impl Windows {
    fn boot_vm(&mut self, job: &mut Job) -> Check<()> {
        Self::require_stopped(&self.verify(job, Instant::now() + DEFAULT_TIMEOUT)?)?;
        self.run(
            job,
            &["start", &self.vm_id],
            Instant::now() + DEFAULT_TIMEOUT,
            false,
        )?;
        self.locate_process(job)?;
        self.readiness(job)
    }
}

impl Provider for Windows {
    fn paths(&self) -> GuestPaths {
        self.paths.clone()
    }

    fn create(&mut self, job: &mut Job) -> Check<()> {
        let details = self.details(job, Instant::now() + DEFAULT_TIMEOUT)?;
        Self::require_stopped(&details)?;
        windows_host_policy::sharing_policy(&details)?;
        let identity = self.identity(&details)?;
        self.baseline_snapshot(job)?;
        let details = self.details(job, Instant::now() + DEFAULT_TIMEOUT)?;
        if self.identity(&details)? != identity {
            return Err("Windows CI machine ownership changed".into());
        }
        Self::require_stopped(&details)?;
        job.receipt["vmIdentity"] = identity;
        job.save()?;
        windows_host_policy::sharing_policy(&self.restore_baseline(job)?)
    }

    fn boot(
        &mut self,
        job: &mut Job,
        source: Option<&VerifiedInput>,
        guest_offline: bool,
    ) -> Check<()> {
        if guest_offline {
            return Err("Guest offline mode requires Tart".into());
        }
        source.ok_or("Missing Windows source archive")?.verify()?;
        self.boot_vm(job)?;
        job.receipt["guest"] = self.inspect(job)?;
        job.save()
    }

    fn upload(
        &mut self,
        job: &mut Job,
        source: Option<&VerifiedInput>,
        git_sources: Option<&VerifiedInput>,
    ) -> Check<()> {
        let source = source.ok_or("Missing Windows source archive")?;
        source.verify()?;
        job.receipt["sourceArchive"] =
            json!({"bytes": source.bytes, "sha256": source.sha256, "complete": false});
        job.save()?;
        let until = Instant::now() + SOURCE_TIMEOUT;
        self.ensure_initialized(job, until)?;
        self.upload_source(job, source, &self.paths.clone(), false, until)?;
        if let Some(source) = git_sources {
            self.install_git_sources(job, source)?;
        }
        Ok(())
    }

    fn execute(&mut self, job: &mut Job, command: &GuestCommand, capture: bool) -> Check<Vec<u8>> {
        if command.stdin {
            return Err("Windows local plans do not support command input".into());
        }
        let mut specification = config::windows_execution(&json!({
            "argv": command.argv,
            "cwd": command.cwd.as_deref().unwrap_or(&self.paths.workspace),
            "environment": command.env,
            "profile": job.profile,
            "timeout": command.timeout,
        }))?;
        specification["input"] = Value::Null;
        self.ensure_initialized(job, Instant::now() + DEFAULT_TIMEOUT)?;
        let script = self.helper_script(
            job,
            &guest::helper_command(&["--execute-local-windows-v1"], true),
        )?;
        let until = deadline(command.timeout + 15.0)?;
        match self.powershell(
            job,
            &script,
            &serde_json::to_vec(&specification)?,
            until,
            capture,
            true,
        ) {
            Ok(output) => Ok(output.stdout),
            Err(error) => {
                if let Some(error) = failure(&*error) {
                    match error {
                        Failure::Exit { code, .. } => {
                            job.receipt["windowsNativeExecutionFailure"] =
                                json!({"kind": "exit", "exitStatus": code})
                        }
                        Failure::Timeout { .. } => {
                            job.receipt["windowsNativeExecutionFailure"] =
                                json!({"kind": "timeout"})
                        }
                        _ => {}
                    }
                    if capture {
                        job.log.write_all(error.stderr())?;
                    }
                    job.save()?;
                }
                Err(error)
            }
        }
    }

    fn collect(&mut self, job: &mut Job, collection: &Collection) -> Check<()> {
        let until = deadline(collection.timeout)?;
        let limit = collection.maximum_bytes.min(archive::MAXIMUM_BYTES);
        let destination = job.directory.join("artifacts.zip");
        if let Some(result) = self.collect_archive(job, &destination, limit, until)? {
            job.receipt["artifactArchive"] = json!({"file": "artifacts.zip", "bytes": result["bytes"], "sha256": result["sha256"]});
            job.save()?;
        }
        Ok(())
    }

    fn cleanup(&mut self, job: &mut Job) -> Check<()> {
        let restored = job.receipt.get("restoredBaseline").is_some();
        if job.receipt.get("vmIdentity").is_none() && !restored {
            return Ok(());
        }
        let details = self.verify(job, Instant::now() + DEFAULT_TIMEOUT)?;
        if restored {
            if job.receipt["restoredBaseline"] != self.baseline {
                return Err("Recorded Windows restore is for a different baseline".into());
            }
            Self::require_stopped(&details)?;
            if self.baseline_snapshot(job)?["current"] != true {
                return Err("Restored Windows baseline is no longer the current snapshot".into());
            }
        }
        let recovered = self.stop_owned(job, &details)?;
        if restored {
            return Self::require_stopped(&self.verify(job, Instant::now() + DEFAULT_TIMEOUT)?);
        }
        self.restore_baseline(job)?;
        job.receipt["restoredBaseline"] = json!(self.baseline);
        if recovered {
            job.receipt["windowsStopTimeoutRecovered"] = true.into();
        }
        job.save()
    }
}
