//! Read-only queue observations and an interactive execution-lease guard.

use crate::github_policy::{self, QUEUE_STATUSES};
use crate::github_runtime::{self, Client, Failure, query_value};
use crate::{Check, cli_policy, config, local_plan, state_inventory, state_journal};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{FlockOperation, flock};
use serde_json::{Map, Value, json};
use std::ffi::OsStr;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_PAGES: usize = 3;

trait GitHub {
    fn verify(&mut self, repository: &str, identity: &Value) -> github_runtime::Result<()>;
    fn request(&mut self, endpoint: &str) -> github_runtime::Result<Value>;
    fn pages(
        &mut self,
        endpoint: &str,
        key: &str,
        batches: &mut Vec<Value>,
    ) -> github_runtime::Result<()>;
}

struct NativeGitHub<'a> {
    client: Client<'a>,
    cancel: AtomicBool,
}

impl<'a> NativeGitHub<'a> {
    fn new(config: &'a Value) -> Self {
        Self {
            client: Client::new(config["host"]["gh"].as_str().unwrap_or("gh")),
            cancel: AtomicBool::new(false),
        }
    }
}

impl GitHub for NativeGitHub<'_> {
    fn verify(&mut self, repository: &str, identity: &Value) -> github_runtime::Result<()> {
        self.client
            .verify_repository(repository, identity, &self.cancel)
    }

    fn request(&mut self, endpoint: &str) -> github_runtime::Result<Value> {
        self.client
            .request(endpoint, "GET", None, false, &self.cancel)
    }

    fn pages(
        &mut self,
        endpoint: &str,
        key: &str,
        batches: &mut Vec<Value>,
    ) -> github_runtime::Result<()> {
        self.client
            .page_batches(endpoint, key, true, MAX_PAGES, &self.cancel, batches)
    }
}

fn hold_idle_with(
    config: &Value,
    github: &mut impl GitHub,
    wait: impl FnOnce() -> Check<()>,
) -> Check<()> {
    let host = &config["host"];
    let state = Path::new(host["state"].as_str().ok_or("Missing host state")?);
    let lease = state_journal::acquire(state, OsStr::new("controller.lock"))?;
    let result = (|| {
        if !state_inventory::unfinished_local(host)?.is_empty() {
            return Err("A local job still owns recovery".into());
        }
        if !state_inventory::unfinished_actions(state)?.is_empty() {
            return Err("Unfinished Actions receipt requires recovery".into());
        }
        for (repository, identity) in config["repositories"]
            .as_object()
            .ok_or("Missing repository configuration")?
        {
            if identity["enabled"] != true {
                continue;
            }
            let (branch, _, _) = config::repository_policy(identity)?;
            github.verify(repository, identity)?;
            for status in QUEUE_STATUSES
                .iter()
                .copied()
                .chain(["waiting", "requested"])
            {
                let endpoint = format!(
                    "repos/{repository}/actions/runs?branch={}&status={status}&per_page=1",
                    query_value(branch)
                );
                let response = github.request(&endpoint)?;
                let count = response["total_count"].as_u64().ok_or_else(|| {
                    format!("Cannot establish the idle configured queue: {repository}")
                })?;
                if count != 0 {
                    return Err(
                        format!("An enabled repository has an active run: {repository}").into(),
                    );
                }
            }
        }
        wait()
    })();
    // The idle guard never transfers its lease. Release the flock before a
    // possible concurrent fork's inherited descriptor can delay its closure.
    let release = flock(&lease, FlockOperation::Unlock);
    result?;
    release?;
    Ok(())
}

fn wait_for_return() -> Check<()> {
    println!("Execution lease held. Use a second terminal for the switch.");
    print!("Press Return only after verifying the new or restored daemon: ");
    io::stdout().flush()?;
    let stdin = io::stdin();
    let delay = Timespec::try_from(Duration::from_millis(100))?;
    let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
    let mut buffer = [0; 64];
    loop {
        if local_plan::cancelled() {
            return Err("Idle-switch guard interrupted; execution lease released.".into());
        }
        match poll(&mut fds, Some(&delay)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
            Ok(_) => (),
        }
        match rustix::io::read(&stdin, &mut buffer) {
            Ok(0) => return Err("Idle-switch guard interrupted; execution lease released.".into()),
            Ok(count) if buffer[..count].contains(&b'\n') || buffer[..count].contains(&b'\r') => {
                return Ok(());
            }
            Ok(_) | Err(rustix::io::Errno::INTR) => (),
            Err(error) => return Err(error.into()),
        }
    }
}

pub(crate) fn hold_idle(path: &Path) -> Check<()> {
    if !io::stdin().is_terminal() {
        return Err("The idle-switch guard needs an interactive terminal".into());
    }
    let config = cli_policy::load_file(path, "hold-idle")?["config"].clone();
    local_plan::install_signals()?;
    hold_idle_with(&config, &mut NativeGitHub::new(&config), wait_for_return)
}

fn scan(
    github: &mut impl GitHub,
    endpoint: &str,
    key: &str,
    target: Option<i64>,
) -> Check<(Vec<Value>, Value)> {
    let mut batches = Vec::new();
    let result = github.pages(endpoint, key, &mut batches);
    let summary = match result {
        Ok(()) => json!({"pages": batches.len(), "complete": true}),
        Err(Failure::PaginationChanged { page, .. }) => {
            json!({"pages": page, "complete": false, "reason": "pagination_changed"})
        }
        Err(Failure::PaginationLimit) => {
            json!({"pages": MAX_PAGES, "complete": false, "reason": "page_limit"})
        }
        Err(error) => return Err(error.into()),
    };
    let mut rows = Vec::new();
    for batch in batches {
        let Value::Array(batch) = batch else {
            return Err("Invalid GitHub queue page".into());
        };
        rows.extend(
            batch
                .into_iter()
                .filter(|row| target.is_none_or(|target| row["id"].as_i64() == Some(target))),
        );
    }
    Ok((rows, summary))
}

fn utc_now() -> Check<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let secs = libc::time_t::try_from(now.as_secs())?;
    let mut parts = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: gmtime_r writes only to the supplied, valid tm allocation.
    if unsafe { libc::gmtime_r(&secs, parts.as_mut_ptr()) }.is_null() {
        return Err("Cannot observe UTC time".into());
    }
    let parts = unsafe { parts.assume_init() };
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}+00:00",
        parts.tm_year + 1900,
        parts.tm_mon + 1,
        parts.tm_mday,
        parts.tm_hour,
        parts.tm_min,
        parts.tm_sec,
        now.subsec_micros()
    ))
}

fn observe_host(config: &Value, repository: &str, run_id: i64, attempt: i64) -> Value {
    let host: Map<_, _> = ["state", "prlctl", "tart_home", "tart", "tart_volume_uuid"]
        .into_iter()
        .filter_map(|key| {
            config["host"]
                .get(key)
                .cloned()
                .map(|value| (key.into(), value))
        })
        .collect();
    let request = json!({
        "host": host, "repository": repository, "run_id": run_id, "attempt": attempt,
        "maximum_jobs": 4096, "maximum_bytes": 1024 * 1024,
    });
    let observe = || -> Check<Value> {
        let mut output = Vec::new();
        let input = serde_json::to_vec(&request)?;
        state_inventory::observe(input.as_slice(), &mut output)?;
        let body: Value = serde_json::from_slice(&output)?;
        if body["protocol"] != crate::HOST_ARCHIVE_PROTOCOL {
            return Err("Incompatible host observation protocol".into());
        }
        Ok(body["report"].clone())
    };
    observe().unwrap_or_else(|_| json!({"status":"unknown","target_receipts":[],"active":[]}))
}

fn diagnose(
    config: &Value,
    repository: &str,
    run_id: i64,
    github: &mut impl GitHub,
    observe: impl FnOnce(&Value, &str, i64, i64) -> Value,
) -> Check<Value> {
    let started = utc_now()?;
    let identity = &config["repositories"][repository];
    if identity["enabled"] != true {
        return Err("Repository is not enabled in the supplied controller configuration".into());
    }
    github.verify(repository, identity)?;
    let endpoint = format!("repos/{repository}/actions/runs/{run_id}");
    let run = github.request(&endpoint)?;
    let attempt = run["run_attempt"]
        .as_i64()
        .filter(|attempt| *attempt > 0)
        .ok_or("Invalid Actions run attempt")?;
    let scope = github_policy::run_scope_reason(&run, identity, Some(&json!(run_id)))?;
    let jobs_endpoint = format!("{endpoint}/attempts/{attempt}/jobs");
    let observe_jobs = |github: &mut _| {
        if scope.is_none() {
            scan(github, &jobs_endpoint, "jobs", None)
        } else {
            Ok((Vec::new(), Value::Null))
        }
    };
    let (jobs, job_scan) = observe_jobs(github)?;
    let (branch, _, _) = config::repository_policy(identity)?;
    let mut indexes = Map::new();
    for status in QUEUE_STATUSES {
        let index_endpoint = format!(
            "repos/{repository}/actions/runs?status={status}&branch={}",
            query_value(branch)
        );
        let (rows, summary) = scan(github, &index_endpoint, "workflow_runs", Some(run_id))?;
        indexes.insert((*status).into(), json!({"rows":rows,"summary":summary}));
    }
    let (final_jobs, final_job_scan) = observe_jobs(github)?;
    let current = github.request(&endpoint)?;
    let host = observe(config, repository, run_id, attempt);
    let report = github_policy::diagnose(&json!({
        "config": config, "repository": repository, "run_id": run_id, "run": run,
        "current": current, "jobs": jobs, "final_jobs": final_jobs, "job_scan": job_scan,
        "final_job_scan": final_job_scan, "indexes": indexes, "host": host,
    }))?;
    let mut result = json!({
        "started_at": started, "observed_at": utc_now()?, "repository": repository, "run_id": run_id,
    });
    let result_fields = result.as_object_mut().ok_or("Invalid queue report")?;
    result_fields.extend(report.as_object().ok_or("Invalid queue report")?.clone());
    result_fields.insert("host".into(), host);
    Ok(result)
}

pub(crate) fn queue_status(
    path: &Path,
    repository: &str,
    run_id: i64,
    mut output: impl Write,
) -> Check<()> {
    if run_id < 1 {
        return Err("RUN_ID must be a positive integer".into());
    }
    let config = cli_policy::load_file(path, "queue-status")
        .map_err(|_| "Cannot read a valid controller configuration")?["config"]
        .clone();
    if config["repositories"][repository]["enabled"] != true {
        return Err("Repository is not enabled in the supplied controller configuration".into());
    }
    local_plan::install_signals()?;
    let report = diagnose(
        &config,
        repository,
        run_id,
        &mut NativeGitHub::new(&config),
        observe_host,
    )
    .map_err(|error| {
        if let Some(Failure::Http { status, .. }) = error.downcast_ref::<Failure>() {
            format!(
                "Queue diagnosis failed: GitHub HTTP status {}",
                status.map_or("unavailable".into(), |status| status.to_string())
            )
        } else {
            "Queue diagnosis failed: could not verify GitHub identity or read a valid snapshot"
                .into()
        }
    })?;
    serde_json::to_writer_pretty(&mut output, &report)?;
    writeln!(output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::fs::{self, DirBuilder, Permissions};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[derive(Default)]
    struct Fixture {
        seen: Vec<String>,
        replies: VecDeque<Value>,
        listings: VecDeque<(Vec<Value>, github_runtime::Result<()>)>,
    }

    impl GitHub for Fixture {
        fn verify(&mut self, repository: &str, _: &Value) -> github_runtime::Result<()> {
            self.seen.push(repository.into());
            Ok(())
        }
        fn request(&mut self, endpoint: &str) -> github_runtime::Result<Value> {
            self.seen.push(endpoint.into());
            Ok(self.replies.pop_front().expect("unexpected request"))
        }
        fn pages(
            &mut self,
            endpoint: &str,
            _: &str,
            batches: &mut Vec<Value>,
        ) -> github_runtime::Result<()> {
            self.seen.push(endpoint.into());
            let (items, status) = self.listings.pop_front().expect("unexpected page scan");
            batches.extend(items);
            status
        }
    }

    fn config_at(path: &Path) -> Value {
        json!({"host":{"state":path},
            "repositories":{"test/repo":{"id":7,"enabled":true,
                "workflows":[".github/workflows/check.yml"], "profiles":["macos-26"]},
                "test/disabled":{"id":8,"enabled":false}},
            "profiles":{"macos-26":{"provider":"tart","enabled":true}}})
    }

    #[test]
    fn idle_guard_holds_only_the_execution_lease_and_checks_all_active_states() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = config_at(directory.path());
        config["repositories"]["test/repo"]["default_branch"] =
            json!("release/été+preview&ready#1");
        let mut github = Fixture {
            replies: vec![json!({"total_count":0}); 5].into(),
            ..Default::default()
        };
        hold_idle_with(&config, &mut github, || {
            assert!(
                state_journal::acquire(directory.path(), OsStr::new("controller.lock")).is_err()
            );
            let _daemon = state_journal::acquire(directory.path(), OsStr::new("daemon.lock"))?;
            Ok(())
        })
        .unwrap();
        let _worker =
            state_journal::acquire(directory.path(), OsStr::new("controller.lock")).unwrap();
        let expected: Vec<_> = std::iter::once("test/repo".into()).chain(
            ["queued","in_progress","pending","waiting","requested"].into_iter().map(|status|
                format!("repos/test/repo/actions/runs?branch=release%2F%C3%A9t%C3%A9%2Bpreview%26ready%231&status={status}&per_page=1")
            )
        ).collect();
        assert_eq!(github.seen, expected);
    }

    #[test]
    fn idle_guard_rejects_unfinished_receipts_and_invalid_or_nonzero_counts_before_prompt() {
        let directory = tempfile::tempdir().unwrap();
        let config = config_at(directory.path());
        for reply in [
            json!({"total_count":1}),
            json!({"total_count":false}),
            json!({}),
        ] {
            let mut github = Fixture {
                replies: [reply].into(),
                ..Default::default()
            };
            assert!(hold_idle_with(&config, &mut github, || panic!("must not prompt")).is_err());
            let _worker =
                state_journal::acquire(directory.path(), OsStr::new("controller.lock")).unwrap();
        }
        let job = directory
            .path()
            .join("jobs")
            .join("vm-runner-00000000-0000-4000-8000-000000000000");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&job)
            .unwrap();
        let receipt = job.join("receipt.json");
        fs::write(&receipt, br#"{"state":"cleanup-required"}"#).unwrap();
        fs::set_permissions(receipt, Permissions::from_mode(0o600)).unwrap();
        let mut github = Fixture::default();
        let error = hold_idle_with(&config, &mut github, || panic!("must not prompt")).unwrap_err();
        assert!(error.to_string().contains("Unfinished Actions receipt"));
        assert!(github.seen.is_empty());
    }

    #[test]
    fn queue_diagnosis_brackets_indexes_and_uses_the_existing_eligibility_policy() {
        let directory = tempfile::tempdir().unwrap();
        let config = config_at(directory.path());
        let run = json!({"id":123,"run_attempt":1,"status":"queued","conclusion":null,
            "head_sha":"a".repeat(40),"head_branch":"main","path":".github/workflows/check.yml",
            "event":"push","repository":{"id":7},"head_repository":{"id":7},
            "created_at":"start","updated_at":"now"});
        let job = json!({"id":456,"run_id":123,"run_attempt":1,"status":"queued","conclusion":null,
            "runner_id":null,"labels":["self-hosted","ARM64","macOS","vm-runner","macos-26","vm-runner-run-123-1-macos-26"]});
        let mut github = Fixture {
            replies: [run.clone(), run].into(),
            listings: [
                (vec![json!([job.clone()])], Ok(())),
                (vec![json!([])], Ok(())),
                (vec![json!([])], Ok(())),
                (vec![json!([])], Ok(())),
                (vec![json!([job])], Ok(())),
            ]
            .into(),
            ..Default::default()
        };
        let report = diagnose(
            &config,
            "test/repo",
            123,
            &mut github,
            |_, repo, run, attempt| {
                assert_eq!((repo, run, attempt), ("test/repo", 123, 1));
                json!({"status":"no_active_execution_observed","target_receipts":[],"active":[]})
            },
        )
        .unwrap();
        assert_eq!(report["finding"], "not_in_controller_index");
        assert_eq!(report["job_scan"]["first"]["complete"], true);
        assert_eq!(report["job_scan"]["last"]["complete"], true);
        assert_eq!(
            github.seen,
            [
                "test/repo",
                "repos/test/repo/actions/runs/123",
                "repos/test/repo/actions/runs/123/attempts/1/jobs",
                "repos/test/repo/actions/runs?status=queued&branch=main",
                "repos/test/repo/actions/runs?status=in_progress&branch=main",
                "repos/test/repo/actions/runs?status=pending&branch=main",
                "repos/test/repo/actions/runs/123/attempts/1/jobs",
                "repos/test/repo/actions/runs/123",
            ]
        );
        assert!(!directory.path().join("controller.lock").exists());
    }

    #[test]
    fn queue_scan_retains_only_target_rows_and_reports_incomplete_pagination() {
        let mut github = Fixture {
            listings: [(
                vec![json!([{"id":3},{"id":4}])],
                Err(Failure::PaginationChanged {
                    endpoint: "fixture".into(),
                    page: 2,
                    reason: "total changed",
                }),
            )]
            .into(),
            ..Default::default()
        };
        let (rows, summary) = scan(&mut github, "fixture", "workflow_runs", Some(4)).unwrap();
        assert_eq!(rows, [json!({"id":4})]);
        assert_eq!(
            summary,
            json!({"pages":2,"complete":false,"reason":"pagination_changed"})
        );
    }
}
