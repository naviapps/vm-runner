//! Native Actions worker lifecycle. Each job holds the same exclusive host
//! execution lease as local verification until cleanup has been checkpointed.

use super::{
    JobIdentity, cancel_owned_job, candidates, inputs, recovery_evidence, recovery_inventory,
    register_existing, unix_time,
};
use crate::github_runtime::{Client, Failure, wait_delay};
use crate::local_plan::{self, CleanupGuard, Job, tart, windows};
use crate::{
    Check, archive, cli_policy, github_policy, process_identity, receipt, state_journal, tart_host,
};
use rustix::fs::{Access, access};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

pub(crate) trait HostedProvider {
    fn work_folder(&self) -> String;
    fn create(&mut self, job: &mut Job) -> Check<()>;
    fn boot(&mut self, job: &mut Job) -> Check<()>;
    fn inspect(&mut self, job: &mut Job) -> Check<Value>;
    fn prepare_sources(&mut self, _job: &mut Job) -> Check<()> {
        Ok(())
    }
    fn prepare_runner(&mut self, _job: &mut Job) -> Check<()> {
        Ok(())
    }
    fn install_runner(&mut self, job: &mut Job, source: &File, digest: &str) -> Check<()>;
    fn install_guest_helper(&mut self, _job: &mut Job) -> Check<()> {
        Ok(())
    }
    fn install_sources(
        &mut self,
        job: &mut Job,
        source: &File,
        digest: &str,
        bytes: u64,
        manifest_digest: &str,
    ) -> Check<()>;
    fn launch(&mut self, job: &mut Job, secret: &str, runner_log: &File) -> Check<()>;
    fn poll(&mut self, job: &mut Job, deadline: Instant) -> Check<Option<i32>>;
    fn wait(&mut self, job: &mut Job, timeout: Duration) -> Check<()>;
    fn collect_artifacts(&mut self, job: &mut Job, destination: &Path) -> Check<Value>;
    fn recover_artifacts(&mut self, job: &mut Job, destination: &Path) -> Check<Value> {
        self.collect_artifacts(job, destination)
    }
    fn collect_logs(&mut self, _job: &mut Job) -> Check<()> {
        Ok(())
    }
    fn verified_running(&mut self, job: &mut Job) -> Check<bool>;
    fn cleanup(&mut self, job: &mut Job) -> Check<()>;
}

fn provider(job: &Job, helper: Option<windows::WindowsHelper>) -> Check<Box<dyn HostedProvider>> {
    match job.profile["provider"].as_str() {
        Some("tart") => tart::hosted::provider(job),
        Some("parallels") => windows::hosted::provider(job, helper),
        _ => Err("Invalid Actions VM provider".into()),
    }
}

fn field<'a>(value: &'a Value, key: &str) -> Check<&'a str> {
    value[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Missing controller field: {key}").into())
}

fn phase<T>(job: &mut Job, name: &str, action: impl FnOnce(&mut Job) -> Check<T>) -> Check<T> {
    let result = job.phase(name, action);
    job.save()?;
    result
}

struct Runtime {
    config: Value,
    executable_sha256: String,
    cancel: AtomicBool,
}

impl Runtime {
    fn new(config: Value) -> Check<Self> {
        local_plan::install_signals()?;
        let executable = File::open(std::env::current_exe()?.canonicalize()?)?;
        Ok(Self {
            config,
            executable_sha256: local_plan::digest_file(&executable)?,
            cancel: AtomicBool::new(false),
        })
    }

    fn client(&self) -> Client<'_> {
        Client::new(self.config["host"]["gh"].as_str().unwrap_or("gh"))
    }

    fn state(&self) -> Check<&Path> {
        Ok(Path::new(field(&self.config["host"], "state")?))
    }

    fn lease(&self, daemon: bool) -> Check<File> {
        state_journal::acquire(
            self.state()?,
            OsStr::new(if daemon {
                "daemon.lock"
            } else {
                "controller.lock"
            }),
        )
    }

    fn ensure_repository(&self, client: &Client<'_>, repository: &str, id: &Value) -> Check<()> {
        let expected = &self.config["repositories"][repository];
        if expected.is_null() || expected["id"] != *id {
            return Err("Repository was removed from recovery scope".into());
        }
        Ok(client.verify_repository(repository, expected, &self.cancel)?)
    }

    fn new_job(&self, profile_name: &str, candidate: Option<(&str, &Value, &Value)>) -> Check<Job> {
        let host = self.config["host"].clone();
        let profile = self.config["profiles"][profile_name].clone();
        let backend = field(&profile, "provider")?;
        let owner = match process_identity::observe(
            &std::process::id().to_string(),
            true,
            Some(Duration::from_secs(5)),
        )? {
            process_identity::Observation::Identity(identity) => identity,
            _ => return Err("Actions controller owner identity could not be recorded".into()),
        };
        let lease = local_plan::new_lease()?;
        let name = format!("vm-runner-{lease}");
        let state = self.state()?.canonicalize()?;
        let jobs = state.join("jobs");
        match DirBuilder::new().mode(0o700).create(&jobs) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error.into()),
        }
        let metadata = archive::open_directory(&jobs)?.metadata()?;
        if metadata.uid() != rustix::process::getuid().as_raw() || metadata.mode() & 0o022 != 0 {
            return Err("Unsafe controller jobs directory".into());
        }
        let directory = jobs.join(&name);
        DirBuilder::new().mode(0o700).create(&directory)?;
        state_journal::sync_parents(&directory)?;
        let recorded_host = ["tart", "tart_home", "tart_volume_uuid", "prlctl"]
            .into_iter()
            .filter_map(|key| host.get(key).cloned().map(|value| (key.to_owned(), value)))
            .collect::<serde_json::Map<_, _>>();
        let mut receipt = json!({
            "schema": 1, "kind": "actions", "backend": backend, "lease": lease,
            "name": name, "profile": profile_name, "state": "preparing", "started": unix_time(),
            "controllerSHA256": self.executable_sha256,
            "owner": {"pid":std::process::id(),"identity":owner},
            "host": recorded_host, "vmProfile": profile,
            "image": profile.get("image").unwrap_or(&profile["baseline"])
        });
        if let Some((repository, run, job)) = candidate {
            receipt.as_object_mut().unwrap().extend(
                json!({
                    "repository": repository,
                    "repositoryID": self.config["repositories"][repository]["id"],
                    "runID":run["id"], "attempt":run["run_attempt"], "jobID":job["id"],
                    "headSHA":run["head_sha"], "workflow":run["path"], "labels":job["labels"],
                })
                .as_object()
                .unwrap()
                .clone(),
            );
        }
        super::checkpoint(&directory.join("receipt.json"), &receipt)?;
        let job = Job {
            host,
            profile,
            receipt,
            directory: directory.clone(),
            state_directory: directory.clone(),
            log: local_plan::private_log(&directory, false)?,
            executable_sha256: self.executable_sha256.clone(),
            uploaded: false,
            command_input: None,
        };
        Ok(job)
    }

    fn recover_jobs(&self, client: &Client<'_>) -> Check<()> {
        local_plan::recover_local(&self.config["host"], &self.executable_sha256)?;
        for (path, mut receipt) in recovery_inventory(self.state()?)? {
            let directory = path
                .parent()
                .ok_or("Invalid Actions job directory")?
                .to_path_buf();
            let lease = receipt::local_job_lease(field(&receipt, "name")?)
                .ok_or("Invalid recovery job name")?
                .to_owned();
            let profile = receipt
                .get("vmProfile")
                .cloned()
                .unwrap_or_else(|| json!({"provider":"tart"}));
            let backend = field(&profile, "provider")?;
            let recovered_host = receipt["host"]
                .as_object()
                .ok_or("Invalid recorded controller host")?;
            let mut host = Value::Object(recovered_host.clone());
            host["state"] = self.config["host"]["state"].clone();
            if backend == "parallels" {
                // Only the current authorized helper pin may be executed in a recovered guest.
                host["windows_source_helper_sha256"] =
                    self.config["host"]["windows_source_helper_sha256"].clone();
            }
            receipt["kind"] = json!("actions");
            receipt["backend"] = json!(backend);
            receipt["lease"] = json!(lease);
            receipt["recovered"] = json!(unix_time());
            receipt
                .as_object_mut()
                .unwrap()
                .entry("outcome")
                .or_insert(json!("controller-lost"));
            let mut job = Job {
                host,
                profile,
                receipt,
                directory: directory.clone(),
                state_directory: directory.clone(),
                log: local_plan::private_log(&directory, true)?,
                executable_sha256: self.executable_sha256.clone(),
                uploaded: false,
                command_input: None,
            };
            let mut vm = provider(&job, None)?;
            let repository_error = if let Some(repository) = job.receipt["repository"].as_str() {
                self.ensure_repository(client, repository, &job.receipt["repositoryID"])
                    .err()
            } else {
                None
            };
            let optional_recovery: Check<()> = (|| {
                if repository_error.is_some() || job.receipt.get("repository").is_none() {
                    return Ok(());
                }
                let expected = &self.config["repositories"][field(&job.receipt, "repository")?];
                if let Some(evidence) = recovery_evidence(
                    client,
                    &self.config,
                    expected,
                    &job.receipt,
                    &directory,
                    &self.cancel,
                )? {
                    job.receipt
                        .as_object_mut()
                        .unwrap()
                        .extend(evidence["fields"].as_object().unwrap().clone());
                    job.save()?;
                    if evidence["collect"] == true {
                        let destination = directory.join("artifacts.zip");
                        if let Ok(artifacts) = phase(&mut job, "recover-artifacts", |job| {
                            vm.recover_artifacts(job, &destination)
                        }) {
                            job.receipt["artifacts"] = artifacts;
                        } else {
                            job.receipt["artifactRecoveryError"] =
                                json!("Could not verify or retain recovered Windows artifacts");
                        }
                        job.save()?;
                    }
                }
                Ok(())
            })();
            // Optional recovery evidence may fail independently of repository identity.
            // Always finish the owned VM and runner, including when a checkpoint failed.
            self.finish(&mut job, &mut *vm, client, repository_error)?;
            optional_recovery?;
        }
        Ok(())
    }

    fn finish(
        &self,
        job: &mut Job,
        vm: &mut dyn HostedProvider,
        client: &Client<'_>,
        repository_error: Option<Box<dyn std::error::Error>>,
    ) -> Check<()> {
        let _cleanup = CleanupGuard::begin();
        let repository_verified = repository_error.is_none();
        let mut errors = repository_error
            .map(|error| vec![error.to_string()])
            .unwrap_or_default();
        let guest_stopped = match job.phase("cleanup-vm", |job| vm.cleanup(job)) {
            Ok(()) => true,
            Err(error) => {
                errors.push(error.to_string());
                false
            }
        };
        if let Err(error) = job.save() {
            errors.push(error.to_string());
        }
        if repository_verified && job.receipt.get("jobID").is_some() {
            if matches!(
                job.receipt["outcome"].as_str(),
                Some("controller-failed" | "controller-lost")
            ) {
                match phase(job, "cancel", |job| {
                    Ok(cancel_owned_job(
                        client,
                        &job.receipt,
                        guest_stopped,
                        &self.cancel,
                    )?)
                }) {
                    Ok(()) => {
                        job.receipt.as_object_mut().unwrap().remove("cancelError");
                    }
                    Err(error) => {
                        job.receipt["cancelError"] = json!(error.to_string());
                        errors.push(error.to_string());
                    }
                }
            }
            if job.receipt["registrationAttempted"] == true
                && let Err(error) = phase(job, "deregister", |job| {
                    Ok(client.remove(
                        field(&job.receipt, "repository")?,
                        field(&job.receipt, "name")?,
                        job.receipt["runnerID"].as_i64(),
                        &self.cancel,
                    )?)
                })
            {
                errors.push(error.to_string());
            }
        }
        if let Err(error) = job.log.sync_all() {
            errors.push(error.to_string());
        }
        job.receipt["finished"] = json!(unix_time());
        if errors.is_empty() {
            job.receipt["state"] = json!("finished");
            job.receipt.as_object_mut().unwrap().remove("cleanupErrors");
        } else {
            job.receipt["state"] = json!("cleanup-required");
            job.receipt["cleanupErrors"] = json!(errors);
        }
        job.save()?;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(CleanupFailed(errors).into())
        }
    }

    fn queued(
        &self,
        client: &Client<'_>,
        job: &mut Job,
        run: &Value,
        candidate: &Value,
    ) -> Check<bool> {
        let identity = JobIdentity::read(&job.receipt)?;
        let current = client.request(&identity.job_endpoint(), "GET", None, false, &self.cancel)?;
        if let Some(reason) =
            github_policy::queued_job_reason(run, &current, Some(&candidate["id"]))?
        {
            job.receipt["outcome"] = json!("no-longer-queued");
            job.receipt["queueRejection"] = json!(reason);
            job.save()?;
            Ok(false)
        } else {
            Ok(true)
        }
    }

    fn wait_for_job(
        &self,
        client: &Client<'_>,
        job: &mut Job,
        vm: &mut dyn HostedProvider,
    ) -> Check<()> {
        let deadline = Instant::now()
            + Duration::from_secs_f64(job.profile["job_timeout"].as_f64().unwrap_or(3600.0));
        let mut exited_at: Option<Instant> = None;
        while Instant::now() < deadline {
            let identity = JobIdentity::read(&job.receipt)?;
            let current =
                client.request(&identity.job_endpoint(), "GET", None, false, &self.cancel)?;
            identity.require_runner(&current)?;
            if current["status"] == "completed" {
                let collect =
                    self.config["repositories"][identity.repository]["collect_artifacts"] == true;
                job.receipt["outcome"] = json!(field(&current, "conclusion")?);
                job.receipt["githubConclusion"] = current["conclusion"].clone();
                job.receipt["githubCompleted"] = json!(field(&current, "completed_at")?);
                job.save()?;
                vm.wait(job, Duration::from_secs(30))?;
                if collect {
                    let destination = job.directory.join("artifacts.zip");
                    job.receipt["artifacts"] = phase(job, "artifacts", |job| {
                        vm.collect_artifacts(job, &destination)
                    })?;
                    job.save()?;
                }
                return Ok(());
            }
            if let Some(code) = vm.poll(job, deadline)? {
                let first_exit = exited_at.get_or_insert_with(Instant::now);
                if first_exit.elapsed() >= Duration::from_secs(90) {
                    return Err(
                        format!("Runner exited before a terminal GitHub result ({code})").into(),
                    );
                }
            }
            wait_delay(
                Duration::from_secs(5).min(deadline.saturating_duration_since(Instant::now())),
                &self.cancel,
            )?;
        }
        Err("Job exceeded the controller deadline".into())
    }

    fn execute_job(
        &self,
        client: &Client<'_>,
        job: &mut Job,
        vm: &mut dyn HostedProvider,
        run: &Value,
        candidate: &Value,
        runner_log: &File,
    ) -> Check<()> {
        let repository = field(&job.receipt, "repository")?.to_owned();
        if !self.queued(client, job, run, candidate)? {
            return Ok(());
        }
        let windows = job.profile["provider"] == "parallels";
        let sources = phase(job, "sources", |job| {
            let sources = inputs::prepare_sources(
                &self.config,
                &repository,
                field(run, "head_sha")?,
                &job.directory,
                windows,
                client,
                &self.cancel,
            )?;
            if sources.is_some() {
                vm.prepare_sources(job)?;
            }
            Ok(sources)
        })?;
        job.receipt["gitSources"] = sources
            .as_ref()
            .map(|input| input.manifest.clone())
            .unwrap_or_else(|| json!([]));
        job.save()?;
        let runner = phase(job, "runner-archive", |_| {
            inputs::runner(
                &self.config,
                if windows { "windows" } else { "macos" },
                &self.cancel,
            )
        })?;
        vm.prepare_runner(job)?;
        require_worker_resources(&job.host, &job.profile)?;
        phase(job, "create", |job| vm.create(job))?;
        job.state("booting")?;
        phase(job, "boot", |job| vm.boot(job))?;
        job.receipt["guest"] = phase(job, "inspect-guest", |job| vm.inspect(job))?;
        job.save()?;
        phase(job, "install-runner", |job| {
            runner.verify()?;
            vm.install_runner(job, &runner.open()?, &runner.sha256)?;
            runner.verify()
        })?;
        if windows {
            phase(job, "install-windows-helper", |job| {
                vm.install_guest_helper(job)
            })?;
        }
        if let Some(source) = sources {
            phase(job, "install-sources", |job| {
                source.verify()?;
                vm.install_sources(
                    job,
                    &source.open()?,
                    &source.sha256,
                    source.bytes,
                    &source.manifest_sha256,
                )?;
                source.verify()
            })?;
            job.receipt["sourceArchiveSHA256"] = json!(source.sha256);
            job.save()?;
        }
        let name = field(&job.receipt, "name")?.to_owned();
        let secret = register_existing(
            client,
            &self.config,
            run,
            candidate,
            &name,
            &vm.work_folder(),
            &job.directory.join("receipt.json"),
            &mut job.receipt,
            &self.cancel,
        )?;
        if secret.is_null() {
            return Ok(());
        }
        vm.launch(
            job,
            secret.as_str().ok_or("Invalid JIT configuration")?,
            runner_log,
        )?;
        drop(secret);
        job.save()?;
        self.wait_for_job(client, job, vm)
    }

    fn run_job(&self, client: &Client<'_>, candidate: Selected) -> Check<(PathBuf, bool)> {
        let Selected {
            repository,
            run,
            job: queued,
            profile,
            helper,
        } = candidate;
        require_worker_resources(&self.config["host"], &self.config["profiles"][&profile])?;
        client.verify_repository(
            &repository,
            &self.config["repositories"][&repository],
            &self.cancel,
        )?;
        let mut job = self.new_job(&profile, Some((&repository, &run, &queued)))?;
        let mut vm = provider(&job, helper)?;
        let runner_log = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(job.directory.join("runner.log"))?;
        let mut result = self.execute_job(client, &mut job, &mut *vm, &run, &queued, &runner_log);
        if let Err(error) = &result {
            if let Some(unavailable) = error.downcast_ref::<WorkerUnavailable>()
                && job.receipt["registrationAttempted"] != true
                && job.receipt["cloneAttempted"] != true
                && job.receipt.get("vmIdentity").is_none()
            {
                job.receipt["outcome"] = json!(unavailable.outcome);
                job.receipt["error"] = json!(unavailable.to_string());
                result = Ok(());
            } else {
                job.receipt["state"] = json!("cancelling");
                job.receipt["outcome"] = json!("controller-failed");
                job.receipt["error"] = json!(error.to_string());
            }
            if let Err(checkpoint_error) = job.save() {
                result = Err(checkpoint_error);
            }
        }
        {
            // A signal should stop work, but it must not abandon the guest or
            // the registration transition. No remote effects after a repository change.
            let _cleanup = CleanupGuard::begin();
            let repository_error = self
                .ensure_repository(client, &repository, &job.receipt["repositoryID"])
                .err();
            if result.is_err()
                && repository_error.is_none()
                && job.receipt["registrationAttempted"] == true
                && vm.verified_running(&mut job).unwrap_or(false)
                && let Err(error) = cancel_owned_job(client, &job.receipt, false, &self.cancel)
            {
                job.receipt["cancelError"] = json!(error.to_string());
            }
            if vm.collect_logs(&mut job).is_err() {
                job.receipt["guestRunnerLogError"] =
                    json!("Runner log retention incomplete before baseline restoration");
                if let Err(checkpoint_error) = job.save() {
                    result = Err(checkpoint_error);
                }
            }
            self.finish(&mut job, &mut *vm, client, repository_error)?;
        }
        result?;
        Ok((job.directory, job.receipt["outcome"] == "success"))
    }
}

#[derive(Debug)]
struct WorkerUnavailable {
    outcome: &'static str,
    message: String,
}
impl std::fmt::Display for WorkerUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for WorkerUnavailable {}

#[derive(Debug)]
struct CleanupFailed(Vec<String>);
impl std::fmt::Display for CleanupFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Cleanup incomplete: {}", self.0.join("; "))
    }
}
impl std::error::Error for CleanupFailed {}

fn external_mount(path: &Path) -> Option<PathBuf> {
    path.strip_prefix("/Volumes")
        .ok()?
        .components()
        .next()
        .map(|name| Path::new("/Volumes").join(name.as_os_str()))
}

fn require_worker_resources(host: &Value, profile: &Value) -> Check<()> {
    let storage = |error: Box<dyn std::error::Error>| WorkerUnavailable {
        outcome: "storage-unavailable",
        message: error.to_string(),
    };
    if profile["provider"] == "tart" {
        if let Some(uuid) = host["tart_volume_uuid"].as_str() {
            tart_host::storage(Path::new(field(host, "tart_home")?), Some(uuid), true)
                .map_err(storage)?;
        }
        tart_host::require_native_tart(Path::new(field(host, "tart")?)).map_err(|error| {
            WorkerUnavailable {
                outcome: "tart-unavailable",
                message: error.to_string(),
            }
        })?;
    } else {
        let home = Path::new(field(profile, "home")?);
        if let Some(mount) = external_mount(home) {
            let uuid = host["tart_home"]
                .as_str()
                .filter(|tart| external_mount(Path::new(tart)).as_ref() == Some(&mount))
                .and_then(|_| host["tart_volume_uuid"].as_str());
            tart_host::storage(home, uuid, false).map_err(storage)?;
        }
    }
    Ok(())
}

struct Selected {
    repository: String,
    run: Value,
    job: Value,
    profile: String,
    helper: Option<windows::WindowsHelper>,
}

fn select(runtime: &Runtime, client: &Client<'_>, once: bool) -> Check<Option<Selected>> {
    let mut unavailable = HashSet::new();
    for (repository, run, job, profile) in candidates(client, &runtime.config)? {
        let worker = &runtime.config["profiles"][&profile];
        let host = &runtime.config["host"];
        let storage = if worker["provider"] == "tart" {
            "tart".to_owned()
        } else {
            profile.clone()
        };
        if unavailable.contains(&storage) {
            continue;
        }
        let admit = || -> Check<Option<windows::WindowsHelper>> {
            require_worker_resources(host, worker)?;
            Ok(if worker["provider"] == "parallels" {
                Some(windows::hosted::admit(host, worker)?)
            } else {
                None
            })
        };
        match admit() {
            Ok(helper) => {
                return Ok(Some(Selected {
                    repository,
                    run,
                    job,
                    profile,
                    helper,
                }));
            }
            Err(error) if once => return Err(error),
            Err(error) => {
                eprintln!("{profile}: {error}; leaving jobs queued");
                unavailable.insert(storage);
            }
        }
    }
    Ok(None)
}

fn worker_lease(runtime: &Runtime, once: bool) -> Check<Option<File>> {
    match runtime.lease(false) {
        Ok(lease) => Ok(Some(lease)),
        Err(error)
            if !once
                && error
                    .to_string()
                    .starts_with("Another controller or local execution owns this host:") =>
        {
            wait_delay(Duration::from_secs(1), &runtime.cancel)?;
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn serve_inner(runtime: &Runtime, once: bool) -> Check<ExitCode> {
    let client = runtime.client();
    let _daemon = runtime.lease(true)?;
    let mut recovered = false;
    let mut selected = None;
    loop {
        local_plan::check_cancelled()?;
        if !recovered {
            let Some(_worker) = worker_lease(runtime, once)? else {
                continue;
            };
            runtime.recover_jobs(&client)?;
            recovered = true;
        }
        if selected.is_none() {
            match select(runtime, &client, once) {
                Ok(candidate) => selected = candidate,
                Err(error)
                    if !once
                        && matches!(
                            error.downcast_ref::<Failure>(),
                            Some(Failure::PaginationChanged { .. })
                        ) =>
                {
                    eprintln!("{error}; skipping this poll")
                }
                Err(error) => return Err(error),
            }
        }
        if selected.is_some() {
            let Some(_worker) = worker_lease(runtime, once)? else {
                continue;
            };
            runtime.recover_jobs(&client)?;
            let candidate = selected.take().unwrap();
            let name = candidate.profile.clone();
            match runtime.run_job(&client, candidate) {
                Ok((directory, success)) => {
                    println!("{}", directory.display());
                    io::stdout().flush()?;
                    if once {
                        return Ok(if success {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::FAILURE
                        });
                    }
                }
                Err(error) if !once && error.is::<WorkerUnavailable>() => {
                    eprintln!("{name}: {error}; leaving jobs queued")
                }
                Err(error) => return Err(error),
            }
        } else if once {
            return Ok(ExitCode::SUCCESS);
        } else {
            wait_delay(
                Duration::from_secs_f64(
                    runtime.config["host"]["poll_seconds"]
                        .as_f64()
                        .unwrap_or(30.0),
                ),
                &runtime.cancel,
            )?;
        }
    }
}

pub(crate) fn serve(config_path: &Path, once: bool) -> Check<ExitCode> {
    let loaded = cli_policy::load_file(config_path, "serve")?;
    let runtime = Runtime::new(loaded["config"].clone())?;
    let result = serve_inner(&runtime, once);
    if local_plan::cancelled()
        && !result
            .as_ref()
            .is_err_and(|error| error.is::<CleanupFailed>())
    {
        Ok(if once {
            ExitCode::from(130)
        } else {
            ExitCode::SUCCESS
        })
    } else {
        result
    }
}

pub(crate) fn recover(config_path: &Path) -> Check<()> {
    let loaded = cli_policy::load_file(config_path, "recover")?;
    let runtime = Runtime::new(loaded["config"].clone())?;
    let _worker = runtime.lease(false)?;
    runtime.recover_jobs(&runtime.client())
}

pub(crate) fn preflight(config_path: &Path) -> Check<()> {
    let loaded = cli_policy::load_file(config_path, "preflight")?;
    let runtime = Runtime::new(loaded["config"].clone())?;
    if loaded["plan"]["tart"] == true {
        tart_host::require_native_tart(Path::new(field(&runtime.config["host"], "tart")?))?;
    }
    let _worker = runtime.lease(false)?;
    for repository in loaded["plan"]["enabledRepositories"]
        .as_array()
        .ok_or("Invalid preflight plan")?
    {
        let name = repository.as_str().ok_or("Invalid preflight repository")?;
        runtime.client().verify_repository(
            name,
            &runtime.config["repositories"][name],
            &runtime.cancel,
        )?;
    }
    println!("{}", loaded["plan"]["summary"]);
    Ok(())
}

pub(crate) fn probe(config_path: &Path, profile: &str) -> Check<()> {
    let loaded = cli_policy::load_file(config_path, "probe")?;
    let runtime = Runtime::new(loaded["config"].clone())?;
    let worker = &runtime.config["profiles"][profile];
    if worker.is_null() {
        return Err(format!("Unknown VM profile {profile:?}").into());
    }
    let host = &runtime.config["host"];
    if worker["provider"] == "tart" {
        tart_host::require_native_tart(Path::new(field(host, "tart")?))?;
    } else {
        let path = Path::new(field(host, "prlctl")?);
        if !path.is_file() || access(path, Access::EXEC_OK).is_err() {
            return Err(
                format!("host.prlctl must be an executable file: {}", path.display()).into(),
            );
        }
    }
    let _worker = runtime.lease(false)?;
    let client = runtime.client();
    runtime.recover_jobs(&client)?;
    let mut job = runtime.new_job(profile, None)?;
    let mut vm = provider(&job, None)?;
    let result: Check<()> = (|| {
        vm.create(&mut job)?;
        job.state("booting")?;
        vm.boot(&mut job)?;
        job.receipt["guest"] = vm.inspect(&mut job)?;
        job.receipt["outcome"] = json!("passed");
        Ok(())
    })();
    if let Err(error) = &result {
        job.receipt["outcome"] = json!("failed");
        job.receipt["error"] = json!(error.to_string());
    }
    runtime.finish(&mut job, &mut *vm, &client, None)?;
    result?;
    println!("{}", job.directory.display());
    Ok(())
}
