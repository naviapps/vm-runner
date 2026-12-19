//! Hosted Actions runner operations on an owned Tart clone.

use super::*;
use crate::controller_runtime::hosted::HostedProvider;
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use std::io::Write;
use std::os::unix::process::ExitStatusExt;

const INSTALL_RUNNER: &str = r#"
set -eu
directory=$1
expected=$2
cache=$3
archive=$directory/runner.tar.gz
if [ "$4" = create ]; then
    printf 'Runner installation: create directory\n' >&2
    (umask 077; /bin/mkdir "$directory")
fi
if [ -n "$cache" ]; then
    printf 'Runner installation: inspect cache\n' >&2
    if [ -L "$cache" ]; then
        printf 'Runner cache entry is a symbolic link\n' >&2
        exit 2
    elif [ -f "$cache" ]; then
        printf 'Runner installation: copy cache\n' >&2
        /bin/cp "$cache" "$archive"
    elif [ -e "$cache" ]; then
        printf 'Runner cache entry is not a regular file\n' >&2
        exit 2
    else
        printf 'missing\n'
        exit 0
    fi
else
    printf 'Runner installation: receive archive\n' >&2
    (umask 077; /bin/cat > "$archive")
fi
printf 'Runner installation: verify archive\n' >&2
actual=$(/usr/bin/shasum -a 256 < "$archive")
if [ "${actual%% *}" != "$expected" ]; then
    printf 'checksum-mismatch\n'
    exit 0
fi
printf 'Runner installation: extract archive\n' >&2
/usr/bin/tar -xzf "$archive" -C "$directory" >&2
printf 'installed\n'
"#;

const STREAM_ARTIFACTS: &str = r#"
source=$1
shift
if [ -L "$source" ] || { [ -e "$source" ] && [ ! -d "$source" ]; }; then
    printf 'Expected an ordinary artifact directory: %s\n' "$source" >&2
    exit 1
fi
if [ -d "$source" ]; then
    exec "$@"
fi
"#;

const LAUNCH_RUNNER: &str = r#"
IFS= read -r ACTIONS_RUNNER_INPUT_JITCONFIG || exit 2
export ACTIONS_RUNNER_INPUT_JITCONFIG
cd "$1" || exit 2
export GIT_CONFIG_GLOBAL="$1/gitconfig" GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
test -f "$GIT_CONFIG_GLOBAL" || printf "[core]\nautocrlf = false\n" > "$GIT_CONFIG_GLOBAL"
unset GH_TOKEN GITHUB_TOKEN
"#;

struct HostedTart {
    vm: TartJob,
    worker: Option<Child>,
}

pub(crate) fn provider(job: &Job) -> Check<Box<dyn HostedProvider>> {
    let name = text(&job.receipt, "name")?;
    let lease = receipt::local_job_lease(name).ok_or("Invalid hosted Tart job lease")?;
    if name.strip_prefix("vm-runner-") != Some(lease)
        || job
            .receipt
            .get("lease")
            .is_some_and(|value| value.as_str() != Some(lease))
    {
        return Err("Invalid hosted Tart job lease".into());
    }
    Ok(Box::new(HostedTart {
        vm: TartJob::new(job, None, false)?,
        worker: None,
    }))
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn launch_script(profile: &Value, directory: &str, manifest: Option<&str>) -> Check<String> {
    if let Some(expected) = profile["prepared_base"]["manifest_sha256"].as_str()
        && Some(expected) != manifest
    {
        return Err("The prepared guest manifest was not verified for this boot".into());
    }
    let mut environment = config::guest_env(profile.get("environment"), false)?;
    let metadata = serde_json::from_value(json!({
        "VM_RUNNER_ARTIFACTS_DIR": format!("{directory}/artifacts"),
        "VM_RUNNER_SOURCE_MANIFEST": format!("{directory}/sources/manifest.json"),
        "VM_RUNNER_TOOLS_ROOT": profile["tools_root"],
        "VM_RUNNER_PREPARED_MANIFEST_SHA256": manifest,
    }))?;
    environment.extend(config::guest_metadata(&metadata)?);
    let mut script = String::from(LAUNCH_RUNNER);
    for (key, value) in environment {
        if let Some(text) = value.as_str() {
            script.push_str(&format!("export {key}={}\n", quote(text)));
        } else if value.is_null() {
            script.push_str(&format!("unset {key}\n"));
        } else {
            return Err("Invalid Tart runner environment".into());
        }
    }
    let paths = config::guest_paths(profile.get("path"), false)?;
    if !paths.is_empty() {
        script.push_str(&format!(
            "export PATH={}${{PATH:+:$PATH}}\n",
            quote(&paths.join(":")),
        ));
    }
    script.push_str("exec ./run.sh\n");
    Ok(script)
}

fn send_secret(mut input: impl Write + std::os::fd::AsFd, secret: &str) -> Check<()> {
    // The JIT configuration is one opaque line. Avoid placing it in a command
    // argument, environment of a host process, temporary file, or diagnostic.
    if secret.is_empty() || secret.contains(['\0', '\r', '\n']) {
        return Err("Invalid GitHub JIT configuration".into());
    }
    fcntl_setfl(&input, fcntl_getfl(&input)? | OFlags::NONBLOCK)?;
    let deadline = deadline(COMMAND_TIMEOUT)?;
    let mut line = secret.as_bytes().to_vec();
    line.push(b'\n');
    let mut bytes = line.as_slice();
    while !bytes.is_empty() {
        let interval = Timespec::try_from(remaining(deadline)?.min(WAIT_SLICE))?;
        match poll(&mut [PollFd::new(&input, PollFlags::OUT)], Some(&interval)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
            Ok(_) => match input.write(bytes) {
                Ok(0) => return Err("Could not transmit GitHub JIT configuration".into()),
                Ok(size) => bytes = &bytes[size..],
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => return Err(error.into()),
            },
        }
    }
    Ok(())
}

fn rewound(source: &File) -> Check<File> {
    let mut stream = source.try_clone()?;
    stream.rewind()?;
    Ok(stream)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InstallOutcome {
    Installed,
    Missing,
    TransportLost,
}

const INSTALL_ATTEMPTS: u32 = 3;
const INSTALL_DIAGNOSTIC_LIMIT: u64 = 64 * 1024;

fn transport_lost(status: ExitStatus, diagnostic: &[u8]) -> bool {
    status.code() == Some(1)
        && String::from_utf8_lossy(diagnostic)
            .lines()
            .any(|line| line == "Error: unavailable (14): Transport became inactive")
}

fn install_attempt(
    directory: &str,
    cache: &str,
    invoke: &mut impl FnMut(&str, &str, bool) -> Check<InstallOutcome>,
) -> Check<Option<bool>> {
    if !cache.is_empty() {
        match invoke(directory, cache, true)? {
            InstallOutcome::Installed => return Ok(Some(true)),
            InstallOutcome::Missing => {}
            InstallOutcome::TransportLost => return Ok(None),
        }
    }
    match invoke(directory, "", cache.is_empty())? {
        InstallOutcome::Installed => Ok(Some(false)),
        InstallOutcome::TransportLost => Ok(None),
        InstallOutcome::Missing => Err("Unknown runner upload state".into()),
    }
}

fn install_retries(
    directory: &str,
    cache: &str,
    mut invoke: impl FnMut(&str, &str, bool) -> Check<InstallOutcome>,
    mut pause: impl FnMut() -> Check<()>,
) -> Check<(String, bool)> {
    for attempt in 1..=INSTALL_ATTEMPTS {
        // A lost response does not establish whether the guest command ran.
        // Each retry uses a fresh private directory. No runner was registered,
        // and the disposable clone will remove every partial installation.
        let path = if attempt == 1 {
            directory.to_owned()
        } else {
            format!("{directory}-retry-{attempt}")
        };
        if let Some(cached) = install_attempt(&path, cache, &mut invoke)? {
            return Ok((path, cached));
        }
        if attempt < INSTALL_ATTEMPTS {
            pause()?;
        }
    }
    Err("Tart runner installation lost its transport on every attempt; see vm.log".into())
}

impl HostedTart {
    fn install_command(
        &mut self,
        job: &mut Job,
        argv: &[String],
        input: Option<File>,
        timeout: Duration,
    ) -> Check<InstallOutcome> {
        let command = self.vm.guest_command(job, argv, input.is_some())?;
        // This operation happens before registration. Its only input is the
        // trusted runner archive. Retain bounded diagnostics for this operation
        // without recording the command's environment or any JIT input.
        let mut diagnostic = tempfile::tempfile()?;
        let result = run_command_status(command, &diagnostic, input, Output::Capture, timeout);
        diagnostic.rewind()?;
        let mut stderr = Vec::new();
        diagnostic
            .take(INSTALL_DIAGNOSTIC_LIMIT + 1)
            .read_to_end(&mut stderr)?;
        let retained = stderr.len().min(INSTALL_DIAGNOSTIC_LIMIT as usize);
        job.log.write_all(&stderr[..retained])?;
        if retained < stderr.len() {
            writeln!(job.log, "\nRunner installation diagnostic truncated")?;
        }
        let (status, stdout) = result?;
        if !status.success() {
            if !stdout.is_empty() {
                writeln!(job.log, "\nRunner installation stdout:")?;
                job.log
                    .write_all(&stdout[..stdout.len().min(INSTALL_DIAGNOSTIC_LIMIT as usize)])?;
                writeln!(job.log)?;
            }
            if transport_lost(status, &stderr) {
                writeln!(
                    job.log,
                    "Runner installation transport lost; using a fresh directory if retried"
                )?;
                return Ok(InstallOutcome::TransportLost);
            }
            success(status, "runner installation")?;
        }
        match std::str::from_utf8(&stdout)?.trim() {
            "installed" => Ok(InstallOutcome::Installed),
            "missing" => Ok(InstallOutcome::Missing),
            "checksum-mismatch" => Err("Guest runner archive checksum mismatch".into()),
            _ => {
                writeln!(job.log, "Unexpected runner installation response")?;
                job.log
                    .write_all(&stdout[..stdout.len().min(INSTALL_DIAGNOSTIC_LIMIT as usize)])?;
                writeln!(job.log)?;
                Err("Unknown runner cache state".into())
            }
        }
    }
}

impl HostedProvider for HostedTart {
    fn work_folder(&self) -> String {
        "_work".into()
    }

    fn prepare_sources(&mut self, job: &mut Job) -> Check<()> {
        let executable = std::env::current_exe()?.canonicalize()?;
        let helper = capture_helper(&job.profile, &executable, &job.executable_sha256)?;
        job.receipt["sourceHelperSHA256"] = json!(helper.sha256);
        job.save()?;
        self.vm.helper = Some(helper);
        Ok(())
    }

    fn create(&mut self, job: &mut Job) -> Check<()> {
        Provider::create(&mut self.vm, job)
    }

    fn boot(&mut self, job: &mut Job) -> Check<()> {
        self.vm.boot_inner(job, None, false)
    }

    fn inspect(&mut self, job: &mut Job) -> Check<Value> {
        let argv = strings(&[
            "/bin/sh",
            "-c",
            "/usr/bin/sw_vers -productVersion; /usr/bin/uname -m; /usr/bin/id -u",
        ]);
        let output = self.vm.guest(
            job,
            &argv,
            None,
            Output::Capture,
            Duration::from_secs(30),
            "guest inspection",
        )?;
        let text = std::str::from_utf8(&output)?;
        let lines: Vec<_> = text.trim().lines().collect();
        let major = job.profile["os_major"].as_u64().ok_or("Invalid OS major")?;
        if let [version, architecture, uid] = lines.as_slice()
            && version.split('.').next() == Some(major.to_string().as_str())
            && *architecture == "arm64"
            && let Ok(uid) = uid.parse::<u32>()
            && uid > 0
        {
            return Ok(json!({"osVersion":version,"architecture":architecture,"uid":uid}));
        }
        Err("Guest OS, architecture or non-root boundary does not match the profile".into())
    }

    fn install_runner(&mut self, job: &mut Job, source: &File, digest: &str) -> Check<()> {
        if !receipt::lower_hex(digest, &[64]) {
            return Err("Invalid runner archive SHA-256".into());
        }
        let directory = self.vm.paths.workspace.clone();
        let cache = job.profile["tools_root"]
            .as_str()
            .map(|tools| format!("{tools}/runner-cache/{digest}.tar.gz"))
            .unwrap_or_default();
        let timeout = COMMAND_TIMEOUT * if cache.is_empty() { 4 } else { 5 };
        let until = deadline(timeout)?;
        let install = |directory: &str, cache_path: &str, create: bool| -> Check<InstallOutcome> {
            writeln!(
                job.log,
                "Runner installation: {} {}",
                if cache_path.is_empty() {
                    "upload"
                } else {
                    "cache"
                },
                directory
            )?;
            let argv = strings(&[
                "/bin/sh",
                "-c",
                INSTALL_RUNNER,
                "ci",
                directory,
                digest,
                cache_path,
                if create { "create" } else { "upload" },
            ]);
            self.install_command(
                job,
                &argv,
                if cache_path.is_empty() {
                    Some(rewound(source)?)
                } else {
                    None
                },
                remaining(until)?,
            )
        };
        let (directory, cached) = install_retries(&directory, &cache, install, || {
            thread::sleep(remaining(until)?.min(Duration::from_secs(1)));
            Ok(())
        })?;
        self.vm.paths.work = directory.clone();
        self.vm.paths.workspace = directory.clone();
        self.vm.paths.artifacts = format!("{directory}/artifacts");
        job.receipt["runnerArchiveCacheHit"] = json!(cached);
        job.save()?;
        Ok(())
    }

    fn install_sources(
        &mut self,
        job: &mut Job,
        source: &File,
        digest: &str,
        bytes: u64,
        _manifest_digest: &str,
    ) -> Check<()> {
        self.vm
            .install_sources(job, rewound(source)?, bytes, digest)
    }

    fn launch(&mut self, job: &mut Job, secret: &str, runner_log: &File) -> Check<()> {
        let directory = self.vm.paths.workspace.clone();
        let script = launch_script(
            &job.profile,
            &directory,
            job.receipt["preparedManifestSHA256"].as_str(),
        )?;
        let argv = strings(&["/bin/sh", "-c", &script, "ci", &directory]);
        let mut command = self.vm.guest_command(job, &argv, true)?;
        command
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(runner_log.try_clone()?)
            .stderr(runner_log.try_clone()?);
        let mut worker = command.spawn()?;
        let result: Check<()> = (|| {
            let pid = worker.id();
            // No secrets will be present in the observed command line.
            let identity = match process_identity::observe(
                &pid.to_string(),
                true,
                Some(Duration::from_secs(5)),
            )? {
                Observation::Identity(identity) => Some(identity),
                _ => None,
            };
            job.receipt["workerClient"] = json!({"pid":pid,"identity":identity});
            job.save()?;
            let input = worker.stdin.take().ok_or("Missing runner input stream")?;
            send_secret(input, secret)
        })();
        if let Err(error) = result {
            kill_group(&mut worker);
            return Err(error);
        }
        self.worker = Some(worker);
        Ok(())
    }

    fn poll(&mut self, _job: &mut Job, deadline: Instant) -> Check<Option<i32>> {
        remaining(deadline)?;
        let worker = self.worker.as_mut().ok_or("Tart runner was not launched")?;
        Ok(worker.try_wait()?.map(|status| {
            status
                .code()
                .unwrap_or_else(|| -status.signal().unwrap_or(1))
        }))
    }

    fn wait(&mut self, _job: &mut Job, timeout: Duration) -> Check<()> {
        let worker = self.worker.as_mut().ok_or("Tart runner was not launched")?;
        match super::wait(worker, deadline(timeout)?) {
            Ok(_) => Ok(()),
            // The server already reported a terminal job. Tart's guest client
            // need not exit immediately before collecting the completed job.
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::TimedOut) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn collect_artifacts(&mut self, job: &mut Job, destination: &Path) -> Check<Value> {
        let directory = self.vm.paths.workspace.clone();
        let argv = strings(&[
            "/bin/sh",
            "-c",
            STREAM_ARTIFACTS,
            "ci",
            &format!("{directory}/artifacts"),
            "/usr/bin/tar",
            "-cf",
            "-",
            "--no-mac-metadata",
            "--no-xattrs",
            "-C",
            &directory,
            "artifacts",
        ]);
        let staging = tempfile::Builder::new().prefix(".artifact-").tempdir_in(
            destination
                .parent()
                .ok_or("Missing artifact parent directory")?,
        )?;
        let mut command = self.vm.guest_command(job, &argv, false)?;
        let until = deadline(COMMAND_TIMEOUT * 4)?;
        let mut child = command
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(job.log.try_clone()?)
            .spawn()?;
        let reader = DeadlineReader {
            pipe: child.stdout.take().expect("artifact collection stdout"),
            deadline: until,
        };
        let result: Check<_> = (|| {
            let pending = archive::archive_tart_artifacts(
                reader,
                &staging.path().join("pending"),
                archive::MAXIMUM_BYTES,
            )?;
            let status = super::wait(&mut child, until)?;
            Ok((status, pending))
        })();
        let (status, pending) = match result {
            Ok(result) => result,
            Err(error) => {
                kill_group(&mut child);
                return Err(error);
            }
        };
        success(status, "artifact collection")?;
        let Some(pending) = pending else {
            return Ok(Value::Null);
        };
        let name = destination.file_name().ok_or("Missing artifact filename")?;
        let mut published = archive::publish_tart_collection(
            staging.path(),
            TartCollection::Hosted(name),
            serde_json::to_vec(&pending)?.as_slice(),
        )?;
        published["path"] = json!(destination);
        Ok(published)
    }

    fn verified_running(&mut self, job: &mut Job) -> Check<bool> {
        if !self.vm.process_running()? {
            return Ok(false);
        }
        // This uses the complete exec guard, including the observed owner
        // process and clone identity, without starting a guest command.
        self.vm
            .guest_command(job, &strings(&["/usr/bin/true"]), false)?;
        Ok(true)
    }

    fn cleanup(&mut self, job: &mut Job) -> Check<()> {
        let result = Provider::cleanup(&mut self.vm, job);
        if let Some(mut worker) = self.worker.take() {
            // This is our owned host transport child. Stop it after the guest
            // cleanup attempt regardless of whether VM cleanup succeeded.
            if worker.try_wait()?.is_none() {
                kill_group(&mut worker);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn runner_cache_is_checked_before_extraction() -> Check<()> {
        use flate2::{Compression, write::GzEncoder};
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        let mut header = tar::Header::new_gnu();
        let payload = b"#!/bin/sh\nexit 0\n";
        header.set_size(payload.len() as u64);
        header.set_mode(0o700);
        builder.append_data(&mut header, "run.sh", &payload[..])?;
        let bytes = builder.into_inner()?.finish()?;
        let sha256 = crate::digest::hex_digest(&Sha256::digest(&bytes));
        let fixture = tempfile::tempdir()?;
        let cache = fixture.path().join("cache.tar.gz");
        fs::write(&cache, &bytes)?;
        let install = |name: &str, cache: &Path| {
            Command::new("/bin/sh")
                .args(["-c", INSTALL_RUNNER, "ci"])
                .arg(fixture.path().join(name))
                .arg(&sha256)
                .arg(cache)
                .arg("create")
                .output()
        };

        let installed = install("installed", &cache)?;
        assert!(installed.status.success());
        assert_eq!(installed.stdout, b"installed\n");
        assert_eq!(fs::read(fixture.path().join("installed/run.sh"))?, payload);

        fs::write(&cache, b"corrupt")?;
        let mismatch = install("failed", &cache)?;
        assert!(mismatch.status.success());
        assert_eq!(mismatch.stdout, b"checksum-mismatch\n");
        assert!(String::from_utf8_lossy(&mismatch.stderr).contains("verify archive"));
        assert!(!fixture.path().join("failed/run.sh").exists());

        let alias = fixture.path().join("alias.tar.gz");
        std::os::unix::fs::symlink(&cache, &alias)?;
        assert!(!install("linked", &alias)?.status.success());

        let missing = install("empty", &fixture.path().join("missing"))?;
        assert!(missing.status.success());
        assert_eq!(missing.stdout, b"missing\n");
        Ok(())
    }

    #[test]
    fn runner_install_retries_only_transport_loss_in_fresh_directories() -> Check<()> {
        use InstallOutcome::{Installed, Missing, TransportLost};
        let mut replies = [Missing, TransportLost, TransportLost, Missing, Installed].into_iter();
        let mut calls = Vec::new();
        let mut pauses = 0;
        let result = install_retries(
            "/tmp/runner",
            "/tools/cache",
            |directory, cache, create| {
                calls.push((directory.to_owned(), cache.to_owned(), create));
                replies
                    .next()
                    .ok_or_else(|| "Unexpected install attempt".into())
            },
            || {
                pauses += 1;
                Ok(())
            },
        )?;
        assert_eq!(result, ("/tmp/runner-retry-3".into(), false));
        assert_eq!(pauses, 2);
        assert_eq!(
            calls,
            [
                ("/tmp/runner".into(), "/tools/cache".into(), true),
                ("/tmp/runner".into(), "".into(), false),
                ("/tmp/runner-retry-2".into(), "/tools/cache".into(), true),
                ("/tmp/runner-retry-3".into(), "/tools/cache".into(), true),
                ("/tmp/runner-retry-3".into(), "".into(), false),
            ]
        );
        assert!(replies.next().is_none());

        let mut failures = 0;
        assert!(
            install_retries(
                "/tmp/runner",
                "",
                |_, _, _| {
                    failures += 1;
                    Err("Guest checksum mismatch".into())
                },
                || Err("A guest failure must not be retried".into()),
            )
            .is_err()
        );
        assert_eq!(failures, 1);

        let mut failures = 0;
        assert!(
            install_retries(
                "/tmp/runner",
                "",
                |_, _, create| {
                    assert!(create);
                    failures += 1;
                    Ok(TransportLost)
                },
                || Ok(()),
            )
            .is_err()
        );
        assert_eq!(failures, INSTALL_ATTEMPTS);
        Ok(())
    }

    #[test]
    fn runner_install_distinguishes_transport_loss_from_guest_failure() -> Check<()> {
        let log = tempfile::tempfile()?;
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            "printf 'Runner installation: receive archive\\n' >&2; \
             printf 'Error: unavailable (14): Transport became inactive\\n' >&2; exit 1",
        ]);
        let (status, stdout) =
            run_command_status(command, &log, None, Output::Capture, COMMAND_TIMEOUT)?;
        let mut diagnostic = log;
        diagnostic.rewind()?;
        let mut bytes = Vec::new();
        diagnostic.read_to_end(&mut bytes)?;
        assert!(stdout.is_empty());
        assert!(transport_lost(status, &bytes));
        assert!(!transport_lost(
            status,
            b"Runner installation: mkdir failed\n"
        ));
        assert!(!transport_lost(ExitStatus::from_raw(2 << 8), &bytes));
        Ok(())
    }

    #[test]
    fn launch_script_uses_stdin_and_validates_the_boot_manifest() -> Check<()> {
        let profile = json!({
            "prepared_base":{"manifest_sha256":"actual"},
            "environment":{"FIXTURE":"a '& $'"},
            "path":["/path with spaces"],
            "tools_root":"/tools",
        });
        assert!(launch_script(&profile, "/tmp/job", Some("other")).is_err());
        let script = launch_script(&profile, "/tmp/job", Some("actual"))?;
        assert!(script.contains("IFS= read -r ACTIONS_RUNNER_INPUT_JITCONFIG"));
        assert!(script.contains("unset GH_TOKEN GITHUB_TOKEN"));
        assert!(script.contains("export FIXTURE='a '\"'\"'& $'\"'\"''"));
        assert!(script.contains("export PATH='/path with spaces'${PATH:+:$PATH}"));
        assert!(script.contains("export VM_RUNNER_PREPARED_MANIFEST_SHA256='actual'"));
        assert!(script.contains("exec ./run.sh"));
        Ok(())
    }

    #[test]
    fn runner_launch_keeps_literal_environment_and_unsets_host_credentials() -> Check<()> {
        let directory = tempfile::tempdir()?;
        let run = directory.path().join("run.sh");
        fs::write(
            &run,
            "#!/bin/sh\n[ -z \"${GH_TOKEN+x}\" ] && [ -z \"${GITHUB_TOKEN+x}\" ] && \
             [ \"$ACTIONS_RUNNER_INPUT_JITCONFIG\" = opaque ] && \
             [ \"$FIXTURE\" = \"a '& $'\" ] && [ \"$VM_RUNNER_ARTIFACTS_DIR\" = \"$PWD/artifacts\" ]\n",
        )?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&run, fs::Permissions::from_mode(0o700))?;
        let profile = json!({"environment":{"FIXTURE":"a '& $'"}});
        let path = directory.path().canonicalize()?;
        let script = launch_script(&profile, path.to_str().unwrap(), None)?;
        let mut child = Command::new("/bin/sh")
            .args(["-c", &script, "ci", path.to_str().unwrap()])
            .env("GH_TOKEN", "fixture")
            .env("GITHUB_TOKEN", "fixture")
            .stdin(Stdio::piped())
            .spawn()?;
        send_secret(child.stdin.take().unwrap(), "opaque")?;
        assert!(child.wait()?.success());
        Ok(())
    }

    #[test]
    fn jit_input_is_one_opaque_line_with_no_secret_in_diagnostics() -> Check<()> {
        let (stream, mut peer) = std::os::unix::net::UnixStream::pair()?;
        send_secret(stream, "opaque")?;
        let mut text = String::new();
        peer.read_to_string(&mut text)?;
        assert_eq!(text, "opaque\n");
        let (stream, _) = std::os::unix::net::UnixStream::pair()?;
        assert!(send_secret(stream, "secret\nextra").is_err());
        Ok(())
    }
}
