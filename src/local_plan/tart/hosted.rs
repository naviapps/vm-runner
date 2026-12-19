//! Hosted Actions runner operations on an owned Tart clone.

use super::*;
use crate::controller_runtime::hosted::HostedProvider;
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use std::io::Write;
use std::os::unix::process::ExitStatusExt;

const INSTALL_RUNNER: &str = r#"
set -eu
umask 077
directory=$1
expected=$2
cache=$3
source=$4
bytes=$5
archive=$directory/runner.tar.gz
result=shared
printf 'Runner installation: create directory\n' >&2
/bin/mkdir "$directory"
if [ -n "$cache" ]; then
    printf 'Runner installation: inspect cache\n' >&2
    if [ -L "$cache" ]; then
        printf 'Runner cache entry is a symbolic link\n' >&2
        exit 2
    elif [ -f "$cache" ]; then
        source=$cache
        result=cached
    elif [ -e "$cache" ]; then
        printf 'Runner cache entry is not a regular file\n' >&2
        exit 2
    fi
fi
printf 'Runner installation: copy %s archive\n' "$result" >&2
if [ ! -f "$source" ] || [ -L "$source" ]; then
    printf 'Runner archive is not a regular file\n' >&2
    exit 2
fi
/bin/cp "$source" "$archive"
printf 'Runner installation: verify archive\n' >&2
actual_bytes=$(/usr/bin/wc -c < "$archive")
if [ "$actual_bytes" -ne "$bytes" ]; then
    printf 'size-mismatch\n'
    exit 0
fi
actual=$(/usr/bin/shasum -a 256 < "$archive")
if [ "${actual%% *}" != "$expected" ]; then
    printf 'checksum-mismatch\n'
    exit 0
fi
printf 'Runner installation: extract archive\n' >&2
/usr/bin/tar -xzf "$archive" -C "$directory" >&2
printf '%s\n' "$result"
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

const INSTALL_DIAGNOSTIC_LIMIT: u64 = 64 * 1024;

impl HostedTart {
    fn install_command(
        &mut self,
        job: &mut Job,
        argv: &[String],
        timeout: Duration,
    ) -> Check<bool> {
        let command = self.vm.guest_command(job, argv, false)?;
        // This operation precedes registration. Keep bounded diagnostics from
        // the verified runner installation without logging guest environment
        // or any worker JIT input.
        let mut diagnostic = tempfile::tempfile()?;
        let result = run_command_status(command, &diagnostic, None, Output::Capture, timeout);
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
            success(status, "runner installation")?;
        }
        match std::str::from_utf8(&stdout)?.trim() {
            "cached" => Ok(true),
            "shared" => Ok(false),
            "size-mismatch" => Err("Guest runner archive size mismatch".into()),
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

    fn prepare_runner(&mut self, job: &mut Job) -> Check<()> {
        self.vm.prepare_share(&job.directory)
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
        let directory = self.vm.paths.workspace.clone();
        let cache = job.profile["tools_root"]
            .as_str()
            .map(|tools| format!("{tools}/runner-cache/{digest}.tar.gz"))
            .unwrap_or_default();
        let timeout = COMMAND_TIMEOUT * if cache.is_empty() { 4 } else { 5 };
        let share = self
            .vm
            .share
            .as_ref()
            .ok_or("Missing Tart read-only runner share")?
            .path()
            .to_path_buf();
        let cached = with_shared_file(&share, source, digest, |guest_path, bytes| {
            let argv = strings(&[
                "/bin/sh",
                "-c",
                INSTALL_RUNNER,
                "ci",
                &directory,
                digest,
                &cache,
                guest_path,
                &bytes.to_string(),
            ]);
            self.install_command(job, &argv, timeout)
        })?;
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
    fn runner_cache_and_shared_archive_are_checked_before_extraction() -> Check<()> {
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
        let shared = fixture.path().join("shared archive.tar.gz");
        fs::write(&cache, &bytes)?;
        fs::write(&shared, &bytes)?;
        let install = |name: &str, cache: &Path, shared: &Path| {
            Command::new("/bin/sh")
                .args(["-c", INSTALL_RUNNER, "ci"])
                .arg(fixture.path().join(name))
                .arg(&sha256)
                .arg(cache)
                .arg(shared)
                .arg(bytes.len().to_string())
                .stdin(Stdio::null())
                .output()
        };

        let installed = install("installed", &cache, &shared)?;
        assert!(installed.status.success());
        assert_eq!(installed.stdout, b"cached\n");
        assert_eq!(fs::read(fixture.path().join("installed/run.sh"))?, payload);

        fs::write(&cache, vec![0; bytes.len()])?;
        let mismatch = install("failed", &cache, &shared)?;
        assert!(mismatch.status.success());
        assert_eq!(mismatch.stdout, b"checksum-mismatch\n");
        assert!(String::from_utf8_lossy(&mismatch.stderr).contains("verify archive"));
        assert!(!fixture.path().join("failed/run.sh").exists());

        let alias = fixture.path().join("alias.tar.gz");
        std::os::unix::fs::symlink(&cache, &alias)?;
        assert!(!install("linked", &alias, &shared)?.status.success());

        let missing = fixture.path().join("missing");
        let fallback = install("fallback", &missing, &shared)?;
        assert!(fallback.status.success());
        assert_eq!(fallback.stdout, b"shared\n");
        assert_eq!(fs::read(fixture.path().join("fallback/run.sh"))?, payload);

        let no_cache = install("no-cache", Path::new(""), &shared)?;
        assert!(no_cache.status.success());
        assert_eq!(no_cache.stdout, b"shared\n");
        fs::write(&shared, b"truncated")?;
        let truncated = install("truncated", &missing, &shared)?;
        assert!(truncated.status.success());
        assert_eq!(truncated.stdout, b"size-mismatch\n");
        assert!(!fixture.path().join("truncated/run.sh").exists());
        assert!(!install("linked-share", &missing, &alias)?.status.success());
        Ok(())
    }

    #[test]
    fn runner_share_publishes_only_a_sealed_copy_of_the_open_archive() -> Check<()> {
        let fixture = tempfile::tempdir()?;
        let cache = fixture.path().join("download.tar.gz");
        let content = b"exact runner archive";
        let digest = crate::digest::hex_digest(&Sha256::digest(content));
        fs::write(&cache, content)?;
        let source = File::open(&cache)?;
        // The open, already verified descriptor remains authoritative when
        // the cache entry is replaced.
        fs::rename(&cache, fixture.path().join("previous.tar.gz"))?;
        fs::write(&cache, b"unverified replacement")?;
        let private_directory = || {
            tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(fixture.path())
        };
        let staging = private_directory()?;
        let share = private_directory()?;
        let archive = staging.path().join("runner.tar.gz");
        let bytes = snapshot_shared_file(&source, &digest, &archive)?;
        assert_eq!(bytes, content.len() as u64);
        assert_eq!(fs::read(&archive)?, content);
        assert_eq!(archive.metadata()?.permissions().mode() & 0o777, 0o400);
        tart_host::empty_share(share.path())?;
        with_shared_archive(share.path(), &archive, &digest, |guest_path| {
            assert_eq!(
                guest_path,
                "/Volumes/My Shared Files/vm-runner-input/runner.tar.gz"
            );
            assert_eq!(fs::read(share.path().join("runner.tar.gz"))?, content);
            assert_eq!(fs::read_dir(share.path())?.count(), 1);
            Ok(())
        })?;
        tart_host::empty_share(share.path())?;
        assert!(
            with_shared_archive(share.path(), &archive, &digest, |_| {
                Err::<(), _>("fixture transfer failure".into())
            })
            .is_err()
        );
        tart_host::empty_share(share.path())?;
        assert_eq!(fs::read(&cache)?, b"unverified replacement");
        let bad_staging = private_directory()?;
        assert!(
            snapshot_shared_file(
                &source,
                &"0".repeat(64),
                &bad_staging.path().join("runner.tar.gz")
            )
            .is_err()
        );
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
