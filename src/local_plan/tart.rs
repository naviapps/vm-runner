//! Run a private local Tart job with the native host admission and archive mechanisms.

pub(crate) mod hosted;

use super::{
    Collection, GuestCommand, GuestPaths, Job, Provider, PublishBase, VerifiedInput, cancelled,
};
use crate::archive::{self, TartCollection};
use crate::digest::{DigestReader, hex_digest};
use crate::process_identity::{self, Observation};
use crate::tart_runtime::Context;
use crate::{Check, config, receipt, tart_host};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Seek};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const WAIT_SLICE: Duration = Duration::from_millis(40);
const SOURCE_SHARE: &str = "vm-runner-input";
const MAXIMUM_TOOL_MANIFEST_BYTES: usize = 1024 * 1024;
const SOURCE_SETUP: &str = r#"
/bin/mkdir -m 700 "$1" || exit 73
if [ "$3" = tar ]; then
    /usr/bin/tar -xf - -C "$1" || exit 66
elif [ "$3" = shared-tar ]; then
    input=$4
    [ -f "$input" ] && [ ! -L "$input" ] || exit 67
    bytes=$(/usr/bin/wc -c < "$input") || exit 67
    [ "$bytes" -eq "$5" ] || exit 68
    staged=$(/usr/bin/mktemp -d /tmp/vm-runner-source.XXXXXXXX) || exit 67
    trap '/bin/rm -f "$staged/archive"; /bin/rmdir "$staged"' EXIT
    (umask 077; /bin/cat "$input" > "$staged/archive") || exit 67
    bytes=$(/usr/bin/wc -c < "$staged/archive") || exit 67
    [ "$bytes" -eq "$5" ] || exit 68
    exec 3< "$staged/archive" 4< "$staged/archive" || exit 67
    /bin/rm "$staged/archive" || exit 67
    digest=$(/usr/bin/shasum -a 256 <&3) || exit 67
    [ "${digest%% *}" = "$6" ] || exit 68
    /usr/bin/tar -xf - -C "$1" <&4 || exit 66
fi
(umask 077; set -C; printf '%s' "$2" > "$1/lease.json") || exit 74
"#;
const REMOVE_WORK: &str = r#"
set -eu
[ -d "$1" ] && [ ! -L "$1" ] && [ -O "$1" ] || exit 2
marker=$1/lease.json
[ -f "$marker" ] && [ ! -L "$marker" ] && [ -O "$marker" ] || exit 2
[ "$(/bin/cat "$marker")" = "$2" ]
/bin/rm -rf -- "$1"
"#;
const READ_TOOL_MANIFEST: &str = r#"
set -eu
[ -f "$1" ] && [ ! -L "$1" ] || exit 2
exec /usr/bin/head -c "$2" "$1"
"#;
const TRANSFER_SOURCE_HELPER: &str = r#"
set -eu
umask 077
[ -d "$1" ] && [ ! -L "$1" ] && [ -O "$1" ] || exit 2
stage=$1/.source-helper
/bin/mkdir "$stage"
trap '/bin/rm -f "$stage/receipt"; /bin/rmdir "$stage"' EXIT
if [ "$#" -eq 2 ]; then
    [ -f "$2" ] && [ ! -L "$2" ] || exit 2
    /bin/cat "$2" > "$stage/receipt"
else
    /bin/cat > "$stage/receipt"
fi
trap - EXIT
"#;
const INSTALL_SOURCES: &str = r#"
set -eu
umask 077
[ -d "$1" ] && [ ! -L "$1" ] && [ -O "$1" ] || exit 2
stage=$1/.source-helper
[ -d "$stage" ] && [ ! -L "$stage" ] && [ -O "$stage" ] || exit 2
helper=$stage/receipt
trap '/bin/rm -f "$helper"; /bin/rmdir "$stage"' EXIT
[ -f "$helper" ] && [ ! -L "$helper" ] && [ -O "$helper" ] || exit 2
actual=$(/usr/bin/shasum -a 256 < "$helper")
if [ "${actual%% *}" != "$2" ]; then
    printf 'Guest source executable checksum mismatch\n' >&2
    exit 2
fi
/bin/chmod 500 "$helper"
if [ "$#" -eq 5 ]; then
    [ -f "$5" ] && [ ! -L "$5" ] || exit 2
    exec < "$5"
fi
/usr/bin/env -i PATH=/usr/bin:/bin "$helper" --install-tart-sources-v1 "$1" "$3" "$4"
"#;

fn text<'a>(value: &'a Value, key: &str) -> Check<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("Missing Tart {key}").into())
}

fn timeout(value: &Value, key: &str, default: u64) -> Check<Duration> {
    let seconds = value
        .get(key)
        .map_or(Some(default as f64), Value::as_f64)
        .filter(|seconds| seconds.is_finite() && *seconds > 0.0 && *seconds <= 86400.0)
        .ok_or_else(|| format!("Invalid Tart {key}"))?;
    Ok(Duration::try_from_secs_f64(seconds)?)
}

fn exists(path: &Path) -> Check<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn check_cancelled() -> Check<()> {
    if cancelled() {
        return Err("VM execution interrupted".into());
    }
    Ok(())
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    if cancelled() {
        return Err(io::Error::other("VM execution interrupted"));
    }
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "Tart command exceeded its deadline",
            )
        })
}

fn deadline(timeout: Duration) -> Check<Instant> {
    check_cancelled()?;
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| "Invalid Tart command timeout".into())
}

fn kill_group(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        // The short-lived command's process group is dedicated to this execution.
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    let _ = child.wait();
}

fn wait(child: &mut Child, deadline: Instant) -> Check<ExitStatus> {
    loop {
        let time = remaining(deadline)?;
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        thread::sleep(time.min(WAIT_SLICE));
    }
}

fn success(status: ExitStatus, action: &str) -> Check<()> {
    if status.success() {
        Ok(())
    } else {
        let action = if action == "source transfer" {
            match status.code() {
                Some(67) => "source read",
                Some(68) => "source identity",
                Some(73) => "source directory",
                Some(74) => "source marker",
                _ => action,
            }
        } else {
            action
        };
        Err(format!("Tart {action} failed ({status})").into())
    }
}

struct DeadlineReader {
    pipe: ChildStdout,
    deadline: Instant,
}

impl Read for DeadlineReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            let interval = Timespec::try_from(remaining(self.deadline)?.min(WAIT_SLICE))
                .map_err(io::Error::other)?;
            match poll(
                &mut [PollFd::new(&self.pipe, PollFlags::IN)],
                Some(&interval),
            ) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
                Ok(_) => return self.pipe.read(buffer),
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Output {
    Log,
    Capture,
    Quiet,
}

fn run_command(
    command: Command,
    log: &File,
    input: Option<File>,
    mode: Output,
    limit: Duration,
    action: &str,
) -> Check<Vec<u8>> {
    let (status, output) = run_command_status(command, log, input, mode, limit)?;
    success(status, action)?;
    Ok(output)
}

fn run_command_status(
    mut command: Command,
    log: &File,
    input: Option<File>,
    mode: Output,
    limit: Duration,
) -> Check<(ExitStatus, Vec<u8>)> {
    let deadline = deadline(limit)?;
    command
        .process_group(0)
        .stdin(input.map_or_else(Stdio::null, Stdio::from));
    match mode {
        Output::Log => {
            command.stdout(log.try_clone()?).stderr(log.try_clone()?);
        }
        Output::Capture => {
            command.stdout(Stdio::piped()).stderr(log.try_clone()?);
        }
        Output::Quiet => {
            command.stdout(Stdio::null()).stderr(Stdio::null());
        }
    }
    let mut child = command.spawn()?;
    let result: Check<(ExitStatus, Vec<u8>)> = (|| {
        let mut output = Vec::new();
        if let Some(pipe) = child.stdout.take() {
            let reader = DeadlineReader { pipe, deadline };
            const MAXIMUM_CAPTURE: u64 = 16 * 1024 * 1024;
            reader.take(MAXIMUM_CAPTURE + 1).read_to_end(&mut output)?;
            if output.len() as u64 > MAXIMUM_CAPTURE {
                return Err("Tart command output exceeds its capture limit".into());
            }
        }
        let status = wait(&mut child, deadline)?;
        // Do not terminate a reaped process group after receiving an exit status.
        Ok((status, output))
    })();
    match result {
        Ok(result) => Ok(result),
        Err(error) => {
            kill_group(&mut child);
            Err(error)
        }
    }
}

fn context(job: &Job, share: Option<&Path>) -> Check<Context> {
    let seed = &job.receipt["basePublication"]["seed"];
    Ok(serde_json::from_value(json!({
        "tart": job.host["tart"],
        "home": job.host["tart_home"],
        "volumeUuid": job.host["tart_volume_uuid"],
        "name": job.receipt["name"],
        "image": job.profile["image"],
        "preparedBase": if seed.is_null() { &job.profile["prepared_base"] } else { seed },
        "vmIdentity": job.receipt["vmIdentity"],
        "vmProcess": job.receipt["vmProcess"],
        "sourceShare": share,
    }))?)
}

fn tool_manifest_digest(bytes: &[u8], expected: Option<&str>) -> Check<String> {
    if bytes.is_empty()
        || bytes.len() > MAXIMUM_TOOL_MANIFEST_BYTES
        || serde_json::from_slice::<Value>(bytes).is_err()
    {
        return Err("Prepared tool manifest must be nonempty JSON within the size limit".into());
    }
    let digest = hex_digest(&Sha256::digest(bytes));
    if expected.is_some_and(|expected| expected != digest.as_str()) {
        return Err("Prepared tool manifest SHA-256 differs from publication request".into());
    }
    Ok(digest)
}

fn wait_for_guest_shutdown(process: &mut Child, timeout: Duration) -> Check<()> {
    let status = wait(process, deadline(timeout)?)
        .map_err(|error| format!("Guest did not shut down cleanly: {error}"))?;
    if !status.success() {
        return Err(format!("Guest did not shut down cleanly ({status})").into());
    }
    Ok(())
}

fn owned_command(context: &Context, argv: &[String]) -> Check<Command> {
    check_cancelled()?;
    let arguments = argv.iter().map(OsString::from).collect::<Vec<_>>();
    let mut command = context.tart()?;
    context.guard(&arguments)?;
    check_cancelled()?;
    command.args(arguments);
    Ok(command)
}

fn strings(arguments: &[&str]) -> Vec<String> {
    arguments.iter().map(|value| (*value).to_owned()).collect()
}

fn with_shared_archive<T>(
    share: &Path,
    source: &Path,
    sha256: &str,
    action: impl FnOnce(&str) -> Check<T>,
) -> Check<T> {
    let identity = tart_host::source_identity(source, sha256)?;
    tart_host::empty_share(share)?;
    let filename = source
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("Invalid Tart source filename")?;
    let link = share.join(filename);
    fs::hard_link(source, &link)?;
    let result: Check<T> = (|| {
        tart_host::verify_link(&link, &identity)?;
        let output = action(&format!(
            "/Volumes/My Shared Files/{SOURCE_SHARE}/{filename}"
        ))?;
        tart_host::verify_link(&link, &identity)?;
        Ok(output)
    })();
    let removed = fs::remove_file(&link);
    let output = result?;
    removed?;
    tart_host::verify_source(source, sha256, &identity)?;
    Ok(output)
}

// Freeze an already-open, verified input before making it visible in the
// guest. Never reopen the mutable original path.
fn snapshot_shared_file(source: &File, digest: &str, path: &Path) -> Check<u64> {
    let metadata = source.metadata()?;
    let bytes = metadata.len();
    if !metadata.is_file() || bytes == 0 || !receipt::lower_hex(digest, &[64]) {
        return Err("Invalid shared Tart file size or SHA-256".into());
    }
    let mut file = source.try_clone()?;
    file.rewind()?;
    let mut input = DigestReader::new(file, bytes);
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    io::copy(&mut input, &mut output)?;
    if input.finish_consumed()? != digest {
        return Err("Shared Tart file SHA-256 mismatch".into());
    }
    output.set_permissions(fs::Permissions::from_mode(0o400))?;
    output.sync_all()?;
    Ok(bytes)
}

fn with_shared_file<T>(
    share: &Path,
    source: &File,
    digest: &str,
    action: impl FnOnce(&str, u64) -> Check<T>,
) -> Check<T> {
    let staging = tempfile::Builder::new()
        .prefix(".vm-runner-shared-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(share.parent().ok_or("Missing Tart share parent")?)?;
    let path = staging.path().join("input");
    let bytes = snapshot_shared_file(source, digest, &path)?;
    with_shared_archive(share, &path, digest, |guest_path| action(guest_path, bytes))
}

struct EthernetSink {
    stopping: Arc<AtomicBool>,
    frames: Arc<AtomicU64>,
    worker: Option<JoinHandle<()>>,
}

impl EthernetSink {
    fn new() -> Check<(Self, UnixDatagram)> {
        let (receiver, device) = UnixDatagram::pair()?;
        receiver.set_read_timeout(Some(Duration::from_millis(200)))?;
        let stopping = Arc::new(AtomicBool::new(false));
        let frames = Arc::new(AtomicU64::new(0));
        let worker = {
            let stopping = Arc::clone(&stopping);
            let frames = Arc::clone(&frames);
            thread::Builder::new()
                .name("tart-offline-ethernet".into())
                .spawn(move || {
                    let mut data = [0u8; 65536];
                    while !stopping.load(Ordering::Relaxed) {
                        match receiver.recv(&mut data) {
                            Ok(_) => {
                                frames.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    io::ErrorKind::WouldBlock
                                        | io::ErrorKind::TimedOut
                                        | io::ErrorKind::Interrupted
                                ) => {}
                            Err(_) => break,
                        }
                    }
                })?
        };
        Ok((
            Self {
                stopping,
                frames,
                worker: Some(worker),
            },
            device,
        ))
    }

    fn require_alive(&self) -> Check<()> {
        if !self
            .worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
        {
            return Err("Tart guest Ethernet sink stopped unexpectedly".into());
        }
        Ok(())
    }

    fn close(&mut self) -> u64 {
        self.stopping.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.frames.load(Ordering::Relaxed)
    }
}

impl Drop for EthernetSink {
    fn drop(&mut self) {
        self.close();
    }
}

struct TartJob {
    paths: GuestPaths,
    process: Option<Child>,
    ethernet: Option<EthernetSink>,
    share: Option<TempDir>,
    helper: Option<TartHelper>,
    guest_offline: bool,
}

pub(super) struct TartHelper {
    file: File,
    pub(super) sha256: String,
}

pub(super) fn capture_helper(
    profile: &Value,
    executable: &Path,
    executable_sha256: &str,
) -> Check<TartHelper> {
    let os_major = profile["os_major"]
        .as_u64()
        .filter(|major| *major > 0)
        .ok_or("Invalid Tart profile macOS major version")?;
    let limit = executable.metadata()?.len();
    let mut file = tempfile::tempfile()?;
    let capture = archive::capture_tart_helper(executable, limit, os_major, file.try_clone()?)?;
    let digest = text(&capture, "sha256")?;
    if digest != executable_sha256 {
        return Err("VM Runner executable changed during Tart source preflight".into());
    }
    file.rewind()?;
    Ok(TartHelper {
        file,
        sha256: digest.into(),
    })
}

pub(super) fn provider(
    job: &Job,
    helper: Option<TartHelper>,
    guest_offline: bool,
) -> Check<Box<dyn Provider>> {
    let name = text(&job.receipt, "name")?;
    if receipt::local_job_lease(name) != Some(text(&job.receipt, "lease")?) {
        return Err("Invalid local Tart job lease".into());
    }
    Ok(Box::new(TartJob::new(job, helper, guest_offline)?))
}

impl TartJob {
    fn prepare_share(&mut self, parent: &Path) -> Check<()> {
        if self.share.is_some() {
            return Err("Tart read-only share already prepared".into());
        }
        let share = tempfile::Builder::new()
            .prefix(".vm-runner-input-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)?;
        tart_host::empty_share(share.path())?;
        self.share = Some(share);
        Ok(())
    }

    fn new(job: &Job, helper: Option<TartHelper>, guest_offline: bool) -> Check<Self> {
        let name = text(&job.receipt, "name")?;
        if !receipt::valid_vm_name(name) {
            return Err("VM names must be single path components".into());
        }
        let lease = receipt::local_job_lease(name).ok_or("Invalid Tart job name")?;
        if job.receipt.get("lease").is_some() && job.receipt["lease"].as_str() != Some(lease) {
            return Err("Invalid Tart job lease".into());
        }
        let work = format!("/tmp/{name}");
        let workspace = if job.receipt["workspace"]["kind"] == "direct-workspace" {
            format!("{work}/source")
        } else {
            work.clone()
        };
        Ok(Self {
            paths: GuestPaths {
                artifacts: format!("{work}/artifacts"),
                work,
                workspace,
                tools_root: job.profile["tools_root"].as_str().map(str::to_owned),
                lease: lease.into(),
            },
            process: None,
            ethernet: None,
            share: None,
            helper,
            guest_offline,
        })
    }

    fn name<'a>(&self, job: &'a Job) -> Check<&'a str> {
        text(&job.receipt, "name")
    }

    fn owned_running(&mut self, job: &Job) -> Check<()> {
        let process = self
            .process
            .as_mut()
            .ok_or("Owned Tart process is not running; refusing to execute")?;
        if process.try_wait()?.is_some() {
            return Err("Owned Tart process is not running; refusing to execute".into());
        }
        if job.receipt["vmProcess"]["pid"].as_u64() != Some(u64::from(process.id()))
            || job.receipt["vmProcess"]["identity"]
                .as_str()
                .is_none_or(str::is_empty)
        {
            return Err("VM process ownership changed; refusing to execute".into());
        }
        if let Some(ethernet) = &self.ethernet {
            ethernet.require_alive()?;
        }
        Ok(())
    }

    fn guest_command(&mut self, job: &Job, argv: &[String], with_input: bool) -> Check<Command> {
        self.owned_running(job)?;
        let mut arguments = vec!["exec".into()];
        if with_input {
            arguments.push("-i".into());
        }
        arguments.push(self.name(job)?.into());
        arguments.extend_from_slice(argv);
        owned_command(&context(job, None)?, &arguments)
    }

    fn guest(
        &mut self,
        job: &Job,
        argv: &[String],
        input: Option<File>,
        mode: Output,
        timeout: Duration,
        action: &str,
    ) -> Check<Vec<u8>> {
        let command = self.guest_command(job, argv, input.is_some())?;
        run_command(command, &job.log, input, mode, timeout, action)
    }

    fn transfer_verified_file(
        &mut self,
        job: &Job,
        mut argv: Vec<String>,
        source: File,
        digest: &str,
        until: Instant,
        action: &str,
    ) -> Check<()> {
        if let Some(share) = self
            .share
            .as_ref()
            .map(|directory| directory.path().to_owned())
        {
            with_shared_file(&share, &source, digest, |guest_path, _| {
                argv.push(guest_path.into());
                self.guest(job, &argv, None, Output::Log, remaining(until)?, action)?;
                Ok(())
            })
        } else {
            self.guest(
                job,
                &argv,
                Some(source),
                Output::Log,
                remaining(until)?,
                action,
            )?;
            Ok(())
        }
    }

    fn listed_running(&self, context: &Context, name: &str) -> Check<bool> {
        Ok(context
            .inventory()?
            .iter()
            .any(|entry| entry.name == name && entry.running))
    }

    fn process_running(&mut self) -> Check<bool> {
        match &mut self.process {
            Some(process) => Ok(process.try_wait()?.is_none()),
            None => Ok(false),
        }
    }

    fn stop(&mut self, job: &Job, context: &Context) -> Check<()> {
        context.verify()?;
        if self.listed_running(context, self.name(job)?)? || self.process_running()? {
            let args = strings(&["stop", self.name(job)?, "--timeout", "30"]);
            run_command(
                owned_command(context, &args)?,
                &job.log,
                None,
                Output::Log,
                Duration::from_secs(45),
                "stop",
            )?;
            if let Some(process) = &mut self.process {
                wait(process, deadline(Duration::from_secs(15))?)?;
            }
        }
        Ok(())
    }

    fn cleanup_owned(&mut self, job: &Job) -> Check<()> {
        let context = context(job, None)?;
        let name = self.name(job)?;
        let directory = context.directory(name)?;
        let cloned = job.receipt["cloneAttempted"] == true;
        let has_identity = !job.receipt["vmIdentity"].is_null();
        if cloned || has_identity {
            context.volume()?;
        }
        if !has_identity {
            if cloned && exists(&directory)? {
                return Err("Partial clone needs inspection; identity was never verified".into());
            }
        } else if exists(&directory)? {
            self.stop(job, &context)?;
            run_command(
                owned_command(&context, &strings(&["delete", name]))?,
                &job.log,
                None,
                Output::Log,
                COMMAND_TIMEOUT,
                "delete",
            )?;
        } else {
            let recorded = &job.receipt["vmProcess"];
            let mut recorded_running = false;
            if self.process.is_none()
                && let Some(expected) = recorded["identity"]
                    .as_str()
                    .filter(|identity| !identity.is_empty())
            {
                let pid = recorded["pid"]
                    .as_u64()
                    .filter(|pid| *pid > 0)
                    .ok_or("Invalid recorded Tart process")?;
                match process_identity::observe(
                    &pid.to_string(),
                    true,
                    Some(Duration::from_secs(5)),
                )? {
                    Observation::Identity(actual) => recorded_running = actual == expected,
                    Observation::Absent => {}
                    _ => return Err("Recorded Tart process identity could not be observed".into()),
                }
            }
            if self.process_running()? || recorded_running || self.listed_running(&context, name)? {
                return Err("VM directory is missing while its process is still running".into());
            }
        }
        if let Some(cache) = job.receipt["cacheCreateAttempted"]
            .as_str()
            .filter(|_| job.receipt["publishedClone"].is_null())
            && exists(&context.directory(cache)?)?
        {
            return Err(
                "Partial prepared clone needs inspection; identity was never verified".into(),
            );
        }
        Ok(())
    }

    fn install_git_sources(&mut self, job: &mut Job, source: &VerifiedInput) -> Check<()> {
        source.verify()?;
        self.install_sources(job, source.open()?, source.bytes, &source.sha256)?;
        source.verify()?;
        Ok(())
    }

    fn install_sources(
        &mut self,
        job: &mut Job,
        mut source: File,
        bytes: u64,
        sha256: &str,
    ) -> Check<()> {
        let helper = self
            .helper
            .take()
            .ok_or("Missing captured Tart source helper")?;
        let digest = helper.sha256;
        let packs = zip::ZipArchive::new(source.try_clone()?)?
            .len()
            .checked_sub(1)
            .ok_or("Missing Git source ZIP manifest")?;
        source.rewind()?;
        let budget = COMMAND_TIMEOUT * (3 + 4 * u32::try_from(packs)?);
        let install_deadline = deadline(budget)?;
        let work = self.paths.work.clone();
        let transfer = strings(&["/bin/sh", "-c", TRANSFER_SOURCE_HELPER, "local", &work]);
        self.transfer_verified_file(
            job,
            transfer,
            helper.file,
            &digest,
            install_deadline,
            "source helper transfer",
        )?;
        let argv = strings(&[
            "/bin/sh",
            "-c",
            INSTALL_SOURCES,
            "local",
            &work,
            &digest,
            &bytes.to_string(),
            sha256,
        ]);
        self.transfer_verified_file(
            job,
            argv,
            source,
            sha256,
            install_deadline,
            "source installation",
        )?;
        job.receipt["sourceHelperSHA256"] = json!(digest);
        job.receipt["sourceArchiveSHA256"] = json!(sha256);
        job.save()?;
        Ok(())
    }

    fn require_guest_offline(&self, job: &Job) -> Check<()> {
        let help = strings(&["run", "--help"]);
        let output = run_command(
            owned_command(&context(job, None)?, &help)?,
            &job.log,
            None,
            Output::Capture,
            Duration::from_secs(15),
            "offline capability",
        )?;
        let help = String::from_utf8(output)?;
        if !help.lines().any(|line| {
            line.trim_start()
                .strip_prefix("--net-fd")
                .is_some_and(|tail| tail.is_empty() || tail.starts_with([' ', '\t', '=']))
        }) {
            return Err("Guest offline mode requires Tart run --net-fd".into());
        }
        Ok(())
    }

    fn boot_inner(
        &mut self,
        job: &mut Job,
        source: Option<&VerifiedInput>,
        guest_offline: bool,
    ) -> Check<()> {
        if let Some(source) = source {
            source.verify()?;
        }
        let mut device = None;
        if guest_offline {
            let (sink, endpoint) = EthernetSink::new()?;
            self.ethernet = Some(sink);
            device = Some(endpoint);
        }
        if let Some(source) = source.filter(|source| source.read_only) {
            let parent = source
                .path
                .parent()
                .and_then(Path::parent)
                .ok_or("Invalid sealed Tart source directory")?;
            self.prepare_share(parent)?;
        }
        let context = context(job, self.share.as_ref().map(TempDir::path))?;
        let start = context.prepare_start()?;
        let mut args: Vec<String> = serde_json::from_value(start)?;
        if let Some(device) = &device {
            args.push(format!("--net-fd={}", device.as_raw_fd()));
        }
        job.receipt
            .as_object_mut()
            .ok_or("Invalid local receipt")?
            .remove("preparedManifestSHA256");
        let mut command = owned_command(&context, &args)?;
        command
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(job.log.try_clone()?)
            .stderr(job.log.try_clone()?);
        let fd = device.as_ref().map(AsRawFd::as_raw_fd);
        if let Some(fd) = fd {
            // Only the VM child inherits the virtual-device endpoint.
            unsafe {
                command.pre_exec(move || {
                    if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let process = command.spawn()?;
        let pid = process.id();
        self.process = Some(process);
        drop(device);
        let identity =
            match process_identity::observe(&pid.to_string(), true, Some(Duration::from_secs(5))) {
                Ok(Observation::Identity(identity)) => Some(identity),
                _ => None,
            };
        job.receipt["vmProcess"] = json!({"pid": pid, "identity": identity});
        job.save()?;
        let identity = job.receipt["vmProcess"]["identity"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or("VM process identity could not be recorded")?;
        if let Some(fd) = fd
            && !identity.ends_with(&format!(" --net-fd={fd}"))
        {
            return Err("Owned Tart process lacks the offline Ethernet attachment".into());
        }
        let boot_deadline = deadline(timeout(&job.profile, "boot_timeout", 300)?)?;
        loop {
            let time = remaining(boot_deadline).map_err(|error| {
                if error.kind() == io::ErrorKind::TimedOut {
                    "Guest Agent did not become ready".into()
                } else {
                    Box::<dyn std::error::Error>::from(error)
                }
            })?;
            if !self.process_running()? {
                return Err("Tart exited before the guest became ready".into());
            }
            let readiness = self.guest_command(job, &strings(&["/usr/bin/true"]), false)?;
            match run_command(
                readiness,
                &job.log,
                None,
                Output::Quiet,
                time.min(Duration::from_secs(5)),
                "guest readiness",
            ) {
                Ok(_) => break,
                Err(_) if cancelled() => return Err("VM execution interrupted".into()),
                Err(_) => thread::sleep(remaining(boot_deadline)?.min(Duration::from_secs(2))),
            }
        }
        remaining(boot_deadline)?;
        if job.receipt["basePublication"]["seed"].is_null()
            && let Some(expected) = job.profile["prepared_base"]["manifest_sha256"]
                .as_str()
                .map(str::to_owned)
        {
            let manifest = format!("{}/manifest.json", text(&job.profile, "tools_root")?);
            let argv = strings(&["/usr/bin/shasum", "-a", "256", &manifest]);
            let result = self.guest(
                job,
                &argv,
                None,
                Output::Capture,
                remaining(boot_deadline)?.min(COMMAND_TIMEOUT),
                "prepared tool manifest check",
            )?;
            remaining(boot_deadline)?;
            let observed = std::str::from_utf8(&result)?
                .split_whitespace()
                .next()
                .unwrap_or("invalid response");
            if observed != expected {
                let observed = if receipt::lower_hex(observed, &[64]) {
                    observed
                } else {
                    "invalid response"
                };
                return Err(format!(
                    "Prepared tool manifest changed: expected {expected}, observed {observed}"
                )
                .into());
            }
            job.receipt["preparedManifestSHA256"] = json!(observed);
        }
        if let Some(ethernet) = &self.ethernet {
            ethernet.require_alive()?;
            job.receipt["guestNetwork"] = json!({"mode":"offline", "ethernet":"private-unix-datagram-drop-all", "agent":"tart-exec"});
        }
        if job.receipt["preparedManifestSHA256"].is_string() || self.ethernet.is_some() {
            job.save()?;
        }
        Ok(())
    }
}

fn execution_argv(profile: &Value, command: &GuestCommand) -> Check<Vec<String>> {
    let mut environment = config::guest_env(profile.get("environment"), false)?;
    environment.extend(command.env.clone());
    // Explicit management credentials never cross into a guest command.
    for key in ["GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNNER_INPUT_JITCONFIG"] {
        environment.insert(key.into(), Value::Null);
    }
    let paths = config::guest_paths(profile.get("path"), false)?.join(":");
    let mut argv = strings(&["/usr/bin/env"]);
    for (name, value) in &environment {
        if !name
            .bytes()
            .next()
            .is_some_and(|byte| byte == b'_' || byte.is_ascii_alphabetic())
            || !name
                .bytes()
                .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
            || value.as_str().is_some_and(|value| value.contains('\0'))
        {
            return Err("Invalid Tart command environment".into());
        }
        if value.is_null() {
            argv.extend(strings(&["-u", name]));
        }
    }
    for (name, value) in &environment {
        if let Some(value) = value.as_str() {
            argv.push(format!("{name}={value}"));
        } else if !value.is_null() {
            return Err("Invalid Tart command environment".into());
        }
    }
    let setup = r#"set -eu; paths=$1; directory=$2; shift 2; if [ -n "$paths" ]; then export PATH="$paths${PATH:+:$PATH}"; fi; if [ -n "$directory" ]; then cd "$directory"; fi; exec "$@""#;
    argv.extend(strings(&[
        "/bin/sh",
        "-c",
        setup,
        "vm-runner-local",
        &paths,
        command.cwd.as_deref().unwrap_or(""),
    ]));
    argv.extend(command.argv.clone());
    Ok(argv)
}

impl Provider for TartJob {
    fn paths(&self) -> GuestPaths {
        GuestPaths {
            workspace: self.paths.workspace.clone(),
            work: self.paths.work.clone(),
            artifacts: self.paths.artifacts.clone(),
            tools_root: self.paths.tools_root.clone(),
            lease: self.paths.lease.clone(),
        }
    }

    fn create(&mut self, job: &mut Job) -> Check<()> {
        let profile = job.profile.as_object().ok_or("Expected a Tart profile")?;
        config::tart_source(profile)?;
        config::tart_resources(profile)?;
        if self.guest_offline {
            self.require_guest_offline(job)?;
        }
        let initial = context(job, None)?;
        if let Some(destination) = job.receipt["basePublication"]["name"].as_str() {
            initial.require_fresh_destination(destination)?;
        }
        let plan = initial.prepare_clone_with(|mut command, arguments, operation| {
            command.args(arguments);
            run_command(
                command,
                &job.log,
                None,
                Output::Capture,
                COMMAND_TIMEOUT,
                operation,
            )
        })?;
        if !job.receipt["basePublication"]["seed"].is_null() {
            job.receipt["cloneSource"] = job.receipt["basePublication"]["seed"].clone();
        } else if !job.profile["prepared_base"].is_null() {
            job.receipt["cloneSource"] = job.profile["prepared_base"].clone();
        }
        job.receipt["tartVersion"] = plan["version"].clone();
        job.receipt["cloneAttempted"] = json!(true);
        job.save()?;
        let clone = strings(&["clone", text(&plan, "image")?, self.name(job)?]);
        run_command(
            owned_command(&initial, &clone)?,
            &job.log,
            None,
            Output::Log,
            timeout(&job.profile, "clone_timeout", 1800)?,
            "clone",
        )?;
        job.receipt["vmIdentity"] = tart_host::fingerprint(&initial.directory(self.name(job)?)?)?;
        job.save()?;
        let cpu = job.profile["cpu"]
            .as_u64()
            .ok_or("Missing Tart cpu")?
            .to_string();
        let memory = job.profile["memory"]
            .as_u64()
            .ok_or("Missing Tart memory")?
            .to_string();
        let args = strings(&["set", self.name(job)?, "--cpu", &cpu, "--memory", &memory]);
        run_command(
            owned_command(&context(job, None)?, &args)?,
            &job.log,
            None,
            Output::Log,
            COMMAND_TIMEOUT,
            "set",
        )?;
        Ok(())
    }

    fn boot(
        &mut self,
        job: &mut Job,
        source: Option<&VerifiedInput>,
        guest_offline: bool,
    ) -> Check<()> {
        self.boot_inner(job, source, guest_offline)
    }

    fn upload(
        &mut self,
        job: &mut Job,
        source: Option<&VerifiedInput>,
        git_sources: Option<&VerifiedInput>,
    ) -> Check<()> {
        if let Some(source) = source {
            source.verify()?;
        }
        let workspace = self.paths.work.clone();
        let marker = json!({"lease": self.paths.lease}).to_string();
        let mut args = strings(&[
            "/bin/sh",
            "-c",
            SOURCE_SETUP,
            "vm-execution",
            &workspace,
            &marker,
        ]);
        if let Some(source) = source.filter(|source| source.read_only) {
            let share = self
                .share
                .as_ref()
                .ok_or("Missing Tart read-only source share")?
                .path()
                .to_path_buf();
            with_shared_archive(&share, &source.path, &source.sha256, |guest_path| {
                args.extend(strings(&[
                    "shared-tar",
                    guest_path,
                    &source.bytes.to_string(),
                    &source.sha256,
                ]));
                self.guest(
                    job,
                    &args,
                    None,
                    Output::Log,
                    COMMAND_TIMEOUT,
                    "source transfer",
                )?;
                job.uploaded = true;
                Ok(())
            })?;
            job.receipt["tartSourceArchive"] = json!({"bytes": source.bytes, "sha256": source.sha256, "transport":"read-only-directory"});
        } else if let Some(source) = source {
            args.push("tar".into());
            self.guest(
                job,
                &args,
                Some(source.open()?),
                Output::Log,
                COMMAND_TIMEOUT,
                "source transfer",
            )?;
            job.uploaded = true;
        } else {
            args.push("none".into());
            self.guest(
                job,
                &args,
                None,
                Output::Log,
                COMMAND_TIMEOUT,
                "prepare provisioning work",
            )?;
            job.uploaded = true;
        }
        if let Some(source) = source {
            source.verify()?;
        }
        if let Some(git_sources) = git_sources {
            self.install_git_sources(job, git_sources)?;
        }
        Ok(())
    }

    fn execute(&mut self, job: &mut Job, command: &GuestCommand, capture: bool) -> Check<Vec<u8>> {
        let argv = execution_argv(&job.profile, command)?;
        let input = if command.stdin {
            Some(
                job.command_input
                    .as_ref()
                    .ok_or("Missing captured guest standard input")?,
            )
        } else {
            None
        };
        let result = self.guest(
            job,
            &argv,
            input.map(VerifiedInput::open).transpose()?,
            if capture {
                Output::Capture
            } else {
                Output::Log
            },
            Duration::try_from_secs_f64(command.timeout)?,
            "guest execution",
        );
        if let Some(input) = input {
            input.verify()?;
        }
        result
    }

    fn collect(&mut self, job: &mut Job, collection: &Collection) -> Check<()> {
        let root = collection.root.as_deref().unwrap_or("results");
        if collection.kind != "tart"
            || !receipt::valid_vm_name(root)
            || ["lease.json", "vm.log", "guest-results.tar"]
                .iter()
                .any(|reserved| root.eq_ignore_ascii_case(reserved))
        {
            return Err("Invalid Tart artifact collection root".into());
        }
        let mut argv = strings(&[
            "/usr/bin/tar",
            "-cf",
            "-",
            "--no-mac-metadata",
            "--no-xattrs",
        ]);
        argv.extend(
            collection
                .exclude
                .iter()
                .map(|name| format!("--exclude={name}")),
        );
        argv.extend(strings(&["-C", &self.paths.work, root]));
        let mut command = self.guest_command(job, &argv, false)?;
        let staging = tempfile::Builder::new()
            .prefix(".guest-extract-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&job.directory)?;
        let deadline = deadline(Duration::try_from_secs_f64(collection.timeout)?)?;
        let mut child = command
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(job.log.try_clone()?)
            .spawn()?;
        let reader = DeadlineReader {
            pipe: child.stdout.take().expect("guest artifact stdout"),
            deadline,
        };
        let result = (|| {
            let pending =
                archive::collect_tart(reader, staging.path(), root, collection.maximum_bytes)?;
            let status = wait(&mut child, deadline)?;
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
        let mut published = archive::publish_tart_collection(
            staging.path(),
            TartCollection::Local(root),
            serde_json::to_vec(&pending)?.as_slice(),
        )?;
        published["file"] = json!("guest-results.tar");
        job.receipt["artifactArchive"] = published;
        job.receipt["artifactExtractorSHA256"] = json!(job.executable_sha256);
        Ok(())
    }

    fn publish_base(&mut self, job: &mut Job, publication: &PublishBase) -> Check<()> {
        let context = context(job, None)?;
        // The clone command also checks the destination immediately before use.
        // Here the source is still running, so verify the name after shutdown.
        let work = self.paths.work.clone();
        let marker = json!({"lease": self.paths.lease}).to_string();
        self.guest(
            job,
            &strings(&["/bin/sh", "-c", REMOVE_WORK, "vm-runner", &work, &marker]),
            None,
            Output::Log,
            COMMAND_TIMEOUT,
            "remove provisioning work",
        )?;
        let manifest = format!("{}/manifest.json", text(&job.profile, "tools_root")?);
        let read_limit = (MAXIMUM_TOOL_MANIFEST_BYTES + 1).to_string();
        let bytes = self.guest(
            job,
            &strings(&[
                "/bin/sh",
                "-c",
                READ_TOOL_MANIFEST,
                "vm-runner",
                &manifest,
                &read_limit,
            ]),
            None,
            Output::Capture,
            COMMAND_TIMEOUT,
            "read prepared tool manifest",
        )?;
        let manifest_sha256 = tool_manifest_digest(&bytes, publication.manifest_sha256.as_deref())?;
        self.guest(
            job,
            &strings(&["/usr/bin/sudo", "-n", "-l", "/sbin/shutdown", "-h", "now"]),
            None,
            Output::Log,
            Duration::from_secs(15),
            "guest shutdown authorization",
        )?;
        self.guest(
            job,
            &strings(&["/bin/sync"]),
            None,
            Output::Log,
            COMMAND_TIMEOUT,
            "sync guest",
        )?;
        let shutdown = self.guest_command(
            job,
            &strings(&["/usr/bin/sudo", "-n", "/sbin/shutdown", "-h", "now"]),
            false,
        )?;
        job.receipt["guestShutdownRequested"] = json!(true);
        job.save()?;
        if run_command(
            shutdown,
            &job.log,
            None,
            Output::Log,
            Duration::from_secs(30),
            "guest shutdown",
        )
        .is_err()
        {
            // The guest agent may disconnect before acknowledging shutdown.
            job.receipt["shutdownAcknowledgementLost"] = json!(true);
            job.save()?;
        }
        wait_for_guest_shutdown(
            self.process.as_mut().ok_or("Missing owned Tart process")?,
            Duration::from_secs(120),
        )?;
        if self.listed_running(&context, self.name(job)?)? {
            return Err("Guest did not shut down cleanly; source remains running".into());
        }
        context.verify()?;
        job.receipt["guestShutdownCompleted"] = json!(true);
        job.save()?;

        let clone = strings(&["clone", self.name(job)?, &publication.name]);
        let command = owned_command(&context, &clone)?;
        job.receipt["cacheCreateAttempted"] = json!(publication.name);
        job.save()?;
        run_command(
            command,
            &job.log,
            None,
            Output::Log,
            timeout(&job.profile, "clone_timeout", 1800)?,
            "publish prepared clone",
        )?;
        let destination = context.directory(&publication.name)?;
        let identity = tart_host::fingerprint(&destination)?;
        context.verify()?;
        if !config::tart_base_identity(&identity)
            || identity["device"] != job.receipt["vmIdentity"]["device"]
            || identity["inode"] == job.receipt["vmIdentity"]["inode"]
            || !context
                .inventory()?
                .iter()
                .any(|entry| entry.name == publication.name && !entry.running)
            || tart_host::fingerprint(&destination)? != identity
        {
            return Err("Published clone identity could not be verified".into());
        }
        let mut candidate = json!({
            "name": publication.name,
            "identity": identity,
            "manifest_sha256": manifest_sha256,
        });
        if publication.seed.is_none()
            && let Some(image) = job.profile["image"].as_str()
        {
            candidate["image"] = json!(image);
        }
        let mut candidate_profile = job.profile.clone();
        if publication.seed.is_some() {
            candidate_profile
                .as_object_mut()
                .ok_or("Invalid Tart publication profile")?
                .remove("image");
        }
        candidate_profile["prepared_base"] = candidate.clone();
        config::tart_source(
            candidate_profile
                .as_object()
                .ok_or("Invalid Tart publication profile")?,
        )?;
        job.receipt["publishedClone"] = candidate;
        job.receipt["candidateProfile"] = candidate_profile;
        job.save()
    }

    fn cleanup(&mut self, job: &mut Job) -> Check<()> {
        let result = self.cleanup_owned(job);
        if let Some(mut ethernet) = self.ethernet.take() {
            let frames = ethernet.close();
            if let Some(network) = job.receipt["guestNetwork"].as_object_mut() {
                network.insert("closed".into(), json!(true));
                network.insert("discardedFrames".into(), json!(frames));
            }
        }
        self.share.take();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn provisioning_work_requires_the_lease_marker_before_removal() -> Check<()> {
        let fixture = tempfile::tempdir()?;
        let work = fixture.path().join("owned-work");
        let marker = r#"{"lease":"fixture-lease"}"#;
        let setup = Command::new("/bin/sh")
            .args(["-c", SOURCE_SETUP, "fixture"])
            .arg(&work)
            .args([marker, "none"])
            .status()?;
        assert!(setup.success());
        assert_eq!(fs::read_to_string(work.join("lease.json"))?, marker);
        fs::write(work.join("input"), b"recipe")?;
        let remove = |marker: &str| {
            Command::new("/bin/sh")
                .args(["-c", REMOVE_WORK, "fixture"])
                .arg(&work)
                .arg(marker)
                .status()
        };
        assert!(!remove("another lease")?.success());
        assert!(work.join("input").exists());
        let lease = work.join("lease.json");
        let foreign = fixture.path().join("foreign-marker");
        fs::rename(&lease, &foreign)?;
        std::os::unix::fs::symlink(&foreign, &lease)?;
        assert!(!remove(marker)?.success());
        assert!(work.join("input").exists());
        fs::remove_file(&lease)?;
        fs::rename(&foreign, &lease)?;
        assert!(remove(marker)?.success());
        assert!(!work.exists());
        Ok(())
    }

    #[test]
    fn prepared_manifest_requires_exact_bounded_json_bytes() -> Check<()> {
        let fixture = tempfile::tempdir()?;
        let manifest = fixture.path().join("manifest.json");
        let bytes = b"{ \"version\": 42 }\n";
        fs::write(&manifest, bytes)?;
        let read = |path: &Path| {
            Command::new("/bin/sh")
                .args(["-c", READ_TOOL_MANIFEST, "fixture"])
                .arg(path)
                .arg((MAXIMUM_TOOL_MANIFEST_BYTES + 1).to_string())
                .output()
        };
        let output = read(&manifest)?;
        assert!(output.status.success());
        assert_eq!(output.stdout, bytes);
        let digest = hex_digest(&Sha256::digest(bytes));
        assert_eq!(tool_manifest_digest(bytes, Some(&digest))?, digest);
        assert_eq!(tool_manifest_digest(bytes, None)?, digest);
        assert!(tool_manifest_digest(bytes, Some(&"0".repeat(64))).is_err());
        assert!(tool_manifest_digest(b"not json", None).is_err());
        assert!(tool_manifest_digest(b"", None).is_err());
        let link = fixture.path().join("link");
        std::os::unix::fs::symlink(&manifest, &link)?;
        assert!(!read(&link)?.status.success());
        fs::write(&manifest, vec![b' '; MAXIMUM_TOOL_MANIFEST_BYTES + 2])?;
        let oversized = read(&manifest)?;
        assert!(oversized.status.success());
        assert_eq!(oversized.stdout.len(), MAXIMUM_TOOL_MANIFEST_BYTES + 1);
        assert!(tool_manifest_digest(&oversized.stdout, None).is_err());
        Ok(())
    }

    #[test]
    fn base_publication_requires_a_successful_observed_vm_exit() -> Check<()> {
        let mut exited = Command::new("/bin/sh").args(["-c", "exit 0"]).spawn()?;
        wait_for_guest_shutdown(&mut exited, Duration::from_secs(2))?;
        let mut failed = Command::new("/bin/sh").args(["-c", "exit 1"]).spawn()?;
        assert!(wait_for_guest_shutdown(&mut failed, Duration::from_secs(2)).is_err());
        let mut running = Command::new("/bin/sleep").arg("30").spawn()?;
        let result = wait_for_guest_shutdown(&mut running, Duration::from_millis(80));
        running.kill()?;
        running.wait()?;
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn direct_workspace_is_nested_beneath_the_owned_tart_work_directory() -> Check<()> {
        let directory = tempfile::tempdir()?;
        let lease = "00000000-0000-4000-8000-000000000000";
        let name = format!("workspace-{lease}");
        let mut job = Job {
            host: Value::Null,
            profile: Value::Null,
            receipt: json!({"name":name,"lease":lease}),
            directory: directory.path().into(),
            state_directory: directory.path().into(),
            log: tempfile::tempfile()?,
            executable_sha256: String::new(),
            uploaded: false,
            command_input: None,
        };
        let ordinary = TartJob::new(&job, None, false)?.paths();
        assert_eq!(ordinary.workspace, ordinary.work);
        // Recovery can encounter an Actions receipt created before the native
        // runtime. Its canonical VM name carried the lease UUID instead.
        job.receipt.as_object_mut().unwrap().remove("lease");
        assert_eq!(TartJob::new(&job, None, false)?.paths().lease, lease);
        job.receipt["lease"] = json!(lease);
        job.receipt["workspace"] = json!({"kind":"direct-workspace"});
        let direct = TartJob::new(&job, None, false)?.paths();
        assert_eq!(direct.work, ordinary.work);
        assert_eq!(direct.workspace, format!("{}/source", direct.work));
        assert_eq!(direct.artifacts, format!("{}/artifacts", direct.work));
        Ok(())
    }

    #[test]
    fn native_command_passes_input_bytes_without_shell_interpolation() -> Check<()> {
        let log = tempfile::tempfile()?;
        let mut input = tempfile::tempfile()?;
        let payload = b"\0\xff\n$not-a-command\n";
        input.write_all(payload)?;
        input.rewind()?;
        let output = run_command(
            Command::new("/bin/cat"),
            &log,
            Some(input),
            Output::Capture,
            Duration::from_secs(2),
            "fixture input",
        )?;
        assert_eq!(output, payload);
        Ok(())
    }

    #[test]
    fn source_helper_accepts_exact_shared_files_and_preserves_stdin_transport() -> Check<()> {
        use sha2::{Digest, Sha256};
        let fixture = tempfile::tempdir()?;
        let helper = fixture.path().join("helper");
        let archive = fixture.path().join("source.zip");
        let helper_bytes = br#"#!/bin/sh
set -eu
[ "$1" = --install-tart-sources-v1 ]
/bin/cat > "$2/received"
[ "$(/usr/bin/wc -c < "$2/received")" -eq "$3" ]
actual=$(/usr/bin/shasum -a 256 < "$2/received")
[ "${actual%% *}" = "$4" ]
"#;
        let archive_bytes = b"fixture source archive\0\xff";
        fs::write(&helper, helper_bytes)?;
        fs::write(&archive, archive_bytes)?;
        let helper_sha = crate::digest::hex_digest(&Sha256::digest(helper_bytes));
        let archive_sha = crate::digest::hex_digest(&Sha256::digest(archive_bytes));
        let share = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(fixture.path())?;

        for use_share in [true, false] {
            let work = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(fixture.path())?;
            let run = |mut command: Command, input: &Path, digest: &str| -> Check<()> {
                let source = File::open(input)?;
                let status = if use_share {
                    // The fixture substitutes the host hard link for its
                    // guest-mounted path. The shell receives no stdin stream.
                    with_shared_file(share.path(), &source, digest, |_, _| {
                        Ok(command
                            .arg(share.path().join("input"))
                            .stdin(Stdio::null())
                            .status()?)
                    })?
                } else {
                    command.stdin(source).status()?
                };
                assert!(status.success());
                tart_host::empty_share(share.path())?;
                Ok(())
            };
            let mut transfer = Command::new("/bin/sh");
            transfer
                .args(["-c", TRANSFER_SOURCE_HELPER, "fixture"])
                .arg(work.path());
            run(transfer, &helper, &helper_sha)?;
            let mut install = Command::new("/bin/sh");
            install
                .args(["-c", INSTALL_SOURCES, "fixture"])
                .arg(work.path())
                .arg(&helper_sha)
                .arg(archive_bytes.len().to_string())
                .arg(&archive_sha);
            run(install, &archive, &archive_sha)?;
            assert_eq!(fs::read(work.path().join("received"))?, archive_bytes);
            assert!(!work.path().join(".source-helper").exists());
        }
        Ok(())
    }

    #[test]
    fn execution_keeps_argv_literal_and_uses_guest_profile_environment() -> Check<()> {
        let command = GuestCommand {
            argv: strings(&[
                "/bin/sh",
                "-c",
                "printf '%s|%s|%s' \"$FIXTURE\" \"$#\" \"$1\"; [ -z \"${GH_TOKEN+x}\" ]",
                "command",
                "$(not-a-command) space",
            ]),
            cwd: None,
            env: serde_json::from_value(json!({"FIXTURE":"a b;$", "OTHER":null}))?,
            timeout: 1.0,
            stdin: false,
        };
        let profile = json!({"environment":{"FIXTURE":"old"},"path":["/usr/bin"]});
        let argv = execution_argv(&profile, &command)?;
        let output = Command::new(&argv[0])
            .args(&argv[1..])
            .env("GH_TOKEN", "fixture-token")
            .output()?;
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout)?,
            "a b;$|1|$(not-a-command) space"
        );
        Ok(())
    }

    #[test]
    fn ethernet_sink_receives_frames_and_closes_without_replying() -> Check<()> {
        let (mut sink, endpoint) = EthernetSink::new()?;
        endpoint.send(b"local frame")?;
        let until = Instant::now() + Duration::from_secs(2);
        while sink.frames.load(Ordering::Relaxed) == 0 && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
        sink.require_alive()?;
        endpoint.set_read_timeout(Some(Duration::from_millis(20)))?;
        assert!(endpoint.recv(&mut [0; 32]).is_err());
        assert_eq!(sink.close(), 1);
        assert!(sink.require_alive().is_err());
        Ok(())
    }

    #[test]
    fn bounded_native_command_reaps_a_stalled_process_group() -> Check<()> {
        let log = tempfile::tempfile()?;
        let started = Instant::now();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 10 & wait"]);
        let result = run_command(
            command,
            &log,
            None,
            Output::Capture,
            Duration::from_millis(100),
            "fixture",
        );
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        Ok(())
    }
}
