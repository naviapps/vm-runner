//! Private hosted Windows runner supervision through the pinned guest executable.

use crate::Check;
use crate::digest::DigestReader;
use crate::windows::require_ordinary_file;
use crate::windows_artifacts::{open_plain, open_with_share, pin_directories, verbatim};
use crate::windows_local_command::apply_environment;
use crate::windows_source_upload::{open_regular, read_record, require_lease, write_record};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_PARAMETER, FILETIME, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE, SYNCHRONIZE};
use windows_sys::Win32::System::Power::{
    ES_CONTINUOUS, ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED, SetThreadExecutionState,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, DETACHED_PROCESS, GetCurrentProcess,
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
};

const LOG_LIMIT: u64 = 64 * 1024 * 1024;
const LOG_CHUNK: u64 = 1024 * 1024;
const MAXIMUM_HELPER_BYTES: u64 = 16 * 1024 * 1024;
const REQUEST_BYTES: u64 = 16 * 1024 * 1024;
const GIT_CONFIGURATION: &[u8] = b"[core]\nlongpaths = true\nautocrlf = false\n";

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Owner {
    nonce: String,
    #[serde(rename = "sourceSHA256")]
    source_sha256: String,
}

#[derive(Deserialize, Serialize)]
struct Request {
    action: String,
    directory: PathBuf,
    lease: String,
    #[serde(flatten)]
    owner: Owner,
    #[serde(default)]
    environment: BTreeMap<String, Option<String>>,
    #[serde(default)]
    path: Vec<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    offset: Option<u64>,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ProcessIdentity {
    pid: u32,
    created: u64,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Phase {
    Absent,
    Starting,
    Running,
    Exited,
    Failed,
    Lost,
}

impl Phase {
    fn terminal(self) -> bool {
        matches!(self, Self::Exited | Self::Failed)
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
struct State {
    #[serde(flatten)]
    owner: Owner,
    phase: Phase,
    #[serde(skip_serializing_if = "Option::is_none")]
    supervisor: Option<ProcessIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    runner: Option<ProcessIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    returncode: Option<u32>,
}

impl State {
    fn new(owner: &Owner, phase: Phase) -> Self {
        Self {
            owner: owner.clone(),
            phase,
            supervisor: None,
            runner: None,
            returncode: None,
        }
    }
}

struct Job {
    directory: PathBuf,
    control: PathBuf,
    _directories: Vec<File>,
    _helper_directory: File,
    _lease: File,
    _helper: File,
}

impl Job {
    fn open(request: &Request) -> Check<Self> {
        let directory = verbatim(&request.directory)?;
        if !directory
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|name| name.ends_with(&request.lease))
            || request.lease.len() != 36
        {
            return Err("Windows runner job lease changed".into());
        }
        let directories = pin_directories(&directory, &directory)?;
        let helper_directory = directory.join(".windows-helper");
        let (helper_directory_pin, identity) = open_plain(&helper_directory)?;
        if !identity.is_directory() {
            return Err("Windows helper directory is unsafe".into());
        }
        let lease = require_lease(&helper_directory, &request.lease)?;
        let (helper, identity) = open_plain(&helper_directory.join("vm-runner-source-pack.exe"))?;
        require_ordinary_file(&helper)?;
        let (running, running_identity) = open_plain(&std::env::current_exe()?)?;
        require_ordinary_file(&running)?;
        if !identity.same_file(running_identity) {
            return Err("Windows runner helper identity changed".into());
        }
        let size = helper.metadata()?.len();
        if size > MAXIMUM_HELPER_BYTES
            || DigestReader::new(&helper, size).finish()? != request.owner.source_sha256
        {
            return Err("Windows runner helper digest changed".into());
        }
        Ok(Self {
            control: directory.join(".runner-control"),
            directory,
            _directories: directories,
            _helper_directory: helper_directory_pin,
            _lease: lease,
            _helper: helper,
        })
    }

    fn control(&self) -> io::Result<File> {
        let (file, identity) = open_with_share(&self.control, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
        if !identity.is_directory() {
            return Err(io::Error::other("Unsafe Windows runner control directory"));
        }
        Ok(file)
    }

    fn owned(&self, owner: &Owner) -> Check<File> {
        let control = self.control()?;
        let record = open_regular(&self.control.join("owner.json"), false, false)?;
        if read_record::<Value>(&record)? != serde_json::to_value(owner)? {
            return Err("Windows runner ownership changed".into());
        }
        Ok(control)
    }

    fn observe(&self, owner: &Owner) -> Check<State> {
        let record = open_regular(&self.control.join("state.json"), false, false)?;
        let data: Value = read_record(&record)?;
        if !data.as_object().is_some_and(|object| {
            object.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "nonce" | "sourceSHA256" | "phase" | "supervisor" | "runner" | "returncode"
                )
            })
        }) {
            return Err("Invalid Windows runner state".into());
        }
        let state: State = serde_json::from_value(data)?;
        if state.owner != *owner || matches!(state.phase, Phase::Absent | Phase::Lost) {
            return Err("Windows runner state ownership changed".into());
        }
        Ok(state)
    }

    fn publish(&self, state: &State) -> Check<()> {
        let temporary = self.control.join("state.tmp");
        let destination = self.control.join("state.json");
        write_record(new_file(&temporary)?, state)?;
        // A reader can temporarily prevent Windows replacement. Repeat only
        // publishing these same bytes, never spawning the runner again.
        for attempt in 0..10 {
            match fs::rename(&temporary, &destination) {
                Ok(()) => return Ok(()),
                Err(error)
                    if attempt != 9
                        && (error.kind() == io::ErrorKind::PermissionDenied
                            || error.raw_os_error() == Some(32)) =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error.into()),
            }
        }
        unreachable!("final publication attempt returns")
    }
}

fn new_file(path: &Path) -> io::Result<File> {
    File::options().write(true).create_new(true).open(path)
}

fn missing(error: &(dyn std::error::Error + 'static)) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
}

fn process_identity(pid: u32, handle: HANDLE) -> io::Result<ProcessIdentity> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: The caller retains a valid process handle; every FILETIME buffer is writable.
    if unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ProcessIdentity {
        pid,
        created: (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime),
    })
}

fn process_record(pid: u32) -> io::Result<Option<(ProcessIdentity, bool)>> {
    // SAFETY: OpenProcess checks the PID and returns an independent process handle.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            Ok(None)
        } else {
            Err(error)
        };
    }
    // SAFETY: OpenProcess returned a new valid handle owned by this process.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let identity = process_identity(pid, handle.as_raw_handle())?;
    // SAFETY: The owned process handle remains valid during the nonblocking wait.
    let alive = match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => false,
        WAIT_TIMEOUT => true,
        _ => return Err(io::Error::last_os_error()),
    };
    Ok(Some((identity, alive)))
}

struct PowerGuard;

impl PowerGuard {
    fn awake() -> io::Result<Self> {
        // SAFETY: This sets the current supervisor thread's execution requirements.
        if unsafe {
            SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self)
    }
}

impl Drop for PowerGuard {
    fn drop(&mut self) {
        // SAFETY: Restore only the current thread's execution requirements.
        unsafe { SetThreadExecutionState(ES_CONTINUOUS) };
    }
}

fn launch(job: &Job, request: Request) -> Check<()> {
    if request.secret.as_ref().is_none_or(String::is_empty) {
        return Err("Missing Windows runner launch input".into());
    }
    let _runner = open_regular(&job.directory.join("run.cmd"), false, false)?;
    match fs::create_dir(&job.control) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    let _control = job.control()?;
    write_record(new_file(&job.control.join("owner.json"))?, &request.owner)?;
    let configuration = job.directory.join("gitconfig");
    match open_regular(&configuration, false, false) {
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut file = new_file(&configuration)?;
            file.write_all(GIT_CONFIGURATION)?;
            file.sync_all()?;
        }
        Err(error) => return Err(error.into()),
    }
    let output = new_file(&job.control.join("runner.log"))?;
    let mut child = Command::new(std::env::current_exe()?)
        .arg("--hosted-runner-supervise-windows-v1")
        .current_dir(&request.directory)
        .stdin(Stdio::piped())
        .stdout(output.try_clone()?)
        .stderr(output)
        .creation_flags(DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB)
        .spawn()?;
    // No credential is placed in the detached supervisor's argv, files, or
    // environment. A failed pipe keeps the exclusive on-disk claim intact.
    let pipe = child
        .stdin
        .take()
        .ok_or("Missing Windows runner supervisor pipe")?;
    serde_json::to_writer(pipe, &request)?;
    Ok(())
}

fn supervise(job: &Job, mut request: Request) -> Check<()> {
    let _control = job.owned(&request.owner)?;
    let mut state = State::new(&request.owner, Phase::Starting);
    // SAFETY: GetCurrentProcess is the live pseudo-handle of this supervisor.
    state.supervisor = Some(process_identity(std::process::id(), unsafe {
        GetCurrentProcess()
    })?);
    job.publish(&state)?;
    let result = (|| -> Check<()> {
        let _awake = PowerGuard::awake()?;
        let secret = request
            .secret
            .take()
            .ok_or("Missing Windows runner launch input")?;
        let _runner = open_regular(&job.directory.join("run.cmd"), false, false)?;
        let root = std::env::var_os("SystemRoot").ok_or("Missing Windows system root")?;
        let mut command = Command::new(PathBuf::from(root).join("System32").join("cmd.exe"));
        command
            .args(["/d", "/c", "run.cmd"])
            .current_dir(&request.directory)
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        apply_environment(&mut command, &request.environment, &request.path);
        command.env("ACTIONS_RUNNER_INPUT_JITCONFIG", secret);
        let mut child = command.spawn()?;
        drop(command);
        state.runner = Some(process_identity(child.id(), child.as_raw_handle())?);
        state.phase = Phase::Running;
        job.publish(&state)?;
        // Windows exit codes are unsigned DWORDs; Rust's ExitStatus returns the
        // same bits in an i32. Preserve the guest process's complete code.
        state.returncode = Some(
            child
                .wait()?
                .code()
                .ok_or("Windows runner exit code missing")? as u32,
        );
        state.phase = Phase::Exited;
        job.publish(&state)?;
        Ok(())
    })();
    if result.is_err() {
        state.phase = Phase::Failed;
        state.returncode = None;
        job.publish(&state)?;
    }
    result
}

fn status(job: &Job, owner: &Owner) -> Check<State> {
    let mut session = 0;
    // SAFETY: The output is a writable DWORD and the process ID is current.
    if unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } == 0 || session != 0 {
        return Err("Runner status requires Windows Session 0".into());
    }
    observe_status(job, owner)
}

fn observe_status(job: &Job, owner: &Owner) -> Check<State> {
    let _claim = match job.control() {
        Ok(control) => control,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(State::new(owner, Phase::Absent));
        }
        Err(error) => return Err(error.into()),
    };
    let _control = match job.owned(owner) {
        Ok(control) => control,
        Err(error) if missing(error.as_ref()) => return Ok(State::new(owner, Phase::Starting)),
        Err(error) => return Err(error),
    };
    let mut state = match job.observe(owner) {
        Ok(state) => state,
        Err(error) if missing(error.as_ref()) => return Ok(State::new(owner, Phase::Starting)),
        Err(error) => return Err(error),
    };
    if state.phase.terminal() {
        return Ok(state);
    }
    for (supervisor, recorded) in [(true, state.supervisor), (false, state.runner)] {
        let Some(recorded) = recorded else {
            continue;
        };
        let observed = process_record(recorded.pid)?;
        let changed = observed.is_some_and(|(actual, _)| actual != recorded);
        if changed || !observed.is_some_and(|(_, alive)| alive) {
            // A child can exit between the record and process reads. Honor a
            // newly published terminal record before making a live PID decision.
            let latest = job.observe(owner)?;
            if latest != state && latest.phase.terminal() {
                return Ok(latest);
            }
            if changed {
                return Err("Windows runner process ownership changed".into());
            }
            if supervisor {
                state.phase = Phase::Lost;
            }
        }
    }
    Ok(state)
}

fn logs(job: &Job, request: &Request) -> Check<Value> {
    let _control = job.owned(&request.owner)?;
    let mut file = open_regular(&job.control.join("runner.log"), false, true)?;
    let size = file.metadata()?.len();
    let offset = request
        .offset
        .filter(|offset| *offset <= size.min(LOG_LIMIT))
        .ok_or("Windows runner log offset changed")?;
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    file.take(LOG_CHUNK.min(LOG_LIMIT - offset))
        .read_to_end(&mut bytes)?;
    Ok(
        json!({"offset": offset, "data": STANDARD.encode(bytes), "size": size, "truncated": size > LOG_LIMIT}),
    )
}

pub(super) fn receive(input: impl Read, mut output: impl Write, supervisor: bool) -> Check<()> {
    let mut bytes = Vec::new();
    input.take(REQUEST_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > REQUEST_BYTES {
        return Err("Windows runner request exceeds limit".into());
    }
    let request: Request = serde_json::from_slice(&bytes)?;
    drop(bytes);
    let job = Job::open(&request)?;
    if supervisor {
        if request.action != "launch" {
            return Err("Invalid Windows runner supervisor request".into());
        }
        return supervise(&job, request);
    }
    match request.action.as_str() {
        "launch" => launch(&job, request),
        "status" => {
            serde_json::to_writer(&mut output, &status(&job, &request.owner)?)?;
            Ok(writeln!(output)?)
        }
        "logs" => {
            serde_json::to_writer(&mut output, &logs(&job, &request)?)?;
            Ok(writeln!(output)?)
        }
        _ => Err("Unknown Windows runner control action".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observes_exclusive_claim_live_identity_and_historical_exit() {
        let directory = tempfile::tempdir().unwrap();
        let path = verbatim(directory.path()).unwrap();
        let placeholder = File::create(path.join("placeholder")).unwrap();
        let job = Job {
            control: path.join(".runner-control"),
            directory: path,
            _directories: Vec::new(),
            _helper_directory: placeholder.try_clone().unwrap(),
            _lease: placeholder.try_clone().unwrap(),
            _helper: placeholder,
        };
        let owner = Owner {
            nonce: "fixture".into(),
            source_sha256: "a".repeat(64),
        };
        assert!(observe_status(&job, &owner).unwrap().phase == Phase::Absent);
        fs::create_dir(&job.control).unwrap();
        assert!(observe_status(&job, &owner).unwrap().phase == Phase::Starting);
        write_record(new_file(&job.control.join("owner.json")).unwrap(), &owner).unwrap();
        let mut state = State::new(&owner, Phase::Running);
        let (identity, alive) = process_record(std::process::id()).unwrap().unwrap();
        assert!(alive && identity.created > 0);
        state.supervisor = Some(identity);
        state.runner = Some(identity);
        job.publish(&state).unwrap();
        assert!(observe_status(&job, &owner).unwrap() == state);

        // A different creation time is a different process even at the same PID.
        state.runner = Some(ProcessIdentity {
            created: identity.created + 1,
            ..identity
        });
        job.publish(&state).unwrap();
        assert!(
            observe_status(&job, &owner)
                .err()
                .unwrap()
                .to_string()
                .contains("ownership changed")
        );
        state.phase = Phase::Exited;
        state.returncode = Some(7);
        job.publish(&state).unwrap();
        assert!(observe_status(&job, &owner).unwrap() == state);
        assert!(
            observe_status(
                &job,
                &Owner {
                    nonce: "foreign".into(),
                    ..owner
                }
            )
            .is_err()
        );
    }
}
