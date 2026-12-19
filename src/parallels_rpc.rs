//! One VM-owned, bounded Parallels RPC with private stdin framing.

use crate::Check;
use crate::process_identity::{Observation, observe};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::{
    fs::{FileTypeExt, MetadataExt},
    process::ExitStatusExt,
};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const MAXIMUM_DETAILS: u64 = 16 * 1024 * 1024;
const BOOTSTRAP: &str = concat!(
    "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);",
    "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);",
    "$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';",
    "$s=[Console]::In.ReadLine();",
    "& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s))))"
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    prlctl: PathBuf,
    vm_id: String,
    vm_name: String,
    home: PathBuf,
    baseline: String,
    vm_identity: Value,
    vm_process: Value,
    require_running: bool,
    user: bool,
    script: String,
    environment: BTreeMap<String, String>,
    timeout: f64,
    remaining: Option<f64>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Response {
    Exit { code: i32 },
    Timeout,
    Refused { reason: &'static str },
    TransportError,
}

impl Request {
    fn command(&self) -> Command {
        let mut command = Command::new(&self.prlctl);
        command.env_clear().envs(&self.environment);
        command
    }

    fn guest_command(&self) -> Command {
        guest_command(self.command(), &self.vm_id, self.user)
    }
}

pub(crate) fn guest_command(mut command: Command, vm_id: &str, user: bool) -> Command {
    let encoded = STANDARD.encode(
        BOOTSTRAP
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    command.args(["exec", vm_id]);
    if user {
        command.arg("--current-user");
    }
    command.args([
        "powershell.exe",
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        &encoded,
    ]);
    command
}

fn stage_deadline(timeout: Duration, deadline: Option<Instant>) -> Result<Instant, Response> {
    let stage = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| refused("Invalid Parallels RPC timeout"))?;
    Ok(deadline.map_or(stage, |deadline| deadline.min(stage)))
}

fn wait(child: &mut Child, deadline: Instant) -> Result<ExitStatus, Response> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) if Instant::now() < deadline => return Ok(status),
            Ok(Some(_)) => return Err(Response::Timeout),
            Ok(None) if Instant::now() < deadline => thread::sleep(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(5)),
            ),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(if result.is_err() {
                    Response::TransportError
                } else {
                    Response::Timeout
                });
            }
        }
    }
}

fn exit_status(status: ExitStatus) -> Response {
    Response::Exit {
        code: status
            .code()
            .unwrap_or_else(|| -status.signal().unwrap_or(1)),
    }
}

fn refused(reason: &'static str) -> Response {
    Response::Refused { reason }
}

fn details(request: &Request, deadline: Instant) -> Result<Value, Response> {
    if Instant::now() >= deadline {
        return Err(Response::Timeout);
    }
    let mut child = request
        .command()
        .args(["list", "-i", "-j", &request.vm_id])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Response::TransportError)?;
    let stdout = child.stdout.take().expect("Parallels details stdout");
    let (send, receive) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut data = Vec::new();
        let result = stdout.take(MAXIMUM_DETAILS + 1).read_to_end(&mut data);
        let _ = send.send(result.map(|_| data));
    });
    let status = wait(&mut child, deadline)?;
    if !status.success() {
        return Err(exit_status(status));
    }
    let data = receive
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| Response::Timeout)?
        .map_err(|_| Response::TransportError)?;
    if data.len() as u64 > MAXIMUM_DETAILS {
        return Err(refused("Parallels VM details exceed their limit"));
    }
    let mut values: Vec<Value> =
        serde_json::from_slice(&data).map_err(|_| refused("Invalid Parallels VM details"))?;
    if values.len() != 1 || values[0]["ID"] != request.vm_id {
        return Err(refused("Parallels VM identity changed"));
    }
    Ok(values.pop().expect("one designated VM"))
}

fn verify(request: &Request, details: &Value) -> Result<(), Response> {
    let home = details["Home"]
        .as_str()
        .ok_or_else(|| refused("Designated CI machine name or home changed"))?;
    let home = fs::canonicalize(home)
        .map_err(|_| refused("Designated CI machine name or home changed"))?;
    let configured = fs::canonicalize(&request.home)
        .map_err(|_| refused("Designated CI machine name or home changed"))?;
    if details["Name"] != request.vm_name || home != configured {
        return Err(refused("Designated CI machine name or home changed"));
    }
    let metadata =
        fs::metadata(&home).map_err(|_| refused("Windows CI machine ownership changed"))?;
    let identity = json!({"id": request.vm_id, "path": home, "device": metadata.dev(), "inode": metadata.ino(), "name": request.vm_name, "baseline": request.baseline});
    if identity != request.vm_identity {
        return Err(refused("Windows CI machine ownership changed"));
    }
    Ok(())
}

fn verify_running(
    request: &Request,
    details: &Value,
    timeout: Option<Duration>,
) -> Result<(), Response> {
    let changed = || refused("Windows VM process ownership changed; refusing local transport");
    let pid = request.vm_process["pid"]
        .as_u64()
        .filter(|pid| *pid > 0)
        .ok_or_else(changed)?;
    let identity = request.vm_process["identity"]
        .as_str()
        .filter(|identity| !identity.is_empty())
        .ok_or_else(changed)?;
    let observed =
        observe(&pid.to_string(), false, timeout).map_err(|_| Response::TransportError)?;
    match observed {
        Observation::Timeout => Err(Response::Timeout),
        Observation::Identity(actual) if actual == identity && details["State"] == "running" => {
            Ok(())
        }
        _ => Err(changed()),
    }
}

fn execute(request: Request, mut input: impl Read + Send + 'static) -> Result<Response, Response> {
    if !request.prlctl.is_absolute()
        || request
            .environment
            .keys()
            .any(|name| !matches!(name.as_str(), "PATH" | "HOME" | "TMPDIR"))
    {
        return Err(refused("Invalid Parallels host command"));
    }
    let timeout = Duration::try_from_secs_f64(request.timeout)
        .map_err(|_| refused("Invalid Parallels RPC timeout"))?;
    let deadline = request
        .remaining
        .map(|remaining| {
            Duration::try_from_secs_f64(remaining)
                .ok()
                .and_then(|duration| Instant::now().checked_add(duration))
                .ok_or(Response::Timeout)
        })
        .transpose()?;
    let probe_deadline = stage_deadline(
        if deadline.is_some() {
            timeout
        } else {
            Duration::from_secs(120)
        },
        deadline,
    )?;
    let details = details(&request, probe_deadline)?;
    verify(&request, &details)?;
    if request.require_running {
        let remaining = deadline
            .map(|deadline| {
                stage_deadline(timeout, Some(deadline))
                    .map(|stage| stage.saturating_duration_since(Instant::now()))
            })
            .transpose()?;
        verify_running(&request, &details, remaining)?;
    }
    let deadline = stage_deadline(timeout, deadline)?;
    if Instant::now() >= deadline {
        return Err(Response::Timeout);
    }
    let mut child = request
        .guest_command()
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|_| Response::TransportError)?;
    let mut stdin = child.stdin.take().expect("Parallels guest stdin");
    let script = request.script;
    // Stream the script frame and original bytes directly to the owned prlctl
    // process. No intermediate files or command arguments contain guest input.
    let (send, receive) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let result = (|| -> io::Result<()> {
            stdin.write_all(STANDARD.encode(script).as_bytes())?;
            stdin.write_all(b"\n")?;
            io::copy(&mut input, &mut stdin)?;
            Ok(())
        })();
        let _ = send.send(result);
    });
    let status = wait(&mut child, deadline)?;
    if let Ok(Err(error)) = receive.try_recv()
        && error.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(Response::TransportError);
    }
    Ok(exit_status(status))
}

pub(crate) fn command(fd: i32) -> Check<()> {
    // SAFETY: fcntl with F_GETFD checks even an invalid descriptor without
    // taking ownership or dereferencing memory.
    if fd < 3 || unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
        return Err("Expected an inherited status pipe".into());
    }
    // SAFETY: The caller passed this descriptor exclusively for the RPC status.
    let mut status = unsafe { File::from_raw_fd(fd) };
    if !status.metadata()?.file_type().is_fifo() {
        return Err("Expected an inherited status pipe".into());
    }
    rustix::io::fcntl_setfd(&status, rustix::io::FdFlags::CLOEXEC)?;
    let mut input = BufReader::new(io::stdin());
    let mut header = Vec::new();
    let response = if input.read_until(b'\n', &mut header).is_ok() && header.ends_with(b"\n") {
        match serde_json::from_slice(&header) {
            Ok(request) => execute(request, input).unwrap_or_else(|error| error),
            Err(_) => refused("Invalid Parallels RPC request"),
        }
    } else {
        refused("Invalid Parallels RPC request")
    };
    serde_json::to_writer(&mut status, &response)?;
    status.flush()?;
    Ok(())
}
