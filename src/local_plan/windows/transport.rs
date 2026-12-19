//! Direct host process execution with an exclusive process group and bounded I/O.

use crate::Check;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MAXIMUM_STDOUT: u64 = 16 * 1024 * 1024;
const MAXIMUM_STDERR: u64 = 16 * 1024;
const INTERVAL: Duration = Duration::from_millis(20);

const BOOTSTRAP: &str = concat!(
    "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);",
    "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);",
    "$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';",
    "$s=[Console]::In.ReadLine();",
    "& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s))))"
);

pub(super) fn guest_command(mut command: Command, vm_id: &str, user: bool) -> Command {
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

#[derive(Debug)]
pub(super) enum Failure {
    Exit { code: i32, stderr: Vec<u8> },
    Timeout { stderr: Vec<u8> },
    Interrupted,
    Transport,
    Oversized,
}

impl Failure {
    pub(super) fn code(&self) -> Option<i32> {
        match self {
            Self::Exit { code, .. } => Some(*code),
            _ => None,
        }
    }

    pub(super) fn timeout(&self) -> bool {
        matches!(self, Self::Timeout { .. })
    }

    pub(super) fn stderr(&self) -> &[u8] {
        match self {
            Self::Exit { stderr, .. } | Self::Timeout { stderr } => stderr,
            _ => &[],
        }
    }

    pub(super) fn uncertain(&self) -> bool {
        self.code() == Some(255) || self.timeout()
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exit { code, .. } => write!(f, "Parallels command exited ({code}); see vm.log"),
            Self::Timeout { .. } => f.write_str("Parallels command exceeded its deadline"),
            Self::Interrupted => f.write_str("Parallels command interrupted"),
            Self::Transport => f.write_str("Parallels command transport failed"),
            Self::Oversized => f.write_str("Parallels command output exceeded its limit"),
        }
    }
}
impl std::error::Error for Failure {}

pub(super) type Result<T> = std::result::Result<T, Failure>;

fn kill(child: &mut Child) {
    // Keep the leader unreaped while any capture pipe is open so its process
    // group cannot have been reused before this signal.
    if let Ok(pid) = i32::try_from(child.id()) {
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    let _ = child.wait();
}

fn read_bounded(mut input: impl Read, limit: u64) -> io::Result<(Vec<u8>, bool)> {
    let mut data = Vec::new();
    input.by_ref().take(limit + 1).read_to_end(&mut data)?;
    let oversized = data.len() as u64 > limit;
    if oversized {
        data.truncate(limit as usize);
        io::copy(&mut input, &mut io::sink())?;
    }
    Ok((data, oversized))
}

pub(super) struct Output {
    pub stdout: Vec<u8>,
}

pub(super) fn run(
    command: Command,
    input: Option<Vec<u8>>,
    deadline: Instant,
    capture: bool,
    log: &mut File,
) -> Result<Output> {
    run_with_input(
        command,
        input.map(|payload| move |stdin: &mut ChildStdin| stdin.write_all(&payload)),
        deadline,
        capture,
        log,
    )
}

pub(super) fn run_writer(
    command: Command,
    write_input: impl FnOnce(&mut ChildStdin) -> io::Result<()> + Send,
    deadline: Instant,
    capture: bool,
    log: &mut File,
) -> Result<Output> {
    run_with_input(command, Some(write_input), deadline, capture, log)
}

fn run_with_input(
    mut command: Command,
    input: Option<impl FnOnce(&mut ChildStdin) -> io::Result<()> + Send>,
    deadline: Instant,
    capture: bool,
    log: &mut File,
) -> Result<Output> {
    if super::super::cancelled() {
        return Err(Failure::Interrupted);
    }
    if Instant::now() >= deadline {
        return Err(Failure::Timeout { stderr: vec![] });
    }
    let mut child = command
        .process_group(0)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::from(log.try_clone().map_err(|_| Failure::Transport)?)
        })
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Failure::Transport)?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take().expect("piped diagnostics");
    let stdin = child.stdin.take();
    let result = thread::scope(|scope| {
        let reader = scope.spawn(move || match stdout {
            Some(stdout) => read_bounded(stdout, MAXIMUM_STDOUT),
            None => Ok((Vec::new(), false)),
        });
        let diagnostics = scope.spawn(move || read_bounded(stderr, MAXIMUM_STDERR));
        let writer = scope.spawn(move || {
            if let (Some(mut stdin), Some(write_input)) = (stdin, input)
                && let Err(error) = write_input(&mut stdin)
                && error.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(error);
            }
            Ok(())
        });
        let status: Result<ExitStatus> = loop {
            if reader.is_finished() && diagnostics.is_finished() && writer.is_finished() {
                match child.try_wait() {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None) => {}
                    Err(_) => {
                        kill(&mut child);
                        break Err(Failure::Transport);
                    }
                }
            }
            if super::super::cancelled() {
                kill(&mut child);
                break Err(Failure::Interrupted);
            }
            if Instant::now() >= deadline {
                kill(&mut child);
                break Err(Failure::Timeout { stderr: vec![] });
            }
            thread::sleep(INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
        };
        let (stderr, _) = diagnostics
            .join()
            .map_err(|_| Failure::Transport)?
            .map_err(|_| Failure::Transport)?;
        let (stdout, oversized) = reader
            .join()
            .map_err(|_| Failure::Transport)?
            .map_err(|_| Failure::Transport)?;
        let input_result = writer.join().map_err(|_| Failure::Transport)?;
        let status = match status {
            Ok(status) => status,
            Err(Failure::Timeout { .. }) => return Err(Failure::Timeout { stderr }),
            Err(error) => return Err(error),
        };
        if !status.success() {
            return Err(Failure::Exit {
                code: status
                    .code()
                    .unwrap_or_else(|| -status.signal().unwrap_or(1)),
                stderr,
            });
        }
        input_result.map_err(|_| Failure::Transport)?;
        if oversized {
            return Err(Failure::Oversized);
        }
        Ok((Output { stdout }, stderr))
    });
    match result {
        Ok((output, stderr)) => {
            if !capture {
                log.write_all(&stderr).map_err(|_| Failure::Transport)?;
            }
            Ok(output)
        }
        Err(error) => {
            if !capture {
                let _ = log.write_all(error.stderr());
            }
            Err(error)
        }
    }
}

pub(super) fn frame(script: &str, payload: &[u8]) -> Vec<u8> {
    let mut frame = STANDARD.encode(script).into_bytes();
    frame.push(b'\n');
    frame.extend_from_slice(payload);
    frame
}

pub(super) fn remaining(deadline: Instant) -> Check<Duration> {
    let value = deadline.saturating_duration_since(Instant::now());
    if value.is_zero() {
        return Err("Windows operation exceeded its deadline".into());
    }
    if super::super::cancelled() {
        return Err(Failure::Interrupted.into());
    }
    Ok(value)
}

pub(super) fn pause(duration: Duration, deadline: Instant) -> Check<()> {
    let until = (Instant::now() + duration).min(deadline);
    loop {
        if super::super::cancelled() {
            return Err(Failure::Interrupted.into());
        }
        let delay = until.saturating_duration_since(Instant::now());
        if delay.is_zero() {
            break;
        }
        thread::sleep(delay.min(INTERVAL));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_script_and_payload_without_encoding_the_payload_twice() {
        assert_eq!(frame("abc", b"raw\0payload"), b"YWJj\nraw\0payload");
    }
}
