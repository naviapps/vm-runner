//! Direct host process execution with an exclusive process group and bounded I/O.

use crate::{Check, process_supervisor};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::{ChildStdin, Command, Stdio};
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
    command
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
        .stderr(Stdio::piped());
    let result = process_supervisor::capture(
        &mut command,
        input,
        deadline,
        super::super::cancelled,
        MAXIMUM_STDOUT,
        MAXIMUM_STDERR,
    )
    .map_err(|error| match error {
        process_supervisor::Failure::Timeout { stderr } => Failure::Timeout { stderr },
        process_supervisor::Failure::Interrupted => Failure::Interrupted,
        process_supervisor::Failure::Transport => Failure::Transport,
    })
    .and_then(|output| {
        if !output.status.success() {
            return Err(Failure::Exit {
                code: output
                    .status
                    .code()
                    .unwrap_or_else(|| -output.status.signal().unwrap_or(1)),
                stderr: output.stderr,
            });
        }
        output.input_result.map_err(|_| Failure::Transport)?;
        if output.stdout_oversized {
            return Err(Failure::Oversized);
        }
        Ok((
            Output {
                stdout: output.stdout,
            },
            output.stderr,
        ))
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
