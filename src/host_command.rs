//! Run host commands with bounded stdout and a deadline.

use crate::{Check, archive_writer::MAXIMUM_BYTES};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::fs::File;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) fn run(
    command: Command,
    args: &[&str],
    input: Option<File>,
    operation: &str,
    timeout: u64,
) -> Check<Vec<u8>> {
    let child = start(command, args, input)?;
    finish(
        child,
        Instant::now() + Duration::from_secs(timeout),
        operation,
    )
}

pub(crate) fn run_until(
    command: Command,
    args: &[&str],
    input: Option<File>,
    operation: &str,
    deadline: Instant,
) -> Check<Vec<u8>> {
    if Instant::now() >= deadline {
        return Err(format!("{operation} timed out").into());
    }
    finish(start(command, args, input)?, deadline, operation)
}

pub(crate) fn run_cancellable(
    mut command: Command,
    args: &[&str],
    operation: &str,
    timeout: u64,
    cancelled: impl Fn() -> bool,
) -> Check<Vec<u8>> {
    if cancelled() {
        return Err(format!("{operation} interrupted").into());
    }
    command.process_group(0);
    let mut child = start(command, args, None)?;
    let mut reaped = false;
    let result = output(
        &mut child,
        Instant::now() + Duration::from_secs(timeout),
        operation,
        Some(&cancelled),
        &mut reaped,
    );
    if result.is_err() && !reaped {
        if let Ok(pid) = i32::try_from(child.id()) {
            // This invocation owns the group, including Git credential helpers.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
        let _ = child.wait();
    }
    result
}

fn start(mut command: Command, args: &[&str], input: Option<File>) -> Check<Child> {
    Ok(command
        .args(args)
        .stdin(input.map_or_else(Stdio::null, Stdio::from))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?)
}

pub(crate) fn finish(mut child: Child, deadline: Instant, operation: &str) -> Check<Vec<u8>> {
    let mut reaped = false;
    let result = output(&mut child, deadline, operation, None, &mut reaped);
    if result.is_err() && !reaped {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn output(
    child: &mut Child,
    deadline: Instant,
    operation: &str,
    cancelled: Option<&dyn Fn() -> bool>,
    reaped: &mut bool,
) -> Check<Vec<u8>> {
    let mut pipe = child
        .stdout
        .take()
        .ok_or("Git metadata output was not captured")?;
    let timeout = || {
        if cancelled.is_some_and(|check| check()) {
            return Err(format!("{operation} interrupted"));
        }
        deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| format!("{operation} timed out"))
    };
    let mut bytes = Vec::new();
    let mut buffer = [0; 65536];
    loop {
        let remaining = timeout()?;
        let delay = Timespec::try_from(if cancelled.is_some() {
            remaining.min(Duration::from_millis(100))
        } else {
            remaining
        })?;
        match poll(&mut [PollFd::new(&pipe, PollFlags::IN)], Some(&delay)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let count = pipe.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        if bytes.len() as u64 + count as u64 > MAXIMUM_BYTES {
            return Err(format!("{operation} exceeds size limit").into());
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    loop {
        if cancelled.is_some_and(|check| check()) {
            return Err(format!("{operation} interrupted").into());
        }
        if let Some(status) = child.try_wait()? {
            *reaped = true;
            return if status.success() {
                Ok(bytes)
            } else {
                Err(format!("{operation} failed").into())
            };
        }
        std::thread::sleep(timeout()?.min(Duration::from_millis(5)));
    }
}
