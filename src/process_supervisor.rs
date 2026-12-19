//! Supervise short-lived host commands in dedicated process groups.

use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, Command, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_millis(20);

#[derive(Debug)]
pub(crate) enum Failure {
    Interrupted,
    Timeout { stderr: Vec<u8> },
    Transport,
}

pub(crate) struct Output {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) stdout_oversized: bool,
    pub(crate) input_result: io::Result<()>,
}

// Call only for an owned process-group leader that has not been reaped.
pub(crate) fn kill_group(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        // SAFETY: The caller still owns the unreaped leader's process group.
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

/// Capture only configured pipes; other descriptors can point to private files.
/// Keep the group leader unreaped until both readers and the writer finish, so a
/// timed out descendant holding a pipe cannot survive by outliving its leader.
pub(crate) fn capture(
    command: &mut Command,
    input: Option<impl FnOnce(&mut ChildStdin) -> io::Result<()> + Send>,
    deadline: Instant,
    cancelled: impl Fn() -> bool,
    stdout_limit: u64,
    stderr_limit: u64,
) -> Result<Output, Failure> {
    if cancelled() {
        return Err(Failure::Interrupted);
    }
    if Instant::now() >= deadline {
        return Err(Failure::Timeout { stderr: Vec::new() });
    }
    let mut child = command
        .process_group(0)
        .spawn()
        .map_err(|_| Failure::Transport)?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdin = child.stdin.take();
    thread::scope(|scope| {
        let reader = scope.spawn(move || {
            stdout.map_or_else(
                || Ok((Vec::new(), false)),
                |pipe| read_bounded(pipe, stdout_limit),
            )
        });
        let diagnostics = scope.spawn(move || {
            stderr.map_or_else(
                || Ok((Vec::new(), false)),
                |pipe| read_bounded(pipe, stderr_limit),
            )
        });
        let writer = scope.spawn(move || {
            if let (Some(mut stdin), Some(write_input)) = (stdin, input)
                && let Err(error) = write_input(&mut stdin)
                && error.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(error);
            }
            Ok(())
        });
        let status = loop {
            if reader.is_finished() && diagnostics.is_finished() && writer.is_finished() {
                match child.try_wait() {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None) => {}
                    Err(_) => break Err(Failure::Transport),
                }
            }
            if cancelled() {
                break Err(Failure::Interrupted);
            }
            if Instant::now() >= deadline {
                break Err(Failure::Timeout { stderr: Vec::new() });
            }
            thread::sleep(INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
        };
        if status.is_err() {
            kill_group(&mut child);
        }
        let (stderr, _) = diagnostics
            .join()
            .map_err(|_| Failure::Transport)?
            .map_err(|_| Failure::Transport)?;
        let (stdout, stdout_oversized) = reader
            .join()
            .map_err(|_| Failure::Transport)?
            .map_err(|_| Failure::Transport)?;
        let input_result = writer.join().map_err(|_| Failure::Transport)?;
        let status = match status {
            Ok(status) => status,
            Err(Failure::Timeout { .. }) => return Err(Failure::Timeout { stderr }),
            Err(error) => return Err(error),
        };
        Ok(Output {
            status,
            stdout,
            stderr,
            stdout_oversized,
            input_result,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    fn no_input(_: &mut ChildStdin) -> io::Result<()> {
        Ok(())
    }

    #[test]
    fn bounded_capture_preserves_exit_and_diagnostics() {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "printf 12345; printf warning >&2; exit 7"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = capture(
            &mut command,
            Some(no_input),
            Instant::now() + Duration::from_secs(2),
            || false,
            4,
            64,
        )
        .expect("expected captured process output");
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, b"1234");
        assert!(output.stdout_oversized);
        assert_eq!(output.stderr, b"warning");
    }

    #[test]
    fn timeout_kills_descendants_holding_capture_pipes() {
        let fixture = tempfile::tempdir().unwrap();
        let marker = fixture.path().join("late");
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "printf started >&2; (sleep 1; touch \"$1\") & exit 0",
                "fixture",
            ])
            .arg(&marker)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let result = capture(
            &mut command,
            Some(no_input),
            Instant::now() + Duration::from_millis(100),
            || false,
            64,
            64,
        );
        assert!(matches!(result, Err(Failure::Timeout { stderr }) if stderr == b"started"));
        thread::sleep(Duration::from_millis(1100));
        assert!(!marker.exists());
    }
}
