//! Observe process identities using the same host ps format for recovery and diagnosis.

use crate::Check;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "status", content = "identity", rename_all = "snake_case")]
pub(crate) enum Observation {
    Identity(String),
    Absent,
    Unobservable,
    Timeout,
}

fn ps_text(bytes: Vec<u8>) -> Check<String> {
    let text = String::from_utf8(bytes)?
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    Ok(text
        .trim_matches(|character: char| {
            character.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&character)
        })
        .to_owned())
}

fn classify(
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    require_observation: bool,
) -> Check<Observation> {
    let identity = ps_text(stdout)?;
    let diagnostic = ps_text(stderr)?;
    if require_observation {
        if status.code() == Some(1) && identity.is_empty() && diagnostic.is_empty() {
            return Ok(Observation::Absent);
        }
        if !status.success() || identity.is_empty() || !diagnostic.is_empty() {
            return Ok(Observation::Unobservable);
        }
    }
    Ok(if status.success() {
        Observation::Identity(identity)
    } else {
        Observation::Absent
    })
}

pub(crate) fn observe(
    pid: &str,
    require_observation: bool,
    timeout: Option<Duration>,
) -> Check<Observation> {
    let mut command = Command::new("/bin/ps");
    command
        .args(["-p", pid, "-o", "uid=,lstart=,command="])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Some(timeout) = timeout else {
        let output = command.output()?;
        return classify(
            output.status,
            output.stdout,
            output.stderr,
            require_observation,
        );
    };
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or("Invalid process observation timeout")?;
    let mut child = command.spawn()?;
    let mut out = child.stdout.take().ok_or("Missing process output")?;
    let mut err = child.stderr.take().ok_or("Missing process diagnostic")?;
    // Read both pipes while waiting for the trusted ps binary. Kill and reap it
    // on a deadline or wait failure before joining the pipe readers.
    std::thread::scope(|scope| {
        let stdout = scope.spawn(|| {
            let mut data = Vec::new();
            out.read_to_end(&mut data).map(|_| data)
        });
        let stderr = scope.spawn(|| {
            let mut data = Vec::new();
            err.read_to_end(&mut data).map(|_| data)
        });
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) if Instant::now() < deadline => break status,
                Ok(Some(_)) => return Ok(Observation::Timeout),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(
                        deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(5)),
                    );
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(Observation::Timeout);
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error.into());
                }
            }
        };
        classify(
            status,
            stdout
                .join()
                .map_err(|_| "Could not read process output")??,
            stderr
                .join()
                .map_err(|_| "Could not read process diagnostic")??,
            require_observation,
        )
    })
}

#[derive(Deserialize)]
struct Request {
    pid: String,
    require_observation: bool,
    timeout: Option<f64>,
}

pub(crate) fn command(input: impl Read, output: impl Write) -> Check<()> {
    let request: Request = serde_json::from_reader(input)?;
    let timeout = request
        .timeout
        .map(Duration::try_from_secs_f64)
        .transpose()?;
    let observation = observe(&request.pid, request.require_observation, timeout)?;
    serde_json::to_writer(
        output,
        &serde_json::json!({
            "protocol": crate::HOST_ARCHIVE_PROTOCOL,
            "observation": observation,
        }),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn strict_ps_must_distinguish_absence_from_an_unobservable_owner() {
        let status = |code| ExitStatus::from_raw(code << 8);
        assert_eq!(
            classify(status(1), Vec::new(), Vec::new(), true).unwrap(),
            Observation::Absent
        );
        assert_eq!(
            classify(status(0), b" fixture \n".to_vec(), Vec::new(), true).unwrap(),
            Observation::Identity("fixture".into())
        );
        for (code, stdout) in [(1, Vec::new()), (0, b"fixture".to_vec())] {
            assert_eq!(
                classify(status(code), stdout, b"denied".to_vec(), true).unwrap(),
                Observation::Unobservable
            );
        }
        assert_eq!(
            classify(status(0), Vec::new(), Vec::new(), true).unwrap(),
            Observation::Unobservable
        );
    }

    #[test]
    fn non_strict_ps_preserves_the_historic_exit_status_policy() {
        let status = |code| ExitStatus::from_raw(code << 8);
        assert_eq!(
            classify(
                status(0),
                b"\x1c fixture \r\n".to_vec(),
                b"warning".to_vec(),
                false
            )
            .unwrap(),
            Observation::Identity("fixture".into())
        );
        assert_eq!(
            classify(status(0), Vec::new(), Vec::new(), false).unwrap(),
            Observation::Identity(String::new())
        );
        assert_eq!(
            classify(status(1), b"ignored".to_vec(), b"denied".to_vec(), false).unwrap(),
            Observation::Absent
        );
    }
}
