//! Execute one caller-owned native command with exact argv and bounded stdin.

use crate::Check;
use base64::prelude::{BASE64_STANDARD, Engine as _};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const INPUT_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    action: String,
    argv: Vec<String>,
    cwd: PathBuf,
    environment: BTreeMap<String, Option<String>>,
    path: Vec<String>,
    timeout: f64,
    input: Option<String>,
}

pub(super) fn receive(input: impl Read) -> Check<i32> {
    let request: Request = serde_json::from_reader(input)?;
    if request.action != "execute" || !(request.timeout > 0.0 && request.timeout <= 86400.0) {
        return Err("Invalid Windows native command request".into());
    }
    let timeout = Duration::try_from_secs_f64(request.timeout)?;
    let mut command = request.command()?;
    let input = request.input.map(decode_input).transpose()?;
    run(&mut command, input, timeout)
}

fn decode_input(encoded: String) -> Check<Vec<u8>> {
    if encoded.len() > INPUT_BYTES.div_ceil(3) * 4 {
        return Err("Native stdin exceeds one transfer chunk".into());
    }
    let input = BASE64_STANDARD.decode(encoded)?;
    if input.len() > INPUT_BYTES {
        return Err("Native stdin exceeds one transfer chunk".into());
    }
    Ok(input)
}

impl Request {
    fn command(&self) -> Check<Command> {
        let (executable, arguments) = self.argv.split_first().ok_or("Missing native argv")?;
        if !std::path::Path::new(executable).is_absolute() || !self.cwd.is_absolute() {
            return Err("Native command paths must be absolute".into());
        }
        #[cfg(windows)]
        if !["exe", "com"].iter().any(|extension| {
            std::path::Path::new(executable)
                .extension()
                .and_then(|actual| actual.to_str())
                .is_some_and(|actual| actual.eq_ignore_ascii_case(extension))
        }) {
            return Err("Native execution requires an absolute .exe/.com".into());
        }
        let mut command = Command::new(executable);
        command.args(arguments).current_dir(&self.cwd);
        apply_environment(&mut command, &self.environment, &self.path);
        Ok(command)
    }
}

pub(super) fn apply_environment(
    command: &mut Command,
    environment: &BTreeMap<String, Option<String>>,
    paths: &[String],
) {
    for (name, value) in environment {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    if !paths.is_empty() {
        let suffix = match environment.get("PATH") {
            Some(value) => value.as_deref().unwrap_or_default().into(),
            None => std::env::var_os("PATH").unwrap_or_default(),
        };
        let mut path = OsString::from(paths.join(";"));
        path.push(";");
        path.push(suffix);
        command.env("PATH", path);
    }
}

fn timeout_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "Windows native command exceeded its deadline",
    )
}

fn run(command: &mut Command, input: Option<Vec<u8>>, timeout: Duration) -> Check<i32> {
    let deadline = Instant::now() + timeout;
    if input.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command.spawn()?;
    let result = (|| -> Check<i32> {
        let writer = if let Some(input) = input {
            let mut stdin = child.stdin.take().expect("native command stdin pipe");
            let (send, receive) = mpsc::sync_channel(1);
            thread::Builder::new().spawn(move || {
                let _ = send.send(stdin.write_all(&input));
            })?;
            Some(receive)
        } else {
            None
        };
        let status = wait(&mut child, deadline)?;
        if let Some(writer) = writer {
            let result = writer
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| timeout_error())?;
            // An early exit may intentionally leave part of stdin unread.
            if let Err(error) = result
                && error.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(error.into());
            }
        }
        Ok(status
            .code()
            .ok_or("Native command did not return an exit code")?)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(windows)]
fn wait(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    let remaining = deadline.saturating_duration_since(Instant::now());
    let milliseconds = remaining.as_nanos().div_ceil(1_000_000) as u32;
    // SAFETY: The child owns a valid process handle for the duration of the wait.
    match unsafe { WaitForSingleObject(child.as_raw_handle(), milliseconds) } {
        WAIT_OBJECT_0 => child.wait(),
        WAIT_TIMEOUT => Err(timeout_error()),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(not(windows))]
fn wait(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout_error());
        }
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const FIXTURE_EXIT: i32 = if cfg!(windows) { 0x1234 } else { 31 };

    fn fixture_request(directory: &std::path::Path, fixture: &str) -> Value {
        json!({
            "action": "execute",
            "argv": [std::env::current_exe().unwrap(), "--exact", fixture],
            "cwd": directory,
            "environment": {"VM_RUNNER_NATIVE_TEST_RESULT": directory.join("result.json")},
            "path": [r"C:\Pinned Tools"],
            "timeout": 5,
        })
    }

    #[test]
    fn command_fixture() {
        let Some(result) = std::env::var_os("VM_RUNNER_NATIVE_TEST_RESULT") else {
            return;
        };
        let mut input = Vec::new();
        io::stdin().read_to_end(&mut input).unwrap();
        let state = json!({
            "argv": std::env::args().skip_while(|arg| arg != "--").skip(1).collect::<Vec<_>>(),
            "input": BASE64_STANDARD.encode(input),
            "path": std::env::var("PATH").unwrap(),
            "removed": std::env::var_os("CARGO_MANIFEST_DIR").is_none(),
            "cwd": std::env::current_dir().unwrap(),
        });
        std::fs::write(result, serde_json::to_vec(&state).unwrap()).unwrap();
        std::process::exit(FIXTURE_EXIT);
    }

    #[test]
    fn executes_with_explicit_environment_cwd_binary_stdin_and_exit_code() {
        let directory = tempfile::tempdir().unwrap();
        let fixture = "windows_local_command::tests::command_fixture";
        let mut request = fixture_request(directory.path(), fixture);
        let arguments = ["", "日本語", "quote \"inside\"", "$(literal); &"];
        request["argv"].as_array_mut().unwrap().push(json!("--"));
        request["argv"]
            .as_array_mut()
            .unwrap()
            .extend(arguments.map(|argument| json!(argument)));
        request["environment"]["PATH"] = json!(r"D:\Existing Tools");
        request["environment"]["CARGO_MANIFEST_DIR"] = Value::Null;
        let bytes: Vec<_> = (0..INPUT_BYTES).map(|index| index as u8).collect();
        let input = BASE64_STANDARD.encode(bytes);
        request["input"] = json!(input);
        let code = receive(serde_json::to_vec(&request).unwrap().as_slice()).unwrap();
        assert_eq!(code, FIXTURE_EXIT);
        let result: Value =
            serde_json::from_slice(&std::fs::read(directory.path().join("result.json")).unwrap())
                .unwrap();
        assert_eq!(result["input"], input);
        assert_eq!(result["argv"], json!(arguments));
        assert_eq!(result["path"], r"C:\Pinned Tools;D:\Existing Tools");
        assert_eq!(result["removed"], true);
        assert_eq!(
            std::fs::canonicalize(result["cwd"].as_str().unwrap()).unwrap(),
            directory.path().canonicalize().unwrap()
        );
    }

    #[test]
    fn constructs_exact_argv_and_removes_explicit_variables() {
        let directory = tempfile::tempdir().unwrap();
        let arguments = ["", "日本語", "quote \"inside\"", "$(literal); &"];
        let mut request = fixture_request(directory.path(), "");
        request["argv"] = json!([
            std::env::current_exe().unwrap().to_str().unwrap(),
            arguments[0],
            arguments[1],
            arguments[2],
            arguments[3]
        ]);
        request["environment"]["GH_TOKEN"] = Value::Null;
        request["environment"]["PATH"] = Value::Null;
        let request: Request = serde_json::from_value(request).unwrap();
        let command = request.command().unwrap();
        assert!(command.get_args().eq(arguments.iter().copied()));
        let environment: BTreeMap<_, _> = command.get_envs().collect();
        assert_eq!(environment[std::ffi::OsStr::new("GH_TOKEN")], None);
        assert_eq!(
            environment[std::ffi::OsStr::new("PATH")],
            Some(std::ffi::OsStr::new(r"C:\Pinned Tools;"))
        );
        assert!(decode_input(BASE64_STANDARD.encode(vec![0; INPUT_BYTES + 1])).is_err());
    }

    #[test]
    fn sleeping_fixture() {
        if std::env::var_os("VM_RUNNER_NATIVE_TEST_RESULT").is_some() {
            thread::sleep(Duration::from_secs(10));
        }
    }

    #[test]
    fn kills_native_child_at_its_deadline() {
        let directory = tempfile::tempdir().unwrap();
        let mut request = fixture_request(
            directory.path(),
            "windows_local_command::tests::sleeping_fixture",
        );
        request["timeout"] = json!(0.1);
        let error = receive(serde_json::to_vec(&request).unwrap().as_slice()).unwrap_err();
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
