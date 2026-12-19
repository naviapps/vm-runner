//! Construct the explicit argv and generated environment for direct workspace checks.

use crate::Check;
use crate::archive::MAXIMUM_BYTES;
use crate::config::{RESERVED, guest_env, guest_paths, windows_path};
use crate::receipt::lower_hex;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use std::io::{Read, Write};

const TART_PATH: &str = "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin";
const MAXIMUM_COMMAND_TIMEOUT: u64 = 86400;
const TART_COMMAND: &str = r#"/bin/mkdir -m 700 "$2" && cd "$1" || exit; shift 2; exec "$@""#;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    windows: bool,
    argv: Vec<String>,
    paths: Vec<String>,
    environment: Map<String, Value>,
    tools_root: Option<String>,
    workspace: String,
    artifacts: String,
    directory: String,
    lease: String,
    source_commit: String,
    source_fingerprint: String,
    selection_file: String,
    selection_sha256: String,
    sources: bool,
}

#[derive(Serialize)]
struct Command {
    argv: Vec<String>,
    environment: Map<String, Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Preflight {
    windows: bool,
    argv: Value,
    profile: Map<String, Value>,
    timeout: Box<RawValue>,
    maximum_bytes: Box<RawValue>,
    sources: bool,
    source_manifest: bool,
    expect_content_sha256: Value,
    expect_snapshot_sha256: Value,
    guest_offline: Value,
    guest_stdin: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Preparation {
    paths: Vec<String>,
    environment: Map<String, Value>,
    tools_root: Option<String>,
}

fn expand(value: &str, replacements: [(&str, Option<&str>); 4]) -> Check<String> {
    let mut expanded = value.to_owned();
    for (placeholder, replacement) in replacements {
        if expanded.contains(placeholder) {
            expanded = expanded.replace(
                placeholder,
                replacement.ok_or("Command requires profile tools_root")?,
            );
        }
    }
    Ok(expanded)
}

fn join(base: &str, path: &str, windows: bool) -> String {
    if windows {
        format!(
            "{}\\{}",
            base.trim_end_matches(['/', '\\']),
            path.replace('/', "\\")
        )
    } else {
        format!("{}/{}", base.trim_end_matches('/'), path)
    }
}

fn require_bound(value: &RawValue, option: &str, maximum: u64, supported_range: &str) -> Check<()> {
    let value = value.get();
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "{option} must be an integer in the supported range: {supported_range}"
        )
        .into());
    }
    if !value
        .parse::<u64>()
        .is_ok_and(|value| (1..=maximum).contains(&value))
    {
        return Err(
            format!("{option}={value} is outside the supported range: {supported_range}").into(),
        );
    }
    Ok(())
}

fn preflight(request: Preflight) -> Check<Preparation> {
    if !request.expect_content_sha256.is_null() && !request.expect_snapshot_sha256.is_null() {
        return Err("Select one workspace source expectation".into());
    }
    for (flag, digest) in [
        ("--expect-content-sha256", &request.expect_content_sha256),
        ("--expect-snapshot-sha256", &request.expect_snapshot_sha256),
    ] {
        if !digest.is_null()
            && !digest
                .as_str()
                .is_some_and(|digest| lower_hex(digest, &[64]))
        {
            return Err(format!("{flag} requires a lowercase SHA-256 digest").into());
        }
    }
    if request
        .profile
        .get("provider")
        .is_some_and(|provider| !matches!(provider.as_str(), Some("tart" | "parallels")))
    {
        return Err("Unsupported local VM provider".into());
    }
    if !request.guest_offline.is_boolean() || (request.windows && request.guest_offline == true) {
        return Err("--guest-offline requires Tart".into());
    }
    if request.sources != request.source_manifest {
        return Err("--sources and --source-manifest must be supplied together".into());
    }
    if request.windows
        && request.sources
        && request
            .profile
            .get("git")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err("Windows profile git is required with --sources".into());
    }
    if request.windows && request.guest_stdin {
        return Err("--guest-stdin requires Tart".into());
    }
    if request.windows && !request.expect_snapshot_sha256.is_null() {
        return Err("--expect-snapshot-sha256 is for Tart".into());
    }
    require_bound(
        &request.maximum_bytes,
        "--maximum-bytes",
        MAXIMUM_BYTES,
        &format!(
            "1..{MAXIMUM_BYTES} bytes ({} MiB maximum)",
            MAXIMUM_BYTES / (1024 * 1024)
        ),
    )?;
    require_bound(
        &request.timeout,
        "--timeout",
        MAXIMUM_COMMAND_TIMEOUT,
        &format!("1..{MAXIMUM_COMMAND_TIMEOUT} seconds"),
    )?;
    let invalid = "An explicit guest command argv is required";
    let argv = request
        .argv
        .as_array()
        .filter(|argv| {
            argv.first()
                .and_then(Value::as_str)
                .is_some_and(|command| !command.is_empty())
                && argv
                    .iter()
                    .all(|part| part.as_str().is_some_and(|part| !part.contains('\0')))
        })
        .ok_or(invalid)?;
    let paths = guest_paths(request.profile.get("path"), request.windows)?;
    let environment = guest_env(request.profile.get("environment"), request.windows)?;
    let tools_root = request
        .profile
        .get("tools_root")
        .filter(|value| !value.is_null() && value.as_str() != Some(""))
        .map(|value| {
            let tools = value.as_str().ok_or("Guest tools_root must be absolute")?;
            let valid = if request.windows {
                windows_path(Some(value)).is_ok()
            } else {
                tools.starts_with('/')
                    && !tools.split('/').any(|part| part == "..")
                    && !tools.contains('\0')
            };
            if !valid {
                return Err("Guest tools_root must be absolute".into());
            }
            Ok::<_, Box<dyn std::error::Error>>(tools.to_owned())
        })
        .transpose()?;
    if tools_root.is_none()
        && argv
            .iter()
            .filter_map(Value::as_str)
            .chain(environment.values().filter_map(Value::as_str))
            .any(|value| value.contains("{tools_root}"))
    {
        return Err("Command requires profile tools_root".into());
    }
    if request.windows {
        let executable = expand(
            argv[0].as_str().ok_or(invalid)?,
            [
                ("{tools_root}", Some(tools_root.as_deref().unwrap_or(""))),
                ("{workspace}", Some(r"C:\workspace")),
                ("{artifacts}", Some(r"C:\artifacts")),
                ("{lease}", Some("lease")),
            ],
        )?;
        let executable = windows_path(Some(&json!(executable)))?.to_ascii_lowercase();
        if !executable.ends_with(".exe") && !executable.ends_with(".com") {
            return Err("Windows commands require an absolute native .exe/.com".into());
        }
    }
    Ok(Preparation {
        paths,
        environment,
        tools_root,
    })
}

fn command_data(request: &Request) -> Check<Command> {
    let replacements = [
        ("{workspace}", Some(request.workspace.as_str())),
        ("{artifacts}", Some(request.artifacts.as_str())),
        ("{lease}", Some(request.lease.as_str())),
        ("{tools_root}", request.tools_root.as_deref()),
    ];
    let argv: Vec<String> = request
        .argv
        .iter()
        .map(|value| expand(value, replacements))
        .collect::<Check<_>>()?;
    let mut environment = request.environment.clone();
    for value in environment.values_mut() {
        if !value.is_null() {
            *value = json!(expand(
                value.as_str().ok_or("Invalid explicit guest environment")?,
                replacements,
            )?);
        }
    }
    // A transported working tree has no Git metadata. Bind producer receipts
    // to the observed parent commit and the actual captured files instead.
    for name in RESERVED {
        environment.insert((*name).into(), Value::Null);
    }
    for (name, value) in [
        ("VM_RUNNER_ARTIFACTS_DIR", json!(request.artifacts)),
        (
            "VM_RUNNER_SOURCE_MANIFEST",
            json!(request.sources.then(|| join(
                &request.directory,
                "sources/manifest.json",
                request.windows
            ))),
        ),
        (
            "VM_RUNNER_SOURCE_FILES",
            json!(join(
                &request.workspace,
                &request.selection_file,
                request.windows
            )),
        ),
        (
            "VM_RUNNER_SOURCE_FILES_SHA256",
            json!(request.selection_sha256),
        ),
        ("VM_RUNNER_SOURCE_COMMIT", json!(request.source_commit)),
        (
            "VM_RUNNER_SOURCE_FINGERPRINT",
            json!(request.source_fingerprint),
        ),
    ] {
        environment.insert(name.into(), value);
    }
    if request.sources {
        environment.insert(
            "GIT_CONFIG_GLOBAL".into(),
            json!(join(&request.directory, "gitconfig", request.windows)),
        );
        environment.insert("GIT_CONFIG_NOSYSTEM".into(), json!("1"));
        environment.insert("GIT_TERMINAL_PROMPT".into(), json!("0"));
    }
    Ok(Command { argv, environment })
}

fn plan(request: Request) -> Check<Command> {
    let Command {
        argv,
        mut environment,
    } = command_data(&request)?;
    if request.windows {
        return Ok(Command { argv, environment });
    }

    let mut paths = request.paths;
    paths.push(
        environment
            .get("PATH")
            .and_then(Value::as_str)
            .filter(|path| !path.is_empty())
            .unwrap_or(TART_PATH)
            .to_owned(),
    );
    environment.insert("PATH".into(), json!(paths.join(":")));
    let mut command = vec!["/usr/bin/env".into()];
    for (name, value) in &environment {
        if value.is_null() {
            command.extend(["-u".into(), name.clone()]);
        }
    }
    for (name, value) in &environment {
        if let Some(value) = value.as_str() {
            command.push(format!("{name}={value}"));
        }
    }
    command.extend([
        "/bin/sh".into(),
        "-c".into(),
        TART_COMMAND.into(),
        "direct-workspace".into(),
        request.workspace,
        request.artifacts,
    ]);
    command.extend(argv);
    Ok(Command {
        argv: command,
        environment: Map::new(),
    })
}

/// The provider applies the configured tool path and environment. Keep the
/// generated metadata, working directory and command's timeout in the step.
pub(crate) fn native_step(request: Value, timeout: Value, stdin: bool) -> Check<Value> {
    let request: Request = serde_json::from_value(request)?;
    let Command {
        mut argv,
        mut environment,
    } = command_data(&request)?;
    if !request.windows {
        if environment
            .get("PATH")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            environment.insert("PATH".into(), json!(TART_PATH));
        }
        let mut wrapped = vec![
            "/bin/sh".into(),
            "-c".into(),
            TART_COMMAND.into(),
            "direct-workspace".into(),
            request.workspace.clone(),
            request.artifacts,
        ];
        wrapped.append(&mut argv);
        argv = wrapped;
    }
    Ok(
        json!({"argv":argv,"env":environment,"cwd":request.workspace,"timeout":timeout,"stdin":stdin}),
    )
}

pub(crate) fn command(input: impl Read, mut output: impl Write) -> Check<()> {
    let request = serde_json::from_reader(input)?;
    serde_json::to_writer(&mut output, &plan(request)?)?;
    output.write_all(b"\n")?;
    Ok(())
}

pub(crate) fn validate(input: impl Read, mut output: impl Write) -> Check<()> {
    let request = serde_json::from_reader(input)?;
    serde_json::to_writer(&mut output, &preflight(request)?)?;
    output.write_all(b"\n")?;
    Ok(())
}
