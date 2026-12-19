//! Construct the explicit argv and generated environment for direct workspace checks.

use crate::Check;
use crate::archive::MAXIMUM_BYTES;
use crate::config::{RESERVED, guest_env, guest_paths, windows_path};
use crate::local_plan::GuestCommand;
use crate::receipt::lower_hex;
use serde_json::{Map, Value, json};

const TART_PATH: &str = "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin";
const MAXIMUM_COMMAND_TIMEOUT: u64 = 86400;
const TART_COMMAND: &str = r#"/bin/mkdir -m 700 "$2" && cd "$1" || exit; shift 2; exec "$@""#;

pub(crate) struct Request {
    pub windows: bool,
    pub argv: Vec<String>,
    pub environment: Map<String, Value>,
    pub tools_root: Option<String>,
    pub workspace: String,
    pub artifacts: String,
    pub directory: String,
    pub lease: String,
    pub source_commit: String,
    pub source_fingerprint: String,
    pub selection_file: String,
    pub selection_sha256: String,
    pub sources: bool,
}

struct Command {
    argv: Vec<String>,
    environment: Map<String, Value>,
}

pub(crate) struct Preflight<'a> {
    pub windows: bool,
    pub argv: &'a [String],
    pub profile: &'a Value,
    pub timeout: &'a Value,
    pub maximum_bytes: &'a Value,
    pub sources: bool,
    pub source_manifest: bool,
    pub expect_content_sha256: Option<&'a str>,
    pub expect_snapshot_sha256: Option<&'a str>,
    pub guest_offline: bool,
    pub guest_stdin: bool,
}

pub(crate) struct Preparation {
    pub environment: Map<String, Value>,
    pub tools_root: Option<String>,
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

fn require_bound(value: &Value, option: &str, maximum: u64, supported_range: &str) -> Check<()> {
    let value = value.to_string();
    let digits = value.strip_prefix('-').unwrap_or(&value);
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

pub(crate) fn preflight(request: Preflight<'_>) -> Check<Preparation> {
    if request.expect_content_sha256.is_some() && request.expect_snapshot_sha256.is_some() {
        return Err("Select one workspace source expectation".into());
    }
    for (flag, digest) in [
        ("--expect-content-sha256", &request.expect_content_sha256),
        ("--expect-snapshot-sha256", &request.expect_snapshot_sha256),
    ] {
        if digest.is_some_and(|digest| !lower_hex(digest, &[64])) {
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
    if request.windows && request.guest_offline {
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
    if request.windows && request.expect_snapshot_sha256.is_some() {
        return Err("--expect-snapshot-sha256 is for Tart".into());
    }
    require_bound(
        request.maximum_bytes,
        "--maximum-bytes",
        MAXIMUM_BYTES,
        &format!(
            "1..{MAXIMUM_BYTES} bytes ({} MiB maximum)",
            MAXIMUM_BYTES / (1024 * 1024)
        ),
    )?;
    require_bound(
        request.timeout,
        "--timeout",
        MAXIMUM_COMMAND_TIMEOUT,
        &format!("1..{MAXIMUM_COMMAND_TIMEOUT} seconds"),
    )?;
    let argv = request.argv;
    if argv.first().is_none_or(String::is_empty) || argv.iter().any(|part| part.contains('\0')) {
        return Err("An explicit guest command argv is required".into());
    }
    guest_paths(request.profile.get("path"), request.windows)?;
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
            .map(String::as_str)
            .chain(environment.values().filter_map(Value::as_str))
            .any(|value| value.contains("{tools_root}"))
    {
        return Err("Command requires profile tools_root".into());
    }
    if request.windows {
        let executable = expand(
            &argv[0],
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

/// The provider applies the configured tool path and environment. Keep the
/// generated metadata, working directory and command's timeout in the step.
pub(crate) fn native_step(request: Request, timeout: f64, stdin: bool) -> Check<GuestCommand> {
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
    Ok(GuestCommand {
        argv,
        env: environment,
        cwd: Some(request.workspace),
        timeout,
        stdin,
    })
}
