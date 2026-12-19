//! Load host configuration and construct service/CLI plans without host side effects.

use crate::{Check, config};
use serde::Deserialize;
use serde_json::{Map, Number, Value, json};
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{Read, Write};
use std::mem::MaybeUninit;
use std::path::Path;
use std::ptr;

const SERVICE_PATH: &str =
    "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin";
const DEFAULT_LAUNCH_AGENT_LABEL: &str = "com.naviapps.vm-runner";
type Table = Map<String, Value>;

fn account_home(user: Option<&str>) -> Check<String> {
    let user = user.map(CString::new).transpose()?;
    let mut size = 4096;
    loop {
        let mut buffer = vec![0; size];
        let mut entry = MaybeUninit::<libc::passwd>::uninit();
        let mut found = ptr::null_mut();
        // The reentrant system functions keep all returned pointers inside entry
        // and buffer until the account data has been copied into an owned string.
        let status = unsafe {
            match &user {
                Some(user) => libc::getpwnam_r(
                    user.as_ptr(),
                    entry.as_mut_ptr(),
                    buffer.as_mut_ptr(),
                    buffer.len(),
                    &mut found,
                ),
                None => libc::getpwuid_r(
                    rustix::process::getuid().as_raw(),
                    entry.as_mut_ptr(),
                    buffer.as_mut_ptr(),
                    buffer.len(),
                    &mut found,
                ),
            }
        };
        if status == libc::ERANGE && size < 1024 * 1024 {
            size *= 2;
            continue;
        }
        if status != 0 || found.is_null() {
            return Err("Could not resolve account home".into());
        }
        let home = unsafe { (*found).pw_dir };
        if home.is_null() {
            return Err("Could not resolve account home".into());
        }
        return Ok(unsafe { CStr::from_ptr(home) }.to_str()?.to_owned());
    }
}

fn current_home() -> Check<String> {
    match std::env::var("HOME") {
        Ok(home) => Ok(home),
        Err(std::env::VarError::NotPresent) => account_home(None),
        Err(error) => Err(error.into()),
    }
}

fn path_string(value: &str) -> String {
    // Match POSIX path spelling: preserve an initial double slash, remove empty
    // and current-directory components, and leave parent components for rejection.
    let root = if value.starts_with("//") && !value.starts_with("///") {
        "//"
    } else if value.starts_with('/') {
        "/"
    } else {
        ""
    };
    let joined = value
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>()
        .join("/");
    if root.is_empty() && joined.is_empty() {
        ".".into()
    } else {
        format!("{root}{joined}")
    }
}

fn expand_path(value: &str, field: &str) -> Check<String> {
    let path = path_string(value);
    let expanded = if let Some(tilde) = path.strip_prefix('~') {
        let (name, tail) = tilde.split_once('/').unwrap_or((tilde, ""));
        let home = if name.is_empty() {
            current_home()
        } else {
            account_home(Some(name))
        }
        .map_err(|_| format!("{field} could not resolve the home directory"))?;
        let home = home.trim_end_matches('/');
        let combined = if tail.is_empty() && !home.is_empty() {
            home.to_owned()
        } else {
            format!("{home}/{tail}")
        };
        path_string(&combined)
    } else {
        path
    };
    if !expanded.starts_with('/') || expanded.split('/').any(|part| part == "..") {
        return Err(format!("{field} must be an absolute path without '..'").into());
    }
    Ok(expanded)
}

fn host_path(
    value: Option<&Value>,
    field: &str,
    variable: Option<&str>,
    captured: &mut Table,
) -> Check<Value> {
    let value = value
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{field} must be an absolute path"))?;
    let variable = variable.filter(|variable| value == format!("${{{variable}}}"));
    let value = if let Some(variable) = variable {
        std::env::var(variable)
            .ok()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("{field} requires the {variable} environment variable"))?
    } else {
        value.to_owned()
    };
    if value.contains('\0') {
        return Err(format!("{field} must be an absolute path").into());
    }
    let result = Value::String(expand_path(&value, field)?);
    if let Some(variable) = variable {
        captured.insert(variable.into(), result.clone());
    }
    Ok(result)
}

#[derive(Deserialize)]
struct Cli {
    command: String,
    profile: Option<String>,
}

fn plan(config: &Value, cli: Option<&Cli>) -> Value {
    let Some(cli) = cli else {
        return Value::Null;
    };
    let profiles = config["profiles"].as_object().expect("validated profiles");
    if let Some(profile) = &cli.profile
        && !profiles.contains_key(profile)
    {
        let configured = profiles.keys().cloned().collect::<Vec<_>>().join(", ");
        let configured = if configured.is_empty() {
            "none"
        } else {
            &configured
        };
        let quoted = if profile
            .chars()
            .all(|c| !c.is_control() && !matches!(c, '\'' | '\\'))
        {
            format!("'{profile}'")
        } else {
            format!("{profile:?}")
        };
        return json!({"profileError": format!("Unknown VM profile {quoted} (configured profiles: {configured})")});
    }
    match cli.command.as_str() {
        "preflight" => {
            let repositories = config["repositories"]
                .as_object()
                .expect("validated repositories");
            json!({
                "tart": profiles.values().any(|profile| profile["provider"] == "tart" && profile["enabled"] == true),
                "enabledRepositories": repositories.iter().filter(|(_, identity)| identity["enabled"] == true).map(|(name, _)| name).collect::<Vec<_>>(),
                "summary": {"repositories": repositories.keys().collect::<Vec<_>>(), "profiles": profiles.keys().collect::<Vec<_>>()},
            })
        }
        "probe" => {
            json!({"provider": cli.profile.as_ref().map(|name| &profiles[name]["provider"])})
        }
        "launch-agent" => {
            json!({"label": config["host"]["launch_agent_label"].as_str().unwrap_or(DEFAULT_LAUNCH_AGENT_LABEL)})
        }
        _ => json!({}),
    }
}

fn normalize(config: &mut Value) -> Check<Table> {
    let mut captured = Table::new();
    if let Some(host) = config.get_mut("host").and_then(Value::as_object_mut) {
        for name in config::HOST_PATHS {
            if let Some(value) = host.get_mut(*name) {
                let variable = match *name {
                    "tart_home" => Some("TART_HOME"),
                    "windows_source_helper" => Some("VM_RUNNER_WINDOWS_SOURCE_HELPER"),
                    _ => None,
                };
                *value = host_path(
                    Some(value),
                    &format!("host.{name}"),
                    variable,
                    &mut captured,
                )?;
            }
        }
    }
    if let Some(profiles) = config.get_mut("profiles").and_then(Value::as_object_mut) {
        for (name, profile) in profiles {
            if profile["provider"] == "parallels" {
                profile["home"] = host_path(
                    profile.get("home"),
                    &format!("profiles.{name}.home"),
                    Some("VM_RUNNER_WINDOWS_VM_HOME"),
                    &mut captured,
                )?;
            }
        }
    }
    let updates = config::validate(config)?;
    config["host"]
        .as_object_mut()
        .expect("validated host")
        .extend(
            updates["host"]
                .as_object()
                .expect("host normalization")
                .clone(),
        );
    for (name, updates) in updates["profiles"]
        .as_object()
        .expect("profile normalization")
    {
        config["profiles"][name]
            .as_object_mut()
            .expect("validated profile")
            .extend(updates.as_object().expect("path normalization").clone());
    }
    let table = config.as_object_mut().expect("validated configuration");
    for key in ["repositories", "runner"] {
        table.entry(key).or_insert_with(|| json!({}));
    }
    Ok(captured)
}

fn convert_toml(value: toml::Value) -> Option<Value> {
    // Configuration uses only TOML's ordinary configuration value types; dates
    // and nonfinite numbers cannot be represented by the shared JSON policy.
    Some(match value {
        toml::Value::String(value) => Value::String(value),
        toml::Value::Integer(value) => Value::Number(value.into()),
        toml::Value::Float(value) => Value::Number(Number::from_f64(value)?),
        toml::Value::Boolean(value) => Value::Bool(value),
        toml::Value::Datetime(_) => return None,
        toml::Value::Array(values) => Value::Array(
            values
                .into_iter()
                .map(convert_toml)
                .collect::<Option<_>>()?,
        ),
        toml::Value::Table(values) => Value::Object(
            values
                .into_iter()
                .map(|(name, value)| Some((name, convert_toml(value)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

#[derive(Deserialize)]
struct LoadRequest {
    toml: String,
    cli: Option<Cli>,
}

fn load_configuration(source: &str, cli: Option<&Cli>) -> Check<Value> {
    let table = source
        .parse::<toml::Table>()
        .map_err(|error| format!("Invalid TOML configuration: {}", error.message()))?;
    let mut config = convert_toml(toml::Value::Table(table))
        .ok_or("Configuration cannot include TOML dates or nonfinite numbers")?;
    let captured = normalize(&mut config)?;
    let plan = plan(&config, cli);
    Ok(json!({"config": config, "pathEnvironment": captured, "plan": plan}))
}

pub(crate) fn load(input: impl Read, output: impl Write) -> Check<()> {
    let request: LoadRequest = serde_json::from_reader(input)?;
    serde_json::to_writer(
        output,
        &load_configuration(&request.toml, request.cli.as_ref())?,
    )?;
    Ok(())
}

pub(crate) fn load_file(path: &Path, command: &str) -> Check<Value> {
    let source =
        fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    // Keep line ending handling identical to the existing module entry point.
    let source = source.replace("\r\n", "\n").replace('\r', "\n");
    load_configuration(
        &source,
        Some(&Cli {
            command: command.into(),
            profile: None,
        }),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentRequest {
    label: String,
    python: String,
    config_path: String,
    working_directory: String,
    path_environment: Table,
}

fn write_agent(
    label: &str,
    arguments: Vec<&str>,
    working_directory: &str,
    mut environment: Table,
    output: impl Write,
) -> Check<()> {
    environment.insert("PATH".into(), json!(SERVICE_PATH));
    // launchd opens stdout before the interpreter receives volume access.
    let home = current_home()?;
    let log = path_string(&format!(
        "{}/Library/Logs/vm-runner/controller.log",
        home.trim_end_matches('/')
    ));
    let service = json!({
        "Label": label,
        "ProgramArguments": arguments,
        "WorkingDirectory": working_directory,
        "EnvironmentVariables": environment,
        "RunAtLoad": true,
        "KeepAlive": true,
        "ThrottleInterval": 30,
        "ProcessType": "Standard",
        "LimitLoadToSessionType": "Aqua",
        "ExitTimeOut": 600,
        "StandardOutPath": log,
        "StandardErrorPath": log,
    });
    plist::to_writer_xml(output, &service)?;
    Ok(())
}

pub(crate) fn launch_agent(input: impl Read, output: impl Write) -> Check<()> {
    let request: AgentRequest = serde_json::from_reader(input)?;
    write_agent(
        &request.label,
        vec![
            &request.python,
            "-B",
            "-m",
            "vm_runner",
            "--config",
            &request.config_path,
            "serve",
        ],
        &request.working_directory,
        request.path_environment,
        output,
    )
}

pub(crate) fn launch_native_agent(
    config_path: &Path,
    executable: &Path,
    loaded: &Value,
    output: impl Write,
) -> Check<()> {
    let directory = executable
        .parent()
        .and_then(Path::to_str)
        .ok_or("Invalid VM Runner installation directory")?;
    let config_path = config_path.canonicalize()?;
    let label = loaded["plan"]["label"]
        .as_str()
        .ok_or("Invalid launch agent label")?;
    let environment = loaded["pathEnvironment"]
        .as_object()
        .ok_or("Invalid launch agent environment")?
        .clone();
    write_agent(
        label,
        vec![
            executable
                .to_str()
                .ok_or("VM Runner executable path must be UTF-8")?,
            "--config",
            config_path.to_str().ok_or("Config path must be UTF-8")?,
            "serve",
        ],
        directory,
        environment,
        output,
    )
}
