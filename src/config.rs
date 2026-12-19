//! Static host, VM profile, and repository policy shared by all entry points.

use crate::Check;
use crate::receipt::{lower_hex, valid_vm_name};
use serde_json::{Map, Value, json};
use std::path::{Component, Path};

pub(crate) const HOST_PATHS: &[&str] = &[
    "state",
    "tart_home",
    "tart",
    "prlctl",
    "gh",
    "windows_source_helper",
];
const HOST_LABELS: &[&str] = &["runner_label", "run_label_prefix", "launch_agent_label"];
const REPOSITORY_IDENTITY_FIELDS: &[&str] = &["id", "default_branch", "visibility", "events"];
const PROFILE_FIELDS: &[&str] = &[
    "provider",
    "enabled",
    "environment",
    "path",
    "boot_timeout",
    "job_timeout",
];
const TART_FIELDS: &[&str] = &[
    "image",
    "prepared_base",
    "os_major",
    "cpu",
    "memory",
    "tools_root",
    "clone_timeout",
];
const WINDOWS_FIELDS: &[&str] = &[
    "home",
    "vm_id",
    "vm_name",
    "dedicated",
    "baseline",
    "os_build",
    "python",
    "work_root",
    "workspace_root",
    "git",
    "runner_cache",
    "tools_root",
];
const REQUIRED_WINDOWS_PATHS: &[&str] = &["python", "work_root", "workspace_root"];
const OPTIONAL_WINDOWS_PATHS: &[&str] = &["git", "runner_cache", "tools_root"];
pub(crate) const RESERVED: &[&str] = &[
    "VM_RUNNER_ARTIFACTS_DIR",
    "VM_RUNNER_SOURCE_MANIFEST",
    "VM_RUNNER_SOURCE_FILES",
    "VM_RUNNER_SOURCE_FILES_SHA256",
    "VM_RUNNER_SOURCE_COMMIT",
    "VM_RUNNER_SOURCE_FINGERPRINT",
    "VM_RUNNER_TOOLS_ROOT",
    "VM_RUNNER_PREPARED_MANIFEST_SHA256",
];

type Table = Map<String, Value>;

fn table<'a>(value: Option<&'a Value>, field: &str, allowed: &[&str]) -> Check<&'a Table> {
    let table = value
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{field} must be a TOML table"))?;
    if !allowed.is_empty() {
        let mut unknown: Vec<_> = table
            .keys()
            .filter(|key| !allowed.contains(&key.as_str()))
            .collect();
        if !unknown.is_empty() {
            unknown.sort_unstable();
            let unknown = unknown
                .iter()
                .map(|key| format!("'{key}'"))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!("{field}: unknown settings {unknown}").into());
        }
    }
    Ok(table)
}

fn text(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str)
}

fn field<'a>(value: &'a Table, key: &str, default: &'a str) -> Option<&'a str> {
    value.get(key).map_or(Some(default), Value::as_str)
}

fn positive(value: Option<&Value>) -> bool {
    value.and_then(Value::as_u64).is_some_and(|value| value > 0)
}

fn boolean(value: Option<&Value>, field: &str) -> Check<bool> {
    match value {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err(format!("{field} must be true or false").into()),
    }
}

fn digest(value: Option<&Value>) -> bool {
    text(value).is_some_and(|value| lower_hex(value, &[64]))
}

fn absolute(value: Option<&Value>) -> bool {
    text(value).is_some_and(|value| {
        !value.contains('\0')
            && Path::new(value).is_absolute()
            && Path::new(value)
                .components()
                .all(|part| part != Component::ParentDir)
    })
}

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn seconds(value: Option<&Value>, field: &str, min: f64, max: f64) -> Check<()> {
    if value.is_some_and(|value| {
        !value
            .as_f64()
            .is_some_and(|value| (min..=max).contains(&value))
    }) {
        return Err(format!("{field} must be between {min} and {max} seconds").into());
    }
    Ok(())
}

fn prefix(error: Box<dyn std::error::Error>, field: &str) -> Box<dyn std::error::Error> {
    format!("{field}: {error}").into()
}

pub(crate) fn repository_policy(identity: &Value) -> Check<(&str, bool, Vec<&str>)> {
    let identity = identity.as_object().ok_or("Expected repository policy")?;
    let branch = field(identity, "default_branch", "main")
        .filter(|branch| {
            !branch.is_empty()
                && branch.chars().count() <= 1024
                && *branch != "@"
                && !branch.starts_with(['-', '/'])
                && !branch.ends_with(['/', '.'])
                && !branch.chars().any(|c| {
                    c.is_whitespace()
                        || "\u{1c}\u{1d}\u{1e}\u{1f}\u{7f}~^:?*[\\".contains(c)
                        || c <= ' '
                })
                && !["..", "//", "@{"].iter().any(|part| branch.contains(part))
                && !branch
                    .split('/')
                    .any(|part| part.starts_with('.') || part.ends_with(".lock"))
        })
        .ok_or("Repository default_branch must be a valid branch name")?;
    let visibility = field(identity, "visibility", "private")
        .filter(|value| matches!(*value, "private" | "public"))
        .ok_or("Repository visibility must be private or public")?;
    let invalid = "Repository events must select push, workflow_dispatch or schedule";
    let events = match identity.get("events") {
        None => vec!["push", "workflow_dispatch"],
        Some(events) => {
            let mut selected = Vec::new();
            for event in events
                .as_array()
                .filter(|items| !items.is_empty())
                .ok_or(invalid)?
            {
                let event = event
                    .as_str()
                    .filter(|event| matches!(*event, "push" | "workflow_dispatch" | "schedule"))
                    .ok_or(invalid)?;
                if selected.contains(&event) {
                    return Err(invalid.into());
                }
                selected.push(event);
            }
            selected
        }
    };
    Ok((branch, visibility == "private", events))
}

pub(crate) fn windows_path(value: Option<&Value>) -> Check<String> {
    let value = text(value)
        .filter(|value| !value.contains('\0'))
        .ok_or("Windows paths must be strings without NUL")?;
    let bytes = value.as_bytes();
    let invalid = "Windows paths must be absolute local-drive paths below the drive root";
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'/' | b'\\')
    {
        return Err(invalid.into());
    }
    let parts: Vec<_> = value[3..]
        .split(['/', '\\'])
        .filter(|part| !matches!(*part, "" | "."))
        .collect();
    if parts.is_empty() || parts.contains(&"..") {
        return Err(invalid.into());
    }
    Ok(format!("{}\\{}", &value[..2], parts.join("\\")))
}

pub(crate) fn guest_paths(value: Option<&Value>, windows: bool) -> Check<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let invalid = if windows {
        "Guest path must be an explicit list"
    } else {
        "Guest path must be a list of absolute directories"
    };
    let paths = value.as_array().ok_or(invalid)?;
    paths
        .iter()
        .map(|path| {
            if windows {
                windows_path(Some(path))
            } else {
                path.as_str()
                    .filter(|path| path.starts_with('/') && !path.contains([':', '\0']))
                    .map(str::to_owned)
                    .ok_or_else(|| invalid.into())
            }
        })
        .collect()
}

fn reject_reserved(environment: &Table) -> Check<()> {
    for name in environment.keys() {
        if RESERVED.contains(&name.to_uppercase().as_str()) {
            return Err(format!("{name} is reserved for VM Runner").into());
        }
    }
    Ok(())
}

fn normalized_env(value: Option<&Value>, windows: bool) -> Check<Table> {
    let Some(value) = value else {
        return Ok(Table::new());
    };
    let invalid = if windows {
        "Guest environment must map names to string values or null"
    } else {
        "Invalid explicit guest environment"
    };
    let environment = value.as_object().ok_or(invalid)?;
    let mut result = Table::new();
    for (name, item) in environment {
        let valid_name = if windows {
            !name.is_empty() && !name.contains(['=', '\0'])
        } else {
            name.bytes()
                .next()
                .is_some_and(|byte| byte == b'_' || byte.is_ascii_alphabetic())
                && name
                    .bytes()
                    .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
        };
        if !valid_name
            || (!item.is_null() && !item.as_str().is_some_and(|value| !value.contains('\0')))
        {
            return Err(invalid.into());
        }
        let key = if windows {
            name.to_uppercase()
        } else {
            name.clone()
        };
        if result.insert(key, item.clone()).is_some() {
            return Err("Windows environment names must be unique without regard to case".into());
        }
    }
    Ok(result)
}

pub(crate) fn guest_env(value: Option<&Value>, windows: bool) -> Check<Table> {
    let result = normalized_env(value, windows)?;
    if let Some(environment) = value.and_then(Value::as_object) {
        reject_reserved(environment)?;
    }
    for name in result.keys() {
        if name.starts_with("GIT_CONFIG_")
            || [
                "ACTIONS_RUNNER_INPUT_JITCONFIG",
                "GH_TOKEN",
                "GITHUB_TOKEN",
                "GIT_CONFIG",
                "GIT_TERMINAL_PROMPT",
            ]
            .contains(&name.as_str())
        {
            return Err(format!("{name} is reserved for VM Runner").into());
        }
    }
    Ok(result)
}

pub(crate) fn guest_metadata(values: &Table) -> Check<Table> {
    if values
        .keys()
        .any(|name| !RESERVED.contains(&name.as_str()) && name != "VM_RUNNER_OWNED_VM")
    {
        return Err("Use canonical VM Runner names to generate the guest environment".into());
    }
    let mut result: Table = RESERVED
        .iter()
        .map(|name| (name.to_string(), Value::Null))
        .collect();
    result.extend(values.clone());
    Ok(result)
}

fn windows_tool_path(profile: &Table) -> Check<Vec<String>> {
    let mut paths = Vec::new();
    for key in ["python", "git"] {
        if let Some(tool) = profile.get(key) {
            let path = windows_path(Some(tool))?;
            let (parent, _) = path.rsplit_once('\\').expect("validated local-drive path");
            let parent = if parent.ends_with(':') {
                format!("{parent}\\")
            } else {
                parent.to_owned()
            };
            paths.push(parent);
        }
    }
    paths.extend(guest_paths(profile.get("path"), true)?);
    let mut seen = std::collections::HashSet::new();
    paths.retain(|path| seen.insert(path.to_lowercase()));
    Ok(paths)
}

fn windows_execution(value: &Value) -> Check<Value> {
    let profile = value["profile"]
        .as_object()
        .ok_or("Expected a Windows profile")?;
    let mut argv = value["argv"]
        .as_array()
        .filter(|items| !items.is_empty())
        .filter(|items| {
            items
                .iter()
                .all(|item| item.as_str().is_some_and(|text| !text.contains('\0')))
        })
        .cloned()
        .ok_or("Native Windows commands require an explicit argv")?;
    let executable = windows_path(argv.first())?;
    if !executable.to_ascii_lowercase().ends_with(".exe")
        && !executable.to_ascii_lowercase().ends_with(".com")
    {
        return Err(
            "Native execution requires an absolute .exe/.com; use powershell for scripts".into(),
        );
    }
    argv[0] = json!(executable);
    let cwd = windows_path(value.get("cwd"))?;
    let mut environment = normalized_env(profile.get("environment"), true)?;
    environment.extend(normalized_env(value.get("environment"), true)?);
    let timeout = value["timeout"]
        .as_f64()
        .filter(|timeout| *timeout > 0.0 && *timeout <= 86400.0)
        .ok_or("Native command timeout must be between 0 and 86400 seconds")?;
    Ok(json!({
        "action": "execute",
        "argv": argv,
        "cwd": cwd,
        "environment": environment,
        "path": windows_tool_path(profile)?,
        "timeout": timeout,
    }))
}

pub(crate) fn tart_source(profile: &Table) -> Check<Option<&str>> {
    if let Some(environment) = profile.get("environment").and_then(Value::as_object) {
        reject_reserved(environment)?;
    }
    if profile.contains_key("tools_root") && !absolute(profile.get("tools_root")) {
        return Err("macOS tools_root must be absolute".into());
    }
    if let Some(prepared) = profile
        .get("prepared_base")
        .filter(|value| !value.is_null())
    {
        let prepared = prepared
            .as_object()
            .ok_or("Prepared base must be a mapping")?;
        if !text(prepared.get("name")).is_some_and(valid_vm_name) {
            return Err("VM names must be single path components".into());
        }
        if profile.contains_key("image") {
            if prepared.get("image") != profile.get("image") {
                return Err("Prepared tool base belongs to a different vendor image".into());
            }
        } else {
            if prepared.contains_key("image") {
                return Err("A local prepared base must omit vendor image provenance".into());
            }
            if !positive(profile.get("os_major")) {
                return Err(
                    "A local prepared base requires an explicit macOS major version".into(),
                );
            }
        }
        let identity = prepared.get("identity").and_then(Value::as_object);
        if !absolute(profile.get("tools_root"))
            || !digest(prepared.get("manifest_sha256"))
            || !identity.is_some_and(|identity| {
                identity.len() == 5
                    && absolute(identity.get("path"))
                    && ["device", "inode"]
                        .iter()
                        .all(|key| identity.get(*key).and_then(Value::as_u64).is_some())
                    && ["ecid", "macAddress"]
                        .iter()
                        .all(|key| text(identity.get(*key)).is_some_and(|value| !value.is_empty()))
            })
        {
            return Err(
                "Prepared bases require tools_root, exact disk identity and tool manifest".into(),
            );
        }
        if !profile.contains_key("image") {
            return Ok(None);
        }
    }
    text(profile.get("image"))
        .filter(|value| {
            value.rsplit_once("@sha256:").is_some_and(|(prefix, hash)| {
                !prefix.is_empty()
                    && !prefix.chars().any(char::is_whitespace)
                    && lower_hex(hash, &[64])
            })
        })
        .map(Some)
        .ok_or_else(|| "VM images require an immutable digest or a verified prepared base".into())
}

pub(crate) fn tart_resources(profile: &Table) -> Check<()> {
    for (key, min, max) in [("cpu", 1, 14), ("memory", 1024, 32768)] {
        if !profile
            .get(key)
            .and_then(Value::as_u64)
            .is_some_and(|value| (min..=max).contains(&value))
        {
            return Err(format!("Tart {key} must be an integer between {min} and {max}").into());
        }
    }
    Ok(())
}

pub(crate) fn windows_machine(profile: &Table) -> Check<()> {
    if !text(profile.get("home"))
        .is_some_and(|home| !home.contains('\0') && Path::new(home).is_absolute())
    {
        return Err("Designated Windows VM home must be absolute".into());
    }
    let dedicated = boolean(profile.get("dedicated"), "Windows dedicated")?;
    if !text(profile.get("vm_name")).is_some_and(|name| {
        !name.trim().is_empty()
            && !name.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}')
            && (name.starts_with("vm-runner-") || dedicated)
    }) {
        return Err(
            "Select an explicitly designated CI VM; custom names require dedicated = true".into(),
        );
    }
    let canonical =
        |value: &str| uuid(value) && !value.bytes().any(|byte| byte.is_ascii_uppercase());
    if !text(profile.get("vm_id")).is_some_and(canonical)
        || !text(profile.get("baseline"))
            .and_then(|value| value.strip_prefix('{')?.strip_suffix('}'))
            .is_some_and(canonical)
    {
        return Err("Explicit designated VM and baseline UUIDs are required".into());
    }
    guest_env(profile.get("environment"), true)?;
    if !positive(profile.get("os_build")) {
        return Err("Windows os_build must be a positive integer".into());
    }
    Ok(())
}

fn path_overlap(a: &str, b: &str) -> bool {
    let a = a.to_lowercase();
    let b = b.to_lowercase();
    a == b
        || a.strip_prefix(&b)
            .is_some_and(|suffix| suffix.starts_with('\\'))
        || b.strip_prefix(&a)
            .is_some_and(|suffix| suffix.starts_with('\\'))
}

pub(crate) fn windows_profile(host: &Table, profile: &Table) -> Check<Table> {
    if !text(host.get("prlctl")).is_some_and(|path| Path::new(path).is_absolute()) {
        return Err("Parallels executable must be absolute".into());
    }
    windows_machine(profile)?;
    let mut paths = Table::new();
    for key in REQUIRED_WINDOWS_PATHS.iter().chain(OPTIONAL_WINDOWS_PATHS) {
        if OPTIONAL_WINDOWS_PATHS.contains(key) && !profile.contains_key(*key) {
            continue;
        }
        let path = windows_path(profile.get(*key)).map_err(|error| prefix(error, key))?;
        paths.insert(key.to_string(), Value::String(path));
    }
    let work = paths["work_root"].as_str().unwrap();
    let workspace = paths["workspace_root"].as_str().unwrap();
    if path_overlap(work, workspace) {
        return Err("Windows work and workspace roots must not overlap".into());
    }
    for key in std::iter::once(&"python").chain(OPTIONAL_WINDOWS_PATHS) {
        let Some(path) = text(paths.get(*key)) else {
            continue;
        };
        if matches!(*key, "python" | "git")
            && !path
                .rsplit_once('\\')
                .and_then(|(_, name)| name.rsplit_once('.'))
                .is_some_and(|(stem, suffix)| {
                    !stem.is_empty() && suffix.eq_ignore_ascii_case("exe")
                })
        {
            return Err(format!("{key}: Windows tools require an absolute .exe path").into());
        }
        if path_overlap(path, work) || path_overlap(path, workspace) {
            return Err(
                format!("{key}: Windows tools must not overlap work or workspace roots").into(),
            );
        }
    }
    guest_paths(profile.get("path"), true)?;
    for key in ["boot_timeout", "job_timeout"] {
        if profile.get(key).is_some_and(|value| {
            !value
                .as_u64()
                .is_some_and(|value| (1..=86400).contains(&value))
        }) {
            return Err(format!(
                "{key}: Windows execution deadlines must be integers from 1 to 86400 seconds"
            )
            .into());
        }
    }
    Ok(paths)
}

fn repository_name(name: &str) -> bool {
    crate::source_manifest::github_repository(&format!("https://github.com/{name}.git")).is_some()
}

fn workflow_path(path: &str) -> bool {
    path.strip_prefix(".github/workflows/")
        .and_then(|name| {
            name.strip_suffix(".yaml")
                .or_else(|| name.strip_suffix(".yml"))
        })
        .is_some_and(|stem| {
            !stem.is_empty()
                && stem
                    .chars()
                    .all(|c| c.is_alphanumeric() || "_.-".contains(c))
        })
}

pub(crate) fn validate(config: &Value) -> Check<Value> {
    let config = table(
        Some(config),
        "configuration",
        &["host", "profiles", "repositories", "runner"],
    )?;
    let fields = [
        HOST_PATHS,
        HOST_LABELS,
        &[
            "tart_volume_uuid",
            "poll_seconds",
            "windows_source_helper_sha256",
        ],
    ]
    .concat();
    let host = table(config.get("host"), "host", &fields)?;
    let profiles = table(config.get("profiles"), "profiles", &[])?;
    let empty = Value::Object(Table::new());
    let repositories = table(
        Some(config.get("repositories").unwrap_or(&empty)),
        "repositories",
        &[],
    )?;
    let runner = table(
        Some(config.get("runner").unwrap_or(&empty)),
        "runner",
        &["macos", "windows"],
    )?;
    let mut required = vec!["state"];
    for (name, profile) in profiles {
        let profile = table(Some(profile), &format!("profiles.{name}"), &[])?;
        match text(profile.get("provider")) {
            Some("tart") => required.extend(["tart_home", "tart"]),
            Some("parallels") => required.push("prlctl"),
            _ => return Err(format!("profiles.{name}.provider must be tart or parallels").into()),
        }
    }
    for name in HOST_PATHS {
        if host.contains_key(*name) {
            if !absolute(host.get(*name)) {
                return Err(format!("host.{name} must be an absolute path without '..'").into());
            }
        } else if required.contains(name) {
            return Err(format!("host.{name} is required for the configured VM providers").into());
        }
    }
    if (host.contains_key("windows_source_helper")
        || host.contains_key("windows_source_helper_sha256"))
        && (!host.contains_key("windows_source_helper")
            || !digest(host.get("windows_source_helper_sha256")))
    {
        return Err("Set host.windows_source_helper and a lowercase SHA-256 in host.windows_source_helper_sha256 together".into());
    }
    let mut host_updates = Table::new();
    if let Some(volume) = host.get("tart_volume_uuid") {
        if !host.contains_key("tart_home") {
            return Err("host.tart_volume_uuid requires an explicit host.tart_home".into());
        }
        let volume = volume
            .as_str()
            .filter(|value| uuid(value))
            .ok_or("host.tart_volume_uuid must be an APFS volume UUID")?;
        host_updates.insert(
            "tart_volume_uuid".into(),
            Value::String(volume.to_uppercase()),
        );
    }
    for label in HOST_LABELS {
        if host.get(*label).is_some_and(|value| {
            !value.as_str().is_some_and(|value| {
                (1..=64).contains(&value.len())
                    && value.as_bytes()[0].is_ascii_alphanumeric()
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            })
        }) {
            return Err(
                format!("host.{label} must be a label of at most 64 ASCII characters").into(),
            );
        }
    }
    let fields = [
        REPOSITORY_IDENTITY_FIELDS,
        &[
            "enabled",
            "workflows",
            "profiles",
            "collect_artifacts",
            "sources",
            "source_manifest",
        ],
    ]
    .concat();
    for (repository, identity) in repositories {
        let key = format!("repositories.{repository}");
        let identity_table = table(Some(identity), &key, &fields)?;
        if !repository_name(repository) {
            return Err("Invalid repository".into());
        }
        let enabled = boolean(identity_table.get("enabled"), &format!("{key}.enabled"))?;
        if !positive(identity_table.get("id")) {
            return Err(format!("{key}.id must be a positive integer").into());
        }
        repository_policy(identity)?;
        if !identity_table
            .get("workflows")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                !items.is_empty()
                    && items
                        .iter()
                        .all(|path| path.as_str().is_some_and(workflow_path))
            })
        {
            return Err(format!("{key}.workflows must list explicit workflow paths").into());
        }
        if !identity_table
            .get("profiles")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                (!enabled || !items.is_empty())
                    && items.iter().all(|value| {
                        value
                            .as_str()
                            .is_some_and(|name| profiles.contains_key(name))
                    })
            })
        {
            return Err(format!("{key}.profiles must list provisioned profiles").into());
        }
        if identity_table.contains_key("source_manifest") || identity_table.contains_key("sources")
        {
            let manifest = text(identity_table.get("source_manifest"))
                .filter(|name| *name != ".")
                .ok_or("Source manifest must be a workspace-relative file path")?;
            crate::archive::workspace::reject_private_name(manifest)?;
            let sources = table(
                identity_table.get("sources"),
                &format!("{key}.sources"),
                &[],
            )?;
            if sources.is_empty() {
                return Err("A source manifest requires enrolled repositories".into());
            }
            for (source, expected) in sources {
                let expected_table = table(
                    Some(expected),
                    &format!("{key}.sources.{source}"),
                    REPOSITORY_IDENTITY_FIELDS,
                )?;
                if !repository_name(source) || !positive(expected_table.get("id")) {
                    return Err(
                        "Dependency sources require repository names and positive IDs".into(),
                    );
                }
                repository_policy(expected)?;
            }
        }
        if boolean(
            identity_table.get("collect_artifacts"),
            "Artifact collection must be explicitly",
        )
        .is_err()
        {
            return Err("Artifact collection must be explicitly true or false".into());
        }
    }
    seconds(host.get("poll_seconds"), "host.poll_seconds", 5., 3600.)?;
    for name in ["macos", "windows"] {
        if let Some(asset) = runner.get(name) {
            let key = format!("runner.{name}");
            let asset = table(Some(asset), &key, &["url", "sha256"])?;
            if !text(asset.get("url")).is_some_and(|url| {
                url.starts_with("https://github.com/actions/runner/releases/download/")
            }) || !digest(asset.get("sha256"))
            {
                return Err(
                    format!("{key} requires an official runner URL and SHA-256 digest").into(),
                );
            }
        }
    }
    let mut profile_updates = Table::new();
    for (name, profile) in profiles {
        let key = format!("profiles.{name}");
        let windows = profile["provider"] == "parallels";
        let fields = [
            PROFILE_FIELDS,
            if windows { WINDOWS_FIELDS } else { TART_FIELDS },
        ]
        .concat();
        let profile = table(Some(profile), &key, &fields)?;
        if !name.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        }) {
            return Err("Invalid profile name".into());
        }
        boolean(profile.get("enabled"), &format!("{key}.enabled"))?;
        if let Some(environment) = profile.get("environment") {
            table(Some(environment), &format!("{key}.environment"), &[])?;
        }
        if let Some(prepared) = profile.get("prepared_base") {
            table(
                Some(prepared),
                &format!("{key}.prepared_base"),
                &["name", "image", "identity", "manifest_sha256"],
            )?;
        }
        if windows {
            if !absolute(profile.get("home")) {
                return Err(format!("{key}.home must be an absolute path without '..'").into());
            }
            profile_updates.insert(
                name.clone(),
                Value::Object(windows_profile(host, profile).map_err(|error| prefix(error, &key))?),
            );
        } else {
            let validate = || -> Check<()> {
                tart_source(profile)?;
                tart_resources(profile)?;
                guest_paths(profile.get("path"), false)?;
                guest_env(profile.get("environment"), false)?;
                Ok(())
            };
            validate().map_err(|error| prefix(error, &key))?;
            for timeout in ["boot_timeout", "job_timeout"] {
                seconds(
                    profile.get(timeout),
                    &format!("{key}.{timeout}"),
                    1.,
                    86400.,
                )?;
            }
        }
    }
    for identity in repositories
        .values()
        .filter(|identity| identity["enabled"] == true)
    {
        for name in identity["profiles"].as_array().unwrap() {
            let name = name.as_str().unwrap();
            let profile = &profiles[name];
            let platform = if profile["provider"] == "parallels" {
                "windows"
            } else {
                "macos"
            };
            if !runner.contains_key(platform) {
                return Err(format!(
                    "Enabled Actions profiles require a pinned {platform} runner archive"
                )
                .into());
            }
            if platform == "windows"
                && identity.get("source_manifest").is_some()
                && profile.get("git").is_none()
            {
                return Err(format!(
                    "profiles.{name}.git is required to install offline Git sources"
                )
                .into());
            }
        }
    }
    Ok(json!({"host": host_updates, "profiles": profile_updates}))
}

pub(crate) fn command(request: Value) -> Check<Value> {
    let [action, value] = request
        .as_array()
        .and_then(|items| <&[Value; 2]>::try_from(items.as_slice()).ok())
        .ok_or("Expected a configuration policy request")?;
    Ok(match action.as_str() {
        Some("load") => validate(value)?,
        Some("repository") => {
            let (branch, private, events) = repository_policy(value)?;
            json!([branch, private, events])
        }
        Some("windows-path") => json!(windows_path(Some(value))?),
        Some("posix-paths") => json!(guest_paths(Some(value), false)?),
        Some("windows-paths") => json!(guest_paths(Some(value), true)?),
        Some("posix-environment") => Value::Object(guest_env(Some(value), false)?),
        Some("windows-environment") => Value::Object(guest_env(Some(value), true)?),
        Some("windows-overrides") => Value::Object(normalized_env(Some(value), true)?),
        Some("reserved-environment") => {
            reject_reserved(value.as_object().ok_or("Expected guest environment")?)?;
            Value::Null
        }
        Some("guest-metadata") => Value::Object(guest_metadata(
            value.as_object().ok_or("Expected guest metadata")?,
        )?),
        Some("windows-tool-path") => json!(windows_tool_path(
            value.as_object().ok_or("Expected a Windows profile")?
        )?),
        Some("windows-execution") => windows_execution(value)?,
        Some("tart-source") => json!(tart_source(
            value.as_object().ok_or("Expected a Tart profile")?
        )?),
        Some("tart-resources") => {
            tart_resources(value.as_object().ok_or("Expected a Tart profile")?)?;
            Value::Null
        }
        Some("windows-machine") => {
            windows_machine(value.as_object().ok_or("Expected a Windows profile")?)?;
            Value::Null
        }
        Some("windows-profile") => {
            let host = value["host"].as_object().ok_or("Expected host settings")?;
            let profile = value["profile"]
                .as_object()
                .ok_or("Expected a Windows profile")?;
            Value::Object(windows_profile(host, profile)?)
        }
        _ => return Err("Unknown configuration policy command".into()),
    })
}
