//! Direct local verification for an independent Git workspace.

use crate::{Check, archive, cli_policy, local_plan, workspace_command};
use serde_json::{Map, Value, json};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub(crate) const USAGE: &str = r#"Usage: vm-runner --config PATH verify-workspace PROFILE --workspace PATH --results PATH [OPTIONS] -- COMMAND [ARGUMENTS ...]

Options:
  --timeout SECONDS             Guest command timeout (1..86400 seconds)
  --maximum-bytes BYTES         Source, dependency archive and stdin limit (1..67108864 bytes)
  --expect-content-sha256 SHA   Require captured source content digest before boot
  --expect-snapshot-sha256 SHA  Require a Tart source snapshot digest before boot
  --sources PATH                Offline Git source ZIP
  --source-manifest PATH        Workspace-relative file pinning the repositories in --sources
  --announce-job-directory     Print active job state directory before VM creation
  --guest-offline               Disconnect Tart Ethernet while retaining its agent
  --guest-stdin FILE            Send a regular local file to Tart guest standard input
  -h, --help                    Show usage"#;

#[derive(Default)]
struct Arguments {
    profile: Option<String>,
    workspace: Option<PathBuf>,
    results: Option<PathBuf>,
    timeout: Option<Value>,
    maximum_bytes: Option<Value>,
    sources: Option<PathBuf>,
    source_manifest: Option<String>,
    expect_content: Option<String>,
    expect_snapshot: Option<String>,
    announce: bool,
    offline: bool,
    guest_stdin: Option<PathBuf>,
    argv: Vec<String>,
}

fn string(value: OsString) -> Check<String> {
    value
        .into_string()
        .map_err(|_| "Expected UTF-8 argument".into())
}

fn integer(value: OsString, option: &str) -> Check<Value> {
    let value = string(value)?;
    let number: i64 = value
        .parse()
        .map_err(|_| format!("{option} requires an integer"))?;
    Ok(json!(number))
}

fn parse(arguments: &[OsString]) -> Check<Option<Arguments>> {
    let mut options = Arguments::default();
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        let mut parts = argument.as_bytes().splitn(2, |byte| *byte == b'=');
        let flag = parts.next().expect("option name");
        let inline = parts.next();
        let mut value = || {
            inline
                .map(|value| OsString::from_vec(value.to_vec()))
                .or_else(|| arguments.next().cloned())
                .ok_or_else(|| format!("{} requires a value", String::from_utf8_lossy(flag)))
        };
        match flag {
            b"-h" | b"--help" if inline.is_none() => return Ok(None),
            b"--" if inline.is_none() => {
                options.argv = arguments.cloned().map(string).collect::<Check<_>>()?;
                break;
            }
            b"--workspace" => options.workspace = Some(value()?.into()),
            b"--results" => options.results = Some(value()?.into()),
            b"--timeout" => options.timeout = Some(integer(value()?, "--timeout")?),
            b"--maximum-bytes" => {
                options.maximum_bytes = Some(integer(value()?, "--maximum-bytes")?)
            }
            b"--sources" => options.sources = Some(value()?.into()),
            b"--source-manifest" => options.source_manifest = Some(string(value()?)?),
            b"--expect-content-sha256" => options.expect_content = Some(string(value()?)?),
            b"--expect-snapshot-sha256" => options.expect_snapshot = Some(string(value()?)?),
            b"--announce-job-directory" if inline.is_none() => options.announce = true,
            b"--guest-offline" if inline.is_none() => options.offline = true,
            b"--guest-stdin" => options.guest_stdin = Some(value()?.into()),
            _ if argument.as_bytes().starts_with(b"-") => {
                return Err(format!("Unexpected verify-workspace argument {argument:?}").into());
            }
            _ if options.profile.is_none() => options.profile = Some(string(argument.clone())?),
            _ => {
                options.argv = std::iter::once(argument)
                    .chain(arguments)
                    .cloned()
                    .map(string)
                    .collect::<Check<_>>()?;
                break;
            }
        }
    }
    if options.profile.is_none() || options.workspace.is_none() || options.results.is_none() {
        return Err("verify-workspace requires PROFILE, --workspace and --results".into());
    }
    if options.argv.is_empty() {
        return Err("An explicit guest command argv is required".into());
    }
    Ok(Some(options))
}

fn workspace_root(path: &Path) -> Check<PathBuf> {
    let root = path
        .canonicalize()
        .map_err(|error| format!("--workspace: {}: {error}", path.display()))?;
    match root.join(".git").symlink_metadata() {
        Ok(_) => Ok(root),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(
            "--workspace: Select the root of a Git worktree (the directory containing .git)".into(),
        ),
        Err(error) => Err(format!("--workspace: {error}").into()),
    }
}

fn results_root(path: &Path, workspace: &Path) -> Check<PathBuf> {
    if let Ok(info) = path.symlink_metadata()
        && (!info.is_dir() || info.file_type().is_symlink())
    {
        return Err("Result path collides with existing data".into());
    }
    let absolute = std::path::absolute(path)?;
    // Resolve aliases of the existing ancestor even when results are not yet created.
    let mut ancestor = absolute.as_path();
    let mut tail = Vec::new();
    let mut resolved = loop {
        match ancestor.canonicalize() {
            Ok(path) => break path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                tail.push(ancestor.file_name().ok_or("Invalid result path")?);
                ancestor = ancestor.parent().ok_or("Invalid result path")?;
            }
            Err(error) => return Err(error.into()),
        }
    };
    for name in tail.into_iter().rev() {
        resolved.push(name);
    }
    if resolved.starts_with(workspace) || workspace.starts_with(&resolved) {
        return Err("Result and source directories must not overlap".into());
    }
    Ok(resolved)
}

fn private_file(path: &Path) -> Check<fs::File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

fn preflight(
    options: &Arguments,
    profile: &Value,
    windows: bool,
    timeout: &Value,
    limit: &Value,
) -> Check<Value> {
    let mut fields = Map::new();
    for key in ["provider", "path", "environment", "tools_root", "git"] {
        if let Some(value) = profile.get(key) {
            fields.insert(key.into(), value.clone());
        }
    }
    let request = json!({
        "windows": windows,
        "argv": options.argv,
        "profile": fields,
        "timeout": timeout,
        "maximumBytes": limit,
        "sources": options.sources.is_some(),
        "sourceManifest": options.source_manifest.is_some(),
        "expectContentSha256": options.expect_content,
        "expectSnapshotSha256": options.expect_snapshot,
        "guestOffline":options.offline,
        "guestStdin":options.guest_stdin.is_some(),
    });
    let mut response = Vec::new();
    workspace_command::validate(serde_json::to_vec(&request)?.as_slice(), &mut response)?;
    Ok(serde_json::from_slice(&response)?)
}

fn capture_stdin(path: &Path, staged: &Path, limit: u64) -> Check<Value> {
    let mut file = private_file(staged)?;
    let evidence = archive::capture_file(path, limit, &mut file).map_err(|error| {
        format!(
            "--guest-stdin: {}",
            error.to_string().trim_start_matches("Input capture ")
        )
    })?;
    file.set_permissions(fs::Permissions::from_mode(0o400))?;
    file.sync_all()?;
    Ok(evidence)
}

fn capture(
    options: &Arguments,
    root: &Path,
    staging: &Path,
    limit: u64,
    windows: bool,
) -> Check<Value> {
    let info = root.metadata()?;
    let mut request = json!({
        "root": [info.dev(), info.ino()],
        "expectContentSha256": options.expect_content,
        "expectSnapshotSha256": options.expect_snapshot,
    });
    if let Some(manifest) = &options.source_manifest {
        request["sourceManifest"] = json!(manifest);
    }
    let source_zip = options.sources.as_ref().map(fs::canonicalize).transpose()?;
    let format = if windows { "zip" } else { "tar" };
    let archive_path = staging.join("workspace.archive");
    let archive = private_file(&archive_path)?;
    let mut output = Vec::new();
    archive::direct_workspace::prepare(
        root,
        staging,
        limit,
        format,
        source_zip.as_deref(),
        serde_json::to_vec(&request)?.as_slice(),
        &mut output,
    )?;
    let count = u32::from_be_bytes(
        output
            .get(..4)
            .ok_or("Invalid workspace capture receipt")?
            .try_into()?,
    );
    let mut evidence: Value = serde_json::from_slice(&output[4..])?;
    if evidence["source"]["archive"]["bytes"].as_u64() != Some(archive.metadata()?.len()) {
        return Err("Workspace source archive size differs from its receipt".into());
    }
    archive.set_permissions(fs::Permissions::from_mode(0o400))?;
    archive.sync_all()?;
    if source_zip.is_some() {
        let source = evidence["sourceReceipt"]
            .as_object_mut()
            .ok_or("Invalid offline source receipt")?;
        if source
            .get("manifest")
            .and_then(Value::as_array)
            .map(Vec::len)
            != Some(count as usize)
        {
            return Err("Offline source receipt differs from captured manifest".into());
        }
        source.remove("stagedIdentity");
    } else if count != 0 {
        return Err("Unexpected offline source receipt".into());
    }
    Ok(evidence)
}

fn plan(
    options: &Arguments,
    prepared: Value,
    capture: Value,
    input: Option<Value>,
    staging: &Path,
    windows: bool,
    timeout: Value,
) -> Check<Value> {
    let source = &capture["source"];
    let archive = &source["archive"];
    let selection = &source["sourceFiles"];
    let sources = &capture["sourceReceipt"];
    let mut workspace = json!({"kind":"direct-workspace", "profile":options.profile, "command":options.argv, "source":source});
    let mut job = json!({
        "schema":1,
        "prefix":"workspace-",
        "context":{"kind":"direct-workspace","profile":options.profile},
        "source":{"kind":archive["format"],"path":staging.join("workspace.archive"),"bytes":archive["bytes"],"sha256":archive["sha256"]},
        "announceJobDirectory":options.announce,
        "guestOffline":options.offline,
        "digestOwnerIdentity":input.is_some(),
        "collect":if windows { json!({"kind":"windows"}) } else { json!({"kind":"tart","root":"artifacts","maximumBytes":archive::MAXIMUM_BYTES}) },
    });
    if !sources.is_null() {
        workspace["sources"] = sources.clone();
        job["gitSources"] = json!({"path":staging.join("sources.zip"),"bytes":sources["bytes"],"sha256":sources["sha256"],"manifestSha256":sources["manifestSHA256"]});
    }
    if let Some(input) = input {
        workspace["commandInput"] = input.clone();
        job["commandInput"] = json!({"path":staging.join("command.stdin"),"bytes":input["bytes"],"sha256":input["sha256"]});
    }
    let request = json!({
        "windows":windows,
        "argv":options.argv,
        "paths":prepared["paths"],
        "environment":prepared["environment"],
        "toolsRoot":prepared["toolsRoot"],
        "workspace":"{workspace}",
        "artifacts":"{artifacts}",
        "directory":"{work}",
        "lease":"{lease}",
        "sourceCommit":source["commit"],
        "sourceFingerprint":source["contentSha256"],
        "selectionFile":selection["file"],
        "selectionSha256":selection["sha256"],
        "sources":!sources.is_null(),
    });
    job["workspace"] = workspace;
    job["steps"] = json!([workspace_command::native_step(
        request,
        timeout,
        options.guest_stdin.is_some()
    )?]);
    Ok(job)
}

pub(crate) fn run(
    config_path: &Path,
    arguments: &[OsString],
    mut output: impl Write,
) -> Check<ExitCode> {
    let Some(options) = parse(arguments)? else {
        writeln!(output, "{USAGE}")?;
        return Ok(ExitCode::SUCCESS);
    };
    let config = cli_policy::load_file(config_path, "verify-workspace")
        .map_err(|error| format!("--config: {error}"))?["config"]
        .clone();
    let profile_name = options.profile.as_deref().unwrap();
    let profiles = config["profiles"]
        .as_object()
        .ok_or("Missing configured profiles")?;
    let profile = profiles.get(profile_name).ok_or_else(|| {
        let names = profiles
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let names = if names.is_empty() { "none" } else { &names };
        format!("Unknown VM profile '{profile_name}' (configured profiles: {names})")
    })?;
    let windows = profile["provider"] == "parallels";
    let timeout = options
        .timeout
        .clone()
        .unwrap_or_else(|| profile.get("job_timeout").cloned().unwrap_or(json!(3600)));
    let limit = options
        .maximum_bytes
        .clone()
        .unwrap_or(json!(archive::MAXIMUM_BYTES));
    let root = workspace_root(options.workspace.as_deref().unwrap())?;
    let results = results_root(options.results.as_deref().unwrap(), &root)?;
    let prepared = preflight(&options, profile, windows, &timeout, &limit)?;
    let limit = limit.as_u64().ok_or("Invalid workspace size limit")?;
    let temporary = tempfile::Builder::new()
        .prefix("workspace-source-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let staging = temporary.path().canonicalize()?;
    if staging.starts_with(&root) {
        return Err(
            "Workspace capture requires temporary storage outside the source directory".into(),
        );
    }
    let input = options
        .guest_stdin
        .as_ref()
        .map(|path| capture_stdin(path, &staging.join("command.stdin"), limit))
        .transpose()?;
    let capture = capture(&options, &root, &staging, limit, windows)?;
    let plan = plan(
        &options, prepared, capture, input, &staging, windows, timeout,
    )?;
    local_plan::run_value(config, profile_name, &results, plan, output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::process::Command;

    fn args(arguments: &[&str]) -> Arguments {
        parse(&arguments.iter().map(OsString::from).collect::<Vec<_>>())
            .unwrap()
            .unwrap()
    }

    fn git(root: &Path, arguments: &[&str]) {
        assert!(
            Command::new("/usr/bin/git")
                .current_dir(root)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", root.parent().unwrap())
                .args(arguments)
                .status()
                .unwrap()
                .success()
        );
    }

    fn workspace() -> (tempfile::TempDir, PathBuf) {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap().join("source");
        fs::create_dir(&root).unwrap();
        git(
            &root,
            &["init", "--quiet", "--template=", "--object-format=sha1"],
        );
        fs::write(root.join("script.txt"), "committed bytes").unwrap();
        git(&root, &["add", "script.txt"]);
        git(
            &root,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.com",
                "commit",
                "--quiet",
                "--no-gpg-sign",
                "-m",
                "fixture",
            ],
        );
        fs::write(root.join("script.txt"), "dirty bytes").unwrap();
        (temporary, root)
    }

    #[test]
    fn direct_plan_preserves_source_receipt_and_literal_guest_argv() -> Check<()> {
        let (temporary, root) = workspace();
        for windows in [false, true] {
            let command = if windows {
                "{tools_root}\\test.exe"
            } else {
                "{tools_root}/test"
            };
            let mut options = args(&[
                "fixture",
                "--workspace",
                "src",
                "--results=results",
                "--timeout",
                "25",
                "--announce-job-directory",
                "--",
                command,
                "",
                "$(literal); &",
                "{other}",
                "{workspace}",
            ]);
            options.guest_stdin = (!windows).then(|| temporary.path().join("guest input"));
            let profile = if windows {
                json!({"provider":"parallels","tools_root":r"C:\Tools","path":[r"C:\Extra"],"environment":{"CUSTOM":"{workspace}"}})
            } else {
                json!({"provider":"tart","tools_root":"/tools","path":["/explicit/bin"],"environment":{"CUSTOM":"{workspace}"}})
            };
            let prepared = preflight(
                &options,
                &profile,
                windows,
                &json!(25),
                &json!(archive::MAXIMUM_BYTES),
            )?;
            let scratch = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(temporary.path())?;
            let staging = scratch.path().canonicalize()?;
            let captured = capture(&options, &root, &staging, archive::MAXIMUM_BYTES, windows)?;
            assert_eq!(captured["source"]["dirty"], true);
            let digest = crate::digest::hex_digest(&Sha256::digest(b"dirty bytes"));
            assert_eq!(captured["source"]["files"]["script.txt"]["sha256"], digest);
            let input = if let Some(path) = &options.guest_stdin {
                fs::write(path, b"")?;
                Some(capture_stdin(
                    path,
                    &staging.join("command.stdin"),
                    archive::MAXIMUM_BYTES,
                )?)
            } else {
                None
            };
            let job = plan(
                &options,
                prepared,
                captured.clone(),
                input,
                &staging,
                windows,
                json!(25),
            )?;
            assert_eq!(job["workspace"]["source"], captured["source"]);
            assert_eq!(job["workspace"]["command"], json!(options.argv));
            assert_eq!(job["announceJobDirectory"], true);
            assert_eq!(job["steps"][0]["stdin"], !windows);
            assert_eq!(job["steps"][0]["timeout"], 25);
            assert_eq!(job["steps"][0]["cwd"], "{workspace}");
            let environment = &job["steps"][0]["env"];
            assert_eq!(
                environment["VM_RUNNER_SOURCE_FINGERPRINT"],
                captured["source"]["contentSha256"]
            );
            assert_eq!(environment["VM_RUNNER_SOURCE_MANIFEST"], Value::Null);
            assert_eq!(environment["CUSTOM"], "{workspace}");
            let argv = job["steps"][0]["argv"].as_array().unwrap();
            assert_eq!(
                argv[argv.len() - 4..],
                [
                    json!(""),
                    json!("$(literal); &"),
                    json!("{other}"),
                    json!("{workspace}")
                ]
            );
            let archive = fs::File::open(staging.join("workspace.archive"))?;
            if windows {
                let mut zip = zip::ZipArchive::new(archive)?;
                let mut content = String::new();
                zip.by_name("script.txt")?.read_to_string(&mut content)?;
                assert_eq!(content, "dirty bytes");
                assert_eq!(
                    environment["VM_RUNNER_SOURCE_FILES"],
                    r"{workspace}\.vm-runner-source-files.json"
                );
                assert_eq!(job["collect"]["kind"], "windows");
            } else {
                let mut tar = tar::Archive::new(archive);
                let mut names = Vec::new();
                for entry in tar.entries()? {
                    names.push(entry?.path()?.into_owned());
                }
                assert!(names.contains(&PathBuf::from("source/script.txt")));
                assert!(names.contains(&PathBuf::from("source/.vm-runner-source-files.json")));
                assert_eq!(
                    environment["VM_RUNNER_SOURCE_FILES"],
                    "{workspace}/.vm-runner-source-files.json"
                );
                assert_eq!(
                    environment["PATH"],
                    "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
                );
                assert_eq!(job["workspace"]["commandInput"]["bytes"], 0);
                assert!(job["workspace"]["commandInput"].get("path").is_none());
                assert_eq!(job["digestOwnerIdentity"], true);
            }
        }
        Ok(())
    }

    #[test]
    fn verifies_direct_preflight_and_result_isolation_before_capture() -> Check<()> {
        let (temporary, root) = workspace();
        let profile = json!({"provider":"tart"});
        let mut options = args(&[
            "fixture",
            "--workspace",
            "src",
            "--results",
            "results",
            "--",
            "/usr/bin/true",
        ]);
        options.expect_content = Some("a".repeat(64));
        options.expect_snapshot = Some("b".repeat(64));
        assert!(
            preflight(
                &options,
                &profile,
                false,
                &json!(10),
                &json!(archive::MAXIMUM_BYTES)
            )
            .is_err()
        );
        options.expect_snapshot = None;
        let scratch = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(temporary.path())?;
        let error = capture(
            &options,
            &root,
            &scratch.path().canonicalize()?,
            archive::MAXIMUM_BYTES,
            false,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Workspace content SHA-256 differs"),
            "{error}"
        );
        assert!(results_root(&root.join("results"), &root).is_err());
        assert!(results_root(root.parent().unwrap(), &root).is_err());
        let alias = temporary.path().join("alias");
        std::os::unix::fs::symlink(&root, &alias)?;
        assert!(results_root(&alias.join("deeper/results"), &root).is_err());
        let results = root.with_file_name("other").join("deeper/results");
        assert_eq!(results_root(&results, &root)?, results);
        assert!(!results.exists());
        Ok(())
    }
}
