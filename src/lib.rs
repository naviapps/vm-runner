#![cfg(unix)]

mod archive;
mod archive_policy;
mod archive_writer;
mod cli_policy;
mod config;
mod digest;
mod github_policy;
mod github_runtime;
mod host_command;
mod parallels_rpc;
mod process_identity;
mod receipt;
mod runner_archive;
mod runner_cli;
mod source_git_pack;
mod source_manifest;
mod state_inventory;
mod state_journal;
mod tart_host;
mod tart_runtime;
mod windows_host_policy;
#[cfg(test)]
mod windows_source_upload;
mod workspace_command;

use receipt::Location;
use serde_json::Value;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub(crate) type Check<T> = Result<T, Box<dyn Error>>;

const HOST_ARCHIVE_PROTOCOL: &str = "56";

const USAGE: &str = r#"Usage: vm-runner-receipt JOB_OR_RECEIPT [OPTIONS]
       vm-runner-receipt --result-root DIRECTORY [OPTIONS]
       vm-runner-receipt --list-selected-source-v1 ROOT SELECTION_SHA256
       vm-runner-receipt --verify-selected-source-v1 ROOT COMMIT CONTENT_SHA256 SELECTION_SHA256 MAXIMUM_BYTES [GENERATED_DIRECTORY ...]
       vm-runner-receipt --write-source-zip-v1 MAXIMUM_BYTES
       vm-runner-receipt --install-tart-sources-v1 DIRECTORY EXACT_BYTES SHA256 < SOURCES_ZIP
       vm-runner-receipt --export-source-git-pack-v1 local ORIGIN_PATH DESTINATION REVISION
       vm-runner-receipt --export-source-git-pack-v1 github HTTPS_URL DESTINATION REVISION GH_EXECUTABLE
       vm-runner-receipt --export-source-git-packs-v1 DESTINATION < PLAN_JSON
       vm-runner-receipt --restore-tart-source-git-pack-v1 MIRROR REVISION SHA256 OFFSET SIZE POLICY_JSON < SOURCE_TAR
       vm-runner-receipt --prepare-source-git-pack-v1 mirror MIRROR REVISION SHA256 SIZE POLICY_JSON
       vm-runner-receipt --prepare-source-git-pack-v1 checkout CHECKOUT REVISION SHA256 SIZE POLICY_JSON [PROTECTED_DIRECTORY ...]
       vm-runner-receipt --prepare-guest-git-sources-v1 WORKSPACE < PLAN_JSON
       vm-runner-receipt --validate-committed-git-tree-v1 REPOSITORY REVISION
       vm-runner-receipt snapshot-workspace WORKSPACE [--maximum-bytes BYTES]
       vm-runner-receipt prepare-local-sources WORKSPACE --source-manifest PATH --repository URL=LOCAL_PATH ... --output SOURCES_ZIP
       vm-runner-receipt capture-gzip INPUT OUTPUT MAXIMUM_BYTES IDENTITY_JSON
       vm-runner-receipt restore-gzip INPUT OUTPUT SIZE SHA256

Summarize one existing local VM lease receipt without consulting the runner.

  --expect-commit SHA            Require a recorded workspace Git commit
  --expect-source-sha256 SHA     Require a workspace or uploaded source digest
  --require-success              Require finished state and exit 0
  --verify-artifact-archive       Verify the retained archive's size and digest
  --verify-artifact-member PATH   Verify one extracted file against its archive member
                                 Repeat to verify multiple files
  --diagnostics                  Include recorded VM phases and the log path
  -h, --help                     Show usage"#;

#[derive(Default)]
struct Options {
    expect_commit: Option<String>,
    expect_source_sha256: Option<String>,
    require_success: bool,
    verify_artifact_archive: bool,
    members: Vec<String>,
    diagnostics: bool,
}

fn parse(mut arguments: impl Iterator<Item = OsString>) -> Check<Option<(Location, Options)>> {
    let mut root = None;
    let mut exact = None;
    let mut options = Options::default();
    let mut positional_only = false;
    while let Some(argument) = arguments.next() {
        let (flag, inline) = match argument.to_str() {
            Some(word) if !positional_only => word
                .split_once('=')
                .map_or((word, None), |(flag, value)| (flag, Some(value))),
            _ => ("", None),
        };
        let mut value = || {
            inline
                .map(OsString::from)
                .or_else(|| arguments.next())
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match flag {
            "-h" | "--help" if inline.is_none() => return Ok(None),
            "--" if inline.is_none() => positional_only = true,
            "--result-root" => root = Some(PathBuf::from(value()?)),
            "--expect-commit" => {
                let supplied = value()?.into_string().ok();
                options.expect_commit = Some(
                    supplied
                        .filter(|commit| receipt::lower_hex(commit, &[40, 64]))
                        .ok_or("--expect-commit requires a full Git commit SHA")?,
                );
            }
            "--expect-source-sha256" => {
                let supplied = value()?.into_string().ok();
                options.expect_source_sha256 = Some(
                    supplied
                        .filter(|digest| receipt::lower_hex(digest, &[64]))
                        .ok_or("--expect-source-sha256 requires a full lowercase SHA-256 digest")?,
                );
            }
            "--require-success" if inline.is_none() => options.require_success = true,
            "--verify-artifact-archive" if inline.is_none() => {
                options.verify_artifact_archive = true
            }
            "--verify-artifact-member" => options.members.push(
                value()?
                    .into_string()
                    .map_err(|_| "Artifact member path is not UTF-8")?,
            ),
            "--diagnostics" if inline.is_none() => options.diagnostics = true,
            _ if flag.starts_with('-') => {
                return Err(format!("Unrecognized argument {flag}").into());
            }
            _ if exact.is_none() => exact = Some(PathBuf::from(argument)),
            _ => {
                return Err("Provide one job directory or lease.json, or use --result-root".into());
            }
        }
    }
    let location = match (exact, root) {
        (Some(path), None) => Location::Exact(path),
        (None, Some(path)) => Location::ResultRoot(path),
        _ => return Err("Provide one job directory or lease.json, or use --result-root".into()),
    };
    Ok(Some((location, options)))
}

fn inspect(location: Location, options: Options) -> Check<Value> {
    let receipt::Receipt {
        directory,
        mut summary,
        record,
    } = receipt::read(location)?;
    let source = &summary["source"];
    if let Some(expected) = options.expect_commit {
        let recorded = source["commit"].as_str();
        if recorded != Some(&expected) {
            let found = recorded.unwrap_or("no source commit");
            return Err(format!("Expected commit {expected}, found {found}").into());
        }
    }
    if let Some(expected) = options.expect_source_sha256 {
        let (field, recorded) = if record["backend"] == "parallels" {
            let archive = &summary["sourceArchive"];
            if archive["complete"] == false {
                return Err("Windows source archive upload is incomplete".into());
            }
            ("sourceArchive.sha256", archive["sha256"].as_str())
        } else {
            ("contentSha256", source["contentSha256"].as_str())
        };
        if recorded != Some(&expected) {
            let found = recorded.map_or_else(
                || "no source SHA-256".into(),
                |digest| format!("{field} {digest}"),
            );
            return Err(format!("Expected source SHA-256 {expected}, found {found}").into());
        }
    }
    if options.require_success && (summary["state"] != "finished" || summary["exitCode"] != 0) {
        let state = summary["state"].as_str().expect("validated receipt state");
        let code = &summary["exitCode"];
        return Err(format!("Local job recorded state {state} and exit {code}").into());
    }
    if options.diagnostics {
        summary["diagnostics"] = receipt::diagnostics(&directory, &record)?;
    }
    if options.verify_artifact_archive || !options.members.is_empty() {
        let (archive, members) = archive::verify(&directory, &record, &options.members)?;
        summary["artifactArchive"] = archive;
        if !options.members.is_empty() {
            summary["artifactMembers"] = Value::Array(members);
        }
    }
    Ok(summary)
}

fn workspace_limit(limit: &OsStr) -> Check<u64> {
    Ok(limit
        .to_str()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|limit| (1..=archive::MAXIMUM_BYTES).contains(limit))
        .ok_or("Invalid workspace size limit")?)
}

fn tart_tree_limit(limit: &OsStr) -> Check<u64> {
    Ok(limit
        .to_str()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|limit| *limit > 0)
        .ok_or("Invalid tree TAR size limit")?)
}

const SNAPSHOT_USAGE: &str =
    "Usage: vm-runner-receipt snapshot-workspace WORKSPACE [--maximum-bytes BYTES]";

fn snapshot_arguments(
    mut arguments: impl Iterator<Item = OsString>,
) -> Check<Option<(PathBuf, u64)>> {
    let mut source = None;
    let mut limit = archive::MAXIMUM_BYTES;
    let mut positional_only = false;
    while let Some(argument) = arguments.next() {
        let option = argument.to_str().filter(|_| !positional_only);
        match option {
            Some("-h" | "--help") => return Ok(None),
            Some("--") => positional_only = true,
            Some("--maximum-bytes") => {
                let value = arguments.next().ok_or("--maximum-bytes requires a value")?;
                limit = workspace_limit(&value)?;
            }
            Some(value) if value.starts_with("--maximum-bytes=") => {
                limit = workspace_limit(OsStr::new(&value["--maximum-bytes=".len()..]))?;
            }
            Some(option) if option.starts_with('-') => {
                return Err(format!("Unrecognized argument {option}").into());
            }
            _ if source.is_none() => source = Some(PathBuf::from(argument)),
            _ => return Err(SNAPSHOT_USAGE.into()),
        }
    }
    Ok(Some((source.ok_or(SNAPSHOT_USAGE)?, limit)))
}

fn run_receipt(arguments: impl ExactSizeIterator<Item = OsString>) -> Check<()> {
    let mut arguments = arguments.peekable();
    match arguments.peek().and_then(|argument| argument.to_str()) {
        Some("--load-config-v1") => {
            if arguments.len() != 1 {
                return Err("--load-config-v1 takes TOML in a JSON request on stdin".into());
            }
            return cli_policy::load(io::stdin().lock(), io::stdout().lock());
        }
        Some("--launch-agent-v1") => {
            if arguments.len() != 1 {
                return Err("--launch-agent-v1 takes a JSON request on stdin".into());
            }
            return cli_policy::launch_agent(io::stdin().lock(), io::stdout().lock());
        }
        Some("--config-policy-v1") => {
            if arguments.len() != 1 {
                return Err("--config-policy-v1 takes no arguments".into());
            }
            let request = serde_json::from_reader(io::stdin().lock())?;
            let response = config::command(request)?;
            serde_json::to_writer(io::stdout().lock(), &response)?;
            return Ok(());
        }
        Some("--tart-host-v1") => return tart_host::command(arguments.skip(1)),
        Some("--tart-runtime-v1") => return tart_runtime::command(arguments.skip(1)),
        Some("--state-journal-v1") => return state_journal::command(arguments.skip(1)),
        Some("--parallels-rpc-v1") => {
            arguments.next();
            let fd = arguments
                .next()
                .and_then(|argument| argument.into_string().ok())
                .filter(|argument| {
                    !argument.is_empty() && argument.bytes().all(|byte| byte.is_ascii_digit())
                })
                .and_then(|argument| argument.parse::<i32>().ok())
                .filter(|fd| *fd > 2)
                .ok_or("Expected Parallels RPC status descriptor")?;
            if arguments.next().is_some() {
                return Err("Unexpected Parallels RPC argument".into());
            }
            return parallels_rpc::command(fd);
        }
        Some("--runner-archive-v1") => return runner_archive::command(arguments.skip(1)),
        Some("--windows-host-policy-v1") => {
            if arguments.len() != 1 {
                return Err("--windows-host-policy-v1 takes a JSON request on stdin".into());
            }
            return windows_host_policy::command(io::stdin().lock(), io::stdout().lock());
        }
        Some("--github-runtime-v1") => {
            if arguments.len() != 1 {
                return Err("--github-runtime-v1 takes JSON on stdin".into());
            }
            return github_runtime::command(io::stdin().lock(), io::stdout().lock());
        }
        Some("--github-policy-v1") => {
            arguments.next();
            let operation = arguments.next().ok_or("Expected GitHub policy operation")?;
            if arguments.next().is_some() {
                return Err("Unexpected GitHub policy argument".into());
            }
            return github_policy::command(
                operation
                    .to_str()
                    .ok_or("Expected GitHub policy operation")?,
                io::stdin().lock(),
                io::stdout().lock(),
            );
        }
        Some("prepare-local-sources") => {
            return archive::sources::local::command(arguments.skip(1), io::stdout().lock());
        }
        Some("--prepare-local-source-zip-v1") => {
            return archive::sources::local::prepare_managed(
                arguments.skip(1),
                io::stdin().lock(),
                io::stdout().lock(),
            );
        }
        Some("--validate-source-manifest-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [manifest] = args.as_slice() else {
                return Err("--validate-source-manifest-v1 requires MANIFEST".into());
            };
            return archive::workspace::reject_private_name(
                manifest.to_str().ok_or("Source manifest must be UTF-8")?,
            );
        }
        Some("--workspace-execution-plan-v1") => {
            if arguments.len() != 1 {
                return Err("--workspace-execution-plan-v1 takes a JSON request on stdin".into());
            }
            return workspace_command::command(io::stdin().lock(), io::stdout().lock());
        }
        Some("--workspace-preflight-v1") => {
            if arguments.len() != 1 {
                return Err("--workspace-preflight-v1 takes a JSON request on stdin".into());
            }
            return workspace_command::validate(io::stdin().lock(), io::stdout().lock());
        }
        Some("snapshot-workspace") => {
            if let Some((source, limit)) = snapshot_arguments(arguments.skip(1))? {
                let snapshot = archive::workspace::snapshot(&source, limit)?;
                let mut output = BufWriter::new(io::stdout().lock());
                serde_json::to_writer_pretty(&mut output, &snapshot)?;
                writeln!(output)?;
                output.flush()?;
            } else {
                println!("{SNAPSHOT_USAGE}");
            }
            return Ok(());
        }
        Some("--process-identity-v1") => {
            if arguments.len() != 1 {
                return Err("--process-identity-v1 takes a JSON request on stdin".into());
            }
            return process_identity::command(io::stdin().lock(), io::stdout().lock());
        }
        Some("--observe-host-v1") => {
            if arguments.len() != 1 {
                return Err("--observe-host-v1 takes a JSON request on stdin".into());
            }
            return state_inventory::observe(io::stdin().lock(), io::stdout().lock());
        }
        Some("--read-job-inventory-v1") => {
            arguments.next();
            let mut output = BufWriter::new(io::stdout().lock());
            if arguments
                .next_if(|argument| argument == "--protocol")
                .is_some()
            {
                writeln!(output, "{HOST_ARCHIVE_PROTOCOL}")?;
                output.flush()?;
            }
            return state_inventory::command(arguments, io::stdin().lock(), output);
        }
        Some("capture-gzip") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [input, output, limit, identity] = args.as_slice() else {
                return Err(
                    "capture-gzip requires INPUT OUTPUT MAXIMUM_BYTES IDENTITY_JSON".into(),
                );
            };
            let limit = limit
                .to_str()
                .and_then(|limit| limit.parse::<u64>().ok())
                .filter(|limit| *limit > 0)
                .ok_or("Expected a positive gzip input size limit")?;
            let identity = identity
                .to_str()
                .and_then(|identity| serde_json::from_str(identity).ok())
                .ok_or("Invalid gzip input identity")?;
            let receipt =
                archive::gzip::capture(Path::new(input), Path::new(output), limit, identity)?;
            writeln!(io::stdout().lock(), "{receipt}")?;
            return Ok(());
        }
        Some("restore-gzip") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [input, output, size, sha256] = args.as_slice() else {
                return Err("restore-gzip requires INPUT OUTPUT SIZE SHA256".into());
            };
            let size = size
                .to_str()
                .and_then(|size| size.parse::<u64>().ok())
                .filter(|size| *size > 0)
                .ok_or("Expected a positive expanded gzip size")?;
            let sha256 = sha256
                .to_str()
                .filter(|digest| receipt::lower_hex(digest, &[64]))
                .ok_or("Expected an expanded gzip SHA-256 in lowercase hexadecimal")?;
            return archive::gzip::restore(Path::new(input), Path::new(output), size, sha256);
        }
        Some("--list-selected-source-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [source, selection] = args.as_slice() else {
                return Err("--list-selected-source-v1 requires ROOT SELECTION_SHA256".into());
            };
            let selection = selection
                .to_str()
                .ok_or("Invalid source selection SHA-256")?;
            let names = archive::workspace::guest::list(Path::new(source), selection)?;
            writeln!(io::stdout().lock(), "{}", serde_json::to_string(&names)?)?;
            return Ok(());
        }
        Some("--verify-selected-source-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [source, commit, content, selection, limit, generated @ ..] = args.as_slice()
            else {
                return Err("--verify-selected-source-v1 requires ROOT COMMIT CONTENT_SHA256 SELECTION_SHA256 MAXIMUM_BYTES [GENERATED_DIRECTORY ...]".into());
            };
            let limit = limit
                .to_str()
                .and_then(|value| value.parse().ok())
                .ok_or("Invalid selected source size limit")?;
            let invalid = "Selected source arguments must be UTF-8";
            let [Some(commit), Some(content), Some(selection)] =
                [commit, content, selection].map(|value| value.to_str())
            else {
                return Err(invalid.into());
            };
            let generated = generated
                .iter()
                .map(|value| value.to_str().ok_or(invalid))
                .collect::<Result<Vec<_>, _>>()?;
            let verified = archive::workspace::guest::verify(
                Path::new(source),
                commit,
                content,
                selection,
                limit,
                &generated,
            )?;
            writeln!(io::stdout().lock(), "{verified}")?;
            return Ok(());
        }
        Some("--tart-extractor-protocol") => {
            if arguments.count() != 1 {
                return Err("--tart-extractor-protocol takes no arguments".into());
            }
            println!("{HOST_ARCHIVE_PROTOCOL}");
            return Ok(());
        }
        Some("--publish-windows-artifacts-v2") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [staging, name, size, expected] = args.as_slice() else {
                return Err(
                    "--publish-windows-artifacts-v2 requires STAGING NAME EXACT_BYTES SHA256"
                        .into(),
                );
            };
            let size = size
                .to_str()
                .and_then(|size| size.parse::<u64>().ok())
                .filter(|size| (1..=archive::MAXIMUM_BYTES).contains(size))
                .ok_or("Guest artifact exceeds size limit")?;
            let expected = expected
                .to_str()
                .filter(|digest| receipt::lower_hex(digest, &[64]))
                .ok_or("Unexpected Windows artifact collection checksum")?;
            return archive::publish_windows_artifacts(
                io::stdin().lock(),
                io::stdout().lock(),
                Path::new(staging),
                name,
                size,
                expected,
            );
        }
        Some("--collect-tart-v3") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [staging, root, limit] = args.as_slice() else {
                return Err("--collect-tart-v3 requires STAGING ROOT MAXIMUM_BYTES".into());
            };
            let root = root.to_str().ok_or("Guest artifact root is not UTF-8")?;
            let limit = limit
                .to_str()
                .and_then(|limit| limit.parse::<u64>().ok())
                .filter(|limit| *limit > 0)
                .ok_or("Invalid guest artifact size limit")?;
            let artifact =
                archive::collect_tart(io::stdin().lock(), Path::new(staging), root, limit)?;
            writeln!(io::stdout().lock(), "{artifact}")?;
            return Ok(());
        }
        Some("--publish-tart-collection-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let (staging, collection) = match args.as_slice() {
                [staging, root] => (
                    staging,
                    archive::TartCollection::Local(
                        root.to_str().ok_or("Guest artifact root is not UTF-8")?,
                    ),
                ),
                [staging, zip, name] if zip == "--zip" => {
                    (staging, archive::TartCollection::Hosted(name))
                }
                _ => {
                    return Err(
                        "--publish-tart-collection-v1 requires STAGING ROOT or STAGING --zip NAME"
                            .into(),
                    );
                }
            };
            let artifact = archive::publish_tart_collection(
                Path::new(staging),
                collection,
                io::stdin().lock(),
            )?;
            writeln!(io::stdout().lock(), "{artifact}")?;
            return Ok(());
        }
        Some("--publish-local-result-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [job, staging] = args.as_slice() else {
                return Err("--publish-local-result-v1 requires JOB STAGING".into());
            };
            return archive::local_result::publish(Path::new(job), Path::new(staging));
        }
        Some("--archive-tart-artifacts-v2") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [pending, limit] = args.as_slice() else {
                return Err("--archive-tart-artifacts-v2 requires OUTPUT MAXIMUM_BYTES".into());
            };
            let artifact = archive::archive_tart_artifacts(
                io::stdin().lock(),
                Path::new(pending),
                workspace_limit(limit)?,
            )?;
            writeln!(io::stdout().lock(), "{}", serde_json::json!(artifact))?;
            return Ok(());
        }
        Some("--snapshot-workspace-v3") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [source, limit] = args.as_slice() else {
                return Err("--snapshot-workspace-v3 requires SOURCE MAXIMUM_BYTES".into());
            };
            let captured = archive::workspace::snapshot_requested(
                Path::new(source),
                io::stdin().lock(),
                workspace_limit(limit)?,
            )?;
            let mut output = BufWriter::new(io::stdout().lock());
            serde_json::to_writer(&mut output, &captured)?;
            output.flush()?;
            return Ok(());
        }
        Some("--prepare-direct-workspace-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [root, staging, limit, format, source_zip @ ..] = args.as_slice() else {
                return Err("--prepare-direct-workspace-v1 requires ROOT STAGING MAXIMUM_BYTES FORMAT [SOURCE_ZIP]".into());
            };
            if source_zip.len() > 1 {
                return Err("Unexpected direct workspace argument".into());
            }
            return archive::direct_workspace::prepare(
                Path::new(root),
                Path::new(staging),
                workspace_limit(limit)?,
                format.to_str().ok_or("Invalid workspace archive format")?,
                source_zip.first().map(Path::new),
                io::stdin().lock(),
                BufWriter::new(io::stdout().lock()),
            );
        }
        Some("--prepare-workspace-v4") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [source, limit, format] = args.as_slice() else {
                return Err("--prepare-workspace-v4 requires SOURCE MAXIMUM_BYTES tar|zip".into());
            };
            let (receipt, pins) = archive::workspace::prepare(
                Path::new(source),
                io::stdin().lock(),
                BufWriter::new(io::stdout().lock()),
                workspace_limit(limit)?,
                format.to_str().ok_or("Invalid workspace archive format")?,
            )?;
            let mut metadata = io::stderr().lock();
            // The receipt is one JSON line. The optional pins retain their original encoding.
            writeln!(metadata, "{receipt}")?;
            metadata.write_all(&pins)?;
            return Ok(());
        }
        Some("--capture-file-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [path, limit, options @ ..] = args.as_slice() else {
                return Err("--capture-file-v1 requires PATH MAXIMUM_BYTES".into());
            };
            let limit = limit
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|limit| *limit > 0)
                .ok_or("Invalid input capture size limit")?;
            let input = match options {
                [] => {
                    let mut output = BufWriter::new(io::stdout().lock());
                    let input = archive::capture_file(Path::new(path), limit, &mut output)?;
                    output.flush()?;
                    input
                }
                [mode] if mode == "--source-zip" => {
                    let snapshot = File::from(rustix::io::dup(io::stdout())?);
                    archive::windows_source::capture(Path::new(path), limit, snapshot)?
                }
                [mode, os_major] if mode == "--tart-helper" => {
                    let os_major = os_major
                        .to_str()
                        .and_then(|value| value.parse::<u64>().ok())
                        .filter(|&value| value > 0)
                        .ok_or("Invalid Tart profile macOS major version")?;
                    let snapshot = File::from(rustix::io::dup(io::stdout())?);
                    archive::capture_tart_helper(Path::new(path), limit, os_major, snapshot)?
                }
                [mode, expected] if mode == "--windows-helper" => {
                    let expected = expected
                        .to_str()
                        .filter(|digest| receipt::lower_hex(digest, &[64]))
                        .ok_or("Invalid Windows source helper SHA-256 pin")?;
                    archive::capture_windows_helper(
                        Path::new(path),
                        limit,
                        expected,
                        io::stdout().lock(),
                    )?
                }
                _ => return Err("--capture-file-v1 requires PATH MAXIMUM_BYTES".into()),
            };
            writeln!(io::stderr().lock(), "{input}")?;
            return Ok(());
        }
        Some("--write-tart-trees-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [limit] = args.as_slice() else {
                return Err("--write-tart-trees-v1 requires MAXIMUM_BYTES".into());
            };
            let archive = archive::trees::write(
                io::stdin().lock(),
                BufWriter::new(io::stdout().lock()),
                tart_tree_limit(limit)?,
            )?;
            writeln!(io::stderr().lock(), "{}", serde_json::to_string(&archive)?)?;
            return Ok(());
        }
        Some("--write-tart-source-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [output, limit] = args.as_slice() else {
                return Err("--write-tart-source-v1 requires OUTPUT MAXIMUM_BYTES".into());
            };
            let receipt = archive::trees::write_sealed(
                io::stdin().lock(),
                Path::new(output),
                tart_tree_limit(limit)?,
            )?;
            let mut output = BufWriter::new(io::stdout().lock());
            serde_json::to_writer(&mut output, &receipt)?;
            output.flush()?;
            return Ok(());
        }
        Some("--write-source-zip-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [limit] = args.as_slice() else {
                return Err("--write-source-zip-v1 requires MAXIMUM_BYTES".into());
            };
            let archive = archive::selected_zip::write(
                io::stdin().lock(),
                BufWriter::new(io::stdout().lock()),
                workspace_limit(limit)?,
            )?;
            writeln!(io::stderr().lock(), "{}", serde_json::to_string(&archive)?)?;
            return Ok(());
        }
        Some("--stage-tart-source-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let (source, destination, expected) = match args.as_slice() {
                [source, destination] => (source, destination, None),
                [source, destination, expected] => {
                    let expected = expected
                        .to_str()
                        .filter(|digest| receipt::lower_hex(digest, &[64]))
                        .ok_or("Expected Tart source SHA-256 must use 64 lowercase hex digits")?;
                    (source, destination, Some(expected))
                }
                _ => return Err("--stage-tart-source-v1 requires SOURCE STAGED [SHA256]".into()),
            };
            let receipt =
                archive::tart_source::stage(Path::new(source), Path::new(destination), expected)?;
            writeln!(io::stdout().lock(), "{receipt}")?;
            return Ok(());
        }
        Some("--read-tart-source-members-v1") => {
            if arguments.count() != 1 {
                return Err("--read-tart-source-members-v1 takes no arguments".into());
            }
            let input = File::from(rustix::io::dup(io::stdin())?);
            let members = archive::tart_source::read(input)?;
            let mut output = BufWriter::new(io::stdout().lock());
            serde_json::to_writer(&mut output, &members)?;
            output.flush()?;
            return Ok(());
        }
        Some("--validate-tart-paths-v1") => {
            if arguments.count() != 1 {
                return Err("--validate-tart-paths-v1 takes no arguments".into());
            }
            return archive::validate_tart_paths(io::stdin().lock());
        }
        Some("--validate-committed-git-tree-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [root, revision] = args.as_slice() else {
                return Err("--validate-committed-git-tree-v1 requires REPOSITORY REVISION".into());
            };
            let revision = revision.to_str().ok_or("Invalid Git commit SHA")?;
            let paths =
                archive::committed_git::validate(Path::new(root), revision, io::stdin().lock())?;
            let mut output = BufWriter::new(io::stdout().lock());
            serde_json::to_writer(&mut output, &paths)?;
            output.flush()?;
            return Ok(());
        }
        Some("--prepare-owned-source-zip-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [path, limit, names @ ..] = args.as_slice() else {
                return Err(
                    "--prepare-owned-source-zip-v1 requires PATH MAXIMUM_BYTES [MEMBER ...]".into(),
                );
            };
            let maximum_bytes = limit
                .to_str()
                .and_then(|value| value.parse().ok())
                .filter(|&limit| limit > 0)
                .ok_or("Invalid source ZIP size limit")?;
            let names = names
                .iter()
                .map(|name| name.to_str().ok_or("Windows ZIP name is not UTF-8"))
                .collect::<Result<Vec<_>, _>>()?;
            let input = File::from(rustix::io::dup(io::stdin())?);
            let mut output = BufWriter::new(io::stdout().lock());
            let receipt = archive::windows_source::prepare_owned(
                Path::new(path),
                input,
                maximum_bytes,
                &names,
                &mut output,
            )?;
            output.flush()?;
            writeln!(io::stderr().lock(), "{receipt}")?;
            return Ok(());
        }
        Some("--frame-windows-source-chunks-v1") => {
            let args: Vec<_> = arguments
                .skip(1)
                .map(|value| {
                    value
                        .into_string()
                        .map_err(|_| "Invalid Windows upload frame")
                })
                .collect::<Result<_, _>>()?;
            let [work, lease, size] = args.as_slice() else {
                return Err("--frame-windows-source-chunks-v1 requires WORK LEASE SIZE".into());
            };
            let file = File::from(rustix::io::dup(io::stdin())?);
            let mut output = BufWriter::new(io::stdout().lock());
            archive::windows_source::upload_chunks(&file, work, lease, size.parse()?, &mut output)?;
            output.flush()?;
            return Ok(());
        }
        Some("--verify-offline-source-zip-v3") => {
            use archive::sources::OfflinePins;

            let args: Vec<_> = arguments.skip(1).collect();
            let [source, staged, limit, manifest @ ..] = args.as_slice() else {
                return Err(
                    "--verify-offline-source-zip-v3 requires SOURCE STAGED MAXIMUM_BYTES [ROOT MANIFEST]".into(),
                );
            };
            let pins = match manifest {
                [] => OfflinePins::Input(io::stdin().lock()),
                [root, name] => OfflinePins::Workspace(
                    Path::new(root),
                    name.to_str().ok_or("Invalid source manifest path")?,
                ),
                _ => return Err("Expected both a source workspace and manifest path".into()),
            };
            let limit = limit
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|limit| *limit > 0)
                .ok_or("Invalid source ZIP size limit")?;
            let mut output = BufWriter::new(io::stdout().lock());
            let receipt = archive::sources::verify_offline(
                Path::new(source),
                Path::new(staged),
                limit,
                pins,
                &mut output,
            )?;
            serde_json::to_writer(&mut output, &receipt)?;
            output.flush()?;
            return Ok(());
        }
        Some("--install-tart-sources-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [directory, bytes, sha256] = args.as_slice() else {
                return Err(
                    "--install-tart-sources-v1 requires DIRECTORY EXACT_BYTES SHA256".into(),
                );
            };
            let bytes = bytes
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or("Invalid source ZIP size")?;
            let sha256 = sha256.to_str().ok_or("Invalid source ZIP SHA-256")?;
            return archive::sources::tart::install(
                Path::new(directory),
                bytes,
                sha256,
                io::stdin().lock(),
            );
        }
        Some("--export-source-git-pack-v1") => {
            use archive::sources::SourceOrigin;

            let args: Vec<_> = arguments.skip(1).collect();
            let (origin, destination, revision) = match args.as_slice() {
                [mode, path, destination, revision] if mode == "local" => {
                    (SourceOrigin::Local(Path::new(path)), destination, revision)
                }
                [mode, url, destination, revision, gh] if mode == "github" => {
                    let url = url
                        .to_str()
                        .ok_or("Authenticated source export requires the enrolled GitHub URL")?;
                    (SourceOrigin::GitHub { url, gh }, destination, revision)
                }
                _ => return Err("Expected local ORIGIN_PATH DESTINATION REVISION or github HTTPS_URL DESTINATION REVISION GH_EXECUTABLE".into()),
            };
            let revision = revision.to_str().ok_or("Invalid source pack revision")?;
            let digest =
                archive::sources::export_git_pack(origin, Path::new(destination), revision)?;
            writeln!(io::stdout().lock(), "{digest}")?;
            return Ok(());
        }
        Some("--export-source-git-packs-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [destination] = args.as_slice() else {
                return Err("--export-source-git-packs-v1 requires DESTINATION".into());
            };
            return archive::sources::export_git_packs(
                Path::new(destination),
                io::stdin().lock(),
                &mut io::stdout().lock(),
            );
        }
        Some("--restore-source-git-pack-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [mirror, revision, sha256, size] = args.as_slice() else {
                return Err(
                    "--restore-source-git-pack-v1 requires MIRROR REVISION SHA256 SIZE".into(),
                );
            };
            let size = size
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or("Invalid source pack size")?;
            let revision = revision.to_str().ok_or("Invalid source pack revision")?;
            let sha256 = sha256
                .to_str()
                .ok_or("Invalid source pack SHA-256 digest")?;
            let input = File::from(rustix::io::fcntl_dupfd_cloexec(io::stdin(), 0)?);
            return archive::sources::restore_git_pack(
                Path::new(mirror),
                input,
                size,
                revision,
                sha256,
            );
        }
        Some("--restore-tart-source-git-pack-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [mirror, revision, sha256, offset, size, policy] = args.as_slice() else {
                return Err(
                    "--restore-tart-source-git-pack-v1 requires MIRROR REVISION SHA256 OFFSET SIZE POLICY_JSON".into(),
                );
            };
            let parse_range =
                |value: &OsStr| value.to_str().and_then(|value| value.parse::<u64>().ok());
            let offset = parse_range(offset).ok_or("Invalid Tart source Git pack offset")?;
            let size = parse_range(size).ok_or("Invalid Tart source Git pack size")?;
            let revision = revision.to_str().ok_or("Invalid source pack revision")?;
            let sha256 = sha256
                .to_str()
                .ok_or("Invalid source pack SHA-256 digest")?;
            let policy = policy.to_str().ok_or("Invalid source tree policy")?;
            let input = File::from(rustix::io::fcntl_dupfd_cloexec(io::stdin(), 0)?);
            let paths = archive::sources::restore_tart_git_pack(
                Path::new(mirror),
                &input,
                offset,
                size,
                revision,
                sha256,
                policy.as_bytes(),
            )?;
            let mut output = BufWriter::new(io::stdout().lock());
            serde_json::to_writer(&mut output, &paths)?;
            output.flush()?;
            return Ok(());
        }
        Some("--prepare-source-git-pack-v1") => {
            use archive::sources::guest::{Destination, prepare};

            let args: Vec<_> = arguments.skip(1).collect();
            let [mode, path, revision, sha256, size, policy, protected @ ..] = args.as_slice()
            else {
                return Err(
                    "--prepare-source-git-pack-v1 requires MODE PATH REVISION SHA256 SIZE POLICY_JSON".into(),
                );
            };
            let path = Path::new(path);
            let destination = match mode.to_str() {
                Some("mirror") if protected.is_empty() => Destination::Mirror(path),
                Some("checkout") => Destination::Checkout(path, protected),
                _ => return Err("Expected mirror or checkout source pack preparation".into()),
            };
            let size = size
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or("Invalid source pack size")?;
            let revision = revision.to_str().ok_or("Invalid source pack revision")?;
            let sha256 = sha256
                .to_str()
                .ok_or("Invalid source pack SHA-256 digest")?;
            let policy = policy.to_str().ok_or("Invalid source tree policy")?;
            let input = File::from(rustix::io::fcntl_dupfd_cloexec(io::stdin(), 0)?);
            return prepare(
                destination,
                input,
                size,
                revision,
                sha256,
                policy.as_bytes(),
            );
        }
        Some("--prepare-guest-git-sources-v1") => {
            let args: Vec<_> = arguments.skip(1).collect();
            let [workspace] = args.as_slice() else {
                return Err("--prepare-guest-git-sources-v1 requires WORKSPACE".into());
            };
            return archive::sources::guest::batch::prepare(
                Path::new(workspace),
                io::stdin().lock(),
            );
        }
        Some("--write-hosted-source-zip-v2") => {
            use archive::sources::ActionsArchive;

            let args: Vec<_> = arguments.skip(1).collect();
            let [path, limit, pin_size, target, gh, upload @ ..] = args.as_slice() else {
                return Err("Expected ARCHIVE MAXIMUM_BYTES PIN_BYTES DESTINATION GH_EXECUTABLE [UPLOAD_NAME] for the hosted source ZIP writer".into());
            };
            let upload = match upload {
                [] => None,
                [name] => Some(name.as_os_str()),
                _ => return Err("Expected a single Windows source upload filename".into()),
            };
            let limit = limit
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or("Invalid source ZIP size limit")?;
            let pin_size = pin_size
                .to_str()
                .and_then(|value| value.parse::<usize>().ok())
                .ok_or("Source manifest response must be a bounded file")?;
            return archive::sources::write_actions(
                Path::new(path),
                limit,
                pin_size,
                ActionsArchive {
                    destination: Path::new(target),
                    upload,
                },
                gh,
                io::stdin().lock(),
                BufWriter::new(io::stdout().lock()),
            );
        }
        _ => {}
    }
    let mut output = io::stdout().lock();
    if let Some((location, options)) = parse(arguments)? {
        serde_json::to_writer_pretty(&mut output, &inspect(location, options)?)?;
        writeln!(output)?;
    } else {
        writeln!(output, "{USAGE}")?;
    }
    Ok(())
}

pub fn receipt_main() -> ExitCode {
    match run_receipt(std::env::args_os().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vm-runner-receipt: {error}");
            ExitCode::from(2)
        }
    }
}

pub fn runner_main() -> ExitCode {
    runner_cli::main()
}
