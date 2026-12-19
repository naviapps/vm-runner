//! Prepare offline Git source ZIPs from local repositories.

use super::{
    MAXIMUM_PIN_BYTES, Pin, SOURCE_PACK_WORKERS, SourceOrigin, SourceZip, StagedSourceZip,
    WRITTEN_ARCHIVE_CHANGED, fetch_batch, fetch_git_pack, pins, reply, require_private_directory,
};
use crate::archive::{
    DIRECTORY_FLAGS, MAXIMUM_BYTES, MAXIMUM_ZIP_ENTRIES, Result, SourceMember, capture_pins,
    open_root, staged_identity, stat_identity,
};
use rustix::fs::{AtFlags, Mode, RenameFlags, Stat, fstat, mkdirat, openat, renameat_with, statat};
use rustix::io::Errno;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct LocalSourcePlan {
    pins: Vec<Pin>,
    origins: BTreeMap<String, PathBuf>,
    pin_identity: Stat,
}

impl LocalSourcePlan {
    fn read(workspace: &Path, manifest: &str, origins: BTreeMap<String, PathBuf>) -> Result<Self> {
        let mut content = Vec::new();
        let pin_identity =
            capture_pins(workspace, manifest, MAXIMUM_PIN_BYTES as u64, &mut content)?;
        let mut pins = pins::read(&content, None)?;
        pins.sort_unstable_by(|left, right| left.url.cmp(&right.url));
        if pins.iter().map(|pin| &pin.url).ne(origins.keys()) {
            return Err("Local repositories must match the source manifest exactly".into());
        }
        if pins.len() >= MAXIMUM_ZIP_ENTRIES {
            return Err("Source archive has too many entries".into());
        }
        Ok(Self {
            pins,
            origins,
            pin_identity,
        })
    }

    fn write(self, stage: &StagedSourceZip<'_>, limit: u64) -> Result<(Value, Stat, Stat)> {
        let mut archive = SourceZip::create(&stage.directory, stage.name, limit)?;
        let origins = Arc::new(self.origins);
        let fetch = move |stage: &File, pin: &Pin| {
            let origin = &origins[&pin.url];
            fetch_git_pack(stage, SourceOrigin::Local(origin), &pin.revision)
        };
        let mut pins = self.pins.into_iter().enumerate();
        loop {
            let batch: Vec<_> = pins.by_ref().take(SOURCE_PACK_WORKERS).collect();
            if batch.is_empty() {
                break;
            }
            let packs = fetch_batch(
                &stage.directory,
                batch,
                &fetch,
                |pin, error| {
                    format!(
                        "Cannot export the pinned local commit for {}: {error}",
                        pin.url
                    )
                },
                true,
            )?;
            for pack in packs {
                pack.append(&mut archive, stage.parent, &stage.directory)?;
            }
        }
        let receipt = archive.finish(true)?;
        let staged = stage.capture_written(&receipt, io::sink())?;
        Ok((receipt, staged, self.pin_identity))
    }
}

const OUTPUT_EXISTS: &str = "Source archive output already exists";
const PINS_CHANGED: &str = "Workspace pins changed while preparing offline sources";

fn recheck_pins(workspace: &Path, manifest: &str, before: &Stat) -> Result<()> {
    let directory = open_root(workspace).map_err(|_| PINS_CHANGED)?;
    let member = SourceMember::open(&directory, manifest).map_err(|_| PINS_CHANGED)?;
    if stat_identity(&member.before) != stat_identity(before) {
        return Err(PINS_CHANGED.into());
    }
    Ok(())
}

fn prepare(
    workspace: &Path,
    manifest: &str,
    output: &Path,
    mut origins: BTreeMap<String, PathBuf>,
    limit: u64,
    managed_scratch: Option<&Path>,
    approve: impl FnOnce(Value, &Stat) -> Result<()>,
) -> Result<PathBuf> {
    let name = output
        .file_name()
        .ok_or("Expected a source archive filename")?;
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()?;
    let directory = open_root(&parent)?;
    let original = fstat(&directory)?;
    let recheck_parent = || -> Result<()> {
        let current = fstat(open_root(&parent)?)?;
        if (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino) {
            return Err("Source archive output directory changed during preparation".into());
        }
        Ok(())
    };
    match statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => return Err(OUTPUT_EXISTS.into()),
        Err(Errno::NOENT) => (),
        Err(error) => return Err(error.into()),
    }

    let workspace = workspace.canonicalize()?;
    for origin in origins.values_mut() {
        *origin = origin.canonicalize()?;
    }
    let mut source_ids = HashSet::new();
    for source in std::iter::once(&workspace).chain(origins.values()) {
        let info = source.metadata()?;
        source_ids.insert((info.dev(), info.ino()));
    }
    for ancestor in parent.ancestors() {
        let info = ancestor.metadata()?;
        if source_ids.contains(&(info.dev(), info.ino())) {
            return Err(
                "Source archive output must be outside the workspace and dependencies".into(),
            );
        }
    }
    let plan = LocalSourcePlan::read(&workspace, manifest, origins)?;

    let temporary;
    let scratch = if let Some(scratch) = managed_scratch {
        // The parent process owns cleanup even if it has to kill the writer.
        if scratch.parent() != Some(parent.as_path()) {
            return Err("Expected source staging beside the archive output".into());
        }
        scratch
    } else {
        // Anchor creation to the same open directory as publication.
        temporary = tempfile::Builder::new()
            .prefix(".local-sources-")
            .disable_cleanup(true)
            .make_in(&parent, |path| {
                let leaf = path.file_name().expect("temporary directory name");
                if leaf == name {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                mkdirat(&directory, leaf, Mode::RWXU).map_err(Into::into)
            })?;
        temporary.path()
    };
    let scratch_name = scratch
        .file_name()
        .ok_or("Expected a source staging directory")?;
    let staged_directory: File =
        openat(&directory, scratch_name, DIRECTORY_FLAGS, Mode::empty())?.into();
    require_private_directory(&staged_directory)?;
    let stage = StagedSourceZip {
        parent: scratch,
        directory: staged_directory,
        name: OsStr::new("pending"),
    };
    let result = (|| -> Result<_> {
        recheck_parent()?;
        let (receipt, staged, pins) = plan.write(&stage, limit)?;
        approve(receipt, &staged)?;
        recheck_pins(&workspace, manifest, &pins)?;
        recheck_parent()?;
        stage.recheck_directory()?;
        let current = statat(&stage.directory, stage.name, AtFlags::SYMLINK_NOFOLLOW)?;
        if current.st_mode & 0o077 != 0 || stat_identity(&current) != stat_identity(&staged) {
            return Err(WRITTEN_ARCHIVE_CHANGED.into());
        }
        match renameat_with(
            &stage.directory,
            stage.name,
            &directory,
            name,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => Ok(parent.join(name)),
            Err(Errno::EXIST) => Err(OUTPUT_EXISTS.into()),
            Err(error) => Err(error.into()),
        }
    })();
    if managed_scratch.is_none() {
        let cleanup = recheck_parent()
            .and_then(|()| stage.recheck_directory())
            .and_then(|()| Ok(fs::remove_dir_all(scratch)?));
        return result.and_then(|output| cleanup.map(|()| output));
    }
    result
}

pub(crate) fn prepare_managed(
    arguments: impl Iterator<Item = OsString>,
    mut input: impl Read,
    mut output: impl Write,
) -> Result<()> {
    let args: Vec<_> = arguments.collect();
    let [workspace, manifest, destination, scratch, limit] = args.as_slice() else {
        return Err("Expected WORKSPACE MANIFEST OUTPUT STAGING MAXIMUM_BYTES".into());
    };
    let limit = limit
        .to_str()
        .and_then(|value| value.parse().ok())
        .ok_or("Invalid source ZIP size limit")?;
    let scratch = Path::new(scratch);
    let directory = open_root(scratch)?;
    require_private_directory(&directory)?;
    let plan = SourceMember::open_with_owner(
        &directory,
        Path::new("origins.json"),
        Some(rustix::process::geteuid().as_raw()),
    )?;
    let origins: BTreeMap<String, Vec<u8>> = plan
        .read_checked("Local source mapping changed while reading", |_, file| {
            Ok(serde_json::from_reader(BufReader::new(file))?)
        })?;
    let origins = origins
        .into_iter()
        .map(|(url, path)| (url, PathBuf::from(OsString::from_vec(path))))
        .collect();
    prepare(
        Path::new(workspace),
        manifest
            .to_str()
            .ok_or("Source manifest path is not UTF-8")?,
        Path::new(destination),
        origins,
        limit,
        Some(scratch),
        |mut receipt, staged| {
            receipt["stagedIdentity"] = staged_identity(staged)?;
            reply(&mut output, receipt)?;
            let mut approval = [0];
            if input.read_exact(&mut approval).is_err() || approval[0] != b'\n' {
                return Err("Source archive publication was not approved".into());
            }
            Ok(())
        },
    )?;
    Ok(())
}

const USAGE: &str = "Usage: vm-runner-receipt prepare-local-sources WORKSPACE \
    --source-manifest RELATIVE_PATH --repository URL=LOCAL_PATH [--repository URL=LOCAL_PATH ...] \
    --output SOURCES_ZIP [--receipt]";

pub(crate) fn command(
    mut arguments: impl Iterator<Item = OsString>,
    mut output: impl Write,
) -> Result<()> {
    let mut workspace = None;
    let mut manifest = None;
    let mut destination = None;
    let mut origins = BTreeMap::new();
    let mut positional_only = false;
    let mut report_receipt = false;
    while let Some(argument) = arguments.next() {
        if !positional_only && argument.as_bytes().starts_with(b"-") {
            if argument == "--" {
                positional_only = true;
                continue;
            }
            if argument == "-h" || argument == "--help" {
                writeln!(output, "{USAGE}")?;
                return Ok(());
            }
            if argument == "--receipt" && !report_receipt {
                report_receipt = true;
                continue;
            }
            let mut option = argument.as_bytes().splitn(2, |byte| *byte == b'=');
            let name = option.next().expect("option name");
            let mut value = || {
                option
                    .next()
                    .map(|bytes| OsStr::from_bytes(bytes).to_owned())
                    .or_else(|| arguments.next())
                    .ok_or_else(|| format!("{} requires a value", String::from_utf8_lossy(name)))
            };
            match name {
                b"--source-manifest" => manifest = Some(value()?),
                b"--output" => destination = Some(PathBuf::from(value()?)),
                b"--repository" => {
                    let mapping = value()?;
                    let mut parts = mapping.as_bytes().splitn(2, |byte| *byte == b'=');
                    let error = "Supply each local source once as URL=LOCAL_PATH";
                    let url = std::str::from_utf8(parts.next().ok_or(error)?).map_err(|_| error)?;
                    let path = parts.next().filter(|path| !path.is_empty()).ok_or(error)?;
                    if url.is_empty() || origins.contains_key(url) {
                        return Err(error.into());
                    }
                    origins.insert(url.to_owned(), PathBuf::from(OsStr::from_bytes(path)));
                }
                _ => {
                    return Err(
                        format!("Unrecognized argument {}", argument.to_string_lossy()).into(),
                    );
                }
            }
        } else if workspace.replace(PathBuf::from(argument)).is_some() {
            return Err(USAGE.into());
        }
    }
    let manifest = manifest.ok_or(USAGE)?;
    let manifest = manifest
        .to_str()
        .ok_or("Source manifest path is not UTF-8")?;
    let workspace = workspace.ok_or(USAGE)?;
    let destination = destination.ok_or(USAGE)?;
    if origins.is_empty() {
        return Err(USAGE.into());
    }
    if report_receipt {
        let parent = destination
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()?;
        if destination.file_name().and_then(OsStr::to_str).is_none() || parent.to_str().is_none() {
            return Err("Source archive receipt requires a UTF-8 output path".into());
        }
    }
    let mut receipt = Value::Null;
    let published = prepare(
        &workspace,
        manifest,
        &destination,
        origins,
        MAXIMUM_BYTES,
        None,
        |value, _| {
            receipt = value;
            Ok(())
        },
    )?;
    if report_receipt {
        receipt["path"] = published
            .to_str()
            .ok_or("Source archive receipt requires a UTF-8 output path")?
            .into();
        reply(&mut output, receipt)?;
    } else {
        output.write_all(published.as_os_str().as_bytes())?;
        output.write_all(b"\n")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{archive::sources::offline_query, digest::hex_digest};
    use serde_json::json;
    use sha2::{Digest, Sha256};

    #[test]
    fn json_receipt_reports_the_published_archive_and_exact_manifest() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let repository = root.join("repository");
        let workspace = root.join("workspace");
        fs::create_dir(&repository).unwrap();
        fs::create_dir(&workspace).unwrap();
        let git_root = open_root(&repository).unwrap();
        let git = |arguments| offline_query(&git_root, arguments, None, "Create fixture").unwrap();
        git(&["init", "--template=", "--object-format=sha1"]);
        fs::write(repository.join("fixture.txt"), b"exact source").unwrap();
        git(&["add", "fixture.txt"]);
        git(&[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--no-gpg-sign",
            "-m",
            "Fixture",
        ]);
        let revision = String::from_utf8(git(&["rev-parse", "HEAD"])).unwrap();
        let revision = revision.trim();
        let url = "https://github.com/test/dependency.git";
        fs::write(
            workspace.join("pins.json"),
            serde_json::to_vec(&json!({(url): revision})).unwrap(),
        )
        .unwrap();
        let destination = root.join("sources.zip");
        let mut result = Vec::new();
        command(
            [
                workspace.into_os_string(),
                "--source-manifest".into(),
                "pins.json".into(),
                "--output".into(),
                destination.clone().into_os_string(),
                "--repository".into(),
                format!("{url}={}", repository.display()).into(),
                "--receipt".into(),
            ]
            .into_iter(),
            &mut result,
        )
        .unwrap();
        let receipt: Value = serde_json::from_slice(&result).unwrap();
        assert_eq!(receipt["path"], json!(destination));
        let bytes = fs::read(&destination).unwrap();
        assert_eq!(receipt["bytes"], bytes.len() as u64);
        assert_eq!(receipt["sha256"], hex_digest(&Sha256::digest(&bytes)));
        let mut archive = zip::ZipArchive::new(io::Cursor::new(bytes)).unwrap();
        let mut manifest = Vec::new();
        archive
            .by_name("manifest.json")
            .unwrap()
            .read_to_end(&mut manifest)
            .unwrap();
        assert_eq!(
            receipt["manifestSHA256"],
            hex_digest(&Sha256::digest(&manifest))
        );
        assert_eq!(
            receipt["manifest"],
            serde_json::from_slice::<Value>(&manifest).unwrap()
        );
    }
}
