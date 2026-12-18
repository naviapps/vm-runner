//! Prepare offline Git source ZIPs from local repositories.

use super::{
    MAXIMUM_PIN_BYTES, Pin, SOURCE_PACK_WORKERS, SourceOrigin, SourceZip, StagedSourceZip,
    WRITTEN_ARCHIVE_CHANGED, fetch_batch, fetch_git_pack, pins, require_private_directory,
};
use crate::archive::{
    DIRECTORY_FLAGS, MAXIMUM_BYTES, MAXIMUM_ZIP_ENTRIES, Result, SourceMember, capture_pins,
    open_root, staged_identity, stat_identity, workspace,
};
use rustix::fs::{AtFlags, Mode, RenameFlags, Stat, fstat, mkdirat, openat, renameat_with, statat};
use rustix::io::Errno;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Write};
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
    fn read(
        workspace: &Path,
        manifest: &str,
        pin_limit: u64,
        origins: BTreeMap<String, PathBuf>,
    ) -> Result<Self> {
        let mut content = Vec::new();
        let pin_identity = capture_pins(workspace, manifest, pin_limit, &mut content)?;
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

pub(crate) fn write_staged(
    pending: &Path,
    limit: u64,
    workspace: &Path,
    manifest: &str,
    pin_limit: u64,
    input: impl Read,
) -> Result<Value> {
    let origins: BTreeMap<String, Vec<u8>> = serde_json::from_reader(input)?;
    let origins = origins
        .into_iter()
        .map(|(url, path)| (url, PathBuf::from(OsString::from_vec(path))))
        .collect();
    let plan = LocalSourcePlan::read(workspace, manifest, pin_limit, origins)?;
    let (mut receipt, staged, pins) = plan.write(&StagedSourceZip::open(pending)?, limit)?;
    receipt["stagedIdentity"] = staged_identity(&staged)?;
    receipt["pinIdentity"] = staged_identity(&pins)?;
    Ok(receipt)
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
    workspace::reject_private_name(manifest)?;
    let plan = LocalSourcePlan::read(&workspace, manifest, MAXIMUM_PIN_BYTES as u64, origins)?;

    // Create scratch space relative to the output parent held open for publication.
    let temporary = tempfile::Builder::new()
        .prefix(".local-sources-")
        .disable_cleanup(true)
        .make_in(&parent, |path| {
            let leaf = path.file_name().expect("temporary directory name");
            if leaf == name {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            mkdirat(&directory, leaf, Mode::RWXU).map_err(Into::into)
        })?;
    let scratch = temporary.path();
    let scratch_name = scratch.file_name().expect("temporary directory name");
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
        let (_, staged, pins) = plan.write(&stage, MAXIMUM_BYTES)?;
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
    let cleanup = recheck_parent()
        .and_then(|()| stage.recheck_directory())
        .and_then(|()| Ok(fs::remove_dir_all(scratch)?));
    result.and_then(|output| cleanup.map(|()| output))
}

const USAGE: &str = "Usage: vm-runner-receipt prepare-local-sources WORKSPACE \
    --source-manifest RELATIVE_PATH --repository URL=LOCAL_PATH [--repository URL=LOCAL_PATH ...] \
    --output SOURCES_ZIP";

pub(crate) fn command(
    mut arguments: impl Iterator<Item = OsString>,
    mut output: impl Write,
) -> Result<()> {
    let mut workspace = None;
    let mut manifest = None;
    let mut destination = None;
    let mut origins = BTreeMap::new();
    let mut positional_only = false;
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
    let published = prepare(&workspace, manifest, &destination, origins)?;
    output.write_all(published.as_os_str().as_bytes())?;
    output.write_all(b"\n")?;
    Ok(())
}
