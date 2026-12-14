//! Verify the captured inventory while streaming the original workspace.

use super::writer::{TarWriter, ZipWriter};
use super::{
    DigestReader, Kind, MAXIMUM_BYTES, MAXIMUM_ZIP_ENTRIES, Paths, Result, case_fold, exact_parts,
    hex_digest, open_file_at, open_member_parent, open_root, stat_identity,
};
use rustix::fs::{AtFlags, FileType, fstat, readlinkat, statat};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const SELECTION_NAME: &str = ".vm-runner-source-files.json";
const WINDOWS_RESERVED_ROOTS: &[&str] = &[
    "lease.json",
    ".source-upload.json",
    ".source-upload.json.pending",
];

#[derive(Deserialize)]
struct Request {
    root: (u64, u64),
    files: BTreeMap<String, CapturedMember>,
    missing: Vec<String>,
    selection: String,
}

#[derive(Deserialize)]
struct CapturedMember {
    bytes: u64,
    sha256: String,
    mode: String,
    link: Option<String>,
}

#[derive(Deserialize)]
struct Selection {
    version: u8,
    files: Vec<String>,
}

enum WorkspaceArchive<W: Write> {
    Tar(TarWriter<W>),
    Zip(Box<ZipWriter<W>>),
}

impl<W: Write> WorkspaceArchive<W> {
    fn file(&mut self, name: &str, mode: u32, size: u64, source: impl Read) -> Result<()> {
        match self {
            Self::Tar(archive) => {
                Ok(archive.file(&format!("source/{name}"), mode, size, source)?)
            }
            Self::Zip(archive) => archive.file(name, mode, source),
        }
    }

    fn finish(self) -> Result<(u64, String)> {
        match self {
            Self::Tar(archive) => archive.finish(),
            Self::Zip(archive) => archive.finish(),
        }
    }
}

fn checked_root(path: &Path, expected: (u64, u64)) -> Result<File> {
    let root = open_root(path)?;
    let metadata = root.metadata()?;
    if (metadata.dev(), metadata.ino()) != expected {
        return Err("Workspace source directory changed while capturing source".into());
    }
    Ok(root)
}

fn source_parts(name: &str) -> Result<impl Iterator<Item = &str> + Clone> {
    if name.bytes().any(|byte| byte.is_ascii_control()) {
        return Err("Unsafe source path".into());
    }
    exact_parts(name)
}

fn check_missing(root: &File, name: &str) -> Result<()> {
    let _ = source_parts(name)?;
    let observed = open_member_parent(root, name)
        .and_then(|(parent, leaf)| Ok(statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW)?));
    match observed {
        Ok(_) => Err("Missing workspace source appeared while capturing source".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn check_link(root: &File, name: &str, target: &str, captured: &CapturedMember) -> Result<()> {
    let changed = "Source archive link changed";
    let (parent, leaf) = open_member_parent(root, name).map_err(|_| changed)?;
    let before = statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| changed)?;
    let actual = readlinkat(&parent, leaf, Vec::new()).map_err(|_| changed)?;
    let (parent, leaf) = open_member_parent(root, name).map_err(|_| changed)?;
    let current = statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| changed)?;
    let digest = Sha256::new().chain_update(b"symlink:").chain_update(target);
    if captured.mode != "120000"
        || actual.as_bytes() != target.as_bytes()
        || target.len() as u64 != captured.bytes
        || hex_digest(&digest.finalize()) != captured.sha256
        || stat_identity(&current) != stat_identity(&before)
    {
        return Err(changed.into());
    }
    Ok(())
}

fn write_file(
    root: &File,
    name: &str,
    captured: &CapturedMember,
    archive: &mut WorkspaceArchive<impl Write>,
) -> Result<()> {
    let mode = match captured.mode.as_str() {
        "100644" => 0o644,
        "100755" => 0o755,
        _ => return Err("Unexpected source archive file mode".into()),
    };
    let changed = "Source archive file metadata changed";
    let (parent, leaf) = open_member_parent(root, name).map_err(|_| changed)?;
    let before = statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| changed)?;
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile
        || before.st_nlink != 1
        || u64::try_from(before.st_size)? != captured.bytes
        || (before.st_mode & 0o111 != 0) != (mode & 0o111 != 0)
    {
        return Err(changed.into());
    }
    let file = open_file_at(&parent, leaf).map_err(|_| changed)?;
    if stat_identity(&fstat(&file)?) != stat_identity(&before) {
        return Err(changed.into());
    }
    let mut content = DigestReader::new(&file, captured.bytes);
    archive.file(name, mode, captured.bytes, &mut content)?;
    if content.finish()? != captured.sha256 {
        return Err("Source archive file contents changed".into());
    }
    let (parent, leaf) = open_member_parent(root, name).map_err(|_| changed)?;
    let current = statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| changed)?;
    if stat_identity(&fstat(&file)?) != stat_identity(&before)
        || stat_identity(&current) != stat_identity(&before)
    {
        return Err(changed.into());
    }
    Ok(())
}

pub(crate) fn write(
    source: &Path,
    input: impl Read,
    output: impl Write,
    limit: u64,
    format: &str,
) -> Result<(u64, String)> {
    let kind = match format {
        "tar" => Kind::Tar,
        "zip" => Kind::Zip,
        _ => return Err("Invalid workspace archive format".into()),
    };
    let mut bytes = Vec::new();
    input.take(2 * MAXIMUM_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > 2 * MAXIMUM_BYTES {
        return Err("Workspace inventory exceeds size limit".into());
    }
    let Request {
        root: expected_root,
        files,
        missing,
        selection,
    } = serde_json::from_slice(&bytes)?;
    drop(bytes);
    if files.len().saturating_add(missing.len()) > MAXIMUM_ZIP_ENTRIES {
        return Err("Workspace inventory has too many entries".into());
    }
    let mut paths = Paths::default();
    paths.add(SELECTION_NAME, false, kind)?;
    let mut directories = BTreeSet::new();
    let selected: Selection = serde_json::from_str(&selection)?;
    let mut members = selected.files.iter();
    let mut expanded = selection.len() as u64;
    for (name, captured) in &files {
        let mut parts = source_parts(name)?;
        if kind == Kind::Zip && captured.link.is_some() {
            let framework = name.rsplit_once('/').is_some_and(|(parent, _)| {
                parent.split('/').any(|part| part.ends_with(".framework"))
            });
            if !framework {
                return Err("Windows source links outside macOS frameworks are unsupported".into());
            }
            continue;
        }
        if members.next() != Some(name) {
            return Err("Source file selection metadata changed".into());
        }
        paths.add(name, false, kind)?;
        expanded = expanded.saturating_add(captured.bytes);
        if kind == Kind::Tar {
            directories.extend(name.match_indices('/').map(|(index, _)| &name[..index]));
        } else if parts.next().is_some_and(|part| {
            WINDOWS_RESERVED_ROOTS
                .iter()
                .any(|root| case_fold(part.chars()).eq(root.chars()))
        }) {
            return Err("Source archive collides with a workspace ownership record".into());
        }
    }
    if selected.version != 1 || members.next().is_some() {
        return Err("Source file selection metadata changed".into());
    }
    if kind == Kind::Zip && selected.files.len() >= MAXIMUM_ZIP_ENTRIES {
        return Err("Source archive has too many entries".into());
    }
    if expanded > limit {
        return Err("Expanded source archive exceeds size limit".into());
    }

    let root = checked_root(source, expected_root)?;
    let mut archive = match kind {
        Kind::Tar => {
            let mut archive = TarWriter::new(output, limit);
            archive.directory("source", 0o700)?;
            for name in directories {
                archive.directory(&format!("source/{name}"), 0o700)?;
            }
            WorkspaceArchive::Tar(archive)
        }
        Kind::Zip => WorkspaceArchive::Zip(Box::new(ZipWriter::new(output, limit))),
    };
    for (name, captured) in files {
        if let Some(target) = &captured.link {
            check_link(&root, &name, target, &captured)?;
            if let WorkspaceArchive::Tar(archive) = &mut archive {
                archive.link(&format!("source/{name}"), target.as_bytes())?;
            }
        } else {
            write_file(&root, &name, &captured, &mut archive)?;
        }
    }
    archive.file(
        SELECTION_NAME,
        0o600,
        selection.len() as u64,
        selection.as_bytes(),
    )?;
    let receipt = archive.finish()?;
    for name in &missing {
        check_missing(&root, name)?;
    }
    let _ = checked_root(source, expected_root)?;
    Ok(receipt)
}
