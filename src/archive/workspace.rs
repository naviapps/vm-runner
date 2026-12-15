//! Capture and archive selected workspace files without following links.

use super::workspace_git as git;
use super::writer::{TarWriter, ZipWriter};
use super::{
    Kind, MAXIMUM_BYTES, MAXIMUM_ZIP_ENTRIES, Paths, Result, SourceMember, case_fold, exact_parts,
    hex_digest, open_root,
};
use rustix::fs::{Dir, FileType};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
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

#[derive(Deserialize, Serialize)]
struct CapturedMember {
    bytes: u64,
    sha256: String,
    mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    link: Option<String>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum GitFormat {
    Sha1,
    Sha256,
}

#[derive(Deserialize)]
struct CaptureRequest {
    root: (u64, u64),
    boundary: Option<git::Selection>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Observation {
    boundary: git::Selection,
    #[serde(flatten)]
    capture: Capture,
    dirty: bool,
    index_dirty: bool,
}

#[derive(Serialize)]
struct CaptureRecord {
    #[serde(flatten)]
    member: CapturedMember,
    #[serde(rename = "gitBlob")]
    git_blob: Option<String>,
}

#[derive(Default, Serialize)]
struct Capture {
    files: BTreeMap<String, CaptureRecord>,
    missing: Vec<String>,
    bytes: u64,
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
    match SourceMember::open(root, name) {
        Ok(_) => Err("Missing workspace source appeared while capturing source".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn regular_mode(member: &SourceMember<'_>) -> Option<&'static str> {
    if FileType::from_raw_mode(member.before.st_mode) != FileType::RegularFile
        || member.before.st_nlink != 1
    {
        return None;
    }
    Some(if member.before.st_mode & 0o111 == 0 {
        "100644"
    } else {
        "100755"
    })
}

fn link_digest(target: &str) -> String {
    let digest = Sha256::new().chain_update(b"symlink:").chain_update(target);
    hex_digest(&digest.finalize())
}

fn check_link(root: &File, name: &str, target: &str, captured: &CapturedMember) -> Result<()> {
    let changed = "Source archive link changed";
    let member = SourceMember::open(root, name).map_err(|_| changed)?;
    let actual = member.read_link(changed)?;
    if captured.mode != "120000"
        || actual.as_bytes() != target.as_bytes()
        || target.len() as u64 != captured.bytes
        || link_digest(target) != captured.sha256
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
    let member = SourceMember::open(root, name).map_err(|_| changed)?;
    if regular_mode(&member) != Some(captured.mode.as_str())
        || u64::try_from(member.before.st_size)? != captured.bytes
    {
        return Err(changed.into());
    }
    let (_, digest) = member.read_file(changed, |size, content| {
        archive.file(name, mode, size, content)
    })?;
    if digest != captured.sha256 {
        return Err("Source archive file contents changed".into());
    }
    Ok(())
}

fn read_inventory<T: serde::de::DeserializeOwned>(input: impl Read) -> Result<T> {
    let mut bytes = Vec::new();
    input.take(2 * MAXIMUM_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > 2 * MAXIMUM_BYTES {
        return Err("Workspace inventory exceeds size limit".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn git_blob<D: Digest>(mut input: impl Read, size: u64) -> io::Result<String> {
    let mut digest = D::new();
    digest.update(format!("blob {size}\0").as_bytes());
    let mut buffer = [0; 65536];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex_digest(&digest.finalize()))
}

fn blob_for(format: Option<&GitFormat>, input: impl Read, size: u64) -> io::Result<Option<String>> {
    match format {
        Some(GitFormat::Sha1) => git_blob::<Sha1>(input, size).map(Some),
        Some(GitFormat::Sha256) => git_blob::<Sha256>(input, size).map(Some),
        None => Ok(None),
    }
}

fn check_size(size: u64, remaining: u64) -> Result<()> {
    if size > remaining {
        return Err("Expanded source exceeds size limit".into());
    }
    Ok(())
}

fn capture_member(
    member: SourceMember<'_>,
    remaining: u64,
    format: Option<&GitFormat>,
) -> Result<CaptureRecord> {
    if FileType::from_raw_mode(member.before.st_mode) == FileType::Symlink {
        let target = member.read_link("Source link changed while being captured")?;
        let target = target.to_str()?;
        let bytes = target.len() as u64;
        if !(1..=4096).contains(&bytes) {
            return Err("Source link must have a bounded internal relative target".into());
        }
        check_size(bytes, remaining)?;
        return Ok(CaptureRecord {
            member: CapturedMember {
                bytes,
                sha256: link_digest(target),
                mode: "120000".into(),
                link: Some(target.into()),
            },
            git_blob: blob_for(format, target.as_bytes(), bytes)?,
        });
    }
    let changed = "Source changed while being captured";
    let mode = regular_mode(&member).ok_or(
        "Source requires regular files or bounded relative symlinks; hard links are not supported",
    )?;
    let bytes = u64::try_from(member.before.st_size)?;
    check_size(bytes, remaining)?;
    let (git_blob, sha256) = member.read_file(changed, |size, content| {
        Ok(blob_for(format, content, size)?)
    })?;
    Ok(CaptureRecord {
        member: CapturedMember {
            bytes,
            sha256,
            mode: mode.into(),
            link: None,
        },
        git_blob,
    })
}

fn check_collision(root: &File) -> Result<()> {
    for entry in Dir::read_from(root)? {
        let entry = entry?;
        if let Ok(name) = entry.file_name().to_str()
            && case_fold(name.chars()).eq(SELECTION_NAME.chars())
        {
            return Err("Source collides with a workspace ownership record".into());
        }
    }
    Ok(())
}

fn reject_private_name(name: &str) -> Result<()> {
    const PRIVATE: &[&str] = &[
        ".git",
        ".jj",
        ".hg",
        ".svn",
        ".ssh",
        ".aws",
        ".gnupg",
        ".azure",
        ".kube",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        ".gitconfig",
        "release.env",
        "sparkle_private_key",
        ".env",
    ];
    const SENSITIVE_SUFFIXES: &[&str] = &[
        ".pem",
        ".key",
        ".p8",
        ".p12",
        ".pfx",
        ".keystore",
        ".local.xcconfig",
    ];
    const SECRET_NAMES: &[&str] = &[
        "credential",
        "credentials",
        "secret",
        "secrets",
        "token",
        "tokens",
    ];
    const SECRET_EXTENSIONS: &[&str] = &["json", "toml", "yaml", "yml", "ini", "txt", "env"];
    const KEY_NAMES: &[&str] = &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
    for (index, part) in source_parts(name)?.enumerate() {
        let part: String = case_fold(part.chars()).collect();
        let (stem, suffix) = part.split_once('.').unwrap_or((&part, ""));
        let named_secret = SECRET_NAMES.contains(&stem)
            && (!part.contains('.') || SECRET_EXTENSIONS.contains(&suffix));
        if PRIVATE.contains(&part.as_str())
            || part.starts_with(".env.")
            || named_secret
            || KEY_NAMES.contains(&stem)
            || SENSITIVE_SUFFIXES.iter().any(|text| part.ends_with(text))
        {
            return Err("Secret or repository metadata filename is not exportable".into());
        }
        if index == 0
            && ["lease.json", ".source-upload.json", SELECTION_NAME].contains(&part.as_str())
        {
            return Err("Source collides with a workspace ownership record".into());
        }
    }
    Ok(())
}

pub(crate) fn capture(source: &Path, input: impl Read, limit: u64) -> Result<Observation> {
    let request: CaptureRequest = read_inventory(input)?;
    let root = checked_root(source, request.root)?;
    check_collision(&root)?;
    let confirmation = request.boundary.is_some();
    let boundary = if let Some(boundary) = request.boundary {
        boundary
    } else {
        git::validate_root(source)?;
        git::state(source)?
    };
    let names: BTreeSet<_> = boundary
        .index_entries
        .keys()
        .chain(&boundary.untracked)
        .collect();
    if names.len() > MAXIMUM_ZIP_ENTRIES {
        return Err("Source has too many entries".into());
    }
    for name in &names {
        reject_private_name(name)?;
    }
    let format = (!confirmation).then_some(&boundary.object_format);
    let mut captured = Capture::default();
    for name in names {
        match SourceMember::open(&root, name) {
            Ok(member) => {
                let record = capture_member(member, limit - captured.bytes, format)?;
                captured.bytes += record.member.bytes;
                captured.files.insert(name.to_owned(), record);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if boundary.untracked.contains(name) {
                    return Err("Untracked source changed while being captured".into());
                }
                captured.missing.push(name.to_owned());
            }
            Err(error) => return Err(error.into()),
        }
    }
    for name in &captured.missing {
        check_missing(&root, name)?;
    }
    if git::state(source)? != boundary {
        return Err("Git selection changed while capturing source".into());
    }
    let _ = checked_root(source, request.root)?;
    let (dirty, index_dirty) = if confirmation {
        // The caller only compares this observation's physical member data.
        (false, false)
    } else {
        let committed = git::committed(source, &boundary.commit)?;
        let index_dirty = committed != boundary.index_entries;
        let content_dirty = committed.len() != captured.files.len()
            || committed.iter().any(|(name, entry)| {
                captured.files.get(name).is_none_or(|file| {
                    file.member.mode != entry.mode
                        || file.git_blob.as_deref() != Some(&entry.git_blob)
                })
            });
        (index_dirty || content_dirty, index_dirty)
    };
    Ok(Observation {
        boundary,
        capture: captured,
        dirty,
        index_dirty,
    })
}

pub(crate) fn verify_state(source: &Path, input: impl Read) -> Result<()> {
    let request: CaptureRequest = read_inventory(input)?;
    let boundary = request
        .boundary
        .ok_or("Missing Git selection for source verification")?;
    let _ = checked_root(source, request.root)?;
    if git::state(source)? != boundary {
        return Err("Git selection or source directory changed while capturing source".into());
    }
    check_collision(&checked_root(source, request.root)?)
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
    let Request {
        root: expected_root,
        files,
        missing,
        selection,
    } = read_inventory(input)?;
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
