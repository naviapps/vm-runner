//! Pack source archives, inspect retained archives, and safely extract Tart artifacts.

pub(super) mod committed_git;
pub(super) mod direct_workspace;
pub(super) mod gzip;
pub(super) mod local_result;
mod private_file;
pub(super) mod selected_zip;
pub(super) mod sources;
mod tart_helper;
pub(super) mod tart_source;
pub(super) mod trees;
mod windows_helper;
pub(super) mod windows_source;
pub(super) mod workspace;
mod workspace_git;
mod writer;

use crate::archive_policy::{
    Kind, MAXIMUM_ZIP_ENTRIES, Paths, case_fold, exact_parts, invalid_source_zip,
    regular_zip_member, supported_zip_compression, visit_windows_zip,
};
pub(crate) use crate::archive_writer::MAXIMUM_BYTES;
use crate::archive_writer::{WINDOWS_ARTIFACT_CHUNK_BYTES, WINDOWS_ARTIFACT_CHUNKS_PER_REQUEST};
pub(super) use crate::digest::hex_digest;
use crate::digest::{DigestReader, require_exact_end};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RenameFlags, Stat, fchmod, fstat, mkdirat, open, openat,
    readlinkat, renameat_with, statat,
};
use rustix::io::Errno;
use rustix::process::RawUid;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr};
use std::fs::{File, Metadata};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use writer::{ArchiveStream, ZipWriter};
use zip::ZipArchive;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Digests = HashMap<String, (u64, String)>;

const INVALID_INPUT: &str = "Input capture requires a readable regular file, without a symlink";
const CHANGED_INPUT: &str = "Input capture changed while reading";
pub(super) const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) fn open_directory(path: &Path) -> io::Result<File> {
    Ok(open(path, DIRECTORY_FLAGS, Mode::empty())?.into())
}

fn open_root(path: &Path) -> Result<File> {
    let relative = path
        .strip_prefix("/")
        .map_err(|_| "Source root must be absolute")?;
    let mut directory = open_directory(Path::new("/"))?;
    for part in relative.components() {
        let Component::Normal(name) = part else {
            return Err("Source root requires ordinary path components".into());
        };
        directory = openat(&directory, name, DIRECTORY_FLAGS, Mode::empty())?.into();
    }
    Ok(directory)
}

pub(super) fn open_file_at(directory: &File, name: impl AsRef<Path>) -> io::Result<File> {
    Ok(openat(
        directory,
        name.as_ref(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into())
}

fn new_private_file(directory: &File, name: impl AsRef<Path>) -> io::Result<File> {
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    Ok(openat(directory, name.as_ref(), flags, Mode::RUSR | Mode::WUSR)?.into())
}

pub(super) type FileIdentity = (u64, u64, u64, i64, i64, i64, i64);

pub(super) fn file_identity(metadata: &Metadata) -> FileIdentity {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

pub(super) fn stat_identity(stat: &Stat) -> impl PartialEq {
    (
        stat.st_dev,
        stat.st_ino,
        stat.st_mode,
        stat.st_uid,
        stat.st_nlink,
        stat.st_size,
        stat.st_mtime,
        stat.st_mtime_nsec,
        stat.st_ctime,
        stat.st_ctime_nsec,
    )
}

// Keep the established identity array on the wire while using native integers
// internally. Device and inode types vary across Unix targets.
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
struct StagedIdentity(i128, i128, i128, i128, i64, i64);

impl StagedIdentity {
    fn read(metadata: &Stat) -> Result<Self> {
        let nanoseconds =
            |seconds: i128, fraction: i128| i64::try_from(seconds * 1_000_000_000 + fraction);
        Ok(Self(
            metadata.st_dev.into(),
            metadata.st_ino.into(),
            metadata.st_mode.into(),
            metadata.st_size.into(),
            nanoseconds(metadata.st_mtime.into(), metadata.st_mtime_nsec.into())?,
            nanoseconds(metadata.st_ctime.into(), metadata.st_ctime_nsec.into())?,
        ))
    }
}

pub(super) fn staged_identity(metadata: &Stat) -> Result<Value> {
    Ok(serde_json::to_value(StagedIdentity::read(metadata)?)?)
}

fn require_directory_owner(directory: &File, owner: RawUid) -> io::Result<()> {
    if fstat(directory)?.st_uid != owner {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Source directories must be owned by the current user",
        ));
    }
    Ok(())
}

fn open_member_parent<'a>(root: &File, name: &'a Path) -> io::Result<(File, &'a OsStr)> {
    open_member_parent_with_owner(root, name, None)
}

fn open_member_parent_with_owner<'a>(
    root: &File,
    name: &'a Path,
    owner: Option<RawUid>,
) -> io::Result<(File, &'a OsStr)> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid member name");
    let mut parts = name.components().peekable();
    let mut parent = root.try_clone()?;
    while let Some(part) = parts.next() {
        if let Some(owner) = owner {
            require_directory_owner(&parent, owner)?;
        }
        let Component::Normal(part) = part else {
            return Err(invalid());
        };
        if parts.peek().is_none() {
            return Ok((parent, part));
        }
        parent = openat(&parent, part, DIRECTORY_FLAGS, Mode::empty())?.into();
    }
    Err(invalid())
}

fn open_member(root: &File, name: &str) -> io::Result<File> {
    let (parent, leaf) = open_member_parent(root, Path::new(name))?;
    open_file_at(&parent, leaf)
}

struct SourceMember<'a> {
    root: &'a File,
    name: &'a Path,
    parent: File,
    leaf: &'a OsStr,
    before: Stat,
    owner: Option<RawUid>,
}

impl<'a> SourceMember<'a> {
    fn open(root: &'a File, name: &'a (impl AsRef<Path> + ?Sized)) -> io::Result<Self> {
        Self::open_with_owner(root, name.as_ref(), None)
    }

    fn open_with_owner(root: &'a File, name: &'a Path, owner: Option<RawUid>) -> io::Result<Self> {
        let (parent, leaf) = open_member_parent_with_owner(root, name, owner)?;
        let before = statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW)?;
        if let Some(owner) = owner
            && (FileType::from_raw_mode(before.st_mode) != FileType::RegularFile
                || before.st_uid != owner
                || before.st_nlink != 1)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Source members must be owned regular files without links",
            ));
        }
        Ok(Self {
            root,
            name,
            parent,
            leaf,
            before,
            owner,
        })
    }

    fn recheck(&self, changed: &'static str) -> Result<()> {
        let current =
            Self::open_with_owner(self.root, self.name, self.owner).map_err(|_| changed)?;
        if stat_identity(&current.before) != stat_identity(&self.before) {
            return Err(changed.into());
        }
        Ok(())
    }

    fn read_link(&self, changed: &'static str) -> Result<CString> {
        let target = readlinkat(&self.parent, self.leaf, Vec::new())?;
        self.recheck(changed)?;
        Ok(target)
    }

    fn read_file<T>(
        &self,
        changed: &'static str,
        read: impl FnOnce(u64, &mut DigestReader<&File>) -> Result<T>,
    ) -> Result<(T, String)> {
        self.read_checked(changed, |size, file| {
            let mut content = DigestReader::new(file, size);
            let result = read(size, &mut content)?;
            Ok((result, content.finish()?))
        })
    }

    fn read_checked<T>(
        &self,
        changed: &'static str,
        read: impl FnOnce(u64, &File) -> Result<T>,
    ) -> Result<T> {
        let check_file = |file: &File| -> Result<()> {
            if stat_identity(&fstat(file)?) != stat_identity(&self.before) {
                return Err(changed.into());
            }
            Ok(())
        };
        let file = open_file_at(&self.parent, self.leaf)?;
        check_file(&file)?;
        let size = u64::try_from(self.before.st_size)?;
        let result = read(size, &file)?;
        check_file(&file)?;
        self.recheck(changed)?;
        Ok(result)
    }

    fn require_capture_size(
        &self,
        limit: u64,
        invalid: &'static str,
        oversized: impl Into<Box<dyn std::error::Error>>,
    ) -> Result<()> {
        if FileType::from_raw_mode(self.before.st_mode) != FileType::RegularFile {
            return Err(invalid.into());
        }
        let bytes = u64::try_from(self.before.st_size)?;
        if bytes > limit {
            return Err(oversized.into());
        }
        Ok(())
    }

    fn capture(
        &self,
        mut output: impl Write,
        limit: u64,
        invalid: &'static str,
        oversized: impl Into<Box<dyn std::error::Error>>,
        changed: &'static str,
    ) -> Result<(u64, String)> {
        self.require_capture_size(limit, invalid, oversized)?;
        self.read_file(changed, |_, file| {
            let mut input = BufReader::with_capacity(64 * 1024, file);
            Ok(io::copy(&mut input, &mut output)?)
        })
    }
}

pub(super) fn capture_pins(
    root: &Path,
    name: &str,
    limit: u64,
    mut output: impl Write,
) -> Result<Stat> {
    const INVALID: &str = "Source manifest must be a bounded regular file";
    workspace::reject_private_name(name)?;
    let directory = open_directory(root).map_err(|_| INVALID)?;
    let member = SourceMember::open(&directory, name).map_err(|_| INVALID)?;
    member.require_capture_size(limit, INVALID, "Source manifest exceeds size limit")?;
    member.read_checked("Source manifest changed while reading", |size, file| {
        let mut input = BufReader::with_capacity(64 * 1024, file.take(size));
        io::copy(&mut input, &mut output)?;
        require_exact_end(input.into_inner())?;
        Ok(())
    })?;
    Ok(member.before)
}

fn with_capture_file<T>(
    path: &Path,
    capture: impl FnOnce(&SourceMember<'_>) -> Result<T>,
) -> Result<T> {
    let leaf = path.file_name().ok_or(INVALID_INPUT)?;
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // Allow a symlink to the containing directory, but never to the input file.
    let directory: File = open(parent, DIRECTORY_FLAGS - OFlags::NOFOLLOW, Mode::empty())
        .map_err(|_| INVALID_INPUT)?
        .into();
    let member = SourceMember::open(&directory, Path::new(leaf)).map_err(|_| INVALID_INPUT)?;
    let result = capture(&member)?;
    let owned = directory.metadata()?;
    let named = parent.metadata().map_err(|_| CHANGED_INPUT)?;
    if (owned.dev(), owned.ino()) != (named.dev(), named.ino()) {
        return Err(CHANGED_INPUT.into());
    }
    Ok(result)
}

pub(super) fn capture_file(path: &Path, limit: u64, output: impl Write) -> Result<Value> {
    with_capture_file(path, |member| {
        let (bytes, sha256) = member.capture(
            output,
            limit,
            INVALID_INPUT,
            format!("Input capture exceeds --maximum-bytes={limit}"),
            CHANGED_INPUT,
        )?;
        Ok(json!({ "bytes": bytes, "sha256": sha256 }))
    })
}

pub(super) fn capture_windows_helper(
    path: &Path,
    limit: u64,
    expected: &str,
    mut output: impl Write,
) -> Result<Value> {
    const INVALID: &str = "Expected a bounded, regular Windows source helper";
    const CHANGED: &str = "Windows source helper changed while capturing it";
    let (program, sha256) = with_capture_file(path, |member| {
        if FileType::from_raw_mode(member.before.st_mode) == FileType::Symlink {
            return Err(INVALID_INPUT.into());
        }
        member.require_capture_size(limit.min(windows_helper::MAXIMUM_BYTES), INVALID, INVALID)?;
        if member.before.st_size < windows_helper::MINIMUM_BYTES as i64 {
            return Err(INVALID.into());
        }
        member.read_file(CHANGED, |size, reader| {
            let mut program = Vec::with_capacity(usize::try_from(size)?);
            reader.read_to_end(&mut program)?;
            Ok(program)
        })
    })
    .map_err(|error| match error.to_string().as_str() {
        INVALID_INPUT => "Cannot open the reviewed Windows source helper".into(),
        CHANGED_INPUT => CHANGED.into(),
        _ => error,
    })?;
    if sha256 != expected {
        return Err("Windows source helper checksum differs from its pin".into());
    }
    windows_helper::validate(&program)?;
    output.write_all(&program)?;
    Ok(json!({ "bytes": program.len(), "sha256": sha256 }))
}

impl Kind {
    fn filename(self) -> &'static str {
        match self {
            Self::Tar => "guest-results.tar",
            Self::Zip => "artifacts.zip",
        }
    }

    fn format(self) -> &'static str {
        match self {
            Self::Tar => "TAR",
            Self::Zip => "ZIP",
        }
    }

    fn invalid_archive(self, error: impl std::fmt::Display) -> String {
        match self {
            Self::Tar => format!("Invalid retained Tart artifact TAR: {error}"),
            Self::Zip => format!("Invalid retained Windows artifact ZIP: {error}"),
        }
    }
}

pub(super) fn validate_tart_paths(input: impl Read) -> Result<()> {
    let mut bytes = Vec::new();
    input.take(MAXIMUM_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAXIMUM_BYTES {
        return Err("Tart member path inventory exceeds size limit".into());
    }
    let entries: Vec<(String, bool)> = serde_json::from_slice(&bytes)?;
    let mut paths = Paths::default();
    for (name, directory) in entries {
        paths.add(&name, directory, Kind::Tar)?;
    }
    Ok(())
}

fn read_tar<'a, R: Read + 'a>(
    entries: io::Result<tar::Entries<'a, R>>,
    mut collection: Option<(&str, u64)>,
    mut consume: impl FnMut(&str, bool, &mut tar::Entry<'_, R>) -> Result<()>,
) -> Result<()> {
    let invalid = |error| Kind::Tar.invalid_archive(error);
    let mut root = collection.map(|(root, _)| root.to_owned());
    let mut seen = false;
    let mut paths = Paths::default();
    for entry in entries.map_err(invalid)? {
        let mut entry = entry.map_err(invalid)?;
        let kind = entry.header().entry_type();
        let directory = kind.is_dir();
        let ordinary = "Tart artifact members require ordinary non-sparse files or directories";
        if !(directory || kind.is_file()) {
            return Err(ordinary.into());
        }
        let ambiguous = "Retained Tart archive has duplicate or conflicting PAX metadata";
        let mut pax_name = None;
        let mut pax_size = false;
        let size = entry.size();
        for field in entry
            .pax_extensions()
            .map_err(invalid)?
            .into_iter()
            .flatten()
        {
            let field = field.map_err(invalid)?;
            match field.key_bytes() {
                b"path" if pax_name.is_none() => pax_name = Some(field.value_bytes().to_vec()),
                b"size"
                    if !pax_size
                        && field.value().ok().and_then(|value| value.parse().ok())
                            == Some(size) =>
                {
                    pax_size = true;
                }
                b"path" | b"size" => return Err(ambiguous.into()),
                key if key.starts_with(b"GNU.sparse.") => return Err(ordinary.into()),
                _ => {}
            }
        }
        let raw_name = entry.path_bytes().into_owned();
        if pax_name
            .as_deref()
            .is_some_and(|path| path != raw_name.as_slice())
        {
            return Err(ambiguous.into());
        }
        let name = std::str::from_utf8(&raw_name)
            .map_err(|_| "Artifact members require exact relative POSIX paths")?;
        let name = if directory {
            name.strip_suffix('/').unwrap_or(name)
        } else {
            name
        };
        let parts = exact_parts(name)?;
        let first = parts.clone().next().expect("a validated name has a part");
        if first != root.get_or_insert_with(|| first.to_owned()) {
            return Err("Retained Tart archive has an unsafe or duplicate member".into());
        }
        if first == name && !directory {
            return Err("Retained Tart archive root must be a directory".into());
        }
        paths.add_parts(name, parts, directory, Kind::Tar)?;
        if let Some((_, remaining)) = &mut collection {
            *remaining = remaining
                .checked_sub(size)
                .ok_or("Expanded guest artifacts exceed size limit")?;
        }
        consume(name, directory, &mut entry)?;
        seen = true;
    }
    if collection.is_some() && !seen {
        return Err("Guest artifact root must be a directory".into());
    }
    Ok(())
}

fn tar_member_digests(reader: impl Read, requested: &HashSet<&str>) -> Result<Digests> {
    let mut archive = tar::Archive::new(reader);
    let mut found = Digests::new();
    read_tar(archive.entries(), None, |name, directory, entry| {
        if requested.contains(name) {
            if directory {
                return Err("Expected a regular Tart artifact member".into());
            }
            let size = entry.size();
            let digest = DigestReader::new(entry, size)
                .finish()
                .map_err(|error| Kind::Tar.invalid_archive(error))?;
            found.insert(name.to_owned(), (size, digest));
        }
        Ok(())
    })?;
    Ok(found)
}

struct RetainedTar<R, W> {
    input: R,
    output: ArchiveStream<W>,
}

impl<R: Read, W: Write> Read for RetainedTar<R, W> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let size = self.input.read(buffer)?;
        self.output.write_all(&buffer[..size])?;
        Ok(size)
    }
}

const TART_COLLECTION_ARCHIVE: &str = "guest-results.tar";
const TART_HOSTED_ARCHIVE: &str = "pending";
const TART_HOSTED_CHANGED: &str = "Guest artifact archive differs from its collection receipt";
const TART_LOCAL_CHANGED: &str = "Guest artifact collection changed before publication";

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StagedTartCollection {
    bytes: u64,
    sha256: String,
    staged_identity: StagedIdentity,
    stage_identity: StagedIdentity,
    #[serde(skip_serializing_if = "Option::is_none")]
    directory_identity: Option<StagedIdentity>,
}

// The caller owns staging and supplies this receipt after Tart exits cleanly.
pub(super) fn collect_tart(
    input: impl Read,
    staging: &Path,
    root: &str,
    limit: u64,
) -> Result<StagedTartCollection> {
    require_tart_collection_root(root)?;
    let (bytes, sha256, staged_identity) =
        stage_artifact(&staging.join(TART_COLLECTION_ARCHIVE), |output| {
            let retained = RetainedTar {
                input,
                output: ArchiveStream::new(
                    BufWriter::new(output),
                    limit,
                    "Guest artifact archive exceeds size limit",
                ),
            };
            let mut stream = BufReader::with_capacity(64 * 1024, retained);
            extract_tart_contents(&mut stream, staging, root, limit)?;
            // The TAR reader stops at the end marker. Retain and hash the full transport.
            io::copy(&mut stream, &mut io::sink())?;
            stream.into_inner().output.finish()
        })?;
    let stage = open_root(staging)?;
    Ok(StagedTartCollection {
        bytes,
        sha256,
        staged_identity,
        stage_identity: StagedIdentity::read(&fstat(&stage)?)?,
        directory_identity: Some(StagedIdentity::read(&statat(
            &stage,
            root,
            AtFlags::SYMLINK_NOFOLLOW,
        )?)?),
    })
}

fn require_tart_collection_root(root: &str) -> Result<()> {
    if exact_parts(root)?.count() != 1 || root.eq_ignore_ascii_case(TART_COLLECTION_ARCHIVE) {
        return Err("Guest artifact root must be a distinct single path component".into());
    }
    Ok(())
}

pub(super) enum TartCollection<'a> {
    Local(&'a str),
    Hosted(&'a OsStr),
}

impl TartCollection<'_> {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Local(root) => require_tart_collection_root(root),
            Self::Hosted(name) if Path::new(name).file_name() != Some(*name) => {
                Err("Expected an artifact destination filename".into())
            }
            Self::Hosted(_) => Ok(()),
        }
    }
}

pub(super) fn publish_tart_collection_receipt(
    staging: &Path,
    collection: TartCollection<'_>,
    input: impl Read,
) -> Result<Value> {
    const RECEIPT_BYTES: u64 = 4 * 1024;
    collection.validate()?;
    let changed = match collection {
        TartCollection::Local(_) => TART_LOCAL_CHANGED,
        TartCollection::Hosted(_) => TART_HOSTED_CHANGED,
    };
    let mut encoded = Vec::new();
    input.take(RECEIPT_BYTES + 1).read_to_end(&mut encoded)?;
    if encoded.len() as u64 > RECEIPT_BYTES {
        return Err(changed.into());
    }
    let receipt: Value = serde_json::from_slice(&encoded).map_err(|_| changed)?;
    if matches!(collection, TartCollection::Hosted(_))
        && receipt.as_object().is_none_or(|fields| fields.len() != 4)
    {
        return Err(changed.into());
    }
    let receipt: StagedTartCollection = serde_json::from_value(receipt).map_err(|_| changed)?;
    publish_tart_collection(staging, collection, &receipt)
}

pub(super) fn publish_tart_collection(
    staging: &Path,
    collection: TartCollection<'_>,
    receipt: &StagedTartCollection,
) -> Result<Value> {
    collection.validate()?;
    let (pending, name, root, changed, exists) = match collection {
        TartCollection::Local(root) => (
            TART_COLLECTION_ARCHIVE,
            OsStr::new(TART_COLLECTION_ARCHIVE),
            Some(root),
            TART_LOCAL_CHANGED,
            "Guest artifact destination already exists",
        ),
        TartCollection::Hosted(name) => (
            TART_HOSTED_ARCHIVE,
            name,
            None,
            TART_HOSTED_CHANGED,
            "Refusing to replace an existing artifact",
        ),
    };
    if root.is_none() && (receipt.directory_identity.is_some() || receipt.bytes > MAXIMUM_BYTES) {
        return Err(changed.into());
    }
    let destination = open_root(staging.parent().ok_or(changed)?)?;
    let stage: File = openat(
        &destination,
        staging.file_name().ok_or(changed)?,
        DIRECTORY_FLAGS,
        Mode::empty(),
    )?
    .into();
    let owner = rustix::process::geteuid().as_raw();
    let private = |info: &Stat| info.st_uid == owner && info.st_mode & 0o077 == 0;
    let stage_info = fstat(&stage)?;
    let archive = statat(&stage, pending, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| changed)?;
    if !private(&stage_info)
        || !private(&archive)
        || FileType::from_raw_mode(archive.st_mode) != FileType::RegularFile
        || archive.st_nlink != 1
        || archive.st_size <= 0
        || receipt.bytes != u64::try_from(archive.st_size)?
        || !crate::receipt::lower_hex(&receipt.sha256, &[64])
        || receipt.stage_identity != StagedIdentity::read(&stage_info)?
        || receipt.staged_identity != StagedIdentity::read(&archive)?
    {
        return Err(changed.into());
    }
    if let Some(root) = root {
        let directory = statat(&stage, root, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| changed)?;
        if !private(&fstat(&destination)?)
            || !private(&directory)
            || FileType::from_raw_mode(directory.st_mode) != FileType::Directory
            || receipt.directory_identity.as_ref() != Some(&StagedIdentity::read(&directory)?)
        {
            return Err(changed.into());
        }
    }

    let rename = RenameFlags::NOREPLACE;
    let conflict = |error| {
        if error == Errno::EXIST {
            exists.into()
        } else {
            Box::<dyn std::error::Error>::from(error)
        }
    };
    renameat_with(&stage, pending, &destination, name, rename).map_err(conflict)?;
    if let Some(root) = root
        && let Err(error) = renameat_with(&stage, root, &destination, root, rename)
    {
        let current = statat(&destination, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if (current.st_dev, current.st_ino) != (archive.st_dev, archive.st_ino) {
            return Err(changed.into());
        }
        renameat_with(&destination, name, &stage, pending, rename)?;
        return Err(conflict(error));
    }
    Ok(json!({"bytes": receipt.bytes, "sha256": receipt.sha256}))
}

// Hosted jobs retain an opaque ZIP. Admit the same guest TAR entries as local collection
// without extracting them on the host or creating an archive file in the guest.
pub(super) fn archive_tart_artifacts(
    input: impl Read,
    pending: &Path,
    limit: u64,
) -> Result<Option<StagedTartCollection>> {
    let mut input = BufReader::new(input.take(limit + 1));
    if input.fill_buf()?.is_empty() {
        return match pending.symlink_metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
            Ok(_) => Err(TART_HOSTED_CHANGED.into()),
        };
    }
    let (bytes, sha256, staged_identity) = stage_artifact(pending, |output| {
        let mut zip = ZipWriter::new(
            BufWriter::new(output),
            limit,
            "Guest artifact ZIP exceeds size limit",
        );
        let mut archive = tar::Archive::new(&mut input);
        let collection = Some(("artifacts", limit));
        read_tar(archive.entries(), collection, |name, directory, entry| {
            if directory {
                zip.directory(name, 0o755)?;
            } else {
                let mode = if entry.header().mode()? & 0o100 != 0 {
                    0o755
                } else {
                    0o644
                };
                let size = entry.size();
                if zip.file(name, mode, entry)? != size {
                    return Err("Guest artifact TAR member is truncated".into());
                }
            }
            Ok(())
        })?;
        loop {
            let bytes = input.fill_buf()?;
            if bytes.is_empty() {
                break;
            }
            if bytes.iter().any(|byte| *byte != 0) {
                return Err("Unexpected data after the guest artifact TAR".into());
            }
            let length = bytes.len();
            input.consume(length);
        }
        if input.into_inner().limit() == 0 {
            return Err("Guest artifact TAR exceeds size limit".into());
        }
        zip.finish()
    })?;
    let stage = open_root(
        pending
            .parent()
            .ok_or("Expected a staged artifact directory")?,
    )?;
    Ok(Some(StagedTartCollection {
        bytes,
        sha256,
        staged_identity,
        stage_identity: StagedIdentity::read(&fstat(&stage)?)?,
        directory_identity: None,
    }))
}

fn extract_tart_contents(input: impl Read, staging: &Path, root: &str, limit: u64) -> Result<()> {
    let stage = open_directory(staging)?;
    mkdirat(&stage, root, Mode::RWXU)?;
    let root_directory: File = openat(&stage, root, DIRECTORY_FLAGS, Mode::empty())?.into();
    let mut archive = tar::Archive::new(input);
    let collection = Some((root, limit));
    read_tar(archive.entries(), collection, |name, directory, entry| {
        let mut parent = root_directory.try_clone()?;
        let mut portions = name.split('/').skip(1).peekable();
        while let Some(part) = portions.next() {
            if directory || portions.peek().is_some() {
                match mkdirat(&parent, part, Mode::RWXU) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(error) => return Err(error.into()),
                }
                parent = openat(&parent, part, DIRECTORY_FLAGS, Mode::empty())?.into();
                continue;
            }
            let mode = if entry.header().mode()? & 0o100 != 0 {
                Mode::RWXU
            } else {
                Mode::RUSR | Mode::WUSR
            };
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
            let mut output: File = openat(&parent, part, flags, mode)?.into();
            let size = entry.size();
            if io::copy(entry, &mut output)? != size {
                return Err("Guest artifact TAR member is truncated".into());
            }
        }
        Ok(())
    })
}

pub(super) fn publish_windows_artifacts(
    mut input: impl Read,
    mut reply: impl Write,
    staging: &Path,
    name: &OsStr,
    size: u64,
    expected: &str,
) -> Result<()> {
    const CHANGED: &str = "Guest artifact changed before publication";
    const PENDING: &str = "pending";
    if Path::new(name).file_name() != Some(name) {
        return Err("Expected an artifact destination filename".into());
    }
    let parent = staging.parent().ok_or(CHANGED)?;
    let stage_name = staging.file_name().ok_or(CHANGED)?;
    let destination = open_root(parent)?;
    let original = fstat(&destination)?;
    let stage = File::from(openat(
        &destination,
        stage_name,
        DIRECTORY_FLAGS,
        Mode::empty(),
    )?);
    let stage_info = fstat(&stage)?;
    if stage_info.st_uid != rustix::process::geteuid().as_raw() || stage_info.st_mode & 0o077 != 0 {
        return Err("Expected a private artifact staging directory".into());
    }
    let mut file = new_private_file(&stage, PENDING)?;
    receive_windows_artifact(&mut input, &mut file, &mut reply, size, expected)?;
    fchmod(&file, Mode::RUSR | Mode::WUSR)?;
    file.sync_all()?;
    let before = fstat(&file)?;
    if before.st_uid != stage_info.st_uid
        || before.st_nlink != 1
        || before.st_mode & 0o7777 != 0o600
        || u64::try_from(before.st_size)? != size
    {
        return Err(CHANGED.into());
    }
    let staged = fstat(&stage)?;

    // The controller verifies its deadline and executable before approving publication.
    reply.write_all(b"\n")?;
    reply.flush()?;
    let mut approval = [0];
    if input.read(&mut approval)? != 1 || approval != *b"\n" || input.read(&mut [0])? != 0 {
        return Err("Missing Windows artifact publication approval".into());
    }
    let current = fstat(open_root(parent)?)?;
    if (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino)
        || (staged.st_uid, staged.st_mode) != (stage_info.st_uid, stage_info.st_mode)
        || stat_identity(&statat(
            &destination,
            stage_name,
            AtFlags::SYMLINK_NOFOLLOW,
        )?) != stat_identity(&staged)
        || stat_identity(&statat(&stage, PENDING, AtFlags::SYMLINK_NOFOLLOW)?)
            != stat_identity(&before)
    {
        return Err(CHANGED.into());
    }
    match renameat_with(&stage, PENDING, &destination, name, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(()),
        Err(Errno::EXIST) => Err("Refusing to replace an existing artifact".into()),
        Err(error) => Err(error.into()),
    }
}

fn receive_windows_artifact(
    mut input: impl Read,
    output: &mut File,
    mut reply: impl Write,
    size: u64,
    expected: &str,
) -> Result<()> {
    const TRUNCATED: &str = "Guest artifact transfer truncated";
    const MALFORMED: &str = "Guest artifact transfer truncated or malformed";
    const MISMATCH: &str = "Guest artifact size or checksum differs";
    let chunk_bytes = usize::try_from(WINDOWS_ARTIFACT_CHUNK_BYTES)?;
    let maximum_batch_bytes =
        usize::try_from(WINDOWS_ARTIFACT_CHUNK_BYTES * WINDOWS_ARTIFACT_CHUNKS_PER_REQUEST)?;
    let mut output = ArchiveStream::new(output, size, MISMATCH);
    let mut remaining = usize::try_from(size)?;
    let mut encoded = Vec::new();
    let mut decoded = vec![0; remaining.min(chunk_bytes).div_ceil(3) * 3];
    let line_size = |bytes: usize| bytes.div_ceil(3) * 4 + 1;
    while remaining != 0 {
        let batch_bytes = remaining.min(maximum_batch_bytes);
        let chunks = (0..batch_bytes)
            .step_by(chunk_bytes)
            .map(|offset| (batch_bytes - offset).min(chunk_bytes));
        let encoded_size = chunks.clone().map(line_size).sum::<usize>();
        let mut frame_size = [0; 8];
        input.read_exact(&mut frame_size).map_err(|_| TRUNCATED)?;
        let frame_size = u64::from_le_bytes(frame_size);
        if frame_size > encoded_size as u64 {
            return Err("Guest artifact exceeds encoded batch size limit".into());
        }
        if frame_size != encoded_size as u64 {
            return Err(MALFORMED.into());
        }
        encoded.resize(encoded_size, 0);
        input.read_exact(&mut encoded).map_err(|_| TRUNCATED)?;
        for (line, count) in encoded.chunks(line_size(chunk_bytes)).zip(chunks) {
            let Some((b'\n', line)) = line.split_last() else {
                return Err(MALFORMED.into());
            };
            let length = STANDARD
                .decode_slice(line, &mut decoded)
                .map_err(|_| "Guest artifact contains invalid Base64")?;
            if length != count {
                return Err(MALFORMED.into());
            }
            output.write_all(&decoded[..length])?;
        }
        remaining -= batch_bytes;
        reply.write_all(b"+")?;
        reply.flush()?;
    }
    let mut end = [0; 8];
    input.read_exact(&mut end).map_err(|_| TRUNCATED)?;
    let (bytes, digest) = output.finish()?;
    if end != [0; 8] || bytes != size || digest != expected {
        return Err(MISMATCH.into());
    }
    Ok(())
}

fn stage_artifact(
    pending: &Path,
    write: impl FnOnce(&mut File) -> Result<(u64, String)>,
) -> Result<(u64, String, StagedIdentity)> {
    let name = pending
        .file_name()
        .ok_or("Expected a staged artifact filename")?;
    let parent = pending
        .parent()
        .ok_or("Expected a staged artifact directory")?;
    let ((bytes, sha256), file) =
        private_file::publish(parent, name, Mode::RUSR | Mode::WUSR, "artifact", |file| {
            let result = write(file)?;
            file.sync_all()?;
            Ok(result)
        })?;
    let identity = StagedIdentity::read(&fstat(&file)?)?;
    Ok((bytes, sha256, identity))
}

pub(super) fn capture_tart_helper(
    path: &Path,
    maximum_bytes: u64,
    os_major: u64,
    file: File,
) -> Result<Value> {
    capture_verified_file(path, maximum_bytes, file, "Tart helper", |snapshot| {
        tart_helper::validate(snapshot, os_major)
    })
}

fn capture_verified_file(
    path: &Path,
    maximum_bytes: u64,
    mut file: File,
    label: &str,
    validate: impl FnOnce(File) -> Result<()>,
) -> Result<Value> {
    let info = file.metadata()?;
    if !info.is_file() || info.nlink() != 0 || info.len() != 0 || file.stream_position()? != 0 {
        return Err(format!("Input capture requires a new private {label} snapshot").into());
    }
    let receipt = {
        let mut output = io::BufWriter::new(&mut file);
        let receipt = capture_file(path, maximum_bytes, &mut output)?;
        output.flush()?;
        receipt
    };
    file.rewind()?;
    validate(file)?;
    Ok(receipt)
}

fn zip_member_digests(reader: &mut BufReader<&File>, requested: &HashSet<&str>) -> Result<Digests> {
    let invalid = |error| Kind::Zip.invalid_archive(error);
    let mut archive = ZipArchive::new(reader).map_err(invalid)?;
    let mut selected = Vec::new();
    visit_windows_zip(
        &mut archive,
        MAXIMUM_BYTES,
        invalid,
        |index, name, directory, entry| {
            if requested.contains(name) {
                if directory {
                    return Err("Expected a regular Windows artifact member".into());
                }
                if !supported_zip_compression(entry.compression()) {
                    return Err("Unsupported retained Windows artifact compression".into());
                }
                selected.push((name.to_owned(), index));
            }
            Ok(())
        },
    )?;
    let mut found = Digests::new();
    for (name, index) in selected {
        let entry = archive.by_index(index).map_err(invalid)?;
        let size = entry.size();
        let digest = DigestReader::new(entry, size)
            .finish()
            .map_err(|error| Kind::Zip.invalid_archive(error))?;
        found.insert(name, (size, digest));
    }
    Ok(found)
}

fn check_extracted(root: &File, name: &str, size: u64, digest: &str, kind: Kind) -> Result<()> {
    let cannot_read = |error| format!("Cannot read extracted artifact member {name}: {error}");
    let file = open_member(root, name).map_err(cannot_read)?;
    let before = file.metadata().map_err(cannot_read)?;
    if !before.is_file() || before.len() != size {
        return Err(
            "Extracted artifact member is not an ordinary file of the recorded size".into(),
        );
    }
    let actual = DigestReader::new(BufReader::new(&file), size)
        .finish()
        .map_err(cannot_read)?;
    if file_identity(&file.metadata()?) != file_identity(&before)
        || file_identity(&open_member(root, name)?.metadata()?) != file_identity(&before)
    {
        return Err("Extracted artifact member changed while reading".into());
    }
    if actual != digest {
        return Err(format!(
            "Extracted artifact member SHA-256 differs from the retained {}",
            kind.format()
        )
        .into());
    }
    Ok(())
}

pub(super) fn verify(
    directory: &Path,
    record: &Value,
    members: &[String],
) -> Result<(Value, Vec<Value>)> {
    let artifact = record["artifactArchive"]
        .as_object()
        .ok_or("No retained artifact archive is recorded")?;
    let invalid_metadata = "Invalid retained artifact archive metadata";
    let kind = match record["backend"].as_str() {
        Some("tart") => Kind::Tar,
        Some("parallels") => Kind::Zip,
        _ => return Err(invalid_metadata.into()),
    };
    let size = artifact
        .get("bytes")
        .and_then(Value::as_u64)
        .filter(|size| *size > 0)
        .ok_or(invalid_metadata)?;
    let expected = artifact
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|value| crate::receipt::lower_hex(value, &[64]))
        .ok_or(invalid_metadata)?;
    let filename = kind.filename();
    if artifact.get("file").and_then(Value::as_str) != Some(filename)
        || kind == Kind::Zip && size > MAXIMUM_BYTES
    {
        return Err(invalid_metadata.into());
    }
    let mut requested = HashSet::new();
    for name in members {
        if exact_parts(name)?.count() < 2 && kind == Kind::Tar || !requested.insert(name.as_str()) {
            return Err("Select distinct artifact files beneath the archive root".into());
        }
    }

    let root = open_directory(directory)?;
    let file = open_file_at(&root, filename).map_err(|error| {
        format!("Expected an ordinary retained artifact archive {filename}: {error}")
    })?;
    let before = file.metadata()?;
    if !before.is_file() {
        return Err("Expected an ordinary retained artifact archive".into());
    }
    if before.len() != size {
        return Err("Retained artifact archive size differs from the receipt".into());
    }
    let mut reading = BufReader::new(&file);
    let mut digest = DigestReader::new(&mut reading, size);
    let mut found = if kind == Kind::Tar && !requested.is_empty() {
        tar_member_digests(&mut digest, &requested)?
    } else {
        Digests::new()
    };
    // TAR reads stop at its end marker. Hash the complete file, including its padding.
    if digest
        .finish()
        .map_err(|error| format!("Retained artifact archive changed while reading: {error}"))?
        != expected
    {
        return Err("Retained artifact archive SHA-256 differs from the receipt".into());
    }
    if kind == Kind::Zip && !requested.is_empty() {
        found = zip_member_digests(&mut reading, &requested)?;
    }
    if found.len() != requested.len() {
        return Err(format!(
            "Requested artifact member is missing from the retained {}",
            kind.format()
        )
        .into());
    }
    let mut verified = Vec::with_capacity(found.len());
    for name in members {
        let (size, digest) = &found[name];
        check_extracted(&root, name, *size, digest, kind)?;
        verified.push(json!({"file": name, "bytes": size, "sha256": digest}));
    }
    if file_identity(&file.metadata()?) != file_identity(&before)
        || file_identity(&directory.join(filename).symlink_metadata()?) != file_identity(&before)
    {
        return Err("Retained artifact archive changed while reading".into());
    }
    Ok((
        json!({"file": filename, "bytes": size, "sha256": expected}),
        verified,
    ))
}

#[cfg(test)]
mod test_support {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(super) struct TestRoot(pub PathBuf);

    impl TestRoot {
        pub(super) fn new() -> Self {
            static NEXT_ROOT: AtomicUsize = AtomicUsize::new(0);
            let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "vm-runner-archive-test-{}-{stamp}-{sequence}",
                std::process::id(),
            ));
            fs::create_dir(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tart_collection_tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn archive_bytes() -> Result<Vec<u8>> {
        let mut archive = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_size(7);
        header.set_mode(0o644);
        archive.append_data(&mut header, "artifacts/result.txt", &b"success"[..])?;
        Ok(archive.into_inner()?)
    }

    #[test]
    fn typed_tart_collection_preserves_cli_receipt_and_publication() -> Result<()> {
        let bytes = archive_bytes()?;
        for hosted in [false, true] {
            for through_cli in [false, true] {
                let root = tempfile::Builder::new()
                    .permissions(fs::Permissions::from_mode(0o700))
                    .tempdir()?;
                let root_path = root.path().canonicalize()?;
                let stage = tempfile::Builder::new()
                    .permissions(fs::Permissions::from_mode(0o700))
                    .tempdir_in(&root_path)?;
                let collection = || {
                    if hosted {
                        TartCollection::Hosted(OsStr::new("archive.zip"))
                    } else {
                        TartCollection::Local("artifacts")
                    }
                };
                let receipt = if hosted {
                    archive_tart_artifacts(
                        bytes.as_slice(),
                        &stage.path().join(TART_HOSTED_ARCHIVE),
                        MAXIMUM_BYTES,
                    )?
                    .unwrap()
                } else {
                    collect_tart(bytes.as_slice(), stage.path(), "artifacts", MAXIMUM_BYTES)?
                };
                let wire = serde_json::to_value(&receipt)?;
                assert_eq!(wire["bytes"], receipt.bytes);
                assert_eq!(wire["sha256"], receipt.sha256);
                assert_eq!(wire["stageIdentity"].as_array().unwrap().len(), 6);
                assert_eq!(wire["stagedIdentity"].as_array().unwrap().len(), 6);
                assert_eq!(wire.as_object().unwrap().len(), if hosted { 4 } else { 5 });
                assert_eq!(wire.get("directoryIdentity").is_some(), !hosted);
                let published = if through_cli {
                    publish_tart_collection_receipt(
                        stage.path(),
                        collection(),
                        serde_json::to_vec(&receipt)?.as_slice(),
                    )?
                } else {
                    publish_tart_collection(stage.path(), collection(), &receipt)?
                };
                assert_eq!(
                    published,
                    json!({"bytes": receipt.bytes, "sha256": receipt.sha256})
                );
                let filename = if hosted {
                    "archive.zip"
                } else {
                    TART_COLLECTION_ARCHIVE
                };
                assert_eq!(fs::metadata(root_path.join(filename))?.len(), receipt.bytes);
                if !hosted {
                    assert_eq!(
                        fs::read(root_path.join("artifacts/result.txt"))?,
                        b"success"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn tart_collection_rejects_invalid_receipt_and_staged_archive_change() -> Result<()> {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let root_path = root.path().canonicalize()?;
        let stage = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&root_path)?;
        let pending = stage.path().join(TART_HOSTED_ARCHIVE);
        let receipt =
            archive_tart_artifacts(archive_bytes()?.as_slice(), &pending, MAXIMUM_BYTES)?.unwrap();
        let mut wire = serde_json::to_value(&receipt)?;
        wire["extra"] = json!(true);
        let destination = OsStr::new("archive.zip");
        let error = publish_tart_collection_receipt(
            stage.path(),
            TartCollection::Hosted(destination),
            serde_json::to_vec(&wire)?.as_slice(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), TART_HOSTED_CHANGED);
        fs::write(&pending, b"changed")?;
        let error =
            publish_tart_collection(stage.path(), TartCollection::Hosted(destination), &receipt)
                .unwrap_err();
        assert_eq!(error.to_string(), TART_HOSTED_CHANGED);
        assert!(pending.exists());
        assert!(!root_path.join(destination).exists());
        Ok(())
    }
}
