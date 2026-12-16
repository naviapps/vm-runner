//! Pack source archives, inspect retained archives, and safely extract Tart artifacts.

pub(super) mod committed_git;
pub(super) mod selected_zip;
pub(super) mod sources;
pub(super) mod tart_source;
pub(super) mod trees;
pub(super) mod workspace;
mod workspace_git;
mod writer;

use caseless::Caseless;
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, Stat, fstat, mkdirat, open, openat, readlinkat, statat,
};
use rustix::io::Errno;
use rustix::process::RawUid;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr};
use std::fs::{File, Metadata};
use std::io::{self, BufRead, BufReader, Read, Seek, Take, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use unicode_normalization::UnicodeNormalization;
use writer::{ArchiveStream, ZipWriter};
use zip::ZipArchive;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Digests = HashMap<String, (u64, String)>;

pub(super) const MAXIMUM_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_ZIP_ENTRIES: usize = 100_000;
const MAXIMUM_SELECTED_ZIP_BYTES: usize = 4 * 1024 * 1024;
const MAXIMUM_SELECTED_ZIP_NAMES: usize = 64;
const MAXIMUM_SELECTED_ZIP_NAME_BYTES: usize = 16 * 1024;
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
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

pub(super) fn file_identity(metadata: &Metadata) -> impl PartialEq {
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

fn stat_identity(stat: &Stat) -> impl PartialEq {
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
        let check_file = |file: &File| -> Result<()> {
            if stat_identity(&fstat(file)?) != stat_identity(&self.before) {
                return Err(changed.into());
            }
            Ok(())
        };
        let file = open_file_at(&self.parent, self.leaf)?;
        check_file(&file)?;
        let size = u64::try_from(self.before.st_size)?;
        let mut content = DigestReader::new(&file, size);
        let result = read(size, &mut content)?;
        let digest = content.finish()?;
        check_file(&file)?;
        self.recheck(changed)?;
        Ok((result, digest))
    }

    fn capture(
        &self,
        mut output: impl Write,
        limit: u64,
        invalid: &'static str,
        oversized: impl Into<Box<dyn std::error::Error>>,
        changed: &'static str,
    ) -> Result<(u64, String)> {
        if FileType::from_raw_mode(self.before.st_mode) != FileType::RegularFile {
            return Err(invalid.into());
        }
        let bytes = u64::try_from(self.before.st_size)?;
        if bytes > limit {
            return Err(oversized.into());
        }
        self.read_file(changed, |_, file| {
            let mut input = BufReader::with_capacity(64 * 1024, file);
            Ok(io::copy(&mut input, &mut output)?)
        })
    }
}

pub(super) fn capture_pins(root: &Path, name: &str, limit: u64, output: impl Write) -> Result<()> {
    const INVALID: &str = "Source manifest must be a bounded regular file";
    let _ = exact_parts(name)?;
    let directory = open_directory(root).map_err(|_| INVALID)?;
    let member = SourceMember::open(&directory, name).map_err(|_| INVALID)?;
    member.capture(
        output,
        limit,
        INVALID,
        "Source manifest exceeds size limit",
        "Source manifest changed while reading",
    )?;
    Ok(())
}

pub(super) fn capture_file(path: &Path, limit: u64, output: impl Write) -> Result<Value> {
    const INVALID: &str = "Input capture requires a readable regular file, without a symlink";
    const CHANGED: &str = "Input capture changed while reading";
    let leaf = path.file_name().ok_or(INVALID)?;
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // Allow a symlink to the containing directory, but never to the input file.
    let directory: File = open(parent, DIRECTORY_FLAGS - OFlags::NOFOLLOW, Mode::empty())
        .map_err(|_| INVALID)?
        .into();
    let member = SourceMember::open(&directory, Path::new(leaf)).map_err(|_| INVALID)?;
    let (bytes, sha256) = member.capture(
        output,
        limit,
        INVALID,
        format!("Input capture exceeds --maximum-bytes={limit}"),
        CHANGED,
    )?;
    let owned = directory.metadata()?;
    let named = parent.metadata().map_err(|_| CHANGED)?;
    if (owned.dev(), owned.ino()) != (named.dev(), named.ino()) {
        return Err(CHANGED.into());
    }
    Ok(json!({ "bytes": bytes, "sha256": sha256 }))
}

struct DigestReader<R> {
    reader: Take<R>,
    digest: Sha256,
}

impl<R: Read> DigestReader<R> {
    fn new(reader: R, size: u64) -> Self {
        Self {
            reader: reader.take(size),
            digest: Sha256::new(),
        }
    }

    fn finish(mut self) -> io::Result<String> {
        io::copy(&mut self, &mut io::sink())?;
        if self.reader.limit() != 0 || self.reader.get_mut().read(&mut [0])? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file size changed while reading",
            ));
        }
        Ok(hex_digest(&self.digest.finalize()))
    }
}

impl<R: Read> Read for DigestReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let size = self.reader.read(bytes)?;
        self.digest.update(&bytes[..size]);
        Ok(size)
    }
}

pub(super) fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("write to String");
    }
    hex
}

fn exact_parts(name: &str) -> Result<impl Iterator<Item = &str> + Clone> {
    let parts = name.split('/');
    if name.contains(['\\', '\0']) || parts.clone().any(|part| matches!(part, "" | "." | "..")) {
        return Err("Artifact members require exact relative POSIX paths".into());
    }
    Ok(parts)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tar,
    Zip,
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

struct PathEntry {
    spelling: String,
    directory: Option<bool>,
    id: usize,
    has_children: bool,
}

#[derive(Default)]
struct Paths(HashMap<(usize, String), PathEntry>);

fn case_fold(value: impl Iterator<Item = char>) -> impl Iterator<Item = char> {
    // Use full folds from caseless and the additional case pairs in Rust's Unicode 17 tables.
    value.default_case_fold().flat_map(char::to_lowercase)
}

impl Paths {
    fn add(&mut self, name: &str, directory: bool, kind: Kind) -> Result<()> {
        let mut parts = exact_parts(name)?.peekable();
        let mut parent = 0;
        while let Some(part) = parts.next() {
            let last = parts.peek().is_none();
            if kind == Kind::Zip && !valid_windows_part(part) {
                return Err(format!("Unsafe Windows source archive member: {name}").into());
            }
            let folded = case_fold(part.chars().nfd()).nfd().collect();
            let id = self.0.len() + 1;
            let entry = self.0.entry((parent, folded)).or_insert_with(|| PathEntry {
                spelling: part.to_owned(),
                directory: None,
                id,
                has_children: false,
            });
            let same_case_fold = || case_fold(entry.spelling.chars()).eq(case_fold(part.chars()));
            if last
                && entry.directory.is_some()
                && (entry.spelling == part || kind == Kind::Zip && same_case_fold())
            {
                return Err(match kind {
                    Kind::Tar => "Retained Tart archive has an unsafe or duplicate member",
                    Kind::Zip => "Duplicate Windows source archive path",
                }
                .into());
            }
            if entry.spelling != part {
                return Err(match kind {
                    Kind::Tar => "Retained Tart archive has ambiguous member names",
                    Kind::Zip if same_case_fold() => {
                        "Source archive has ambiguous Windows directory names"
                    }
                    Kind::Zip => "Retained Windows archive has ambiguous member names",
                }
                .into());
            }
            if !last && entry.directory == Some(false) || last && !directory && entry.has_children {
                return Err("Retained archive has a file as a parent".into());
            }
            if last {
                entry.directory = Some(directory);
            } else {
                entry.has_children = true;
            }
            parent = entry.id;
        }
        Ok(())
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

fn valid_windows_part(part: &str) -> bool {
    if part.ends_with(['.', ' ']) || part.chars().any(|ch| ch < ' ' || "<>:\"|?*".contains(ch)) {
        return false;
    }
    let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
    !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !matches!(
            stem.as_bytes(),
            [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']
        )
}

fn read_tar<'a, R: Read + 'a>(
    entries: io::Result<tar::Entries<'a, R>>,
    expected_root: Option<&str>,
    mut consume: impl FnMut(&str, &mut tar::Entry<'_, R>) -> Result<()>,
) -> Result<bool> {
    let invalid = |error| Kind::Tar.invalid_archive(error);
    let mut root = expected_root.map(str::to_owned);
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
        let first = exact_parts(name)?
            .next()
            .expect("a validated name has a part");
        if first != root.get_or_insert_with(|| first.to_owned()) {
            return Err("Retained Tart archive has an unsafe or duplicate member".into());
        }
        if first == name && !directory {
            return Err("Retained Tart archive root must be a directory".into());
        }
        paths.add(name, directory, Kind::Tar)?;
        consume(name, &mut entry)?;
        seen = true;
    }
    Ok(seen)
}

fn tar_member_digests(reader: impl Read, requested: &HashSet<&str>) -> Result<Digests> {
    let mut archive = tar::Archive::new(reader);
    let mut found = Digests::new();
    read_tar(archive.entries(), None, |name, entry| {
        if requested.contains(name) {
            if entry.header().entry_type().is_dir() {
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

// The caller owns staging and only publishes after this succeeds and Tart exits cleanly.
pub(super) fn collect_tart(
    input: impl Read,
    output: impl Write,
    staging: &Path,
    root: &str,
    limit: u64,
) -> Result<(u64, String)> {
    if exact_parts(root)?.count() != 1 {
        return Err("Guest artifact root must be a single path component".into());
    }
    let retained = RetainedTar {
        input,
        output: ArchiveStream::new(output, limit, "Guest artifact archive exceeds size limit"),
    };
    let mut stream = BufReader::with_capacity(64 * 1024, retained);
    extract_tart_contents(&mut stream, staging, root, limit)?;
    // The TAR reader stops at the end marker. Retain and hash the full transport.
    io::copy(&mut stream, &mut io::sink())?;
    stream.into_inner().output.finish()
}

// Hosted jobs retain an opaque ZIP. Admit the same guest TAR entries as local collection
// without extracting them on the host or creating an archive file in the guest.
pub(super) fn archive_tart_artifacts(
    input: impl Read,
    output: impl Write,
    limit: u64,
) -> Result<Option<(u64, String)>> {
    let mut input = BufReader::new(input.take(limit + 1));
    if input.fill_buf()?.is_empty() {
        return Ok(None);
    }
    let mut zip = ZipWriter::new(output, limit, "Guest artifact ZIP exceeds size limit");
    let mut archive = tar::Archive::new(&mut input);
    let mut remaining = limit;
    let seen = read_tar(archive.entries(), Some("artifacts"), |name, entry| {
        let size = entry.size();
        remaining = remaining
            .checked_sub(size)
            .ok_or("Expanded guest artifacts exceed size limit")?;
        if entry.header().entry_type().is_dir() {
            zip.directory(name, 0o755)?;
        } else {
            let mode = if entry.header().mode()? & 0o100 != 0 {
                0o755
            } else {
                0o644
            };
            if zip.file(name, mode, entry)? != size {
                return Err("Guest artifact TAR member is truncated".into());
            }
        }
        Ok(())
    })?;
    if !seen {
        return Err("Guest artifact root must be a directory".into());
    }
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
    Ok(Some(zip.finish()?))
}

fn extract_tart_contents(input: impl Read, staging: &Path, root: &str, limit: u64) -> Result<()> {
    let stage = open_directory(staging)?;
    mkdirat(&stage, root, Mode::RWXU)?;
    let root_directory: File = openat(&stage, root, DIRECTORY_FLAGS, Mode::empty())?.into();
    let mut expanded = 0u64;
    let mut archive = tar::Archive::new(input);
    let seen = read_tar(archive.entries(), Some(root), |name, entry| {
        let size = entry.size();
        expanded = expanded
            .checked_add(size)
            .filter(|total| *total <= limit)
            .ok_or("Expanded guest artifacts exceed size limit")?;
        let directory = entry.header().entry_type().is_dir();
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
            if io::copy(entry, &mut output)? != size {
                return Err("Guest artifact TAR member is truncated".into());
            }
        }
        Ok(())
    })?;
    if !seen {
        return Err("Guest artifact root must be a directory".into());
    }
    Ok(())
}

fn visit_windows_zip<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    maximum_bytes: u64,
    invalid: impl Fn(zip::result::ZipError) -> String,
    mut visit: impl FnMut(usize, &str, bool, &zip::read::ZipFile<'_, R>) -> Result<()>,
) -> Result<()> {
    if archive.has_duplicate_names() {
        return Err("Duplicate Windows source archive path".into());
    }
    if archive.len() > MAXIMUM_ZIP_ENTRIES {
        return Err("Source archive has too many entries".into());
    }
    archive.validate_header_consistency().map_err(&invalid)?;
    let mut paths = Paths::default();
    let mut total = 0u64;
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index).map_err(&invalid)?;
        // VM Runner archives have one spelling per member, directly in the ZIP header.
        if entry
            .extra_data_fields()
            .any(|field| matches!(field, zip::ExtraField::UnicodePath(_)))
        {
            return Err("Windows artifact members require exact relative POSIX paths".into());
        }
        let raw_name = entry.name().map_err(&invalid)?;
        let directory = raw_name.ends_with('/');
        let name = raw_name.strip_suffix('/').unwrap_or(&raw_name);
        let attributes = entry.external_attributes();
        let mode = (attributes >> 16) & 0o170000;
        if entry.encrypted() || attributes & 0x400 != 0 || !matches!(mode, 0 | 0o100000 | 0o040000)
        {
            return Err(format!("Unsafe Windows source archive member: {name}").into());
        }
        paths.add(name, directory, Kind::Zip)?;
        total = total
            .checked_add(entry.size())
            .filter(|&bytes| bytes <= maximum_bytes)
            .ok_or("Expanded source archive exceeds size limit")?;
        visit(index, name, directory, &entry)?;
    }
    Ok(())
}

pub(super) fn validate_source_zip(
    file: File,
    maximum_bytes: u64,
    reserved: &[String],
) -> Result<()> {
    check_source_zip_size(&file.metadata()?, maximum_bytes)?;
    let mut archive = ZipArchive::new(BufReader::new(file)).map_err(invalid_source_zip)?;
    visit_source_zip(&mut archive, maximum_bytes, reserved, |_, _, _, _| Ok(()))
}

pub(super) fn capture_source_zip(
    path: &Path,
    maximum_bytes: u64,
    expected_sha256: Option<&str>,
    reserved: &[String],
    mut file: File,
) -> Result<Value> {
    let info = file.metadata()?;
    if !info.is_file() || info.nlink() != 0 || info.len() != 0 || file.stream_position()? != 0 {
        return Err("Input capture requires a new private source ZIP snapshot".into());
    }
    let receipt = {
        let mut output = io::BufWriter::new(&mut file);
        let receipt = capture_file(path, maximum_bytes, &mut output)?;
        output.flush()?;
        receipt
    };
    if expected_sha256.is_some_and(|expected| receipt["sha256"] != expected) {
        return Err("Input capture configured checksum mismatch".into());
    }
    file.rewind()?;
    validate_source_zip(file, maximum_bytes, reserved)?;
    Ok(receipt)
}

fn check_source_zip_size(metadata: &Metadata, maximum_bytes: u64) -> Result<()> {
    if !metadata.is_file() || metadata.len() == 0 {
        return Err("Expected an ordinary source ZIP".into());
    }
    if metadata.len() > maximum_bytes {
        return Err("Source archive exceeds size limit".into());
    }
    Ok(())
}

fn invalid_source_zip(error: impl std::fmt::Display) -> String {
    format!("Invalid source ZIP: {error}")
}

fn visit_source_zip<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    maximum_bytes: u64,
    reserved: &[String],
    mut visit: impl FnMut(usize, &str, bool, &zip::read::ZipFile<'_, R>) -> Result<()>,
) -> Result<()> {
    visit_windows_zip(
        archive,
        maximum_bytes,
        invalid_source_zip,
        |index, name, directory, entry| {
            let root = name
                .split('/')
                .next()
                .expect("validated relative member path");
            if reserved
                .iter()
                .any(|reserved| case_fold(root.chars()).eq(reserved.chars()))
            {
                return Err("Source archive collides with a workspace ownership record".into());
            }
            visit(index, name, directory, entry)
        },
    )
}

pub(super) fn prepare_source_zip(
    file: File,
    maximum_bytes: u64,
    reserved: &[String],
    requested: &[String],
    mut output: impl Write,
) -> Result<Value> {
    if requested.len() > MAXIMUM_SELECTED_ZIP_NAMES
        || requested.iter().map(String::len).sum::<usize>() > MAXIMUM_SELECTED_ZIP_NAME_BYTES
    {
        return Err("Source ZIP member selection exceeds size limit".into());
    }
    let mut selected = HashMap::with_capacity(requested.len());
    for name in requested {
        let _ = exact_parts(name)
            .map_err(|_| "Source ZIP selections require exact relative POSIX paths")?;
        if selected.insert(name.as_str(), None).is_some() {
            return Err("Select distinct source ZIP files".into());
        }
    }

    let before = file.metadata()?;
    check_source_zip_size(&before, maximum_bytes)?;
    let mut archive = ZipArchive::new(BufReader::new(&file)).map_err(invalid_source_zip)?;
    visit_source_zip(
        &mut archive,
        maximum_bytes,
        reserved,
        |index, name, directory, entry| {
            if let Some(selected) = selected.get_mut(name) {
                let attributes = entry.external_attributes();
                // DOS directory and volume-label bits can describe a non-file without a slash.
                if directory || attributes & 0x18 != 0 || (attributes >> 16) & 0o170000 == 0o040000
                {
                    return Err(format!("Expected a regular source ZIP member: {name}").into());
                }
                if !matches!(
                    entry.compression(),
                    zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
                ) {
                    return Err(format!("Unsupported source ZIP compression: {name}").into());
                }
                *selected = Some(index);
            }
            Ok(())
        },
    )?;

    let mut members = Vec::with_capacity(requested.len());
    let mut remaining = MAXIMUM_SELECTED_ZIP_BYTES;
    for name in requested {
        let index = selected[name.as_str()]
            .ok_or_else(|| format!("Requested source ZIP member is missing: {name}"))?;
        let mut entry = archive.by_index(index).map_err(invalid_source_zip)?;
        let size = usize::try_from(entry.size())?;
        remaining = remaining
            .checked_sub(size)
            .ok_or("Selected source ZIP members exceed size limit")?;
        let mut data = vec![0; size];
        entry.read_exact(&mut data).map_err(invalid_source_zip)?;
        // The ZIP reader checks CRC when read to EOF. A further byte also detects an oversized entry.
        if entry.read(&mut [0]).map_err(invalid_source_zip)? != 0 {
            return Err("Invalid source ZIP: selected member exceeds its declared size".into());
        }
        members.push(data);
    }

    let mut reader = archive.into_inner();
    reader.rewind()?;
    let size = before.len();
    let digest = DigestReader::new(&mut reader, size).finish()?;
    if file_identity(&file.metadata()?) != file_identity(&before) {
        return Err("Owned Windows source archive changed after opening".into());
    }

    for member in &members {
        output.write_all(member)?;
    }
    let sizes: Vec<_> = members.iter().map(Vec::len).collect();
    Ok(json!({ "bytes": size, "sha256": digest, "sizes": sizes }))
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
                if !matches!(
                    entry.compression(),
                    zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
                ) {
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
