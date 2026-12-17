//! Write dependency ZIPs and verify offline intake before publication.

pub(crate) mod guest;
mod pins;
pub(crate) mod tart;

use super::workspace_git::{fetch_source, offline_query};
use super::writer::ZipWriter;
use super::{
    DIRECTORY_FLAGS, DigestReader, MAXIMUM_ZIP_ENTRIES, Result, SourceMember, capture_file,
    capture_pins, file_identity, hex_digest, open_directory, open_member, stat_identity,
    visit_windows_zip,
};
use crate::receipt::lower_hex;
use crate::source_git_pack::{self, BRANCH_REF};
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, RenameFlags, Stat, fchmod, fstat, linkat, mkdirat,
    openat, renameat_with, statat, unlinkat,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use zip::{CompressionMethod, ZipArchive};

const MANIFEST: &str = "manifest.json";
// The Windows guest reads the manifest as a bounded record.
const MAXIMUM_MANIFEST_BYTES: u64 = 16 * 1024;
pub(super) const MAXIMUM_PIN_BYTES: usize = 1024 * 1024;
const EXPANDED_LIMIT: &str = "Expanded source archive exceeds size limit";
const ZIP_LIMIT: &str = "Source archive exceeds size limit";
const WRITTEN_ARCHIVE_CHANGED: &str = "Source archive changed after writing";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pack {
    repository: String,
    revision: String,
    url: String,
    pack: String,
    sha256: String,
}

#[derive(Serialize)]
struct Pin {
    repository: String,
    revision: String,
    url: String,
}

impl Pin {
    fn into_pack(self, pack: String, sha256: String) -> Pack {
        Pack {
            repository: self.repository,
            revision: self.revision,
            url: self.url,
            pack,
            sha256,
        }
    }
}

impl Pack {
    fn check(&self, index: usize) -> Result<()> {
        if self.pack != format!("{index}.pack")
            || self.repository.is_empty()
            || !lower_hex(&self.revision, &[40])
            || !lower_hex(&self.sha256, &[64])
        {
            return Err("Source manifest identity changed".into());
        }
        Ok(())
    }
}

fn reply(output: &mut impl Write, message: impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *output, &message)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

fn new_private_file(directory: &File, name: impl AsRef<Path>) -> io::Result<File> {
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    Ok(openat(directory, name.as_ref(), flags, Mode::RUSR | Mode::WUSR)?.into())
}

fn private_directory(path: &Path) -> Result<File> {
    let directory = open_directory(path)?;
    let metadata = fstat(&directory)?;
    if metadata.st_uid != rustix::process::geteuid().as_raw() || metadata.st_mode & 0o077 != 0 {
        return Err("Expected a private source staging directory".into());
    }
    Ok(directory)
}

fn require_directory_identity(path: &Path, directory: &File) -> Result<()> {
    let original = fstat(directory)?;
    let current = fstat(open_directory(path)?)?;
    if (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino) {
        return Err("Source staging directory changed during Git verification".into());
    }
    Ok(())
}

fn staged_identity(metadata: &Stat) -> Result<Value> {
    let nanoseconds =
        |seconds: i128, fraction: i128| i64::try_from(seconds * 1_000_000_000 + fraction);
    Ok(json!([
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_size,
        nanoseconds(metadata.st_mtime.into(), metadata.st_mtime_nsec.into())?,
        nanoseconds(metadata.st_ctime.into(), metadata.st_ctime_nsec.into())?,
    ]))
}

struct SourceZip {
    archive: ZipWriter<BufWriter<File>>,
    manifest: Vec<Pack>,
    remaining: u64,
}

impl SourceZip {
    fn create(directory: &File, name: &OsStr, limit: u64) -> Result<Self> {
        let file = new_private_file(directory, name)?;
        Ok(Self {
            archive: ZipWriter::new(BufWriter::new(file), limit, ZIP_LIMIT),
            manifest: Vec::new(),
            remaining: limit,
        })
    }

    fn write_pack(&mut self, name: &str, member: &SourceMember<'_>) -> Result<String> {
        if self.manifest.len() >= MAXIMUM_ZIP_ENTRIES - 1 {
            return Err("Source archive has too many entries".into());
        }
        let changed = "Source pack changed after Git verification";
        if FileType::from_raw_mode(member.before.st_mode) != FileType::RegularFile {
            return Err(changed.into());
        }
        let (size, digest) = member.read_file(changed, |size, file| {
            if size > self.remaining {
                return Err(EXPANDED_LIMIT.into());
            }
            self.archive.stored_file(name, size, file)
        })?;
        self.remaining -= size;
        Ok(digest)
    }

    fn append(&mut self, directory: &File, item: Pack) -> Result<()> {
        item.check(self.manifest.len())?;
        let changed = "Source pack changed after Git verification";
        let member = SourceMember::open(directory, &item.pack).map_err(|_| changed)?;
        let digest = self.write_pack(&item.pack, &member)?;
        if digest != item.sha256 {
            return Err(changed.into());
        }
        self.manifest.push(item);
        Ok(())
    }

    fn finish(mut self, bounded_manifest: bool) -> Result<Value> {
        if self.manifest.is_empty() {
            return Err("Source manifest must be a nonempty list".into());
        }
        let encoded = serde_json::to_vec(&self.manifest)?;
        if bounded_manifest && encoded.len() as u64 > MAXIMUM_MANIFEST_BYTES {
            return Err("Source archive requires a bounded manifest".into());
        }
        if encoded.len() as u64 > self.remaining {
            return Err(EXPANDED_LIMIT.into());
        }
        self.archive
            .stored_file(MANIFEST, encoded.len() as u64, encoded.as_slice())?;
        let (bytes, sha256) = self.archive.finish()?;
        Ok(json!({
            "bytes": bytes,
            "sha256": sha256,
            "manifest": self.manifest,
            "manifestSHA256": hex_digest(&Sha256::digest(&encoded)),
        }))
    }
}

fn capture_written_archive(
    directory: &File,
    name: &OsStr,
    receipt: &Value,
    output: impl Write,
) -> Result<Stat> {
    let changed = WRITTEN_ARCHIVE_CHANGED;
    let expected = receipt["bytes"].as_u64().ok_or(changed)?;
    let member = SourceMember::open_with_owner(
        directory,
        Path::new(name),
        Some(rustix::process::geteuid().as_raw()),
    )
    .map_err(|_| changed)?;
    let (bytes, digest) = member.capture(output, expected, changed, changed, changed)?;
    if bytes != expected || receipt["sha256"] != digest {
        return Err(changed.into());
    }
    Ok(member.before)
}

fn detach_upload(directory: &File, name: &OsStr) -> Result<File> {
    let invalid = "Expected a new private source upload file";
    if Path::new(name).file_name() != Some(name) {
        return Err(invalid.into());
    }
    let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let upload: File = openat(directory, name, flags, Mode::empty())?.into();
    let before = fstat(&upload)?;
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile
        || Mode::from_raw_mode(before.st_mode) != Mode::RUSR | Mode::WUSR
        || before.st_uid != rustix::process::geteuid().as_raw()
        || before.st_nlink != 1
        || before.st_size != 0
    {
        return Err(invalid.into());
    }
    fchmod(&upload, Mode::RUSR)?;
    unlinkat(directory, name, AtFlags::empty())?;
    if fstat(&upload)?.st_nlink != 0 {
        return Err(invalid.into());
    }
    Ok(upload)
}

pub(crate) fn write_actions(
    pending: &Path,
    limit: u64,
    pin_size: usize,
    bounded_manifest: bool,
    upload_name: Option<&OsStr>,
    mut commands: impl BufRead,
    mut output: impl Write,
) -> Result<()> {
    const INVALID_RESPONSE: &str = "Source manifest response must be a bounded file";
    if pin_size > MAXIMUM_PIN_BYTES {
        return Err(INVALID_RESPONSE.into());
    }
    let mut names = Vec::new();
    (&mut commands)
        .take((MAXIMUM_PIN_BYTES + 1) as u64)
        .read_until(b'\n', &mut names)?;
    if names.last() != Some(&b'\n') {
        return Err(INVALID_RESPONSE.into());
    }
    let enrolled: HashSet<String> = serde_json::from_slice(&names).map_err(|_| INVALID_RESPONSE)?;
    let mut pin_bytes = vec![0; pin_size];
    commands
        .read_exact(&mut pin_bytes)
        .map_err(|_| "Source manifest length differs")?;
    let pins = pins::read(&pin_bytes, Some(&enrolled))?;
    if pins.len() >= MAXIMUM_ZIP_ENTRIES {
        return Err("Source archive has too many entries".into());
    }

    let parent = pending
        .parent()
        .ok_or("Expected a source staging directory")?;
    let name = pending.file_name().ok_or("Expected a source ZIP name")?;
    let directory = private_directory(parent)?;
    let upload = upload_name
        .map(|name| detach_upload(&directory, name))
        .transpose()?;
    let mut archive = SourceZip::create(&directory, name, limit)?;
    reply(&mut output, &pins)?;
    let invalid = "Source manifest identity changed";
    for (index, pin) in pins.into_iter().enumerate() {
        let mut digest = [0; 65];
        commands.read_exact(&mut digest).map_err(|_| invalid)?;
        let sha256 = digest.strip_suffix(b"\n").ok_or(invalid)?;
        let sha256 = std::str::from_utf8(sha256).map_err(|_| invalid)?;
        archive.append(
            &directory,
            pin.into_pack(format!("{index}.pack"), sha256.to_owned()),
        )?;
        reply(&mut output, ())?;
    }
    if !commands.fill_buf()?.is_empty() {
        return Err(invalid.into());
    }
    let mut receipt = archive.finish(bounded_manifest)?;
    if let Some(mut upload) = upload {
        reply(&mut output, ())?;
        let retained = capture_written_archive(&directory, name, &receipt, &mut upload)?;
        let uploaded = fstat(&upload)?;
        if uploaded.st_size != retained.st_size || uploaded.st_nlink != 0 {
            return Err(WRITTEN_ARCHIVE_CHANGED.into());
        }
        require_directory_identity(parent, &directory)?;
        receipt["retainedIdentity"] = staged_identity(&retained)?;
        receipt["uploadIdentity"] = staged_identity(&uploaded)?;
    }
    reply(&mut output, receipt)
}

pub(crate) fn write_local(
    pending: &Path,
    limit: u64,
    workspace: &Path,
    manifest: &str,
    pin_limit: u64,
    input: impl Read,
) -> Result<(Value, Vec<u8>)> {
    let mut pin_bytes = Vec::new();
    capture_pins(workspace, manifest, pin_limit, &mut pin_bytes)?;
    let mut pins = pins::read(&pin_bytes, None)?;
    pins.sort_unstable_by(|left, right| left.url.cmp(&right.url));
    let origins: BTreeMap<String, Vec<u8>> = serde_json::from_reader(input)?;
    if pins.iter().map(|pin| &pin.url).ne(origins.keys()) {
        return Err("Local repositories must match the source manifest exactly".into());
    }
    if pins.len() >= MAXIMUM_ZIP_ENTRIES {
        return Err("Source archive has too many entries".into());
    }
    let staging = pending
        .parent()
        .ok_or("Expected a source staging directory")?;
    let name = pending.file_name().ok_or("Expected a source ZIP name")?;
    let directory = private_directory(staging)?;
    let mut archive = SourceZip::create(&directory, name, limit)?;
    for (index, (pin, origin)) in pins.into_iter().zip(origins.into_values()).enumerate() {
        let name = format!("{index}.pack");
        let origin = Path::new(OsStr::from_bytes(&origin));
        let export_error = |error| {
            format!(
                "Cannot export the pinned local commit for {}: {error}",
                pin.url
            )
        };
        let sha256 = with_git_pack_repository(staging, &directory, |stage| {
            let path = fetch_git_pack(stage, SourceOrigin::Local(origin), &pin.revision)
                .map_err(export_error)?;
            let pack = check_git_pack(stage, &path).map_err(export_error)?;
            archive.write_pack(&name, &pack)
        })?;
        archive.manifest.push(pin.into_pack(name, sha256));
    }
    let mut receipt = archive.finish(true)?;
    let staged = capture_written_archive(&directory, name, &receipt, io::sink())?;
    require_directory_identity(staging, &directory)?;
    receipt["stagedIdentity"] = staged_identity(&staged)?;
    Ok((receipt, pin_bytes))
}

fn invalid(error: zip::result::ZipError) -> String {
    format!("Invalid source ZIP: {error}")
}

fn read_manifest(
    archive: &mut ZipArchive<BufReader<File>>,
    limit: u64,
    manifest_limit: u64,
) -> Result<(Vec<Pack>, Vec<u8>)> {
    visit_windows_zip(archive, limit, invalid, |_, _, directory, entry| {
        let attributes = entry.external_attributes();
        if directory
            || attributes & 0x18 != 0
            || (attributes >> 16) & 0o170000 == 0o040000
            || !matches!(
                entry.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            )
        {
            return Err("Unsupported source ZIP member".into());
        }
        Ok(())
    })?;
    let bytes = {
        let mut entry = archive
            .by_name(MANIFEST)
            .map_err(|_| "Source archive requires a bounded manifest")?;
        let size = entry.size();
        if size > manifest_limit {
            return Err("Source archive requires a bounded manifest".into());
        }
        let mut bytes = vec![0; usize::try_from(size)?];
        entry.read_exact(&mut bytes)?;
        if entry.read(&mut [0])? != 0 {
            return Err("Source manifest size changed".into());
        }
        bytes
    };
    let manifest: Vec<Pack> =
        serde_json::from_slice(&bytes).map_err(|_| "Source manifest identity changed")?;
    if manifest.is_empty() {
        return Err("Source manifest must be a nonempty list".into());
    }
    // The ZIP scan rejected duplicates, and each manifest record names a distinct pack.
    for (index, item) in manifest.iter().enumerate() {
        item.check(index)?;
        if archive.index_for_name_raw(item.pack.as_bytes()).is_none() {
            return Err("Source archive members differ from its manifest".into());
        }
    }
    if archive.len() != manifest.len() + 1 {
        return Err("Source archive members differ from its manifest".into());
    }

    Ok((manifest, bytes))
}

fn install_archive_pack(
    archive: &mut ZipArchive<BufReader<File>>,
    directory: &File,
    mirror: &File,
    item: &Pack,
) -> Result<()> {
    let entry = archive.by_name(&item.pack).map_err(invalid)?;
    let size = entry.size();
    let mut content = DigestReader::new(entry, size);
    let mut file = new_private_file(directory, &item.pack)?;
    // Keep the verified bytes on one descriptor and free them after Git consumes it.
    unlinkat(directory, &item.pack, AtFlags::empty())?;
    let count = io::copy(&mut content, &mut file)?;
    if count != size || content.finish()? != item.sha256 {
        return Err(format!("Source pack checksum changed: {}", item.pack).into());
    }
    file.rewind()?;
    let before = source_git_pack::check_input(&mut file, size, &item.revision, &item.sha256)?;
    // Git consumes the same private descriptor whose bytes were just checked.
    install_pack(mirror, file.try_clone()?, size, &item.revision, None)?;
    if file_identity(&file.metadata()?) != file_identity(&before) {
        return Err("Source pack changed during Git verification".into());
    }
    Ok(())
}

fn match_pins(manifest: &[Pack], pins: Vec<Pin>) -> Result<()> {
    // The pin reader already rejected duplicate URLs.
    let mut expected: HashMap<_, _> = pins
        .into_iter()
        .map(|pin| (pin.url, (pin.repository, pin.revision)))
        .collect();
    for item in manifest {
        if expected
            .remove(&item.url)
            .as_ref()
            .is_none_or(|(repository, revision)| {
                repository != &item.repository || revision != &item.revision
            })
        {
            return Err("Source manifest differs from captured pins".into());
        }
    }
    if !expected.is_empty() {
        return Err("Source archive omits captured pins".into());
    }
    Ok(())
}

fn pack_query(repository: &File) -> impl Fn(&[&str], Option<File>) -> Result<Vec<u8>> {
    move |args, input| offline_query(repository, args, input, "Offline source pack verification")
}

fn install_pack(
    mirror: &File,
    file: File,
    size: u64,
    revision: &str,
    sha256: Option<&str>,
) -> Result<()> {
    source_git_pack::install(
        file,
        size,
        revision,
        sha256,
        pack_query(mirror),
        || new_private_file(mirror, "shallow"),
        |path| open_member(mirror, path),
    )
}

pub(crate) enum SourceOrigin<'a> {
    Local(&'a Path),
    GitHub { url: &'a str, gh: &'a OsStr },
}

fn file_origin(path: &Path) -> Result<String> {
    if !path.is_absolute() {
        return Err("Local source origin must be an absolute path".into());
    }
    let mut url = String::from("file://");
    for &byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            url.push(char::from(byte));
        } else {
            write!(url, "%{byte:02X}")?;
        }
    }
    Ok(url)
}

fn github_repository(url: &str) -> Option<&str> {
    let name = url
        .strip_prefix("https://github.com/")?
        .strip_suffix(".git")?;
    let (owner, repository) = name.split_once('/')?;
    let repository_character = |byte: u8| byte.is_ascii_alphanumeric() || b"_-".contains(&byte);
    (!owner.is_empty()
        && owner.bytes().all(repository_character)
        && !repository.is_empty()
        && repository != "."
        && !repository.contains("..")
        && repository
            .bytes()
            .all(|byte| repository_character(byte) || byte == b'.'))
    .then_some(name)
}

fn single_pack(repository: &File) -> Result<std::path::PathBuf> {
    const INVALID_PACK: &str = "Source Git fetch did not produce a single ordinary pack";
    let objects = openat(repository, "objects", DIRECTORY_FLAGS, Mode::empty())?;
    let directory = openat(&objects, "pack", DIRECTORY_FLAGS, Mode::empty())?;
    let mut pack = None;
    for entry in Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name.starts_with(b"pack-") && name.ends_with(b".pack") {
            if pack.is_some() {
                return Err(INVALID_PACK.into());
            }
            pack = Some(Path::new("objects/pack").join(OsStr::from_bytes(name)));
        }
    }
    pack.ok_or_else(|| INVALID_PACK.into())
}

fn fetch_git_pack(
    stage: &File,
    origin: SourceOrigin<'_>,
    revision: &str,
) -> Result<std::path::PathBuf> {
    if !lower_hex(revision, &[40]) {
        return Err("Source pack requires a full SHA-1 commit".into());
    }
    let local_url;
    let (url, gh) = match origin {
        SourceOrigin::Local(path) => {
            local_url = file_origin(path)?;
            (local_url.as_str(), None)
        }
        SourceOrigin::GitHub { url, gh } => {
            if github_repository(url).is_none() {
                return Err("Authenticated source export requires the enrolled GitHub URL".into());
            }
            if gh.is_empty() || (!Path::new(gh).is_absolute() && gh.as_bytes().contains(&b'/')) {
                return Err("Expected a GitHub CLI executable name or absolute path".into());
            }
            (url, Some(gh))
        }
    };
    source_git_pack::init(pack_query(stage))?;
    fetch_source(stage, url, &format!("{revision}:{BRANCH_REF}"), gh)?;
    if offline_query(
        stage,
        &["rev-list", "--max-count=2", "HEAD"],
        None,
        "Source Git revision verification",
    )? != format!("{revision}\n").as_bytes()
    {
        return Err("Source Git revision changed".into());
    }
    single_pack(stage)
}

fn check_git_pack<'a>(stage: &'a File, path: &'a Path) -> Result<SourceMember<'a>> {
    let pack =
        SourceMember::open_with_owner(stage, path, Some(rustix::process::geteuid().as_raw()))
            .map_err(|_| "Source Git fetch did not produce a single ordinary pack")?;
    source_git_pack::check_objects(pack_query(stage))?;
    pack.recheck("Source pack changed during Git verification")?;
    Ok(pack)
}

fn with_git_pack_repository<T>(
    parent: &Path,
    directory: &File,
    operation: impl FnOnce(&File) -> Result<T>,
) -> Result<T> {
    let staged_name = format!(".git-pack-{}", std::process::id());
    mkdirat(directory, staged_name.as_str(), Mode::RWXU)?;
    let stage = openat(
        directory,
        staged_name.as_str(),
        DIRECTORY_FLAGS,
        Mode::empty(),
    )?
    .into();
    let result = operation(&stage);
    let staged = parent.join(staged_name);
    let cleanup = (|| {
        require_directory_identity(parent, directory)?;
        require_directory_identity(&staged, &stage)?;
        fs::remove_dir_all(&staged)?;
        Ok(())
    })();
    result.and_then(|value| cleanup.map(|()| value))
}

pub(crate) fn export_git_pack(
    origin: SourceOrigin<'_>,
    destination: &Path,
    revision: &str,
) -> Result<String> {
    let parent = destination
        .parent()
        .ok_or("Expected a source staging directory")?;
    let name = destination
        .file_name()
        .ok_or("Expected a source pack name")?;
    let directory = private_directory(parent)?;
    with_git_pack_repository(parent, &directory, |stage| {
        // Also reject names that alias the scratch directory on case-insensitive filesystems.
        match statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return Err("Source pack destination already exists".into()),
            Err(Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }
        let path = fetch_git_pack(stage, origin, revision)?;
        let pack = check_git_pack(stage, &path)?;
        let (_, digest) = pack.read_file("Source pack changed while hashing", |_, _| Ok(()))?;
        require_directory_identity(parent, &directory)?;
        linkat(&pack.parent, pack.leaf, &directory, name, AtFlags::empty())?;
        Ok(digest)
    })
}

pub(crate) fn restore_git_pack(
    mirror: &Path,
    mut input: File,
    size: u64,
    revision: &str,
    sha256: &str,
) -> Result<()> {
    let before = source_git_pack::check_input(&mut input, size, revision, sha256)?;
    let parent = mirror
        .parent()
        .ok_or("Expected a source staging directory")?;
    let name = mirror.file_name().ok_or("Expected a source mirror name")?;
    let directory = private_directory(parent)?;
    let require_parent = || require_directory_identity(parent, &directory);
    // Avoid case-folding aliases of the destination on case-insensitive filesystems.
    let mut staged_name = format!(".{}.0", std::process::id());
    if name == staged_name.as_str() {
        staged_name.push('-');
    }
    let staged = parent.join(&staged_name);
    mkdirat(&directory, staged_name.as_str(), Mode::RWXU)?;
    let result = (|| {
        let staged_directory = openat(
            &directory,
            staged_name.as_str(),
            DIRECTORY_FLAGS,
            Mode::empty(),
        )?
        .into();
        install_pack(
            &staged_directory,
            input.try_clone()?,
            size,
            revision,
            Some(sha256),
        )?;
        if file_identity(&input.metadata()?) != file_identity(&before) {
            return Err("Source pack changed during Git verification".into());
        }
        require_parent()?;
        renameat_with(
            &directory,
            staged_name.as_str(),
            &directory,
            name,
            RenameFlags::NOREPLACE,
        )?;
        Ok(())
    })();
    if result.is_err() && require_parent().is_ok() {
        fs::remove_dir_all(&staged)?;
    }
    result
}

pub(crate) fn verify_offline(
    source: &Path,
    staged: &Path,
    limit: u64,
    input: impl Read,
    output: &mut impl Write,
) -> Result<Value> {
    let mut pin_bytes = Vec::new();
    input
        .take((MAXIMUM_PIN_BYTES + 1) as u64)
        .read_to_end(&mut pin_bytes)?;
    if pin_bytes.len() > MAXIMUM_PIN_BYTES {
        return Err("Source manifest exceeds size limit".into());
    }
    let pins = pins::read(&pin_bytes, None)?;
    if pins.len() >= MAXIMUM_ZIP_ENTRIES {
        return Err("Source archive has too many entries".into());
    }
    output.write_all(&u32::try_from(pins.len())?.to_be_bytes())?;
    output.flush()?;

    let parent = staged
        .parent()
        .ok_or("Expected a source staging directory")?;
    let directory = private_directory(parent)?;
    let name = staged.file_name().ok_or("Expected a source ZIP name")?;
    let mut sealed = new_private_file(&directory, name)?;
    let mut receipt = capture_file(source, limit, &mut sealed).map_err(|error| {
        let text = error.to_string();
        format!(
            "Offline source archive: {}",
            text.strip_prefix("Input capture ").unwrap_or(&text)
        )
    })?;
    fchmod(&sealed, Mode::RUSR)?;
    let captured = fstat(&sealed)?;
    if captured.st_size == 0 {
        return Err("Expected an ordinary source ZIP".into());
    }
    const CHANGED: &str = "Staged source archive changed during Git verification";
    if FileType::from_raw_mode(captured.st_mode) != FileType::RegularFile
        || Mode::from_raw_mode(captured.st_mode) != Mode::RUSR
        || captured.st_uid != rustix::process::geteuid().as_raw()
        || captured.st_nlink != 1
        || receipt["bytes"].as_u64() != Some(u64::try_from(captured.st_size)?)
    {
        return Err(CHANGED.into());
    }
    let recheck = |file: &File| -> Result<()> {
        require_directory_identity(parent, &directory)?;
        let current = fstat(file)?;
        let named = statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| CHANGED)?;
        if stat_identity(&current) != stat_identity(&captured)
            || stat_identity(&named) != stat_identity(&captured)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    recheck(&sealed)?;
    sealed.rewind()?;
    let mut archive = ZipArchive::new(BufReader::new(sealed)).map_err(invalid)?;
    let (manifest, encoded) = read_manifest(&mut archive, limit, MAXIMUM_MANIFEST_BYTES)?;
    match_pins(&manifest, pins)?;

    let mirror = parent.join("verify.git");
    for item in &manifest {
        mkdirat(&directory, "verify.git", Mode::RWXU)?;
        let result = (|| {
            let mirror = openat(&directory, "verify.git", DIRECTORY_FLAGS, Mode::empty())?.into();
            install_archive_pack(&mut archive, &directory, &mirror, item)
        })();
        fs::remove_dir_all(&mirror)?;
        result?;
    }
    recheck(&archive.into_inner().into_inner())?;
    receipt["stagedIdentity"] = staged_identity(&captured)?;
    receipt["manifest"] = serde_json::to_value(manifest)?;
    receipt["manifestSHA256"] = json!(hex_digest(&Sha256::digest(&encoded)));
    Ok(receipt)
}
