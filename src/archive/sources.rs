//! Write dependency ZIPs and verify offline intake before publication.

pub(crate) mod guest;
pub(crate) mod local;
mod pins;
pub(crate) mod tart;

use super::workspace_git::{
    fetch_source, fetch_source_cancellable, offline_query, offline_query_with_input,
};
use super::writer::ZipWriter;
use super::{
    DIRECTORY_FLAGS, DigestReader, MAXIMUM_ZIP_ENTRIES, Result, SourceMember, capture_file,
    capture_pins, committed_git, file_identity, hex_digest, invalid_source_zip, new_private_file,
    open_directory, open_member, regular_zip_member, staged_identity, stat_identity,
    supported_zip_compression, visit_windows_zip,
};
use crate::receipt::lower_hex;
use crate::source_git_pack::{self, BRANCH_REF};
use crate::source_manifest::{MANIFEST, MAXIMUM_MANIFEST_BYTES, Pack, github_repository};
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, RenameFlags, Stat, fchmod, fstat, linkat, mkdirat,
    openat, renameat, renameat_with, statat, unlinkat,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File, Metadata};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use zip::ZipArchive;

pub(crate) const MAXIMUM_PIN_BYTES: usize = 1024 * 1024;
const EXPANDED_LIMIT: &str = "Expanded source archive exceeds size limit";
const MAXIMUM_GIT_PACK_EXPORTS: usize = 256;
const SOURCE_PACK_WORKERS: usize = 4;
const ZIP_LIMIT: &str = "Source archive exceeds size limit";
const WRITTEN_ARCHIVE_CHANGED: &str = "Source archive changed after writing";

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

fn reply(output: &mut impl Write, message: impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *output, &message)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

fn private_directory(path: &Path) -> Result<File> {
    let directory = open_directory(path)?;
    require_private_directory(&directory)?;
    Ok(directory)
}

fn require_private_directory(directory: &File) -> Result<()> {
    let metadata = fstat(directory)?;
    if metadata.st_uid != rustix::process::geteuid().as_raw() || metadata.st_mode & 0o077 != 0 {
        return Err("Expected a private source staging directory".into());
    }
    Ok(())
}

fn require_directory_identity(path: &Path, directory: &File) -> Result<()> {
    let original = fstat(directory)?;
    let current = fstat(open_directory(path)?)?;
    if (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino) {
        return Err("Source staging directory changed during Git verification".into());
    }
    Ok(())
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

    fn append(&mut self, pin: Pin, member: &SourceMember<'_>) -> Result<()> {
        let name = format!("{}.pack", self.manifest.len());
        let digest = self.write_pack(&name, member)?;
        self.manifest.push(pin.into_pack(name, digest));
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

struct StagedSourceZip<'a> {
    parent: &'a Path,
    directory: File,
    name: &'a OsStr,
}

impl<'a> StagedSourceZip<'a> {
    fn open(path: &'a Path) -> Result<Self> {
        let parent = path.parent().ok_or("Expected a source staging directory")?;
        let name = path.file_name().ok_or("Expected a source ZIP name")?;
        let directory = private_directory(parent)?;
        Ok(Self {
            parent,
            directory,
            name,
        })
    }

    fn recheck_directory(&self) -> Result<()> {
        require_directory_identity(self.parent, &self.directory)
    }

    fn capture_written(&self, receipt: &Value, output: impl Write) -> Result<Stat> {
        let changed = WRITTEN_ARCHIVE_CHANGED;
        let expected = receipt["bytes"].as_u64().ok_or(changed)?;
        let member = SourceMember::open_with_owner(
            &self.directory,
            Path::new(self.name),
            Some(rustix::process::geteuid().as_raw()),
        )
        .map_err(|_| changed)?;
        let (bytes, digest) = member.capture(output, expected, changed, changed, changed)?;
        if bytes != expected || receipt["sha256"] != digest {
            return Err(changed.into());
        }
        self.recheck_directory()?;
        Ok(member.before)
    }

    fn publish(&self, destination: &Self, verified: Option<&Stat>) -> Result<()> {
        self.recheck_directory()?;
        destination.recheck_directory()?;
        if let Some(verified) = verified {
            let current = statat(&self.directory, self.name, AtFlags::SYMLINK_NOFOLLOW)?;
            if stat_identity(&current) != stat_identity(verified) {
                return Err(WRITTEN_ARCHIVE_CHANGED.into());
            }
        }
        renameat(
            &self.directory,
            self.name,
            &destination.directory,
            destination.name,
        )?;
        destination.recheck_directory()
    }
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

pub(crate) struct SourceArchive {
    pub(crate) path: PathBuf,
    pub(crate) bytes: u64,
    pub(crate) sha256: String,
    pub(crate) manifest_sha256: String,
    pub(crate) manifest: Value,
    file: File,
    original: Stat,
    parent: Option<File>,
}

impl SourceArchive {
    pub(crate) fn verify(&self) -> Result<()> {
        let changed = WRITTEN_ARCHIVE_CHANGED;
        if stat_identity(&fstat(&self.file)?) != stat_identity(&self.original) {
            return Err(changed.into());
        }
        if let Some(parent) = &self.parent {
            require_directory_identity(self.path.parent().ok_or(changed)?, parent)?;
            let current = statat(
                parent,
                self.path.file_name().ok_or(changed)?,
                AtFlags::SYMLINK_NOFOLLOW,
            )?;
            if stat_identity(&current) != stat_identity(&self.original) {
                return Err(changed.into());
            }
        }
        Ok(())
    }

    pub(crate) fn open(&self) -> Result<File> {
        self.verify()?;
        let mut file = self.file.try_clone()?;
        file.rewind()?;
        Ok(file)
    }
}

/// Prepare and publish the source ZIP only after approval of every enrolled
/// repository and verification of each Git pack. Windows keeps an independent,
/// detached upload descriptor; Tart reads the verified published archive.
pub(crate) fn write_hosted(
    destination: &Path,
    names: &HashSet<String>,
    pin_bytes: &[u8],
    gh: &OsStr,
    windows: bool,
    approve: impl FnMut(&[&str]) -> Result<()>,
    cancelled: impl Fn() -> bool + Sync,
) -> Result<SourceArchive> {
    write_hosted_with_fetch(
        destination,
        names,
        pin_bytes,
        windows,
        approve,
        cancelled,
        |stage, pin, stop| {
            fetch_git_pack_with(
                stage,
                SourceOrigin::GitHub { url: &pin.url, gh },
                &pin.revision,
                |directory, url, refspec, gh| {
                    fetch_source_cancellable(directory, url, refspec, gh, stop)
                },
            )
        },
    )
}

fn write_hosted_with_fetch(
    destination: &Path,
    names: &HashSet<String>,
    pin_bytes: &[u8],
    windows: bool,
    mut approve: impl FnMut(&[&str]) -> Result<()>,
    cancelled: impl Fn() -> bool + Sync,
    fetch: impl Fn(&File, &Pin, &dyn Fn() -> bool) -> Result<PathBuf> + Sync,
) -> Result<SourceArchive> {
    if pin_bytes.len() > MAXIMUM_PIN_BYTES {
        return Err("Source manifest response must be a bounded file".into());
    }
    let pins = pins::read(pin_bytes, Some(names))?;
    if pins.len() >= MAXIMUM_ZIP_ENTRIES {
        return Err("Source archive has too many entries".into());
    }
    let published = StagedSourceZip::open(destination)?;
    let staging = tempfile::Builder::new()
        .prefix(".source-packs-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(published.parent)?;
    let pending = staging.path().join("sources.zip");
    let stage = StagedSourceZip::open(&pending)?;
    let limit = if windows {
        super::MAXIMUM_BYTES
    } else {
        u64::MAX
    };
    let mut archive = SourceZip::create(&stage.directory, stage.name, limit)?;
    let check_cancelled = || -> Result<()> {
        if cancelled() {
            Err("Source ZIP preparation interrupted".into())
        } else {
            Ok(())
        }
    };
    let mut pins = pins.into_iter().enumerate();
    loop {
        check_cancelled()?;
        let batch: Vec<_> = pins.by_ref().take(SOURCE_PACK_WORKERS).collect();
        if batch.is_empty() {
            break;
        }
        let repositories: Vec<_> = batch
            .iter()
            .map(|(_, pin)| pin.repository.as_str())
            .collect();
        approve(&repositories)?;
        check_cancelled()?;
        for pack in fetch_hosted_batch(&stage.directory, batch, &fetch, &cancelled)? {
            check_cancelled()?;
            pack.append(&mut archive, stage.parent, &stage.directory)?;
        }
    }
    let receipt = archive.finish(windows)?;
    let bytes = receipt["bytes"].as_u64().ok_or(WRITTEN_ARCHIVE_CHANGED)?;
    let sha256 = receipt["sha256"]
        .as_str()
        .ok_or(WRITTEN_ARCHIVE_CHANGED)?
        .to_owned();
    let manifest_sha256 = receipt["manifestSHA256"]
        .as_str()
        .ok_or(WRITTEN_ARCHIVE_CHANGED)?
        .to_owned();
    let (detached, retained) = if windows {
        let upload_name = OsStr::new("upload.zip");
        let _ = new_private_file(&stage.directory, upload_name)?;
        let reader = super::open_file_at(&stage.directory, upload_name)?;
        let mut writer = detach_upload(&stage.directory, upload_name)?;
        let retained = stage.capture_written(&receipt, &mut writer)?;
        writer.sync_all()?;
        let copied = fstat(&reader)?;
        let written = fstat(&writer)?;
        if copied.st_nlink != 0
            || copied.st_size != retained.st_size
            || stat_identity(&copied) != stat_identity(&written)
        {
            return Err(WRITTEN_ARCHIVE_CHANGED.into());
        }
        (Some((reader, copied)), retained)
    } else {
        (None, stage.capture_written(&receipt, io::sink())?)
    };
    check_cancelled()?;
    stage.publish(&published, Some(&retained))?;
    let current = statat(
        &published.directory,
        published.name,
        AtFlags::SYMLINK_NOFOLLOW,
    )?;
    let mut renamed = current;
    renamed.st_ctime = retained.st_ctime;
    renamed.st_ctime_nsec = retained.st_ctime_nsec;
    if stat_identity(&renamed) != stat_identity(&retained) {
        return Err(WRITTEN_ARCHIVE_CHANGED.into());
    }
    let (file, original, parent) = if let Some((reader, copied)) = detached {
        (reader, copied, None)
    } else {
        (
            super::open_file_at(&published.directory, published.name)?,
            current,
            Some(published.directory),
        )
    };
    let source = SourceArchive {
        path: destination.to_owned(),
        bytes,
        sha256,
        manifest_sha256,
        manifest: receipt["manifest"].clone(),
        file,
        original,
        parent,
    };
    source.verify()?;
    Ok(source)
}

struct VerifiedGitPack {
    pin: Pin,
    stage: GitPackRepository,
    path: PathBuf,
    before: Stat,
}

impl VerifiedGitPack {
    fn append(self, archive: &mut SourceZip, parent: &Path, directory: &File) -> Result<()> {
        let changed = "Source pack changed after Git verification";
        let pack = SourceMember::open_with_owner(
            &self.stage.directory,
            &self.path,
            Some(rustix::process::geteuid().as_raw()),
        )
        .map_err(|_| changed)?;
        if stat_identity(&pack.before) != stat_identity(&self.before) {
            return Err(changed.into());
        }
        archive.append(self.pin, &pack)?;
        self.stage.remove(parent, directory)
    }
}

fn hosted_git_failure(_: &Pin, _: Box<dyn std::error::Error>) -> String {
    // Report no transport or credential-helper output.
    "Host source Git operation failed".into()
}

fn fetch_verified_pack(
    stage: GitPackRepository,
    pin: Pin,
    fetch: impl FnOnce(&File, &Pin) -> Result<PathBuf>,
    failure: fn(&Pin, Box<dyn std::error::Error>) -> String,
) -> std::result::Result<VerifiedGitPack, String> {
    (|| -> Result<_> {
        let path = fetch(&stage.directory, &pin)?;
        let before = check_git_pack(&stage.directory, &path)?.before;
        Ok((path, before))
    })()
    .map_err(|error| failure(&pin, error))
    .map(|(path, before)| VerifiedGitPack {
        pin,
        stage,
        path,
        before,
    })
}

fn fetch_batch(
    directory: &File,
    batch: Vec<(usize, Pin)>,
    fetch: &(impl Fn(&File, &Pin) -> Result<PathBuf> + Clone + Send + 'static),
    failure: fn(&Pin, Box<dyn std::error::Error>) -> String,
) -> Result<Vec<VerifiedGitPack>> {
    let mut packs: Vec<_> = batch.iter().map(|_| None).collect();
    let (send, receive) = mpsc::channel();
    let start = || -> Result<()> {
        for (offset, (index, pin)) in batch.into_iter().enumerate() {
            let stage = GitPackRepository::create(directory, format!(".git-pack-{index}"))?;
            let fetch = fetch.clone();
            let send = send.clone();
            thread::Builder::new().spawn(move || {
                let pack = fetch_verified_pack(stage, pin, fetch, failure);
                let _ = send.send((offset, pack));
            })?;
        }
        Ok(())
    };
    let mut error = start().err();
    drop(send);
    for (offset, result) in receive {
        match result {
            Ok(pack) => packs[offset] = Some(pack),
            // A standalone caller cleans the directory after every local worker stops using it.
            Err(failure) => {
                error.get_or_insert_with(|| failure.into());
            }
        }
    }
    if let Some(error) = error {
        return Err(error);
    }
    packs
        .into_iter()
        .map(|pack| pack.ok_or("Source Git pack batch did not finish".into()))
        .collect()
}

/// A native controller can join its workers and cancel their owned Git groups
/// directly, without relying on termination of a separate archive process.
fn fetch_hosted_batch(
    directory: &File,
    batch: Vec<(usize, Pin)>,
    fetch: &(impl Fn(&File, &Pin, &dyn Fn() -> bool) -> Result<PathBuf> + Sync),
    cancelled: &(impl Fn() -> bool + Sync),
) -> Result<Vec<VerifiedGitPack>> {
    let failed = AtomicBool::new(false);
    let stop = || failed.load(Ordering::Relaxed) || cancelled();
    thread::scope(|scope| -> Result<_> {
        let mut workers = Vec::new();
        for (index, pin) in batch {
            let stage = GitPackRepository::create(directory, format!(".git-pack-{index}"))?;
            let worker = thread::Builder::new().spawn_scoped(scope, || {
                let pack = fetch_verified_pack(
                    stage,
                    pin,
                    |directory, pin| fetch(directory, pin, &stop),
                    hosted_git_failure,
                );
                if pack.is_err() {
                    failed.store(true, Ordering::Relaxed);
                }
                pack
            });
            match worker {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    failed.store(true, Ordering::Relaxed);
                    return Err(error.into());
                }
            }
        }
        let mut packs = Vec::with_capacity(workers.len());
        let mut error = None;
        for worker in workers {
            match worker
                .join()
                .map_err(|_| "Source Git pack worker panicked")?
            {
                Ok(pack) => packs.push(pack),
                Err(message) => {
                    error.get_or_insert(message);
                }
            }
        }
        if let Some(error) = error {
            return Err(error.into());
        }
        Ok(packs)
    })
}

fn read_manifest(
    archive: &mut ZipArchive<BufReader<File>>,
    limit: u64,
    manifest_limit: u64,
) -> Result<(Vec<Pack>, Vec<u8>)> {
    visit_windows_zip(
        archive,
        limit,
        invalid_source_zip,
        |_, _, directory, entry| {
            if !regular_zip_member(entry, directory)
                || !supported_zip_compression(entry.compression())
            {
                return Err("Unsupported source ZIP member".into());
            }
            Ok(())
        },
    )?;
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
    let manifest = crate::source_manifest::parse(&bytes)?;
    // The ZIP scan rejected duplicates, and each manifest record names a distinct pack.
    for item in &manifest {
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
    let entry = archive.by_name(&item.pack).map_err(invalid_source_zip)?;
    let size = entry.size();
    let mut content = DigestReader::new(entry, size);
    let mut file = new_private_file(directory, &item.pack)?;
    // Keep the verified bytes on one descriptor and free them after Git consumes it.
    unlinkat(directory, &item.pack, AtFlags::empty())?;
    let count = io::copy(&mut content, &mut file)?;
    if count != size || content.finish_consumed()? != item.sha256 {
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
        .map(|pin| (pin.url, pin.revision))
        .collect();
    for item in manifest {
        if expected.remove(&item.url).as_deref() != Some(item.revision.as_str()) {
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
    fetch_git_pack_with(stage, origin, revision, fetch_source)
}

fn fetch_git_pack_with(
    stage: &File,
    origin: SourceOrigin<'_>,
    revision: &str,
    fetch: impl FnOnce(&File, &str, &str, Option<&OsStr>) -> Result<()>,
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
    fetch(stage, url, &format!("{revision}:{BRANCH_REF}"), gh)?;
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

struct GitPackRepository {
    name: String,
    directory: File,
}

impl GitPackRepository {
    fn create(parent: &File, name: String) -> Result<Self> {
        mkdirat(parent, name.as_str(), Mode::RWXU)?;
        let directory = openat(parent, name.as_str(), DIRECTORY_FLAGS, Mode::empty())?.into();
        Ok(Self { name, directory })
    }

    fn remove(self, parent_path: &Path, parent: &File) -> Result<()> {
        require_directory_identity(parent_path, parent)?;
        let path = parent_path.join(self.name);
        require_directory_identity(&path, &self.directory)?;
        fs::remove_dir_all(&path)?;
        Ok(())
    }
}

fn with_git_pack_repository<T>(
    parent: &Path,
    directory: &File,
    operation: impl FnOnce(&File) -> Result<T>,
) -> Result<T> {
    let stage = GitPackRepository::create(directory, format!(".git-pack-{}", std::process::id()))?;
    let result = operation(&stage.directory);
    let cleanup = stage.remove(parent, directory);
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
    export_git_pack_into(origin, revision, parent, &directory, name)
}

fn require_new_pack_destination(directory: &File, name: &OsStr) -> Result<()> {
    match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Err("Source pack destination already exists".into()),
        Err(Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn export_git_pack_into(
    origin: SourceOrigin<'_>,
    revision: &str,
    parent: &Path,
    directory: &File,
    name: &OsStr,
) -> Result<String> {
    with_git_pack_repository(parent, directory, |stage| {
        // Also reject names that alias the scratch directory on case-insensitive filesystems.
        require_new_pack_destination(directory, name)?;
        let path = fetch_git_pack(stage, origin, revision)?;
        let pack = check_git_pack(stage, &path)?;
        let (_, digest) = pack.read_file("Source pack changed while hashing", |_, _| Ok(()))?;
        require_directory_identity(parent, directory)?;
        linkat(&pack.parent, pack.leaf, directory, name, AtFlags::empty())?;
        Ok(digest)
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitPackExport {
    name: String,
    origin: Vec<u8>,
    revision: String,
    policy: Option<String>,
}

impl GitPackExport {
    fn origin(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.origin))
    }
}

pub(crate) fn export_git_packs(
    destination: &Path,
    input: impl Read,
    output: &mut impl Write,
) -> Result<()> {
    let mut bytes = Vec::new();
    input
        .take(MAXIMUM_PIN_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAXIMUM_PIN_BYTES {
        return Err("Source Git pack export plan exceeds size limit".into());
    }
    let entries: Vec<GitPackExport> = serde_json::from_slice(&bytes)?;
    if entries.is_empty() || entries.len() > MAXIMUM_GIT_PACK_EXPORTS {
        return Err("Invalid number of source Git pack exports".into());
    }
    let mut names = HashSet::new();
    for entry in &entries {
        let name = &entry.name;
        if name.is_empty()
            || name.len() > 255
            || name.starts_with('.')
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            || !names.insert(name.to_ascii_lowercase())
        {
            return Err("Invalid or duplicate source pack name".into());
        }
        if !entry.origin().is_absolute() || entry.origin.contains(&0) {
            return Err("Local source origin must be an absolute path".into());
        }
        if !lower_hex(&entry.revision, &[40]) {
            return Err("Source pack requires a full SHA-1 commit".into());
        }
    }
    for entry in &entries {
        if let Some(policy) = &entry.policy {
            committed_git::validate(entry.origin(), &entry.revision, policy.as_bytes())?;
        }
    }
    publish_source_directory(destination, |parent, directory| {
        let mut digests = BTreeMap::new();
        for entry in &entries {
            let digest = export_git_pack_into(
                SourceOrigin::Local(entry.origin()),
                &entry.revision,
                parent,
                directory,
                OsStr::new(&entry.name),
            )?;
            digests.insert(&entry.name, digest);
        }
        // A failed receipt write must leave the destination unpublished.
        reply(output, digests)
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
    publish_source_directory(mirror, |_, staged| {
        restore_pack_in(staged, &input, &before, size, revision, sha256)
    })
}

pub(crate) fn restore_tart_git_pack(
    mirror: &Path,
    archive: &File,
    offset: u64,
    size: u64,
    revision: &str,
    sha256: &str,
    policy: &[u8],
) -> Result<BTreeMap<String, bool>> {
    source_git_pack::check_pin(revision, sha256)?;
    let before = archive.metadata()?;
    if !before.is_file()
        || size == 0
        || offset
            .checked_add(size)
            .is_none_or(|end| end > before.len())
    {
        return Err(
            "Expected an ordinary Tart source archive with a bounded Git pack range".into(),
        );
    }
    publish_source_directory(mirror, |path, staged| {
        let git = |args: &[&str], range: Option<(u64, u64)>| {
            if let Some((offset, size)) = range {
                offline_query_with_input(
                    staged,
                    args,
                    |mut pipe| copy_pack_range(archive, offset, size, &mut pipe),
                    "Offline source pack verification",
                )
            } else {
                pack_query(staged)(args, None)
            }
        };
        source_git_pack::install(
            (offset, size),
            size,
            revision,
            Some(sha256),
            git,
            || new_private_file(staged, "shallow"),
            |path| open_member(staged, path),
        )?;
        require_directory_identity(path, staged)?;
        let paths = committed_git::validate(path, revision, policy)?;
        if file_identity(&archive.metadata()?) != file_identity(&before) {
            return Err("Tart source archive changed during Git verification".into());
        }
        Ok(paths)
    })
}

fn copy_pack_range(
    archive: &File,
    mut offset: u64,
    mut size: u64,
    output: &mut impl Write,
) -> io::Result<()> {
    let mut buffer = [0; 64 * 1024];
    while size != 0 {
        let count = size.min(buffer.len() as u64) as usize;
        archive.read_exact_at(&mut buffer[..count], offset)?;
        output.write_all(&buffer[..count])?;
        offset += count as u64;
        size -= count as u64;
    }
    Ok(())
}

fn publish_source_directory<T>(
    destination: &Path,
    prepare: impl FnOnce(&Path, &File) -> Result<T>,
) -> Result<T> {
    let parent = destination
        .parent()
        .ok_or("Expected a source staging directory")?;
    let name = destination
        .file_name()
        .ok_or("Expected a source directory name")?;
    let directory = private_directory(parent)?;
    require_new_pack_destination(&directory, name)?;
    let require_parent = || require_directory_identity(parent, &directory);
    // Avoid case-folding aliases of the destination on case-insensitive filesystems.
    let mut staged_name = format!(".{}.0", std::process::id());
    if name == staged_name.as_str() {
        staged_name.push('-');
    }
    let stage = GitPackRepository::create(&directory, staged_name)?;
    let staged = parent.join(&stage.name);
    let result = (|| {
        let prepared = prepare(&staged, &stage.directory)?;
        require_parent()?;
        require_directory_identity(&staged, &stage.directory)?;
        renameat_with(
            &directory,
            stage.name.as_str(),
            &directory,
            name,
            RenameFlags::NOREPLACE,
        )?;
        Ok(prepared)
    })();
    if result.is_err() && require_parent().is_ok() {
        stage.remove(parent, &directory)?;
    }
    result
}

fn restore_pack_in(
    mirror: &File,
    input: &File,
    before: &Metadata,
    size: u64,
    revision: &str,
    sha256: &str,
) -> Result<()> {
    install_pack(mirror, input.try_clone()?, size, revision, Some(sha256))?;
    if file_identity(&input.metadata()?) != file_identity(before) {
        return Err("Source pack changed during Git verification".into());
    }
    Ok(())
}

pub(crate) enum OfflinePins<'a, R> {
    Input(R),
    Workspace(&'a Path, &'a str),
}

pub(crate) fn verify_offline(
    source: &Path,
    staged: &Path,
    limit: u64,
    pins: OfflinePins<'_, impl Read>,
) -> Result<Value> {
    let mut pin_bytes = Vec::new();
    match pins {
        OfflinePins::Input(input) => {
            input
                .take((MAXIMUM_PIN_BYTES + 1) as u64)
                .read_to_end(&mut pin_bytes)?;
            if pin_bytes.len() > MAXIMUM_PIN_BYTES {
                return Err("Source manifest exceeds size limit".into());
            }
        }
        OfflinePins::Workspace(root, manifest) => {
            capture_pins(root, manifest, MAXIMUM_PIN_BYTES as u64, &mut pin_bytes)?;
        }
    }
    let pins = pins::read(&pin_bytes, None)?;
    if pins.len() >= MAXIMUM_ZIP_ENTRIES {
        return Err("Source archive has too many entries".into());
    }

    let stage = StagedSourceZip::open(staged)?;
    let mut sealed = new_private_file(&stage.directory, stage.name)?;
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
        stage.recheck_directory()?;
        let current = fstat(file)?;
        let named =
            statat(&stage.directory, stage.name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| CHANGED)?;
        if stat_identity(&current) != stat_identity(&captured)
            || stat_identity(&named) != stat_identity(&captured)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    recheck(&sealed)?;
    sealed.rewind()?;
    let mut archive = ZipArchive::new(BufReader::new(sealed)).map_err(invalid_source_zip)?;
    let (manifest, encoded) = read_manifest(&mut archive, limit, MAXIMUM_MANIFEST_BYTES)?;
    match_pins(&manifest, pins)?;

    for item in &manifest {
        with_git_pack_repository(stage.parent, &stage.directory, |mirror| {
            install_archive_pack(&mut archive, &stage.directory, mirror, item)
        })?;
    }
    recheck(&archive.into_inner().into_inner())?;
    receipt["stagedIdentity"] = staged_identity(&captured)?;
    receipt["manifest"] = serde_json::to_value(manifest)?;
    receipt["manifestSHA256"] = json!(hex_digest(&Sha256::digest(&encoded)));
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn private_tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn fixture() -> (tempfile::TempDir, String) {
        let repository = private_tempdir();
        let root = open_directory(repository.path()).unwrap();
        let git = |args| offline_query(&root, args, None, "Create hosted fixture").unwrap();
        git(&["init", "--template=", "--object-format=sha1"]);
        fs::write(repository.path().join("payload.txt"), "immutable source").unwrap();
        git(&["add", "payload.txt"]);
        git(&[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.com",
            "commit",
            "--no-gpg-sign",
            "-m",
            "Fixture source",
        ]);
        let revision = String::from_utf8(git(&["rev-parse", "HEAD"])).unwrap();
        (repository, revision.trim().to_owned())
    }

    #[test]
    fn native_hosted_zip_approves_each_batch_and_detaches_only_windows_uploads() {
        let (repository, revision) = fixture();
        let names = [
            "test/four",
            "test/three",
            "test/two",
            "test/one",
            "test/five",
        ];
        let enrolled = names.iter().map(|name| (*name).to_owned()).collect();
        let pins: serde_json::Map<_, _> = names
            .iter()
            .map(|name| (format!("https://github.com/{name}.git"), json!(revision)))
            .collect();
        let bytes = serde_json::to_vec(&pins).unwrap();
        for windows in [false, true] {
            let directory = private_tempdir();
            let destination = directory.path().join("sources.zip");
            let mut approved = Vec::new();
            let source = write_hosted_with_fetch(
                &destination,
                &enrolled,
                &bytes,
                windows,
                |names| {
                    approved.push(
                        names
                            .iter()
                            .map(|name| (*name).to_owned())
                            .collect::<Vec<_>>(),
                    );
                    Ok(())
                },
                || false,
                |stage, pin, _| {
                    fetch_git_pack(stage, SourceOrigin::Local(repository.path()), &pin.revision)
                },
            )
            .unwrap();
            assert_eq!(approved, [names[..4].to_vec(), names[4..].to_vec()]);
            assert_eq!(source.manifest.as_array().unwrap().len(), names.len());
            assert_eq!(
                source
                    .manifest
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|entry| entry["repository"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                names,
            );
            let retained = fs::read(&destination).unwrap();
            let mut uploaded = Vec::new();
            source.open().unwrap().read_to_end(&mut uploaded).unwrap();
            assert_eq!(retained, uploaded);
            assert_eq!(source.bytes, retained.len() as u64);
            assert_eq!(source.sha256, hex_digest(&Sha256::digest(retained)));
            assert_eq!(
                fstat(&source.file).unwrap().st_nlink,
                if windows { 0 } else { 1 }
            );
            let old_path = directory.path().join("old.zip");
            fs::rename(&destination, old_path).unwrap();
            fs::write(&destination, b"changed").unwrap();
            assert_eq!(source.verify().is_ok(), windows);
        }
    }

    #[test]
    fn native_hosted_zip_never_fetches_an_unapproved_or_cancelled_batch() {
        let directory = private_tempdir();
        let destination = directory.path().join("sources.zip");
        let names = HashSet::from(["test/repo".to_owned()]);
        let pins = serde_json::to_vec(&json!({"https://github.com/test/repo.git":"a".repeat(40)}))
            .unwrap();
        for cancelled in [false, true] {
            fs::write(&destination, b"previous archive").unwrap();
            let result = write_hosted_with_fetch(
                &destination,
                &names,
                &pins,
                true,
                |_| Err("Repository identity changed".into()),
                || cancelled,
                |_, _, _| panic!("unapproved source must never be fetched"),
            );
            assert!(result.is_err());
            assert_eq!(fs::read(&destination).unwrap(), b"previous archive");
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn hosted_writer_rejects_a_replaced_pack_before_copying() {
        let staging = private_tempdir();
        let directory = open_directory(staging.path()).unwrap();
        let (repository, revision) = fixture();
        let path = repository.path().to_owned();
        let pin = Pin {
            repository: "test/source".into(),
            url: "https://github.com/test/source.git".into(),
            revision,
        };
        let mut packs = fetch_batch(
            &directory,
            vec![(0, pin)],
            &move |stage, pin| fetch_git_pack(stage, SourceOrigin::Local(&path), &pin.revision),
            hosted_git_failure,
        )
        .unwrap();
        let pack = packs.pop().unwrap();
        let path = staging.path().join(&pack.stage.name).join(&pack.path);
        let verified = fs::read(&path).unwrap();
        let substitute = path.with_extension("replacement");
        fs::write(&substitute, &verified).unwrap();
        fs::rename(substitute, path).unwrap();
        let mut archive =
            SourceZip::create(&directory, OsStr::new("sources.zip"), u64::MAX).unwrap();
        assert_eq!(
            pack.append(&mut archive, staging.path(), &directory)
                .unwrap_err()
                .to_string(),
            "Source pack changed after Git verification",
        );
        assert!(archive.manifest.is_empty());
    }

    #[test]
    fn hosted_manifest_respects_the_windows_record_limit() {
        let staging = private_tempdir();
        let directory = open_directory(staging.path()).unwrap();
        let manifest: Vec<_> = (0..71)
            .map(|index| {
                let padding = [70, 70, 69].get(index).copied().unwrap_or(0);
                let repository = format!("test/source-{index:02}{}", "x".repeat(padding));
                let url = format!("https://github.com/{repository}.git");
                Pin {
                    repository,
                    url,
                    revision: "a".repeat(40),
                }
                .into_pack(format!("{index}.pack"), "b".repeat(64))
            })
            .collect();
        let mut archive = SourceZip::create(&directory, OsStr::new("maximum"), u64::MAX).unwrap();
        archive.manifest = manifest;
        let mut zip = SourceZip::create(&directory, OsStr::new("oversized"), u64::MAX).unwrap();
        zip.manifest =
            serde_json::from_value(serde_json::to_value(&archive.manifest).unwrap()).unwrap();
        zip.manifest[0].url.push('x');
        assert_eq!(
            serde_json::to_vec(&archive.manifest).unwrap().len() as u64,
            MAXIMUM_MANIFEST_BYTES,
        );
        archive.finish(true).unwrap();
        assert_eq!(
            zip.finish(true).unwrap_err().to_string(),
            "Source archive requires a bounded manifest",
        );
    }
}
