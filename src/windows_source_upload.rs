//! Store and acknowledge a leased Windows source upload.

use crate::Check;
use crate::archive_writer::MAXIMUM_BYTES;
use crate::digest::{DigestReader, hex_digest};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const CHUNK_BYTES: u64 = 8 * 1024 * 1024;
const RECORD_BYTES: u64 = 16 * 1024;
const LEASE_NAME: &str = "lease.json";
const ARCHIVE_NAME: &str = "payload.zip";
const EXTRACTION_CLAIM: &str = ".source-extract.json";
const UPLOAD_RECORD: &str = ".source-upload.json";
const UPLOAD_PENDING: &str = ".source-upload.json.pending";
#[cfg(windows)]
pub(super) const RESERVED_ROOTS: [&str; 3] = [LEASE_NAME, UPLOAD_RECORD, UPLOAD_PENDING];

pub(super) const COMPLETE: u8 = 0;
pub(super) const NOT_STARTED: u8 = 75;
pub(super) const INCOMPLETE: u8 = 76;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    lease: String,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct UploadRecord {
    lease: String,
    bytes: u64,
    sha256: String,
}

fn present(path: &Path) -> io::Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn read_record<T: DeserializeOwned>(file: &File) -> Check<T> {
    let mut data = Vec::new();
    file.take(RECORD_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > RECORD_BYTES {
        return Err("Windows guest record exceeds limit".into());
    }
    Ok(serde_json::from_slice(&data)?)
}

fn require_lease(directory: &Path, lease: &str) -> Check<File> {
    let marker = open_regular(&directory.join(LEASE_NAME), false, false)?;
    if read_record::<Lease>(&marker)?.lease != lease {
        return Err("Source transfer lease changed".into());
    }
    Ok(marker)
}

fn write_record(mut output: File, record: &impl Serialize) -> Check<()> {
    serde_json::to_writer(&mut output, record)?;
    output.sync_all()?;
    Ok(())
}

fn new_file(path: &Path) -> io::Result<File> {
    File::options().write(true).create_new(true).open(path)
}

fn confirmed_chunk(complete: &Path, archive: &Path, offset: u64, data: &[u8]) -> Check<bool> {
    if !present(complete)? {
        return Ok(false);
    }
    let marker = open_regular(complete, false, false)?;
    if read_record::<usize>(&marker)? != data.len() {
        return Err("Previously transferred chunk changed".into());
    }
    let mut payload = open_regular(archive, false, true)?;
    payload.seek(SeekFrom::Start(offset))?;
    let mut stored = vec![0; data.len()];
    if payload.read_exact(&mut stored).is_err() || stored != data {
        return Err("Previously transferred chunk changed".into());
    }
    Ok(true)
}

pub(super) fn store_chunk(
    work: &Path,
    lease: &str,
    offset: u64,
    digest: &str,
    input: impl Read,
) -> Check<u8> {
    let mut data = Vec::new();
    input.take(CHUNK_BYTES + 1).read_to_end(&mut data)?;
    let size = data.len() as u64;
    if offset >= MAXIMUM_BYTES
        || !offset.is_multiple_of(CHUNK_BYTES)
        || !(1..=CHUNK_BYTES).contains(&size)
        || offset + size > MAXIMUM_BYTES
        || hex_digest(&Sha256::digest(&data)) != digest
    {
        return Err("Invalid source chunk identity or bounds".into());
    }
    let work = native_path(work)?;
    let _work = pin_directory(&work)?;
    let _lease = require_lease(&work, lease)?;
    let directory = work.join("chunks");
    let _chunks = pin_directory(&directory)?;
    let archive = work.join(ARCHIVE_NAME);
    let complete = directory.join(offset.to_string());
    if confirmed_chunk(&complete, &archive, offset, &data)? {
        return Ok(COMPLETE);
    }
    let claim = work.join(EXTRACTION_CLAIM);
    if present(&claim)? {
        return Err("Source extraction already claimed".into());
    }
    let pending = directory.join(format!("{offset}.pending"));
    let marker = match new_file(&pending) {
        Ok(file) => file,
        // The first request may still publish after its acknowledgment was lost.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(NOT_STARTED),
        Err(error) => return Err(error.into()),
    };
    if confirmed_chunk(&complete, &archive, offset, &data)? {
        drop(marker);
        fs::remove_file(pending)?;
        return Ok(COMPLETE);
    }
    if present(&claim)? {
        return Err("Source extraction already claimed".into());
    }
    {
        let mut payload = open_regular(&archive, true, true)?;
        payload.seek(SeekFrom::Start(offset))?;
        payload.write_all(&data)?;
        payload.sync_all()?;
    }
    write_record(marker, &size)?;
    publish(&pending, &complete)?;
    Ok(COMPLETE)
}

fn verify_archive(mut input: File, size: u64, digest: &str) -> Check<File> {
    if !(1..=MAXIMUM_BYTES).contains(&size) || input.metadata()?.len() != size {
        return Err("Source archive byte count changed".into());
    }
    if DigestReader::new(BufReader::new(&input), size).finish()? != digest {
        return Err("Source archive checksum changed".into());
    }
    input.rewind()?;
    Ok(input)
}

pub(super) struct Upload {
    work: PathBuf,
    workspace: PathBuf,
    record: UploadRecord,
    _work_directories: Vec<File>,
    _workspace_directories: Vec<File>,
    _work_lease: File,
    _workspace_lease: File,
}

impl Upload {
    pub(super) fn open(
        work: &Path,
        workspace: &Path,
        lease: &str,
        bytes: u64,
        sha256: &str,
    ) -> Check<Self> {
        if !(1..=MAXIMUM_BYTES).contains(&bytes) {
            return Err("Source assembly requires a bounded archive".into());
        }
        let work = native_path(work)?;
        let workspace = native_path(workspace)?;
        let _work_directories = pin_directory(&work)?;
        let _workspace_directories = pin_directory(&workspace)?;
        let _work_lease = require_lease(&work, lease)?;
        let _workspace_lease = require_lease(&workspace, lease)?;
        Ok(Self {
            work,
            workspace,
            record: UploadRecord {
                lease: lease.to_owned(),
                bytes,
                sha256: sha256.to_owned(),
            },
            _work_directories,
            _workspace_directories,
            _work_lease,
            _workspace_lease,
        })
    }

    pub(super) fn state(&self) -> Check<u8> {
        let archive = open_regular(&self.work.join(ARCHIVE_NAME), false, true)?;
        let claim = self.work.join(EXTRACTION_CLAIM);
        let completed = self.workspace.join(UPLOAD_RECORD);
        if present(&completed)? {
            for record in [claim, completed] {
                let file = open_regular(&record, false, false)?;
                if read_record::<UploadRecord>(&file)? != self.record {
                    return Err("Source extraction completion identity changed".into());
                }
            }
            verify_archive(
                open_regular(&self.work.join(ARCHIVE_NAME), false, false)?,
                self.record.bytes,
                &self.record.sha256,
            )?;
            return Ok(COMPLETE);
        }
        if present(&claim)? {
            open_regular(&claim, false, true)?;
            return Ok(INCOMPLETE);
        }
        let mut entries = self.workspace.read_dir()?;
        let is_pristine = entries
            .next()
            .transpose()?
            .is_some_and(|entry| entry.file_name() == LEASE_NAME)
            && entries.next().is_none();
        if !is_pristine {
            return Err("Source extraction already changed the leased paths".into());
        }
        drop(archive);
        Ok(NOT_STARTED)
    }

    pub(super) fn extract(&self, materialize: impl FnOnce(File, &Path) -> Check<()>) -> Check<u8> {
        let state = self.state()?;
        if state != NOT_STARTED {
            return Ok(state);
        }
        let claim = match new_file(&self.work.join(EXTRACTION_CLAIM)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(INCOMPLETE),
            Err(error) => return Err(error.into()),
        };
        write_record(claim, &self.record)?;
        let directory = self.work.join("chunks");
        let _chunks = pin_directory(&directory)?;
        let count = self.record.bytes.div_ceil(CHUNK_BYTES);
        for entry in directory.read_dir()? {
            let name = entry?.file_name();
            let valid = name
                .to_str()
                .and_then(|name| name.parse::<u64>().ok())
                .is_some_and(|offset| {
                    offset < self.record.bytes
                        && offset.is_multiple_of(CHUNK_BYTES)
                        && name == offset.to_string().as_str()
                });
            if !valid {
                return Err("Source assembly chunk changed".into());
            }
        }
        for index in 0..count {
            let offset = index * CHUNK_BYTES;
            let marker = open_regular(&directory.join(offset.to_string()), false, false)?;
            let size = (self.record.bytes - offset).min(CHUNK_BYTES);
            if read_record::<u64>(&marker)? != size {
                return Err("Source assembly chunk changed".into());
            }
        }
        // The same handle denies writes and deletion while verifying and reading the archive.
        let input = verify_archive(
            open_regular(&self.work.join(ARCHIVE_NAME), false, false)?,
            self.record.bytes,
            &self.record.sha256,
        )?;
        materialize(input, &self.workspace)?;
        let pending = self.workspace.join(UPLOAD_PENDING);
        write_record(new_file(&pending)?, &self.record)?;
        publish(&pending, &self.workspace.join(UPLOAD_RECORD))?;
        Ok(COMPLETE)
    }
}

#[cfg(windows)]
use crate::windows::publish;
#[cfg(windows)]
use crate::windows_artifacts::{pin_directories, verbatim as native_path};

#[cfg(windows)]
fn pin_directory(path: &Path) -> io::Result<Vec<File>> {
    pin_directories(path, path)
}

#[cfg(windows)]
fn open_regular(path: &Path, write: bool, share_write: bool) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .share_mode(FILE_SHARE_READ | if share_write { FILE_SHARE_WRITE } else { 0 })
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    crate::windows::require_ordinary_file(&file)?;
    Ok(file)
}

#[cfg(all(test, not(windows)))]
fn native_path(path: &Path) -> Check<PathBuf> {
    assert!(path.is_absolute());
    Ok(path.to_path_buf())
}

#[cfg(all(test, not(windows)))]
fn pin_directory(path: &Path) -> io::Result<Vec<File>> {
    for directory in path.ancestors() {
        if !directory.symlink_metadata()?.is_dir() {
            return Err(io::Error::other("Expected an ordinary source directory"));
        }
    }
    Ok(Vec::new())
}

#[cfg(all(test, not(windows)))]
fn open_regular(path: &Path, write: bool, _share_write: bool) -> io::Result<File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file() || info.nlink() != 1 {
        return Err(io::Error::other("Expected an ordinary source file"));
    }
    Ok(file)
}

#[cfg(all(test, not(windows)))]
fn publish(from: &Path, to: &Path) -> io::Result<()> {
    fs::hard_link(from, to)?;
    fs::remove_file(from)
}

#[cfg(test)]
mod tests;
