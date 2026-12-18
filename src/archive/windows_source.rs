//! Admit and frame captured source ZIPs for the Windows transport.

use super::{
    Result, SourceMember, capture_verified_file, open_directory, staged_identity, stat_identity,
};
use crate::archive_policy::{
    WINDOWS_SOURCE_CHUNK_BYTES, exact_parts, invalid_source_zip, regular_zip_member,
    visit_source_zip,
};
use crate::archive_writer::MAXIMUM_BYTES;
use crate::digest::{DigestReader, hex_digest};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use rustix::fs::{Stat, fstat};
use rustix::process::getuid;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::io::{BufReader, Read, Seek, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use zip::ZipArchive;

const MAXIMUM_SELECTED_ZIP_BYTES: usize = 4 * 1024 * 1024;
const MAXIMUM_SELECTED_ZIP_NAMES: usize = 64;
const MAXIMUM_SELECTED_ZIP_NAME_BYTES: usize = 16 * 1024;

pub(crate) fn capture(path: &Path, maximum_bytes: u64, file: File) -> Result<Value> {
    capture_verified_file(path, maximum_bytes, file, "source ZIP", |snapshot| {
        check_source_zip_size(&snapshot.metadata()?, maximum_bytes)?;
        let mut archive = ZipArchive::new(BufReader::new(snapshot)).map_err(invalid_source_zip)?;
        visit_source_zip(&mut archive, maximum_bytes, |_, _, _, _| Ok(()))
    })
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

pub(crate) fn upload_chunk(
    file: &File,
    work: &str,
    lease: &str,
    offset: u64,
    size: u64,
    mut output: impl Write,
) -> Result<()> {
    let source = UploadSource::open(file, size)?;
    output.write_all(&source.frame(work, lease, offset)?)?;
    Ok(())
}

pub(crate) fn upload_chunks(
    file: &File,
    work: &str,
    lease: &str,
    size: u64,
    mut output: impl Write,
) -> Result<()> {
    let source = UploadSource::open(file, size)?;
    for offset in (0..size).step_by(WINDOWS_SOURCE_CHUNK_BYTES as usize) {
        let frame = source.frame(work, lease, offset)?;
        output.write_all(&u32::try_from(frame.len())?.to_be_bytes())?;
        output.write_all(&frame)?;
        output.flush()?;
    }
    source.verify()
}

struct UploadSource<'a> {
    file: &'a File,
    before: Stat,
    size: u64,
}

impl<'a> UploadSource<'a> {
    fn open(file: &'a File, size: u64) -> Result<Self> {
        let before = fstat(file)?;
        check_source_zip_size(&file.metadata()?, MAXIMUM_BYTES)?;
        if before.st_size as u64 != size {
            return Err("Windows source archive size changed during upload".into());
        }
        Ok(Self { file, before, size })
    }

    fn verify(&self) -> Result<()> {
        if stat_identity(&fstat(self.file)?) != stat_identity(&self.before) {
            return Err("Windows source archive changed during upload".into());
        }
        Ok(())
    }

    fn frame(&self, work: &str, lease: &str, offset: u64) -> Result<Vec<u8>> {
        if !offset.is_multiple_of(WINDOWS_SOURCE_CHUNK_BYTES) || offset >= self.size {
            return Err("Invalid Windows source upload offset".into());
        }
        let bytes = (self.size - offset).min(WINDOWS_SOURCE_CHUNK_BYTES);
        let mut chunk = vec![0; usize::try_from(bytes)?];
        // Keep the controller's retained descriptor position unchanged.
        self.file.read_exact_at(&mut chunk, offset)?;
        self.verify()?;
        Ok(serde_json::to_vec(&json!({
            "action": "chunk",
            "work": work,
            "lease": lease,
            "offset": offset,
            "sha256": hex_digest(&Sha256::digest(&chunk)),
            "data": BASE64_STANDARD.encode(&chunk),
        }))?)
    }
}

pub(crate) fn prepare_owned(
    path: &Path,
    file: File,
    maximum_bytes: u64,
    requested: &[&str],
    mut output: impl Write,
) -> Result<Value> {
    if requested.len() > MAXIMUM_SELECTED_ZIP_NAMES
        || requested.iter().map(|name| name.len()).sum::<usize>() > MAXIMUM_SELECTED_ZIP_NAME_BYTES
    {
        return Err("Source ZIP member selection exceeds size limit".into());
    }
    let mut selected = HashMap::with_capacity(requested.len());
    for &name in requested {
        let _ = exact_parts(name)
            .map_err(|_| "Source ZIP selections require exact relative POSIX paths")?;
        if selected.insert(name, None).is_some() {
            return Err("Select distinct source ZIP files".into());
        }
    }

    let parent_path = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = open_directory(parent_path)?;
    let parent_before = fstat(&parent)?;
    let owner = getuid().as_raw();
    if parent_before.st_uid != owner || parent_before.st_mode & 0o077 != 0 {
        return Err("Unsafe state directory".into());
    }
    let name = path
        .file_name()
        .ok_or("Expected a private regular Windows source archive")?;
    let member = SourceMember::open_with_owner(&parent, Path::new(name), Some(owner))
        .map_err(|_| "Expected a private regular Windows source archive")?;
    if member.before.st_mode & 0o077 != 0 {
        return Err("Expected a private regular Windows source archive".into());
    }
    const CHANGED: &str = "Owned Windows source archive changed after opening";
    if stat_identity(&fstat(&file)?) != stat_identity(&member.before) {
        return Err(CHANGED.into());
    }
    let before = file.metadata()?;
    check_source_zip_size(&before, maximum_bytes)?;
    let mut archive = ZipArchive::new(BufReader::new(&file)).map_err(invalid_source_zip)?;
    visit_source_zip(
        &mut archive,
        maximum_bytes,
        |index, name, directory, entry| {
            if let Some(selected) = selected.get_mut(name) {
                if !regular_zip_member(entry, directory) {
                    return Err(format!("Expected a regular source ZIP member: {name}").into());
                }
                *selected = Some(index);
            }
            Ok(())
        },
    )?;

    let mut members = Vec::with_capacity(requested.len());
    let mut remaining = MAXIMUM_SELECTED_ZIP_BYTES;
    for &name in requested {
        let index = selected[name]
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
    if stat_identity(&fstat(&file)?) != stat_identity(&member.before) {
        return Err(CHANGED.into());
    }
    member.recheck(CHANGED)?;
    let parent_after = fstat(open_directory(parent_path).map_err(|_| CHANGED)?)?;
    if (parent_before.st_dev, parent_before.st_ino) != (parent_after.st_dev, parent_after.st_ino)
        || parent_after.st_uid != owner
        || parent_after.st_mode & 0o077 != 0
    {
        return Err(CHANGED.into());
    }

    for bytes in &members {
        output.write_all(bytes)?;
    }
    let sizes: Vec<_> = members.iter().map(Vec::len).collect();
    Ok(json!({
        "bytes": size,
        "sha256": digest,
        "sizes": sizes,
        "stagedIdentity": staged_identity(&member.before)?,
    }))
}
