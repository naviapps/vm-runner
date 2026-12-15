//! Host dependency ZIPs. Git verification and acquisition stay with the caller.

use super::writer::ZipWriter;
use super::{
    DigestReader, MAXIMUM_ZIP_ENTRIES, Result, SourceMember, open_directory, visit_windows_zip,
};
use crate::receipt::lower_hex;
use rustix::fs::{FileType, Mode, OFlags, openat};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use zip::{CompressionMethod, ZipArchive};

const MANIFEST: &str = "manifest.json";
const MAXIMUM_MANIFEST_BYTES: u64 = 16 * 1024;
const EXPANDED_LIMIT: &str = "Expanded source archive exceeds size limit";
const ZIP_LIMIT: &str = "Source archive exceeds size limit";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pack {
    repository: String,
    revision: String,
    url: String,
    pack: String,
    sha256: String,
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
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    Ok(openat(directory, name.as_ref(), flags, Mode::RUSR | Mode::WUSR)?.into())
}

pub(crate) fn write(
    pending: &Path,
    limit: u64,
    offline: bool,
    commands: impl BufRead,
    mut output: impl Write,
) -> Result<()> {
    let directory = open_directory(
        pending
            .parent()
            .ok_or("Expected a source staging directory")?,
    )?;
    let file = new_private_file(
        &directory,
        pending.file_name().ok_or("Expected a source ZIP name")?,
    )?;
    let mut archive = ZipWriter::new(BufWriter::new(file), limit, ZIP_LIMIT);
    let mut manifest = Vec::new();
    let mut remaining = limit;
    reply(&mut output, ())?;
    for line in commands.lines() {
        if manifest.len() >= MAXIMUM_ZIP_ENTRIES - 1 {
            return Err("Source archive has too many entries".into());
        }
        let item: Pack = serde_json::from_str(&line?)?;
        item.check(manifest.len())?;
        let changed = "Source pack changed after Git verification";
        let member = SourceMember::open(&directory, &item.pack).map_err(|_| changed)?;
        if FileType::from_raw_mode(member.before.st_mode) != FileType::RegularFile {
            return Err(changed.into());
        }
        let (size, digest) = member.read_file(changed, |size, file| {
            if size > remaining {
                return Err(EXPANDED_LIMIT.into());
            }
            archive.stored_file(&item.pack, size, file)
        })?;
        if digest != item.sha256 {
            return Err(changed.into());
        }
        remaining -= size;
        manifest.push(item);
        reply(&mut output, ())?;
    }
    if manifest.is_empty() {
        return Err("Source manifest must be a nonempty list".into());
    }
    let encoded = serde_json::to_vec(&manifest)?;
    if offline && encoded.len() as u64 > MAXIMUM_MANIFEST_BYTES {
        return Err("Source archive requires a bounded manifest".into());
    }
    if encoded.len() as u64 > remaining {
        return Err(EXPANDED_LIMIT.into());
    }
    archive.stored_file(MANIFEST, encoded.len() as u64, encoded.as_slice())?;
    let (bytes, sha256) = archive.finish()?;
    reply(
        &mut output,
        json!({ "bytes": bytes, "sha256": sha256, "manifest": manifest }),
    )
}

pub(crate) fn read(
    archive: File,
    staging: &Path,
    limit: u64,
    mut commands: impl BufRead,
    mut output: impl Write,
) -> Result<()> {
    let metadata = archive.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err("Expected an ordinary source ZIP".into());
    }
    if metadata.len() > limit {
        return Err(ZIP_LIMIT.into());
    }
    let invalid = |error| format!("Invalid source ZIP: {error}");
    let mut archive = ZipArchive::new(BufReader::new(archive)).map_err(invalid)?;
    let mut members = HashSet::new();
    visit_windows_zip(&mut archive, limit, invalid, |_, name, directory, entry| {
        if directory
            || !matches!(
                entry.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            )
        {
            return Err("Unsupported source ZIP member".into());
        }
        members.insert(name.to_owned());
        Ok(())
    })?;
    let manifest: Vec<Pack> = {
        let mut entry = archive
            .by_name(MANIFEST)
            .map_err(|_| "Source archive requires a bounded manifest")?;
        let size = entry.size();
        if size > MAXIMUM_MANIFEST_BYTES {
            return Err("Source archive requires a bounded manifest".into());
        }
        let mut bytes = Vec::with_capacity(size as usize);
        if entry.read_to_end(&mut bytes)? as u64 != size {
            return Err("Source manifest size changed".into());
        }
        serde_json::from_slice(&bytes).map_err(|_| "Source manifest identity changed")?
    };
    if manifest.is_empty() {
        return Err("Source manifest must be a nonempty list".into());
    }
    members.remove(MANIFEST);
    for (index, item) in manifest.iter().enumerate() {
        item.check(index)?;
        if !members.remove(&item.pack) {
            return Err("Source archive members differ from its manifest".into());
        }
    }
    if !members.is_empty() {
        return Err("Source archive members differ from its manifest".into());
    }

    let staging = open_directory(staging)?;
    reply(&mut output, &manifest)?;
    for item in manifest {
        // The caller restores and removes the previous pack before requesting another.
        let mut advance = [0];
        commands.read_exact(&mut advance)?;
        if advance != *b"\n" {
            return Err("Invalid source ZIP extraction request".into());
        }
        let entry = archive.by_name(&item.pack).map_err(invalid)?;
        let size = entry.size();
        let mut content = DigestReader::new(entry, size);
        let mut file = new_private_file(&staging, &item.pack)?;
        let count = io::copy(&mut content, &mut file)?;
        if count != size || content.finish()? != item.sha256 {
            return Err("Source pack checksum changed".into());
        }
        reply(&mut output, ())?;
    }
    Ok(())
}
