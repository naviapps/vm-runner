//! Write dependency ZIPs and verify offline intake before publication.

use super::workspace_git::offline_query;
use super::writer::ZipWriter;
use super::{
    DIRECTORY_FLAGS, DigestReader, MAXIMUM_ZIP_ENTRIES, Result, SourceMember, capture_file,
    file_identity, open_directory, open_member, visit_windows_zip,
};
use crate::receipt::lower_hex;
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RenameFlags, fchmod, fstat, mkdirat, openat, renameat_with,
    unlinkat,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::path::Path;
use zip::{CompressionMethod, ZipArchive};

const MANIFEST: &str = "manifest.json";
const MAXIMUM_MANIFEST_BYTES: u64 = 16 * 1024;
const BRANCH: &str = "ci-source";
const BRANCH_REF: &str = "refs/heads/ci-source";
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    repository: String,
    revision: String,
    url: String,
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

fn invalid(error: zip::result::ZipError) -> String {
    format!("Invalid source ZIP: {error}")
}

fn read_manifest(archive: &mut ZipArchive<BufReader<File>>, limit: u64) -> Result<Vec<Pack>> {
    let mut members = HashSet::new();
    visit_windows_zip(archive, limit, invalid, |_, name, directory, entry| {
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

    Ok(manifest)
}

fn match_pins(manifest: &[Pack], input: impl Read) -> Result<()> {
    // Compact identities are smaller than the full manifest, which also includes pack digests.
    let mut encoded = Vec::new();
    input
        .take(MAXIMUM_MANIFEST_BYTES + 1)
        .read_to_end(&mut encoded)?;
    if encoded.len() as u64 > MAXIMUM_MANIFEST_BYTES {
        return Err("Source manifest differs from captured pins".into());
    }
    let mut expected = HashMap::new();
    for pin in serde_json::from_slice::<Vec<Pin>>(&encoded)? {
        if expected
            .insert(pin.url, (pin.repository, pin.revision))
            .is_some()
        {
            return Err("Source manifest differs from captured pins".into());
        }
    }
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

fn install_pack(
    mirror: &File,
    file: File,
    size: u64,
    revision: &str,
    sha256: Option<&str>,
) -> Result<()> {
    let git = |args: &[&str], input| {
        offline_query(mirror, args, input, "Offline source pack verification")
    };
    git(
        &[
            "init",
            "--bare",
            "--template=",
            "--object-format=sha1",
            "--initial-branch",
            BRANCH,
        ],
        None,
    )?;
    let mut boundary = new_private_file(mirror, "shallow")?;
    writeln!(boundary, "{revision}")?;
    let installed = git(&["index-pack", "--stdin", "--strict"], Some(file))?;
    let pack = std::str::from_utf8(&installed)?
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("pack\t"))
        .filter(|digest| lower_hex(digest, &[40]))
        .ok_or("Source pack was not installed")?;
    let stored = open_member(mirror, &format!("objects/pack/pack-{pack}.pack"))?;
    let metadata = stored.metadata()?;
    if !metadata.is_file() || metadata.len() != size {
        return Err("Source pack contains trailing data".into());
    }
    if let Some(expected) = sha256 {
        // Check the installed bytes even if the caller retained a writable input descriptor.
        let content = DigestReader::new(BufReader::new(stored), size);
        if content.finish()? != expected {
            return Err("Source pack checksum changed".into());
        }
    }
    if git(&["cat-file", "-t", revision], None)? != b"commit\n" {
        return Err("Source pack revision is not a commit".into());
    }
    git(&["update-ref", BRANCH_REF, revision], None)?;
    if !git(
        &[
            "fsck",
            "--full",
            "--strict",
            "--unreachable",
            "--no-reflogs",
        ],
        None,
    )?
    .is_empty()
    {
        return Err("Source pack contains objects outside its pinned revision".into());
    }
    Ok(())
}

pub(crate) fn restore_git_pack(
    mirror: &Path,
    mut input: File,
    size: u64,
    revision: &str,
    sha256: &str,
) -> Result<()> {
    if !lower_hex(revision, &[40]) || !lower_hex(sha256, &[64]) {
        return Err("Source pack requires a full SHA-1 commit and lowercase SHA-256 digest".into());
    }
    let before = input.metadata()?;
    if size == 0 || !before.is_file() || before.len() != size || input.stream_position()? != 0 {
        return Err("Expected an unread ordinary source pack of the declared size".into());
    }
    let parent = mirror
        .parent()
        .ok_or("Expected a source staging directory")?;
    let name = mirror.file_name().ok_or("Expected a source mirror name")?;
    let directory = private_directory(parent)?;
    let parent_stat = fstat(&directory)?;
    let require_parent = || -> Result<()> {
        let current = fstat(open_directory(parent)?)?;
        if (current.st_dev, current.st_ino) != (parent_stat.st_dev, parent_stat.st_ino) {
            return Err("Source staging directory changed during Git verification".into());
        }
        Ok(())
    };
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
    pins: impl Read,
) -> Result<Value> {
    let parent = staged
        .parent()
        .ok_or("Expected a source staging directory")?;
    let directory = private_directory(parent)?;
    let mut sealed = new_private_file(
        &directory,
        staged.file_name().ok_or("Expected a source ZIP name")?,
    )?;
    let mut receipt = capture_file(source, limit, &mut sealed).map_err(|error| {
        let text = error.to_string();
        format!(
            "Offline source archive: {}",
            text.strip_prefix("Input capture ").unwrap_or(&text)
        )
    })?;
    fchmod(&sealed, Mode::RUSR)?;
    if sealed.metadata()?.len() == 0 {
        return Err("Expected an ordinary source ZIP".into());
    }
    sealed.rewind()?;
    let mut archive = ZipArchive::new(BufReader::new(sealed)).map_err(invalid)?;
    let manifest = read_manifest(&mut archive, limit)?;
    match_pins(&manifest, pins)?;

    let mirror = parent.join("verify.git");
    for item in &manifest {
        let entry = archive.by_name(&item.pack).map_err(invalid)?;
        let size = entry.size();
        let mut content = DigestReader::new(entry, size);
        let mut file = new_private_file(&directory, &item.pack)?;
        // Keep the verified bytes on one descriptor and free them after Git consumes it.
        unlinkat(&directory, &item.pack, AtFlags::empty())?;
        let count = io::copy(&mut content, &mut file)?;
        if count != size || content.finish()? != item.sha256 {
            return Err("Source pack checksum changed".into());
        }
        file.rewind()?;
        mkdirat(&directory, "verify.git", Mode::RWXU)?;
        let result = (|| {
            let mirror = openat(&directory, "verify.git", DIRECTORY_FLAGS, Mode::empty())?.into();
            install_pack(&mirror, file, size, &item.revision, None)
        })();
        fs::remove_dir_all(&mirror)?;
        result?;
    }
    receipt["manifest"] = serde_json::to_value(manifest)?;
    Ok(receipt)
}
