//! Install a hosted source ZIP in a private Tart job directory.

use super::{
    DIRECTORY_FLAGS, DigestReader, MANIFEST, Result, file_origin, github_repository,
    install_archive_pack, invalid, new_private_file, pins, private_directory, read_manifest,
    require_directory_identity,
};
use crate::receipt::lower_hex;
use rustix::fs::{AtFlags, Mode, RenameFlags, mkdirat, openat, renameat_with, statat, unlinkat};
use rustix::io::Errno;
use std::collections::HashSet;
use std::fs::{File, Permissions};
use std::io::{self, BufReader, Read, Seek, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use zip::ZipArchive;

// The hosted writer accepts up to 1 MiB of pins and fewer than 100,000 packs.
// Each receipt record uses under 192 fixed bytes plus the URL and repository
// name, which together use at most twice the input URL length.
const MAXIMUM_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;
const SOURCES: &str = "sources";
const CONFIG: &str = "gitconfig";

fn capture_zip(
    stage: &File,
    bytes: u64,
    sha256: &str,
    input: impl Read,
) -> Result<ZipArchive<BufReader<File>>> {
    let mut captured = new_private_file(stage, "sources.zip")?;
    unlinkat(stage, "sources.zip", AtFlags::empty())?;
    let mut input = DigestReader::new(input, bytes);
    let count = io::copy(&mut input, &mut captured)?;
    let wrong_size = "Source archive size differs from its writer receipt";
    if count != bytes {
        return Err(wrong_size.into());
    }
    if input.finish().map_err(|_| wrong_size)? != sha256 {
        return Err("Source archive checksum mismatch".into());
    }
    captured.rewind()?;
    let mut magic = [0; 4];
    if captured.read_exact(&mut magic).is_err() || &magic != b"PK\x03\x04" {
        return Err("Expected a source ZIP starting with a local member header".into());
    }
    captured.rewind()?;
    Ok(ZipArchive::new(BufReader::new(captured)).map_err(invalid)?)
}

pub(crate) fn install(directory: &Path, bytes: u64, sha256: &str, input: impl Read) -> Result<()> {
    if !directory.is_absolute() || bytes == 0 || !lower_hex(sha256, &[64]) {
        return Err("Expected an absolute source job path, exact ZIP size and SHA-256".into());
    }
    let job = private_directory(directory)?;
    for name in [SOURCES, CONFIG] {
        match statat(&job, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => (),
            Ok(_) => {
                return Err(
                    format!("Source installation destination already exists: {name}").into(),
                );
            }
            Err(error) => return Err(error.into()),
        }
    }

    let temporary = tempfile::Builder::new()
        .prefix(".vm-runner-source-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(directory)?;
    let stage = private_directory(temporary.path())?;
    let mut archive = capture_zip(&stage, bytes, sha256, input)?;
    // Offline ZIPs can be deflated. Their expanded size was checked on the host,
    // and the hosted writer bounds stored members by the exact ZIP length.
    let (manifest, encoded) = read_manifest(&mut archive, u64::MAX, MAXIMUM_MANIFEST_BYTES)?;
    let mut seen = HashSet::new();
    for item in &manifest {
        let repository = github_repository(&item.url).unwrap_or(&item.url);
        if !pins::valid_url(&item.url) || repository != item.repository || !seen.insert(&item.url) {
            return Err("Expected distinct canonical URLs in source manifest".into());
        }
    }

    mkdirat(&stage, SOURCES, Mode::RWXU)?;
    let sources = temporary.path().join(SOURCES);
    let owned_sources = private_directory(&sources)?;
    let installed_sources = directory.join(SOURCES);
    let mut config = new_private_file(&stage, CONFIG)?;
    for (index, item) in manifest.iter().enumerate() {
        let name = format!("{index}.git");
        mkdirat(&owned_sources, name.as_str(), Mode::RWXU)?;
        let mirror = openat(
            &owned_sources,
            name.as_str(),
            DIRECTORY_FLAGS,
            Mode::empty(),
        )?
        .into();
        install_archive_pack(&mut archive, &stage, &mirror, item)?;
        let origin = file_origin(&installed_sources.join(name))?;
        // Both URLs use alphabets that can be embedded literally in Git config.
        writeln!(config, "[url \"{origin}\"]\n\tinsteadOf = {}", item.url)?;
    }
    new_private_file(&owned_sources, MANIFEST)?.write_all(&encoded)?;

    require_directory_identity(directory, &job)?;
    require_directory_identity(&sources, &owned_sources)?;
    renameat_with(&stage, SOURCES, &job, SOURCES, RenameFlags::NOREPLACE)?;
    if let Err(error) = renameat_with(&stage, CONFIG, &job, CONFIG, RenameFlags::NOREPLACE) {
        renameat_with(&job, SOURCES, &stage, SOURCES, RenameFlags::NOREPLACE)?;
        return Err(error.into());
    }
    temporary.close()?;
    Ok(())
}
