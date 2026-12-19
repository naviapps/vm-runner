//! Cache and verify the official runner archive on the host.

use crate::archive::{open_directory, stat_identity};
use crate::digest::DigestReader;
use crate::{Check, receipt};
use rustix::fs::{AtFlags, FileType, Stat, fstat, renameat, statat};
use rustix::process::geteuid;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Seek, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

type Version = (u64, i64);
const CHANGED: &str = "Verified runner archive changed before publication";

fn version(file: &File) -> Check<Version> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err("Expected an ordinary runner archive".into());
    }
    let mtime = i64::try_from(
        i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(metadata.mtime_nsec()),
    )?;
    Ok((metadata.len(), mtime))
}

fn verify(file: &mut File, sha256: &str) -> Check<Option<Version>> {
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let original = version(file)?;
    file.rewind()?;
    let digest = DigestReader::new(&mut *file, original.0).finish();
    file.rewind()?;
    match digest {
        Ok(digest) => Ok((digest == sha256 && version(file)? == original).then_some(original)),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn directory_state(directory: &File, private: bool) -> Check<Stat> {
    let metadata = fstat(directory)?;
    let denied = if private { 0o077 } else { 0o022 };
    if metadata.st_uid != geteuid().as_raw() || metadata.st_mode & denied != 0 {
        return Err("Expected a private or owner-controlled runner cache directory".into());
    }
    Ok(metadata)
}

fn check_directory(path: &Path, directory: &File, private: bool) -> Check<()> {
    let original = directory_state(directory, private)?;
    let current = directory_state(&open_directory(path)?, private)?;
    if (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino) {
        return Err(CHANGED.into());
    }
    Ok(())
}

fn publish(file: &mut File, sha256: &str, staged: &Path, destination: &Path) -> Check<Version> {
    let staging_path = staged
        .parent()
        .ok_or("Expected a runner staging directory")?;
    let staging = open_directory(staging_path)?;
    directory_state(&staging, true)?;
    let name = staged
        .file_name()
        .ok_or("Expected a staged runner archive")?;
    let destination_path = destination
        .parent()
        .ok_or("Expected a runner cache directory")?;
    let cache = open_directory(destination_path)?;
    directory_state(&cache, false)?;
    let cache_name = destination
        .file_name()
        .ok_or("Expected a runner cache filename")?;
    let original = fstat(&*file)?;
    if FileType::from_raw_mode(original.st_mode) != FileType::RegularFile
        || original.st_uid != geteuid().as_raw()
        || original.st_nlink != 1
    {
        return Err(CHANGED.into());
    }
    let check = |file: &File| -> Check<()> {
        check_directory(staging_path, &staging, true)?;
        check_directory(destination_path, &cache, false)?;
        let named = statat(&staging, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| CHANGED)?;
        if stat_identity(&named) != stat_identity(&original)
            || stat_identity(&fstat(file)?) != stat_identity(&original)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    check(file)?;
    let version = verify(file, sha256)?.ok_or("Official runner archive checksum mismatch")?;
    check(file)?;
    // Existing corrupt cache entries remain visible until the replacement is verified.
    renameat(&staging, name, &cache, cache_name)?;
    check_directory(destination_path, &cache, false)?;
    Ok(version)
}

pub(crate) fn command(arguments: impl Iterator<Item = OsString>) -> Check<()> {
    let arguments: Vec<_> = arguments.collect();
    let mut file = File::from(rustix::io::dup(io::stdin())?);
    fn sha(value: &OsStr) -> Check<&str> {
        value
            .to_str()
            .filter(|digest| receipt::lower_hex(digest, &[64]))
            .ok_or_else(|| "Expected a lowercase runner archive SHA-256".into())
    }
    let result = match arguments.as_slice() {
        [operation] if operation == "version" => serde_json::to_value(version(&file)?)?,
        [operation, digest] if operation == "verify" => {
            serde_json::to_value(verify(&mut file, sha(digest)?)?)?
        }
        [operation, digest, staged, destination] if operation == "publish" => {
            serde_json::to_value(publish(
                &mut file,
                sha(digest)?,
                Path::new(staged),
                Path::new(destination),
            )?)?
        }
        _ => return Err("Expected a runner archive version, verification, or publication".into()),
    };
    writeln!(io::stdout().lock(), "{result}")?;
    Ok(())
}
