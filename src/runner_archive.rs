//! Cache and verify the official runner archive on the host.

use crate::archive::{open_directory, open_file_at, stat_identity};
use crate::digest::DigestReader;
use crate::{Check, receipt};
use rustix::fs::{AtFlags, FileType, Stat, fstat, renameat, statat};
use rustix::process::geteuid;
use std::ffi::{OsStr, OsString};
use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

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

pub(crate) struct RunnerArchive {
    pub(crate) sha256: String,
    file: File,
    original: Stat,
}

impl RunnerArchive {
    pub(crate) fn verify(&self) -> Check<()> {
        if stat_identity(&fstat(&self.file)?) != stat_identity(&self.original) {
            return Err("Verified runner archive changed before installation".into());
        }
        Ok(())
    }

    pub(crate) fn open(&self) -> Check<File> {
        self.verify()?;
        let mut file = self.file.try_clone()?;
        file.rewind()?;
        Ok(file)
    }
}

/// Keep the verified archive open throughout installation. A failed download or
/// checksum never replaces the previous cache entry.
pub(crate) fn cached(
    state: &Path,
    platform: &str,
    url: &str,
    digest: &str,
    cancelled: impl Fn() -> bool,
) -> Check<RunnerArchive> {
    cached_with_download(state, platform, url, digest, |file, url| {
        download(file, url, &cancelled)
    })
}

fn cached_with_download(
    state: &Path,
    platform: &str,
    url: &str,
    digest: &str,
    download: impl FnOnce(&File, &str) -> Check<()>,
) -> Check<RunnerArchive> {
    if !receipt::lower_hex(digest, &[64])
        || !url.starts_with("https://github.com/actions/runner/releases/download/")
    {
        return Err("Expected an official runner URL and SHA-256 digest".into());
    }
    let suffix = match platform {
        "macos" => ".tar.gz",
        "windows" => ".zip",
        _ => return Err("Expected an Actions runner platform".into()),
    };
    let name = format!("{digest}{suffix}");
    let directory = state.join("downloads");
    match DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    let cache = open_directory(&directory)?;
    directory_state(&cache, false)?;
    let admitted = |file: File, original: Stat| -> Check<RunnerArchive> {
        check_directory(&directory, &cache, false)?;
        let archive = RunnerArchive {
            sha256: digest.to_owned(),
            file,
            original,
        };
        archive.verify()?;
        Ok(archive)
    };
    match open_file_at(&cache, &name) {
        Ok(mut file) => {
            let original = fstat(&file)?;
            if verify(&mut file, digest)?.is_some() {
                return admitted(file, original);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let staging = tempfile::Builder::new()
        .prefix(".runner-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(&directory)?;
    let staged = staging.path().join(&name);
    let writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)?;
    download(&writer, url)?;
    writer.sync_all()?;
    drop(writer);
    let mut file = open_file_at(&open_directory(staging.path())?, &name)?;
    let before = fstat(&file)?;
    publish(&mut file, digest, &staged, &directory.join(&name))?;
    let original = fstat(&file)?;
    let mut renamed = original;
    renamed.st_ctime = before.st_ctime;
    renamed.st_ctime_nsec = before.st_ctime_nsec;
    if stat_identity(&renamed) != stat_identity(&before) {
        return Err(CHANGED.into());
    }
    admitted(file, original)
}

fn download(file: &File, url: &str, cancelled: &impl Fn() -> bool) -> Check<()> {
    let mut command = Command::new("/usr/bin/curl");
    command.env_clear();
    for name in [
        "PATH",
        "HOME",
        "TMPDIR",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let mut child = command
        .args([
            "--disable",
            "--location",
            "--max-redirs",
            "10",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "60",
            "--speed-time",
            "60",
            "--speed-limit",
            "1",
            "--fail",
            "--silent",
            "--",
            url,
        ])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(Stdio::null())
        .spawn()?;
    loop {
        let result = child.try_wait();
        if let Ok(Some(status)) = result {
            return if cancelled() {
                Err("Official runner download interrupted".into())
            } else if status.success() {
                Ok(())
            } else {
                Err("Official runner download failed".into())
            };
        }
        if cancelled() || result.is_err() {
            if let Ok(pid) = i32::try_from(child.id()) {
                // Own the download process group and reap it before cleanup.
                unsafe { libc::kill(-pid, libc::SIGKILL) };
            }
            let _ = child.wait();
            return Err("Official runner download interrupted".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::hex_digest;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::io::Read;

    const URL: &str = "https://github.com/actions/runner/releases/download/v1/fixture.tar.gz";

    #[test]
    fn cache_reuses_a_verified_descriptor_and_detects_a_changed_archive() {
        let state = tempfile::tempdir().unwrap();
        let bytes = b"official runner fixture";
        let sha = hex_digest(&Sha256::digest(bytes));
        let archive = cached_with_download(state.path(), "macos", URL, &sha, |mut file, _| {
            file.write_all(bytes)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(
            archive.open().unwrap().metadata().unwrap().len(),
            bytes.len() as u64
        );
        let hit = cached_with_download(state.path(), "macos", URL, &sha, |_, _| {
            panic!("verified archive should remain in the cache")
        })
        .unwrap();
        let mut actual = Vec::new();
        hit.open().unwrap().read_to_end(&mut actual).unwrap();
        assert_eq!(&actual, bytes);
        let path = state.path().join("downloads").join(format!("{sha}.tar.gz"));
        fs::write(path, b"changed").unwrap();
        assert!(hit.open().is_err());
        assert!(archive.verify().is_err());
    }

    #[test]
    fn a_failed_checksum_preserves_the_previous_cache_entry() {
        let state = tempfile::tempdir().unwrap();
        let sha = hex_digest(&Sha256::digest(b"expected content"));
        let directory = state.path().join("downloads");
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        let path = directory.join(format!("{sha}.zip"));
        fs::write(&path, b"previous content").unwrap();
        let result = cached_with_download(state.path(), "windows", URL, &sha, |mut file, _| {
            file.write_all(b"bad download")?;
            Ok(())
        });
        assert_eq!(
            result.err().unwrap().to_string(),
            "Official runner archive checksum mismatch"
        );
        assert_eq!(fs::read(path).unwrap(), b"previous content");
        assert_eq!(fs::read_dir(directory).unwrap().count(), 1);
    }
}
