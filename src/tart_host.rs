//! Verify the ownership and storage boundaries used by Tart on the host.

use crate::archive::{open_directory, open_file_at, staged_identity, tart_source};
use crate::{Check, host_command, receipt};
use rustix::fs::{Access, access, fstat};
use rustix::process::getuid;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata};
use std::io::{self, Cursor, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const PRIVATE_DIRECTORY: &str = "Tart source sharing requires a private owned directory";
const EMPTY_SHARE: &str = "Tart source sharing requires an empty private directory";
const SEALED_ARCHIVE: &str = "Tart requires one sealed archive in a private owned directory";
const SOURCE_CHANGED: &str = "Tart source archive or private directory changed after validation";
const OPEN_CHANGED: &str = "Opened Tart archive changed during use";
const OPEN_MISMATCH: &str = "Opened Tart archive does not match the sealed file";
const STORAGE_UNAVAILABLE: &str =
    "Configured external VM storage is not mounted at the expected path";
const STORAGE_DIRECTORIES: &str = "Tart storage directories must stay on the mounted volume";

pub(crate) fn require_native_tart(path: &Path) -> Check<()> {
    if !path.is_file() || access(path, Access::EXEC_OK).is_err() {
        return Err(format!("host.tart must be an executable file: {}", path.display()).into());
    }
    let mut bytes = [0; 4];
    let read = File::open(path).and_then(|mut file| file.read_exact(&mut bytes));
    let missing_magic = match read {
        Ok(()) => false,
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => true,
        Err(error) => {
            return Err(format!("Cannot read host.tart at {}: {error}", path.display()).into());
        }
    };
    if missing_magic
        || !matches!(
            u32::from_be_bytes(bytes),
            0xfeedface
                | 0xcefaedfe
                | 0xfeedfacf
                | 0xcffaedfe
                | 0xcafebabe
                | 0xbebafeca
                | 0xcafebabf
                | 0xbfbafeca
        )
    {
        return Err(format!(
            "Use the native Tart executable for host.tart or --tart. Expected a Mach-O file at {}. For Homebrew, use $(brew --prefix tart)/libexec/tart.app/Contents/MacOS/tart.",
            path.display()
        ).into());
    }
    Ok(())
}

pub(crate) fn fingerprint(path: &Path) -> Check<Value> {
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err("VM directory must not be a symbolic link".into());
    }
    let directory = open_directory(path)?;
    let identity = directory.metadata()?;
    let config = open_file_at(&directory, "config.json")?;
    if !config.metadata()?.is_file() {
        return Err("VM configuration must be an ordinary file".into());
    }
    let config: Value = serde_json::from_reader(config)?;
    let ecid = config.get("ecid").ok_or("Missing VM ECID")?;
    let mac = config.get("macAddress").ok_or("Missing VM MAC address")?;
    let canonical = path.canonicalize()?;
    let current = fs::symlink_metadata(path)?;
    if !current.is_dir() || (current.dev(), current.ino()) != (identity.dev(), identity.ino()) {
        return Err("VM directory identity changed while reading it".into());
    }
    Ok(json!({
        "path": canonical,
        "device": identity.dev(),
        "inode": identity.ino(),
        "ecid": ecid,
        "macAddress": mac,
    }))
}

fn private_directory(path: &Path) -> Check<Metadata> {
    let entry = fs::symlink_metadata(path)?;
    if !entry.is_dir() || entry.uid() != getuid().as_raw() || entry.mode() & 0o7777 != 0o700 {
        return Err(PRIVATE_DIRECTORY.into());
    }
    Ok(entry)
}

pub(crate) fn empty_share(path: &Path) -> Check<()> {
    private_directory(path)?;
    if !path.is_absolute()
        || path.as_os_str().as_encoded_bytes().contains(&b':')
        || path.read_dir()?.next().is_some()
    {
        return Err(EMPTY_SHARE.into());
    }
    Ok(())
}

// Hard-linking changes ctime without changing bytes. The descriptor held during
// an archive read includes a separate ctime check, but publication does not.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct FileFingerprint {
    device: u64,
    inode: u64,
    owner: u32,
    mode: u32,
    size: u64,
    mtime: (i64, i64),
}

impl From<&Metadata> for FileFingerprint {
    fn from(entry: &Metadata) -> Self {
        Self {
            device: entry.dev(),
            inode: entry.ino(),
            owner: entry.uid(),
            mode: entry.mode(),
            size: entry.len(),
            mtime: (entry.mtime(), entry.mtime_nsec()),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct SourceIdentity {
    directory: FileFingerprint,
    archive: FileFingerprint,
}

pub(crate) fn source_identity(path: &Path, sha: &str) -> Check<SourceIdentity> {
    if path.as_os_str().as_encoded_bytes().contains(&b':') || !receipt::lower_hex(sha, &[64]) {
        return Err("Invalid Tart source archive path or SHA-256".into());
    }
    let parent = path.parent().ok_or(SEALED_ARCHIVE)?;
    let directory = private_directory(parent)?;
    let archive = fs::symlink_metadata(path)?;
    let mut contents = parent.read_dir()?;
    if !archive.is_file()
        || archive.uid() != getuid().as_raw()
        || archive.mode() & 0o7777 != 0o400
        || archive.nlink() != 1
        || archive.len() == 0
        || contents
            .next()
            .transpose()?
            .is_none_or(|entry| entry.path() != path)
        || contents.next().is_some()
    {
        return Err(SEALED_ARCHIVE.into());
    }
    let identity = SourceIdentity {
        directory: (&directory).into(),
        archive: (&archive).into(),
    };
    let current = fs::symlink_metadata(path)?;
    if FileFingerprint::from(&fs::symlink_metadata(parent)?) != identity.directory
        || FileFingerprint::from(&current) != identity.archive
        || current.nlink() != 1
        || (current.ctime(), current.ctime_nsec()) != (archive.ctime(), archive.ctime_nsec())
    {
        return Err(SOURCE_CHANGED.into());
    }
    Ok(identity)
}

pub(crate) fn verify_source(path: &Path, sha: &str, expected: &SourceIdentity) -> Check<()> {
    if source_identity(path, sha)? != *expected {
        return Err(SOURCE_CHANGED.into());
    }
    Ok(())
}

fn verify_open_source(
    path: &Path,
    sha: &str,
    expected: &SourceIdentity,
    input: &File,
    previous: Option<(i64, i64)>,
) -> Check<(i64, i64)> {
    if previous.is_none() {
        verify_source(path, sha, expected)?;
    }
    let metadata = input.metadata()?;
    let ctime = (metadata.ctime(), metadata.ctime_nsec());
    if metadata.nlink() != 1
        || FileFingerprint::from(&metadata) != expected.archive
        || previous.is_some_and(|previous| previous != ctime)
    {
        return Err(if previous.is_some() {
            OPEN_CHANGED
        } else {
            OPEN_MISMATCH
        }
        .into());
    }
    if previous.is_some() {
        verify_source(path, sha, expected)?;
    }
    Ok(ctime)
}

fn open_sealed_source(path: &Path) -> Check<File> {
    let parent = open_directory(path.parent().ok_or(SEALED_ARCHIVE)?)?;
    Ok(open_file_at(
        &parent,
        path.file_name().ok_or(SEALED_ARCHIVE)?,
    )?)
}

fn captured_source(
    path: &Path,
    sha: &str,
    captured: &Value,
    previous: Option<&SourceIdentity>,
    stage: &str,
) -> Check<SourceIdentity> {
    let changed = match stage {
        "staging" => "Tart source archive changed after staging",
        "writing" => "Tart source archive changed after writing",
        _ => return Err("Invalid captured Tart source stage".into()),
    };
    let identity = source_identity(path, sha)?;
    if previous.is_some_and(|previous| *previous != identity) {
        return Err(changed.into());
    }
    let archive = open_sealed_source(path)?;
    let ctime = verify_open_source(path, sha, &identity, &archive, None)?;
    if staged_identity(&fstat(&archive)?)? != *captured {
        return Err(changed.into());
    }
    verify_open_source(path, sha, &identity, &archive, Some(ctime))?;
    Ok(identity)
}

fn read_source_members(
    path: &Path,
    sha: &str,
    expected: &SourceIdentity,
    mut output: impl Write,
) -> Check<()> {
    let archive = open_sealed_source(path)?;
    let ctime = verify_open_source(path, sha, expected, &archive, None)?;
    let members = tart_source::read(archive.try_clone()?)?;
    serde_json::to_writer(&mut output, &members)?;
    writeln!(output)?;
    output.flush()?;
    verify_open_source(path, sha, expected, &archive, Some(ctime))?;
    Ok(())
}

pub(crate) fn verify_link(path: &Path, expected: &SourceIdentity) -> Check<()> {
    let linked = fs::symlink_metadata(path)?;
    if linked.nlink() != 2 || FileFingerprint::from(&linked) != expected.archive {
        return Err("Shared Tart archive does not match the sealed file".into());
    }
    Ok(())
}

fn external_mount(home: &Path) -> Option<PathBuf> {
    let root = Path::new("/Volumes");
    let child = home.strip_prefix(root).ok()?.components().next()?;
    Some(root.join(child.as_os_str()))
}

fn is_mount(path: &Path) -> Check<bool> {
    let metadata = fs::symlink_metadata(path)?;
    let parent = path.parent().ok_or(STORAGE_UNAVAILABLE)?.metadata()?;
    Ok(metadata.is_dir() && (metadata.dev() != parent.dev() || metadata.ino() == parent.ino()))
}

fn volume_info(mount: &Path) -> Check<plist::Value> {
    let mut command = Command::new("/usr/sbin/diskutil");
    command.arg("info").arg("-plist").arg(mount);
    let reply = host_command::run(command, &[], None, "External volume inspection", 15)?;
    Ok(plist::Value::from_reader(Cursor::new(reply))?)
}

fn external_storage(
    home: &Path,
    mount: &Path,
    expected_uuid: Option<&str>,
    mounted: impl FnOnce(&Path) -> Check<bool>,
    read_volume_info: impl FnOnce(&Path) -> Check<plist::Value>,
) -> Check<u64> {
    if !mounted(mount)? || home.canonicalize()? != home || !home.is_dir() {
        return Err(STORAGE_UNAVAILABLE.into());
    }
    let device = mount.metadata()?.dev();
    if home.metadata()?.dev() != device {
        return Err(STORAGE_UNAVAILABLE.into());
    }
    if let Some(uuid) = expected_uuid {
        let info = read_volume_info(mount)?;
        let dictionary = info.as_dictionary().ok_or(STORAGE_UNAVAILABLE)?;
        let string = |key| dictionary.get(key).and_then(plist::Value::as_string);
        if string("MountPoint") != Some(mount.to_str().ok_or(STORAGE_UNAVAILABLE)?)
            || string("FilesystemType") != Some("apfs")
            || !string("VolumeUUID").is_some_and(|observed| observed.eq_ignore_ascii_case(uuid))
            || mount.metadata()?.dev() != device
        {
            return Err(STORAGE_UNAVAILABLE.into());
        }
    }
    Ok(device)
}

fn volume_directories(home: &Path, device: u64) -> Check<()> {
    for child in ["vms", "cache", "tmp"].map(|name| home.join(name)) {
        match fs::symlink_metadata(child) {
            Ok(metadata) if metadata.is_dir() && metadata.dev() == device => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(STORAGE_DIRECTORIES.into()),
        }
    }
    Ok(())
}

pub(crate) fn storage(
    home: &Path,
    expected_uuid: Option<&str>,
    check_children: bool,
) -> Check<u64> {
    let mount = external_mount(home).ok_or(STORAGE_UNAVAILABLE)?;
    let device = external_storage(home, &mount, expected_uuid, is_mount, volume_info)
        .map_err(|_| STORAGE_UNAVAILABLE)?;
    if check_children {
        volume_directories(home, device)?;
    }
    Ok(device)
}

pub(crate) fn command(arguments: impl Iterator<Item = OsString>) -> Check<()> {
    let arguments: Vec<_> = arguments.collect();
    fn strings(value: &OsStr) -> Check<&str> {
        Ok(value.to_str().ok_or("Invalid Tart host argument")?)
    }
    let Some((action, rest)) = arguments.split_first() else {
        return Err("Expected Tart host operation".into());
    };
    let result = match (strings(action)?, rest) {
        ("native-executable", [path]) => {
            require_native_tart(Path::new(path))?;
            Value::Null
        }
        ("fingerprint", [path]) => fingerprint(Path::new(path))?,
        ("empty-share", [path]) => {
            empty_share(Path::new(path))?;
            Value::Null
        }
        ("source", [path, sha]) => {
            serde_json::to_value(source_identity(Path::new(path), strings(sha)?)?)?
        }
        ("captured-source", [path, sha, stage, captured, previous @ ..]) if previous.len() <= 1 => {
            let captured = serde_json::from_str(strings(captured)?)?;
            let previous = previous
                .first()
                .map(|value| -> Check<_> { Ok(serde_json::from_str(strings(value)?)?) })
                .transpose()?;
            serde_json::to_value(captured_source(
                Path::new(path),
                strings(sha)?,
                &captured,
                previous.as_ref(),
                strings(stage)?,
            )?)?
        }
        ("source-members", [path, sha, expected]) => {
            let expected = serde_json::from_str(strings(expected)?)?;
            return read_source_members(
                Path::new(path),
                strings(sha)?,
                &expected,
                io::stdout().lock(),
            );
        }
        ("verify-source", [path, sha, expected]) => {
            let identity = serde_json::from_str(strings(expected)?)?;
            verify_source(Path::new(path), strings(sha)?, &identity)?;
            Value::Null
        }
        ("open-source", [path, sha, expected, previous @ ..]) if previous.len() <= 1 => {
            let identity = serde_json::from_str(strings(expected)?)?;
            let previous = previous
                .first()
                .map(|value| -> Check<_> { Ok(serde_json::from_str(strings(value)?)?) })
                .transpose()?;
            let file = File::from(rustix::io::dup(io::stdin())?);
            serde_json::to_value(verify_open_source(
                Path::new(path),
                strings(sha)?,
                &identity,
                &file,
                previous,
            )?)?
        }
        ("verify-link", [path, expected]) => {
            verify_link(Path::new(path), &serde_json::from_str(strings(expected)?)?)?;
            Value::Null
        }
        ("storage" | "tart-volume", [home, uuid @ ..]) if uuid.len() <= 1 => {
            let uuid = uuid.first().map(|value| strings(value)).transpose()?;
            json!(storage(Path::new(home), uuid, action == "tart-volume")?)
        }
        _ => return Err("Invalid Tart host operation".into()),
    };
    writeln!(io::stdout().lock(), "{result}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn temporary_directory() -> Check<(tempfile::TempDir, PathBuf)> {
        let temporary = tempfile::tempdir()?;
        let canonical = temporary.path().canonicalize()?;
        fs::set_permissions(&canonical, fs::Permissions::from_mode(0o700))?;
        Ok((temporary, canonical))
    }

    #[test]
    fn native_tart_requires_a_mach_o_executable() -> Check<()> {
        let (_temporary, root) = temporary_directory()?;
        let tart = root.join("tart");
        fs::write(&tart, [0xca, 0xfe, 0xba, 0xbe])?;
        assert!(require_native_tart(&tart).is_err());
        fs::set_permissions(&tart, fs::Permissions::from_mode(0o700))?;
        require_native_tart(&tart)?;
        fs::write(&tart, b"#!/bin/sh\n")?;
        assert!(
            require_native_tart(&tart)
                .unwrap_err()
                .to_string()
                .contains("native Tart executable")
        );
        Ok(())
    }

    #[test]
    fn vm_identity_ignores_runtime_state_and_rejects_replaced_links() -> Check<()> {
        let (_temporary, root) = temporary_directory()?;
        let vm = root.join("vm");
        fs::create_dir(&vm)?;
        let config = vm.join("config.json");
        fs::write(&config, br#"{"ecid":"guest","macAddress":"fixture"}"#)?;
        let original = fingerprint(&vm)?;
        fs::write(
            &config,
            br#"{"ecid":"guest","macAddress":"fixture","state":"running"}"#,
        )?;
        assert_eq!(original, fingerprint(&vm)?);
        fs::write(&config, br#"{"ecid":"guest","macAddress":"changed"}"#)?;
        assert_ne!(original, fingerprint(&vm)?);
        let alias = root.join("alias");
        symlink(&vm, &alias)?;
        assert!(
            fingerprint(&alias)
                .unwrap_err()
                .to_string()
                .contains("symbolic link")
        );
        let retained = root.join("retained-config.json");
        fs::rename(&config, &retained)?;
        symlink(&retained, &config)?;
        assert!(fingerprint(&vm).is_err());
        Ok(())
    }

    #[test]
    fn source_checks_descriptors_and_the_single_file_seal_before_and_after_sharing() -> Check<()> {
        let (_temporary, root) = temporary_directory()?;
        let parent = root.join("source");
        fs::create_dir(&parent)?;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
        let share = root.join("share");
        fs::create_dir(&share)?;
        fs::set_permissions(&share, fs::Permissions::from_mode(0o700))?;
        let source = parent.join("archive.tar");
        fs::write(&source, b"retained")?;
        let digest = "a".repeat(64);
        assert!(source_identity(&source, &digest).is_err());
        fs::set_permissions(&source, fs::Permissions::from_mode(0o400))?;
        let expected = source_identity(&source, &digest)?;
        let descriptor = File::open(&source)?;
        let before = verify_open_source(&source, &digest, &expected, &descriptor, None)?;
        verify_open_source(&source, &digest, &expected, &descriptor, Some(before))?;
        empty_share(&share)?;
        let shared = share.join("archive.tar");
        fs::hard_link(&source, &shared)?;
        verify_link(&shared, &expected)?;
        assert!(verify_source(&source, &digest, &expected).is_err());
        assert!(
            verify_open_source(&source, &digest, &expected, &descriptor, Some(before)).is_err()
        );
        assert!(empty_share(&share).is_err());
        fs::remove_file(&shared)?;
        verify_source(&source, &digest, &expected)?;
        fs::write(parent.join("unrelated"), b"foreign data")?;
        assert!(source_identity(&source, &digest).is_err());
        fs::remove_file(parent.join("unrelated"))?;
        fs::remove_file(&source)?;
        fs::write(&source, b"replaced")?;
        fs::set_permissions(&source, fs::Permissions::from_mode(0o400))?;
        assert!(verify_source(&source, &digest, &expected).is_err());
        Ok(())
    }

    #[test]
    fn source_members_rechecks_the_open_archive_after_writing_inventory() -> Check<()> {
        struct ReplaceOnFlush<'a> {
            replacement: &'a Path,
            source: &'a Path,
        }
        impl Write for ReplaceOnFlush<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                fs::rename(self.replacement, self.source)
            }
        }

        let (_temporary, root) = temporary_directory()?;
        let parent = root.join("source");
        fs::create_dir(&parent)?;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
        let source = parent.join("archive.tar");
        let replacement = root.join("replacement.tar");
        for path in [&source, &replacement] {
            fs::write(path, [0; 1024])?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o400))?;
        }
        let sha = "a".repeat(64);
        let expected = source_identity(&source, &sha)?;
        let output = ReplaceOnFlush {
            replacement: &replacement,
            source: &source,
        };
        assert!(
            read_source_members(&source, &sha, &expected, output)
                .unwrap_err()
                .to_string()
                .contains(OPEN_CHANGED)
        );
        Ok(())
    }

    #[test]
    fn volume_checks_mount_identity_before_accepting_the_apfs_uuid() -> Check<()> {
        let (_temporary, mount) = temporary_directory()?;
        let home = mount.join("Tart");
        fs::create_dir(&home)?;
        let uuid = "ead54fca-049e-4ef5-86c6-28103a484b35";
        let valid_info = || {
            plist::Value::Dictionary(
                [
                    (
                        "MountPoint".to_string(),
                        plist::Value::String(mount.display().to_string()),
                    ),
                    (
                        "FilesystemType".to_string(),
                        plist::Value::String("apfs".into()),
                    ),
                    (
                        "VolumeUUID".to_string(),
                        plist::Value::String(uuid.to_ascii_uppercase()),
                    ),
                ]
                .into_iter()
                .collect(),
            )
        };
        assert!(
            external_storage(
                &home,
                &mount,
                Some(uuid),
                |_| Ok(false),
                |_| panic!("unmounted storage must not be queried")
            )
            .is_err()
        );
        assert_eq!(
            external_storage(
                &home,
                &mount,
                Some(uuid),
                |_| Ok(true),
                |_| Ok(valid_info())
            )?,
            home.metadata()?.dev()
        );
        for (key, mismatch) in [
            ("FilesystemType", "exfat"),
            ("VolumeUUID", "other"),
            ("MountPoint", "/Volumes/Other"),
        ] {
            let mut info = valid_info();
            info.as_dictionary_mut()
                .unwrap()
                .insert(key.into(), plist::Value::String(mismatch.into()));
            assert!(
                external_storage(&home, &mount, Some(uuid), |_| Ok(true), |_| Ok(info)).is_err()
            );
        }
        volume_directories(&home, home.metadata()?.dev())?;
        symlink(&mount, home.join("cache"))?;
        assert!(volume_directories(&home, home.metadata()?.dev()).is_err());
        assert!(external_mount(Path::new("/tmp/Tart")).is_none());
        assert_eq!(
            external_mount(Path::new("/Volumes/Owned Store/Tart")),
            Some(PathBuf::from("/Volumes/Owned Store"))
        );
        Ok(())
    }
}
