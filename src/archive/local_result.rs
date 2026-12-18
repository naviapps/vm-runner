//! Publish a completed local VM job alongside its private staging directory.

use super::{DIRECTORY_FLAGS, Result, SourceMember, new_private_file, open_root, stat_identity};
use rustix::fs::{AtFlags, Dir, FileType, Mode, RenameFlags, Stat, fchmod, fstat, openat};
use rustix::fs::{renameat_with, statat};
use rustix::io::Errno;
use rustix::process::geteuid;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const CHANGED: &str = "Local result changed before publication";
const EXISTS: &str = "Local result path already exists";

fn copy_record(job: &File, result: &File, name: &str) -> Result<()> {
    let source = SourceMember::open_with_owner(job, Path::new(name), Some(geteuid().as_raw()))?;
    let mut destination = new_private_file(result, name).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            EXISTS.into()
        } else {
            Box::<dyn std::error::Error>::from(error)
        }
    })?;
    source.read_checked(
        "Canonical local result record changed while copying",
        |_, mut file| {
            io::copy(&mut file, &mut destination)?;
            Ok(())
        },
    )?;
    fchmod(&destination, Mode::RUSR | Mode::WUSR)?;
    destination.sync_all()?;
    Ok(())
}

fn validate_tree(directory: &File, path: &Path) -> Result<Stat> {
    let before = fstat(directory)?;
    for entry in Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        let name = OsStr::from_bytes(name);
        let info = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
        match FileType::from_raw_mode(info.st_mode) {
            FileType::RegularFile if info.st_nlink == 1 => (),
            FileType::Directory => {
                let nested = File::from(openat(directory, name, DIRECTORY_FLAGS, Mode::empty())?);
                if stat_identity(&validate_tree(&nested, &path.join(name))?) != stat_identity(&info)
                {
                    return Err(CHANGED.into());
                }
            }
            _ => {
                return Err(
                    format!("Unsafe local result entry: {}", path.join(name).display()).into(),
                );
            }
        }
    }
    if stat_identity(&fstat(directory)?) != stat_identity(&before) {
        return Err(CHANGED.into());
    }
    Ok(before)
}

pub(crate) fn publish(job_path: &Path, staging: &Path) -> Result<()> {
    let name = job_path.file_name().ok_or("Expected a local job name")?;
    let parent = staging.parent().ok_or("Expected a local result parent")?;
    let stage_name = staging
        .file_name()
        .ok_or("Expected a local result staging name")?;
    let destination = open_root(parent)?;
    let parent_info = fstat(&destination)?;
    let stage = File::from(openat(
        &destination,
        stage_name,
        DIRECTORY_FLAGS,
        Mode::empty(),
    )?);
    let stage_info = fstat(&stage)?;
    if stage_info.st_uid != geteuid().as_raw() || stage_info.st_mode & 0o077 != 0 {
        return Err("Expected a private local result staging directory".into());
    }
    let result = File::from(openat(&stage, name, DIRECTORY_FLAGS, Mode::empty())?);
    let job = open_root(job_path)?;
    for record in ["vm.log", "lease.json"] {
        copy_record(&job, &result, record)?;
    }
    let result_info = validate_tree(&result, Path::new(""))?;
    result.sync_all()?;

    // Recheck the paths before publishing through their original handles.
    let current = fstat(open_root(parent)?)?;
    if (parent_info.st_dev, parent_info.st_ino) != (current.st_dev, current.st_ino)
        || stat_identity(&statat(
            &destination,
            stage_name,
            AtFlags::SYMLINK_NOFOLLOW,
        )?) != stat_identity(&stage_info)
        || stat_identity(&statat(&stage, name, AtFlags::SYMLINK_NOFOLLOW)?)
            != stat_identity(&result_info)
    {
        return Err(CHANGED.into());
    }
    match renameat_with(&stage, name, &destination, name, RenameFlags::NOREPLACE) {
        Ok(()) => (),
        Err(Errno::EXIST) => return Err(EXISTS.into()),
        Err(error) => return Err(error.into()),
    }
    destination.sync_all()?;
    Ok(())
}
