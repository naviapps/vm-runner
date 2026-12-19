//! Freeze a direct workspace and its offline dependency archive together.

use super::{Result, open_directory, stat_identity};
use super::{sources, workspace};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, fstat, openat, statat};
use rustix::process::geteuid;
use serde_json::{Value, json};
use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

const CHANGED: &str = "Captured workspace archive changed during preparation";
const WORKSPACE: &str = "workspace.archive";
const SOURCES: &str = "sources.zip";

fn private_directory(directory: &File) -> Result<Stat> {
    let info = fstat(directory)?;
    if info.st_uid != geteuid().as_raw() || info.st_mode & 0o077 != 0 {
        return Err("Expected a private direct workspace staging directory".into());
    }
    Ok(info)
}

pub(crate) fn prepare(
    root: &Path,
    staging: &Path,
    limit: u64,
    format: &str,
    source_zip: Option<&Path>,
    request: workspace::Request,
) -> Result<Value> {
    let directory = open_directory(staging)?;
    let original_directory = private_directory(&directory)?;
    let archive = File::from(openat(
        &directory,
        WORKSPACE,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let before = fstat(&archive)?;
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile
        || Mode::from_raw_mode(before.st_mode) != Mode::RUSR | Mode::WUSR
        || before.st_uid != geteuid().as_raw()
        || before.st_nlink != 1
        || before.st_size != 0
    {
        return Err("Expected an empty private workspace archive".into());
    }
    let (source, pins) =
        workspace::prepare(root, request, BufWriter::new(&archive), limit, format)?;
    let captured = fstat(&archive)?;
    if source["archive"]["bytes"].as_u64() != Some(u64::try_from(captured.st_size)?) {
        return Err("Workspace source archive size differs from its receipt".into());
    }
    let check = || -> Result<()> {
        let current_directory = private_directory(&open_directory(staging)?)?;
        if (current_directory.st_dev, current_directory.st_ino)
            != (original_directory.st_dev, original_directory.st_ino)
            || stat_identity(&statat(&directory, WORKSPACE, AtFlags::SYMLINK_NOFOLLOW)?)
                != stat_identity(&captured)
            || stat_identity(&fstat(&archive)?) != stat_identity(&captured)
        {
            return Err(CHANGED.into());
        }
        Ok(())
    };
    check()?;
    let source_receipt = match source_zip {
        Some(zip) => {
            let mut receipt = sources::verify_offline(
                zip,
                &staging.join(SOURCES),
                limit,
                sources::OfflinePins::Input(pins.as_slice()),
            )?;
            receipt
                .as_object_mut()
                .ok_or("Invalid offline source receipt")?
                .remove("stagedIdentity");
            Some(receipt)
        }
        None if pins.is_empty() => None,
        None => return Err("Workspace source manifest requires an offline source archive".into()),
    };
    check()?;
    Ok(json!({"source":source,"sourceReceipt":source_receipt}))
}
