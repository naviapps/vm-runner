//! Prepare a captured Git repository before exposing it to a guest command.

use super::{BRANCH_REF, private_directory, require_directory_identity, restore_pack_in};
use crate::archive::workspace_git::offline_query;
use crate::archive::{DIRECTORY_FLAGS, Kind, Paths, Result, committed_git, exact_parts, open_root};
use crate::source_git_pack;
use rustix::fs::{Dir, Mode, RenameFlags, fstat, mkdirat, openat, renameat_with};
use rustix::io::Errno;
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{File, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub(crate) enum Destination<'a> {
    Mirror(&'a Path),
    Checkout(&'a Path, &'a [OsString]),
}

const EXPECTED_CHECKOUT: &str = "Expected only the protected directories in the source checkout";

fn directory_names(directory: &File) -> Result<BTreeSet<OsString>> {
    let mut names = BTreeSet::new();
    for entry in Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if !matches!(name, b"." | b"..") {
            names.insert(OsStr::from_bytes(name).to_owned());
        }
    }
    Ok(names)
}

fn check_protected(checkout: &File, expected: &BTreeSet<OsString>) -> Result<()> {
    if directory_names(checkout)? != *expected {
        return Err(EXPECTED_CHECKOUT.into());
    }
    for name in expected {
        openat(checkout, name, DIRECTORY_FLAGS, Mode::empty()).map_err(|_| EXPECTED_CHECKOUT)?;
    }
    Ok(())
}

fn check_clean(checkout: &File) -> Result<()> {
    let status = offline_query(
        checkout,
        &[
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.autocrlf=false",
            "status",
            "--porcelain",
            "--untracked-files=all",
        ],
        None,
        "Captured source checkout status",
    )?;
    if !status.is_empty() {
        return Err("Captured source checkout must be clean".into());
    }
    Ok(())
}

fn checkout_revision(checkout: &File, repository: &File, revision: &str) -> Result<()> {
    offline_query(
        repository,
        &["config", "--local", "core.bare", "false"],
        None,
        "Captured source checkout configuration",
    )?;
    offline_query(
        checkout,
        &[
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.autocrlf=false",
            "checkout",
            "--detach",
            "--no-overwrite-ignore",
            revision,
        ],
        None,
        "Captured source checkout",
    )?;
    offline_query(
        checkout,
        &["update-ref", "-d", BRANCH_REF, revision],
        None,
        "Captured source ref removal",
    )?;
    Ok(())
}

fn install_checkout(staged: &File, checkout: &File) -> Result<()> {
    // Install only newly verified entries. Keep protected paths in place even during rollback.
    let mut moved = Vec::new();
    let result = (|| {
        for name in directory_names(staged)? {
            renameat_with(staged, &name, checkout, &name, RenameFlags::NOREPLACE)?;
            moved.push(name);
        }
        check_clean(checkout)
    })();
    if result.is_err() {
        for name in moved.iter().rev() {
            renameat_with(checkout, name, staged, name, RenameFlags::NOREPLACE)?;
        }
    }
    result
}

pub(crate) fn prepare(
    destination: Destination<'_>,
    mut input: File,
    size: u64,
    revision: &str,
    sha256: &str,
    policy: &[u8],
) -> Result<()> {
    let (path, protected) = match destination {
        Destination::Mirror(path) => (path, None),
        Destination::Checkout(path, protected) => (path, Some(protected)),
    };
    let parent = path.parent().ok_or("Expected a source staging directory")?;
    let name = path
        .file_name()
        .ok_or("Expected a source destination name")?;
    let directory = open_root(parent)?;
    let metadata = fstat(&directory)?;
    if metadata.st_uid != rustix::process::geteuid().as_raw() || metadata.st_mode & 0o022 != 0 {
        return Err("Expected an owned source staging directory".into());
    }
    let mut roots = Paths::default();
    roots.add(".git", true, Kind::Tar)?;
    let mut expected = BTreeSet::new();
    for entry in protected.unwrap_or_default() {
        let name = entry.to_str().ok_or("Invalid protected source directory")?;
        if exact_parts(name)?.count() != 1 || roots.add(name, true, Kind::Tar).is_err() {
            return Err("Invalid protected source directory".into());
        }
        expected.insert(entry.clone());
    }
    let existing = match openat(&directory, name, DIRECTORY_FLAGS, Mode::empty()) {
        Ok(_) if protected.is_none() => return Err("Source mirror already exists".into()),
        Ok(checkout) => {
            let checkout = File::from(checkout);
            check_protected(&checkout, &expected)?;
            Some(checkout)
        }
        Err(Errno::NOENT) if expected.is_empty() => None,
        Err(_) => return Err(EXPECTED_CHECKOUT.into()),
    };
    let staging = tempfile::Builder::new()
        .prefix(".vm-runner-source-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let stage = private_directory(staging.path())?;
    mkdirat(&stage, "source", Mode::RWXU)?;
    let candidate = staging.path().join("source");
    let checkout = File::from(openat(&stage, "source", DIRECTORY_FLAGS, Mode::empty())?);
    let (mirror, git_directory) = if protected.is_some() {
        mkdirat(&checkout, ".git", Mode::RWXU)?;
        let git = openat(&checkout, ".git", DIRECTORY_FLAGS, Mode::empty())?;
        (candidate.join(".git"), Some(File::from(git)))
    } else {
        (candidate.clone(), None)
    };
    let repository = git_directory.as_ref().unwrap_or(&checkout);
    let before = source_git_pack::check_input(&mut input, size, revision, sha256)?;
    restore_pack_in(repository, &input, &before, size, revision, sha256)?;
    require_directory_identity(&mirror, repository)?;
    let paths = committed_git::validate(&mirror, revision, policy)?;

    if protected.is_some() {
        for (name, is_directory) in paths.iter().filter(|(name, _)| !name.contains('/')) {
            roots.add(name, *is_directory, Kind::Tar).map_err(|_| {
                format!("Captured source path conflicts with a protected checkout path: {name}")
            })?;
        }
        require_directory_identity(&mirror, repository)?;
        checkout_revision(&checkout, repository, revision)?;
    }
    require_directory_identity(parent, &directory)?;
    require_directory_identity(staging.path(), &stage)?;
    require_directory_identity(&candidate, &checkout)?;
    if git_directory.is_some() {
        require_directory_identity(&mirror, repository)?;
    }
    if let Some(existing) = existing {
        require_directory_identity(path, &existing)?;
        check_protected(&existing, &expected)?;
        install_checkout(&checkout, &existing)?;
    } else {
        if protected.is_some() {
            check_clean(&checkout)?;
        }
        renameat_with(&stage, "source", &directory, name, RenameFlags::NOREPLACE)?;
    }
    staging.close()?;
    Ok(())
}
