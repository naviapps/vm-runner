//! Prepare a captured Git repository before exposing it to a guest command.

pub(crate) mod batch;

use super::{BRANCH_REF, private_directory, require_directory_identity, restore_pack_in};
use crate::archive::workspace_git::offline_query;
use crate::archive::{DIRECTORY_FLAGS, Kind, Paths, Result, committed_git, exact_parts, open_root};
use crate::source_git_pack;
use rustix::fs::{
    AtFlags, Dir, Mode, RenameFlags, Stat, fstat, mkdirat, openat, renameat_with, statat,
};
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
            let identity = publish_entry(staged, checkout, &name)?;
            moved.push((name, identity));
        }
        check_clean(checkout)
    })();
    if result.is_err() {
        rollback_entries(checkout, staged, moved)?;
    }
    result
}

fn publish_entry(from: &File, to: &File, name: &OsStr) -> Result<Stat> {
    let identity = statat(from, name, AtFlags::SYMLINK_NOFOLLOW)?;
    renameat_with(from, name, to, name, RenameFlags::NOREPLACE)?;
    Ok(identity)
}

fn rollback_entries(from: &File, to: &File, moved: Vec<(impl AsRef<OsStr>, Stat)>) -> Result<()> {
    let mut error = None;
    for (name, original) in moved.into_iter().rev() {
        let name = name.as_ref();
        let result: Result<()> = (|| {
            let current = statat(from, name, AtFlags::SYMLINK_NOFOLLOW)?;
            if (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino) {
                return Err("Published source changed before rollback".into());
            }
            renameat_with(from, name, to, name, RenameFlags::NOREPLACE)?;
            Ok(())
        })();
        if let Err(failure) = result {
            error.get_or_insert(failure);
        }
    }
    error.map_or(Ok(()), Err)
}

fn owned_directory(path: &Path) -> Result<File> {
    let directory = open_root(path)?;
    let metadata = fstat(&directory)?;
    if metadata.st_uid != rustix::process::geteuid().as_raw() || metadata.st_mode & 0o022 != 0 {
        return Err("Expected an owned source staging directory".into());
    }
    Ok(directory)
}

fn protected_paths<'a>(
    protected: impl IntoIterator<Item = &'a OsStr>,
) -> Result<(Paths, BTreeSet<OsString>)> {
    let mut roots = Paths::default();
    roots.add(".git", true, Kind::Tar)?;
    let mut expected = BTreeSet::new();
    for entry in protected {
        let name = entry.to_str().ok_or("Invalid protected source directory")?;
        if exact_parts(name)?.count() != 1 || roots.add(name, true, Kind::Tar).is_err() {
            return Err("Invalid protected source directory".into());
        }
        expected.insert(entry.to_owned());
    }
    Ok((roots, expected))
}

struct GitPack<'a> {
    input: File,
    size: u64,
    revision: &'a str,
    sha256: &'a str,
    policy: &'a [u8],
}

fn restore_candidate(
    candidate: &Path,
    checkout: &File,
    protected: Option<Paths>,
    mut pack: GitPack<'_>,
) -> Result<()> {
    let (mirror, git_directory) = if protected.is_some() {
        mkdirat(checkout, ".git", Mode::RWXU)?;
        let git = openat(checkout, ".git", DIRECTORY_FLAGS, Mode::empty())?;
        (candidate.join(".git"), Some(File::from(git)))
    } else {
        (candidate.to_owned(), None)
    };
    let repository = git_directory.as_ref().unwrap_or(checkout);
    let before =
        source_git_pack::check_input(&mut pack.input, pack.size, pack.revision, pack.sha256)?;
    restore_pack_in(
        repository,
        &pack.input,
        &before,
        pack.size,
        pack.revision,
        pack.sha256,
    )?;
    require_directory_identity(&mirror, repository)?;
    let paths = committed_git::validate(&mirror, pack.revision, pack.policy)?;

    if let Some(mut roots) = protected {
        for (name, is_directory) in paths.iter().filter(|(name, _)| !name.contains('/')) {
            roots.add(name, *is_directory, Kind::Tar).map_err(|_| {
                format!("Captured source path conflicts with a protected checkout path: {name}")
            })?;
        }
        require_directory_identity(&mirror, repository)?;
        checkout_revision(checkout, repository, pack.revision)?;
        require_directory_identity(&mirror, repository)?;
    }
    Ok(())
}

pub(crate) fn prepare(
    destination: Destination<'_>,
    input: File,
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
    let directory = owned_directory(parent)?;
    let (roots, expected) = protected_paths(
        protected
            .unwrap_or_default()
            .iter()
            .map(OsString::as_os_str),
    )?;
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
    restore_candidate(
        &candidate,
        &checkout,
        protected.map(|_| roots),
        GitPack {
            input,
            size,
            revision,
            sha256,
            policy,
        },
    )?;
    require_directory_identity(parent, &directory)?;
    require_directory_identity(staging.path(), &stage)?;
    require_directory_identity(&candidate, &checkout)?;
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
