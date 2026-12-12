use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Seek},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::{
    Sha256Writer, expected_tree, git_command, ordinary_directory, validate_commit, verify_files,
};

pub(crate) fn stage_release(
    repo: &Path,
    commit: &str,
    releases: &Path,
) -> Result<(String, PathBuf), String> {
    validate_commit(repo, commit)?;
    let tree = expected_tree(repo, commit)?;
    let releases = ordinary_directory(releases, "Release parent")?;
    let release = releases.join(commit);
    let archive_path = releases.join(format!("{commit}.tar"));
    match fs::symlink_metadata(&archive_path) {
        Ok(_) => return Err("Controller archive already exists".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("Could not inspect the controller archive: {error}")),
    }
    DirBuilder::new()
        .mode(0o700)
        .create(&release)
        .map_err(|error| format!("Could not create a new release directory: {error}"))?;
    let mut archive = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&archive_path)
        .map_err(|error| format!("Could not create a new controller archive: {error}"))?;

    let archive_error = |error| format!("Could not archive the controller commit: {error}");
    let mut git = git_command(repo, "archive")
        .args(["--format=tar", commit])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(archive_error)?;
    let mut hasher = Sha256Writer::new(&mut archive);
    let copied = {
        let mut source = git.stdout.take().expect("Git archive stdout is piped");
        io::copy(&mut source, &mut hasher)
    };
    // Close the pipe before waiting, including when writing the archive failed.
    let status = git.wait();
    let status = copied.and(status).map_err(archive_error)?;
    if !status.success() {
        return Err("Git archive failed for the controller commit".into());
    }
    let digest = hasher.finish();
    archive.sync_all().map_err(|error| error.to_string())?;
    archive.rewind().map_err(|error| error.to_string())?;

    // Give every staged entry the same private umask as the release directory.
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            "umask 077; exec /usr/bin/tar --no-same-owner -xf - -C \"$1\"",
            "tar",
        ])
        .arg(&release)
        .env_remove("TAR_OPTIONS")
        .stdin(Stdio::from(archive))
        .status()
        .map_err(|error| format!("Could not extract the controller archive: {error}"))?;
    if !status.success() {
        return Err("Could not extract the controller archive".into());
    }
    verify_files(repo, &release, tree)?;
    Ok((digest, release))
}
