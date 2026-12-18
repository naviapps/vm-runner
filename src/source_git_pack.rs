//! Validate pinned shallow Git packs with platform-specific Git and file access.

use crate::Check;
use crate::digest::DigestReader;
use std::fs::{File, Metadata};
use std::io::{self, BufReader, Seek, Write};
use std::process::Command;

const BRANCH: &str = "ci-source";
pub(crate) const BRANCH_REF: &str = "refs/heads/ci-source";
const NULL_SHA1: &str = "0000000000000000000000000000000000000000";

pub(crate) fn configure_offline_git(command: &mut Command, null: &str) {
    command
        .envs([
            ("GIT_ALLOW_PROTOCOL", ""),
            ("GIT_ATTR_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", null),
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_NO_LAZY_FETCH", "1"),
            ("GIT_NO_REPLACE_OBJECTS", "1"),
            ("GIT_OPTIONAL_LOCKS", "0"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("LC_ALL", "C"),
        ])
        .args(["--no-pager", "-c"])
        .arg(format!("core.hooksPath={null}"))
        .args(["-c", "core.fsmonitor=false", "-c", "protocol.allow=never"]);
}

pub(crate) fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn check_input(
    input: &mut File,
    size: u64,
    revision: &str,
    sha256: &str,
) -> Check<Metadata> {
    check_pin(revision, sha256)?;
    let metadata = input.metadata()?;
    if size == 0 || !metadata.is_file() || metadata.len() != size || input.stream_position()? != 0 {
        return Err("Expected an unread ordinary source pack of the declared size".into());
    }
    Ok(metadata)
}

pub(crate) fn check_pin(revision: &str, sha256: &str) -> Check<()> {
    // Git interprets the null object ID as a request to delete the branch.
    if !lower_hex(revision, 40) || revision == NULL_SHA1 || !lower_hex(sha256, 64) {
        return Err("Source pack requires a full SHA-1 commit and lowercase SHA-256 digest".into());
    }
    Ok(())
}

pub(crate) fn verify_digest(file: &File, size: u64, expected: &str) -> Check<()> {
    if DigestReader::new(BufReader::new(file), size).finish()? != expected {
        return Err("Source pack checksum changed".into());
    }
    Ok(())
}

pub(crate) fn init<I>(mut git: impl FnMut(&[&str], Option<I>) -> Check<Vec<u8>>) -> Check<()> {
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
    Ok(())
}

pub(crate) fn check_objects<I>(
    mut git: impl FnMut(&[&str], Option<I>) -> Check<Vec<u8>>,
) -> Check<()> {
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

pub(crate) fn install<I>(
    input: I,
    size: u64,
    revision: &str,
    sha256: Option<&str>,
    mut git: impl FnMut(&[&str], Option<I>) -> Check<Vec<u8>>,
    create_shallow: impl FnOnce() -> io::Result<File>,
    open_installed: impl FnOnce(&str) -> io::Result<File>,
) -> Check<()> {
    init(&mut git)?;
    writeln!(create_shallow()?, "{revision}")?;
    let installed = git(&["index-pack", "--stdin", "--strict"], Some(input))?;
    let pack = std::str::from_utf8(&installed)?
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("pack\t"))
        .filter(|digest| lower_hex(digest, 40))
        .ok_or("Source pack was not installed")?;
    let stored = open_installed(&format!("objects/pack/pack-{pack}.pack"))?;
    let metadata = stored.metadata()?;
    if !metadata.is_file() || metadata.len() != size {
        return Err("Source pack contains trailing data".into());
    }
    if let Some(expected) = sha256 {
        // The caller may retain a writable descriptor to the input.
        verify_digest(&stored, size, expected)?;
    }
    // Git only accepts an existing commit as the new value of a branch.
    git(&["update-ref", BRANCH_REF, revision], None)?;
    check_objects(git)
}
