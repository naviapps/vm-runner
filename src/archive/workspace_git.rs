//! Run bounded Git queries and source fetches without running project code.

use super::workspace::GitFormat;
use super::{DigestReader, MAXIMUM_BYTES, Result};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::{File, Permissions};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) struct Entry {
    pub mode: String,
    pub git_blob: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) struct Selection {
    pub commit: String,
    pub index_sha256: String,
    pub index_entries: BTreeMap<String, Entry>,
    pub untracked: BTreeSet<String>,
    pub object_format: GitFormat,
}

fn query(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let mut command = offline_command();
    command.arg("-C").arg(root);
    run(command, args, None, "Local Git metadata query", 30)
}

pub(super) fn offline_query(
    root: &File,
    args: &[&str],
    input: Option<File>,
    operation: &str,
) -> Result<Vec<u8>> {
    run(rooted_command(root)?, args, input, operation, 30)
}

pub(super) fn offline_query_with_input(
    root: &File,
    args: &[&str],
    write_input: impl FnOnce(ChildStdin) -> io::Result<()> + Send,
    operation: &str,
) -> Result<Vec<u8>> {
    let mut child = rooted_command(root)?
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let input = child.stdin.take().expect("piped Git input");
    let deadline = Instant::now() + Duration::from_secs(30);
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || write_input(input));
        let output = finish(child, deadline, operation);
        let written = writer.join().map_err(|_| "Git input writer panicked")?;
        output.and_then(|bytes| {
            written?;
            Ok(bytes)
        })
    })
}

fn rooted_command(root: &File) -> Result<Command> {
    let mut command = offline_command();
    let root = root.try_clone()?;
    // SAFETY: fchdir is async-signal-safe, and the owned descriptor stays open through fork.
    unsafe { command.pre_exec(move || rustix::process::fchdir(&root).map_err(Into::into)) };
    Ok(command)
}

fn github_helper(gh: &OsStr) -> OsString {
    // Git executes helpers beginning with ! through a shell.
    let mut helper = b"credential.https://github.com.helper=!'".to_vec();
    for &byte in gh.as_bytes() {
        if byte == b'\'' {
            helper.extend_from_slice(b"'\\''");
        } else {
            helper.push(byte);
        }
    }
    helper.extend_from_slice(b"' auth git-credential");
    OsString::from_vec(helper)
}

fn github_credentials(command: &mut Command, gh: &OsStr) {
    command
        .args(["-c", "credential.helper=", "-c"])
        .arg(github_helper(gh));
}

#[cfg(test)]
#[test]
fn git_uses_the_quoted_helper_only_for_https_github() {
    use std::fs::{self, DirBuilder, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    let root = std::env::temp_dir().join(format!("vm-runner-credential-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&root).unwrap();
    let gh = root.join("operator's gh");
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o700)
        .open(&gh)
        .unwrap()
        .write_all(
            b"#!/bin/sh\ntest \"$*\" = 'auth git-credential get' || exit 91\nprintf 'username=fixture\\npassword=fixture\\n'\n",
        )
        .unwrap();
    let results = [
        ("https", "github.com", true),
        ("http", "github.com", false),
        ("https", "git.example.org", false),
    ]
    .map(|(protocol, host, allowed)| {
        let mut command = offline_command();
        github_credentials(&mut command, gh.as_os_str());
        let mut child = command
            .current_dir(&root)
            .args(["credential", "fill"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        write!(
            child.stdin.take().unwrap(),
            "protocol={protocol}\nhost={host}\n\n"
        )
        .unwrap();
        (child.wait_with_output().unwrap(), allowed)
    });
    fs::remove_dir_all(root).unwrap();
    for (output, allowed) in results {
        assert_eq!(output.status.success(), allowed);
        let response = String::from_utf8_lossy(&output.stdout);
        assert_eq!(response.contains("username=fixture\n"), allowed);
        assert_eq!(response.contains("password=fixture\n"), allowed);
    }
}

pub(super) fn fetch_source(
    root: &File,
    url: &str,
    refspec: &str,
    gh: Option<&OsStr>,
) -> Result<()> {
    let mut command = rooted_command(root)?;
    if let Some(gh) = gh {
        for name in ["GH_TOKEN", "GH_HOST", "GH_CONFIG_DIR"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command
            .env("GIT_ALLOW_PROTOCOL", "https")
            .args(["-c", "http.followRedirects=false"]);
        github_credentials(&mut command, gh);
    } else {
        command.envs([("GIT_ALLOW_PROTOCOL", "file"), ("PATH", "/usr/bin:/bin")]);
    }
    run(
        command,
        &[
            "-c",
            "fetch.unpackLimit=1",
            "fetch",
            "--atomic",
            "--depth=1",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-auto-maintenance",
            "--",
            url,
            refspec,
        ],
        None,
        "Source Git fetch",
        300,
    )?;
    Ok(())
}

pub(super) fn clone_local_source(root: &File, source: &str, destination: &str) -> Result<()> {
    let mut command = rooted_command(root)?;
    command.env("GIT_ALLOW_PROTOCOL", "file");
    run(
        command,
        &[
            "clone",
            "--no-checkout",
            "--no-hardlinks",
            "--",
            source,
            destination,
        ],
        None,
        "Captured source clone",
        300,
    )?;
    Ok(())
}

fn offline_command() -> Command {
    // Call only builtins that do not invoke project code, filters, hooks or fsmonitor.
    let mut command = Command::new("/usr/bin/git");
    command.env_clear();
    for name in ["HOME", "TMPDIR", "PATH"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    crate::source_git_pack::configure_offline_git(&mut command, "/dev/null");
    command
}

fn run(
    command: Command,
    args: &[&str],
    input: Option<File>,
    operation: &str,
    timeout: u64,
) -> Result<Vec<u8>> {
    let child = start(command, args, input)?;
    finish(
        child,
        Instant::now() + Duration::from_secs(timeout),
        operation,
    )
}

fn run_until(
    command: Command,
    args: &[&str],
    input: Option<File>,
    operation: &str,
    deadline: Instant,
) -> Result<Vec<u8>> {
    if Instant::now() >= deadline {
        return Err(format!("{operation} timed out").into());
    }
    finish(start(command, args, input)?, deadline, operation)
}

fn start(mut command: Command, args: &[&str], input: Option<File>) -> Result<Child> {
    Ok(command
        .args(args)
        .stdin(input.map_or_else(Stdio::null, Stdio::from))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?)
}

fn finish(mut child: Child, deadline: Instant, operation: &str) -> Result<Vec<u8>> {
    let result = output(&mut child, deadline, operation);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn output(child: &mut Child, deadline: Instant, operation: &str) -> Result<Vec<u8>> {
    let mut pipe = child
        .stdout
        .take()
        .ok_or("Git metadata output was not captured")?;
    let timeout = || {
        deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| format!("{operation} timed out"))
    };
    let mut bytes = Vec::new();
    let mut buffer = [0; 65536];
    loop {
        let delay = Timespec::try_from(timeout()?)?;
        match poll(&mut [PollFd::new(&pipe, PollFlags::IN)], Some(&delay)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let count = pipe.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        if bytes.len() as u64 + count as u64 > MAXIMUM_BYTES {
            return Err(format!("{operation} exceeds size limit").into());
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(bytes)
            } else {
                Err(format!("{operation} failed").into())
            };
        }
        std::thread::sleep(timeout()?.min(Duration::from_millis(5)));
    }
}

fn digest_index(path: &Path) -> Result<String> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(
        open(path, flags, Mode::empty()).map_err(|_| "Expected an ordinary Git index file")?,
    );
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAXIMUM_BYTES {
        return Err("Expected a bounded, ordinary Git index file".into());
    }
    let input = BufReader::with_capacity(64 * 1024, file);
    DigestReader::new(input, metadata.len())
        .finish()
        .map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidData {
                "Git index size changed while reading source metadata".into()
            } else {
                error.into()
            }
        })
}

fn entries(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes
        .split(|byte| *byte == b'\0')
        .filter(|entry| !entry.is_empty())
}

fn split(bytes: &[u8], index: usize) -> (&[u8], &[u8]) {
    (&bytes[..index], &bytes[index + 1..])
}

fn split_first(bytes: &[u8], byte: u8) -> Option<(&[u8], &[u8])> {
    Some(split(bytes, bytes.iter().position(|value| *value == byte)?))
}

fn parse_entry(entry: &[u8], stage: bool) -> Result<(String, Entry)> {
    let (metadata, name) = split_first(entry, b'\t').ok_or("Invalid Git entry")?;
    let mut words = std::str::from_utf8(metadata)?.split_ascii_whitespace();
    let (Some(mode), Some(second), Some(third), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err("Invalid Git entry metadata".into());
    };
    if stage && (mode == "160000" || third != "0") {
        return Err("Submodules and unresolved index entries are not supported".into());
    }
    let name = std::str::from_utf8(name)?.to_owned();
    let git_blob = if stage { second } else { third }.to_owned();
    Ok((
        name,
        Entry {
            mode: mode.to_owned(),
            git_blob,
        },
    ))
}

pub(super) fn state(root: &Path) -> Result<Selection> {
    let metadata = query(
        root,
        &[
            "rev-parse",
            "--show-object-format",
            "--git-path",
            "index",
            "--verify",
            "HEAD^{commit}",
        ],
    )?;
    // The newline-delimited format and full SHA leave the index path's newlines intact.
    let invalid = "Invalid Git source metadata";
    let (format, rest) = split_first(&metadata, b'\n').ok_or(invalid)?;
    let rest = rest.strip_suffix(b"\n").ok_or(invalid)?;
    let (index, commit) = split(
        rest,
        rest.iter()
            .rposition(|byte| *byte == b'\n')
            .ok_or(invalid)?,
    );
    let object_format = match format {
        b"sha1" => GitFormat::Sha1,
        b"sha256" => GitFormat::Sha256,
        _ => return Err("Unsupported Git object format".into()),
    };
    let commit = std::str::from_utf8(commit)?.to_owned();
    let index = root.join(OsStr::from_bytes(index));
    let listing = query(
        root,
        &[
            "ls-files",
            "--stage",
            "--others",
            "--exclude-standard",
            "-t",
            "-z",
        ],
    )?;
    let mut index_entries = BTreeMap::new();
    let mut untracked = BTreeSet::new();
    for entry in entries(&listing) {
        let (tag, rest) = split_first(entry, b' ').ok_or("Invalid Git entry tag")?;
        if tag == b"?" {
            untracked.insert(std::str::from_utf8(rest)?.to_owned());
        } else {
            let (name, entry) = parse_entry(rest, true)?;
            index_entries.insert(name, entry);
        }
    }
    Ok(Selection {
        commit,
        index_sha256: digest_index(&index)?,
        index_entries,
        untracked,
        object_format,
    })
}

fn parse_committed(listing: &[u8]) -> impl Iterator<Item = Result<(String, Entry)>> {
    entries(listing).map(|entry| parse_entry(entry, false))
}

pub(super) fn committed(root: &Path, commit: &str) -> Result<BTreeMap<String, Entry>> {
    parse_committed(&query(root, &["ls-tree", "-r", "-z", commit])?).collect()
}

pub(super) struct CommittedTree<'a> {
    root: &'a Path,
    commit: String,
    format_flag: &'static str,
    deadline: Instant,
}

impl<'a> CommittedTree<'a> {
    pub(super) fn new(root: &'a Path, revision: &str) -> Result<Self> {
        let format_flag = match revision.len() {
            40 if crate::receipt::lower_hex(revision, &[40]) => "--object-format=sha1",
            64 if crate::receipt::lower_hex(revision, &[64]) => "--object-format=sha256",
            _ => return Err("Expected a full lowercase Git commit SHA".into()),
        };
        Ok(Self {
            root,
            commit: format!("{revision}^{{commit}}"),
            format_flag,
            deadline: Instant::now() + Duration::from_secs(30),
        })
    }

    fn local_query(&self, args: &[&str], operation: &str) -> Result<Vec<u8>> {
        let mut command = offline_command();
        command.arg("-C").arg(self.root);
        run_until(command, args, None, operation, self.deadline)
    }

    pub(super) fn entries(&self) -> Result<Vec<(String, Entry)>> {
        let listing = self.local_query(
            &["ls-tree", "--full-tree", "-r", "-z", &self.commit],
            "Committed Git tree query",
        )?;
        parse_committed(&listing).collect()
    }

    pub(super) fn attributes<'p>(
        &self,
        paths: impl Iterator<Item = &'p str>,
        names: &[&str],
    ) -> Result<Vec<u8>> {
        let objects = self.local_query(
            &[
                "rev-parse",
                "--path-format=absolute",
                "--git-path",
                "objects",
            ],
            "Git object directory query",
        )?;
        let objects = PathBuf::from(OsStr::from_bytes(
            objects
                .strip_suffix(b"\n")
                .ok_or("Invalid Git object directory")?,
        ));
        if !objects.is_absolute() || !objects.is_dir() {
            return Err("Expected an existing absolute Git object directory".into());
        }

        // Read the source object store through a fresh Git directory. The real repository's
        // config, index, info/attributes and checkout do not participate in admission.
        let scratch = tempfile::Builder::new()
            .prefix("vm-runner-git-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let mut command = offline_command();
        command.arg("-C").arg(scratch.path());
        run_until(
            command,
            &[
                "init",
                "--bare",
                "--template=",
                "--initial-branch=main",
                self.format_flag,
            ],
            None,
            "Private Git directory initialization",
            self.deadline,
        )?;
        let mut input = BufWriter::new(tempfile::tempfile_in(scratch.path())?);
        for path in paths {
            input.write_all(path.as_bytes())?;
            input.write_all(b"\0")?;
        }
        let mut input = input.into_inner()?;
        input.rewind()?;
        let query = |args: &[&str], input, operation| {
            let mut command = offline_command();
            command
                .current_dir(scratch.path())
                .arg("--git-dir")
                .arg(scratch.path())
                .args(["-c", "core.attributesFile=/dev/null"])
                .env("GIT_ATTR_NOSYSTEM", "1")
                .env("GIT_OBJECT_DIRECTORY", &objects);
            run_until(command, args, input, operation, self.deadline)
        };
        query(
            &["read-tree", &self.commit],
            None,
            "Private Git index preparation",
        )?;
        let mut args = vec!["check-attr", "--cached", "-z", "--stdin"];
        args.extend_from_slice(names);
        let values = query(&args, Some(input), "Committed Git attribute query")?;
        scratch.close()?;
        Ok(values)
    }
}

pub(super) fn validate_root(root: &Path) -> Result<()> {
    let observed = query(root, &["rev-parse", "--show-toplevel"])?;
    let path = Path::new(OsStr::from_bytes(
        observed.strip_suffix(b"\n").unwrap_or(&observed),
    ));
    if path.canonicalize()? != root {
        return Err("Select the root of a Git worktree (the directory containing .git)".into());
    }
    Ok(())
}
