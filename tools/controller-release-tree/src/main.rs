use std::{
    collections::{HashMap, HashSet},
    env,
    fmt::Write as _,
    fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
    process::{Command, ExitCode},
    str,
};

use sha2::{Digest, Sha256};

#[cfg(test)]
mod tests;

mod stage;

fn git_command(repo: &Path, command: &str) -> Command {
    let mut git = Command::new("git");
    git.arg("-C")
        .arg(repo)
        .arg(command)
        .env("GIT_NO_REPLACE_OBJECTS", "1");
    git
}

fn git(repo: &Path, command: &str, args: &[&std::ffi::OsStr]) -> Result<Vec<u8>, String> {
    let output = git_command(repo, command)
        .args(args)
        .output()
        .map_err(|error| format!("Could not run Git {command} for the release: {error}"))?;
    if !output.status.success() {
        return Err(format!("Git {command} failed for the release"));
    }
    Ok(output.stdout)
}

fn output_text(bytes: &[u8]) -> Result<&str, String> {
    str::from_utf8(bytes).map_err(|_| "Git release records must be UTF-8".to_owned())
}

struct GitTree {
    files: HashMap<PathBuf, (bool, String)>,
    directories: HashSet<PathBuf>,
}

fn expected_tree(repo: &Path, commit: &str) -> Result<GitTree, String> {
    let tree = git(
        repo,
        "ls-tree",
        &["-rz".as_ref(), "--full-tree".as_ref(), commit.as_ref()],
    )?;
    let mut files = HashMap::new();
    let mut directories = HashSet::new();
    for entry in tree
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let (metadata, name) = output_text(entry)?
            .split_once('\t')
            .ok_or("Unexpected Git release record")?;
        let mut columns = metadata.split_ascii_whitespace();
        let mode = columns.next();
        let kind = columns.next();
        let oid = columns.next().ok_or("Unexpected Git release record")?;
        if kind != Some("blob") || !matches!(mode, Some("100644" | "100755")) {
            return Err("Release contains a non-file Git entry".into());
        }
        let relative = Path::new(name);
        if name.is_empty()
            || !relative
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
        {
            return Err("Release contains an unsafe Git path".into());
        }
        directories.extend(
            relative
                .ancestors()
                .skip(1)
                .filter(|path| !path.as_os_str().is_empty())
                .map(Path::to_owned),
        );
        if files
            .insert(
                relative.to_owned(),
                (mode == Some("100755"), oid.to_owned()),
            )
            .is_some()
        {
            return Err("Release contains a duplicate Git path".into());
        }
    }
    if !files.contains_key(Path::new("vm_runner/__init__.py")) {
        return Err("Git commit does not contain the controller".into());
    }
    Ok(GitTree { files, directories })
}

fn validate_commit(repo: &Path, commit: &str) -> Result<(), String> {
    if commit.len() != 40
        || !commit
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("Use a full Git commit ID".into());
    }
    let revision = format!("{commit}^{{commit}}");
    let resolved = git(repo, "rev-parse", &["--verify".as_ref(), revision.as_ref()])?;
    if output_text(&resolved)?.trim() != commit {
        return Err("Use a full Git commit ID".into());
    }
    Ok(())
}

fn ordinary_directory(path: &Path, label: &str) -> Result<PathBuf, String> {
    let path: PathBuf = path.components().collect();
    if !fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
        return Err(format!("{label} must be an ordinary directory"));
    }
    path.canonicalize()
        .map_err(|error| format!("Could not resolve directory {label}: {error}"))
}

fn verify_tree(repo: &Path, commit: &str, release: &Path) -> Result<PathBuf, String> {
    validate_commit(repo, commit)?;
    let root = ordinary_directory(release, "Release")?;
    verify_files(repo, &root, expected_tree(repo, commit)?)?;
    Ok(root)
}

fn verify_files(repo: &Path, root: &Path, tree: GitTree) -> Result<(), String> {
    let GitTree {
        files: mut expected,
        directories,
    } = tree;
    let mut pending = vec![root.to_owned()];
    let mut batch = Vec::new();
    let mut argument_bytes = 0;
    while let Some(directory) = pending.pop() {
        for entry in directory.read_dir().map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            let path = entry.path();
            let relative = path.strip_prefix(root).map_err(|error| error.to_string())?;
            let metadata = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
            if metadata.is_dir() && directories.contains(relative) {
                pending.push(path);
                continue;
            }
            let Some((executable, oid)) = expected.remove(relative).filter(|_| metadata.is_file())
            else {
                return Err(format!("Unexpected release entry: {}", relative.display()));
            };
            let owner_can_execute = metadata.permissions().mode() & 0o100 != 0;
            if executable != owner_can_execute {
                return Err(format!(
                    "Release file differs from Git: {}",
                    relative.display()
                ));
            }
            let bytes = path.as_os_str().as_encoded_bytes().len() + 1;
            if argument_bytes + bytes > 32 * 1024 && !batch.is_empty() {
                verify_blob_batch(repo, root, &batch)?;
                batch.clear();
                argument_bytes = 0;
            }
            batch.push((path, oid));
            argument_bytes += bytes;
        }
    }
    if !batch.is_empty() {
        verify_blob_batch(repo, root, &batch)?;
    }
    if !expected.is_empty() {
        return Err("Release files are missing".into());
    }
    Ok(())
}

fn verify_blob_batch(repo: &Path, root: &Path, files: &[(PathBuf, String)]) -> Result<(), String> {
    // Pass native paths as arguments to preserve filenames that contain line breaks.
    let output = git_command(repo, "hash-object")
        .args(["--no-filters", "--"])
        .args(files.iter().map(|(path, _)| path))
        .output();
    if let Err(error) = &output
        && error.kind() == io::ErrorKind::ArgumentListTooLong
        && files.len() > 1
    {
        // Inherited environment size can further limit the command line.
        let (first, second) = files.split_at(files.len() / 2);
        verify_blob_batch(repo, root, first)?;
        return verify_blob_batch(repo, root, second);
    }
    let output = output
        .map_err(|error| format!("Could not run Git hash-object for the release: {error}"))?;
    if !output.status.success() {
        return Err("Git hash-object failed for the release".into());
    }
    let mut actual = output_text(&output.stdout)?.lines();
    for (path, expected) in files {
        if actual.next() != Some(expected.as_str()) {
            let relative = path.strip_prefix(root).map_err(|error| error.to_string())?;
            return Err(format!(
                "Release file differs from Git: {}",
                relative.display()
            ));
        }
    }
    if actual.next().is_some() {
        return Err("Unexpected Git hash-object output".into());
    }
    Ok(())
}

struct Sha256Writer<W> {
    digest: Sha256,
    destination: W,
}

impl<W: Write> Write for Sha256Writer<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.destination.write(bytes)?;
        self.digest.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.destination.flush()
    }
}

impl<W> Sha256Writer<W> {
    fn new(destination: W) -> Self {
        Self {
            digest: Sha256::new(),
            destination,
        }
    }

    fn finish(self) -> String {
        let mut text = String::with_capacity(64);
        for byte in self.digest.finalize() {
            write!(text, "{byte:02x}").expect("writing a digest to a String cannot fail");
        }
        text
    }
}

fn controller_fingerprint(root: &Path) -> Result<String, String> {
    let directory = root.join("vm_runner");
    let mut modules = Vec::new();
    for entry in fs::read_dir(&directory).map_err(|error| error.to_string())? {
        let name = entry.map_err(|error| error.to_string())?.file_name();
        if name.as_encoded_bytes().ends_with(b".py") {
            modules.push(name);
        }
    }
    modules.sort_unstable();

    let mut hasher = Sha256Writer::new(io::sink());
    (|| -> io::Result<()> {
        for module in modules {
            let mut source = fs::File::open(directory.join(&module))?;
            hasher.write_all(module.as_encoded_bytes())?;
            hasher.write_all(b"\0")?;
            io::copy(&mut source, &mut hasher)?;
            hasher.write_all(b"\0")?;
        }
        Ok(())
    })()
    .map_err(|error| format!("Could not read the controller modules: {error}"))?;
    Ok(hasher.finish())
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if let [command, repo, commit, target] = args.as_slice()
        && matches!(
            command.to_str(),
            Some("stage" | "stage-with-fingerprint" | "fingerprint")
        )
    {
        let commit = commit.to_str().ok_or("Use a full Git commit ID")?;
        let (repo, target) = (Path::new(repo), Path::new(target));
        let digest = if command == "fingerprint" {
            controller_fingerprint(&verify_tree(repo, commit, target)?)?
        } else {
            let (archive, release) = stage::stage_release(repo, commit, target)?;
            if command == "stage-with-fingerprint" {
                format!("{archive} {}", controller_fingerprint(&release)?)
            } else {
                archive
            }
        };
        return writeln!(io::stdout().lock(), "{digest}").map_err(|error| error.to_string());
    }
    Err(
        "Usage: controller-release-tree fingerprint REPO COMMIT RELEASE\n       controller-release-tree stage REPO COMMIT RELEASES\n       controller-release-tree stage-with-fingerprint REPO COMMIT RELEASES"
            .into(),
    )
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
