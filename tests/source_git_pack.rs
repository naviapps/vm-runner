use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

fn git(root: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("/usr/bin/git")
        .env_clear()
        .envs([
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
        ])
        .arg("-C")
        .arg(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

struct Fixture {
    root: PathBuf,
    repository: PathBuf,
    staging: PathBuf,
    revision: String,
}

impl Fixture {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "vm-runner-git-pack-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed),
        ));
        let repository = root.join("source % 日本語::repository");
        fs::create_dir_all(&repository).unwrap();
        let staging = root.join("private");
        DirBuilder::new().mode(0o700).create(&staging).unwrap();
        git(
            &repository,
            &["init", "--object-format=sha1", "--template="],
            b"",
        );
        for body in [b"old source\n".as_slice(), b"pinned source\n"] {
            fs::write(repository.join("source.txt"), body).unwrap();
            git(&repository, &["add", "source.txt"], b"");
            git(
                &repository,
                &[
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "commit",
                    "-m",
                    "fixture",
                ],
                b"",
            );
        }
        let revision = String::from_utf8(git(&repository, &["rev-parse", "HEAD"], b"")).unwrap();
        Self {
            root,
            repository,
            staging,
            revision: revision.trim().to_owned(),
        }
    }

    fn pack(&self, additional: &str) -> Vec<u8> {
        git(
            &self.repository,
            &["pack-objects", "--stdout", "--revs"],
            format!("HEAD\n^HEAD~1\n{additional}").as_bytes(),
        )
    }

    fn stage(&self, pack: &[u8]) -> File {
        let path = self.root.join("member");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        fs::remove_file(path).unwrap();
        file.write_all(pack).unwrap();
        file.rewind().unwrap();
        file
    }

    fn restore(
        &self,
        mirror: &Path,
        input: File,
        revision: &str,
        sha256: &str,
        size: usize,
    ) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"))
            .arg("--restore-source-git-pack-v1")
            .arg(mirror)
            .args([revision, sha256, &size.to_string()])
            .stdin(input)
            .output()
            .unwrap()
    }

    fn export(&self, destination: &Path, revision: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"))
            .args(["--export-source-git-pack-v1", "local"])
            .arg(&self.repository)
            .arg(destination)
            .arg(revision)
            .output()
            .unwrap()
    }

    fn reject(&self, pack: &[u8], revision: &str, sha256: &str, size: usize, message: &str) {
        let mirror = self.staging.join("fixture.git");
        rejected(
            self.restore(&mirror, self.stage(pack), revision, sha256, size),
            message,
        );
        assert_eq!(self.staging.read_dir().unwrap().count(), 0);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn sha256(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

fn rejected(output: Output, message: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(stderr.contains(message), "expected {message:?}: {stderr}");
}

#[test]
fn exports_and_restores_a_local_pin_at_depth_one() {
    let fixture = Fixture::new();
    git(
        &fixture.repository,
        &["checkout", "--detach", "HEAD~1"],
        b"",
    );
    let destination = fixture.staging.join("source.pack");
    let output = fixture.export(&destination, &fixture.revision);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
    let pack = fs::read(&destination).unwrap();
    let digest = String::from_utf8(output.stdout).unwrap();
    assert_eq!(digest, format!("{}\n", sha256(&pack)));

    let mirror = fixture.staging.join("restored.git");
    let restored = fixture.restore(
        &mirror,
        File::open(&destination).unwrap(),
        &fixture.revision,
        digest.strip_suffix('\n').unwrap(),
        pack.len(),
    );
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 2);
    assert_eq!(
        git(&mirror, &["rev-list", "HEAD"], b""),
        format!("{}\n", fixture.revision).as_bytes()
    );
    assert_eq!(
        git(&mirror, &["show", "HEAD:source.txt"], b""),
        b"pinned source\n"
    );
}

#[test]
fn rejects_invalid_export_inputs_and_cleans_staging() {
    let fixture = Fixture::new();
    let destination = fixture.staging.join("source.pack");
    rejected(fixture.export(&destination, "HEAD"), "full SHA-1 commit");
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);

    let missing = fixture.export(&destination, &"1".repeat(40));
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
    assert_eq!(
        missing.stderr,
        b"vm-runner-receipt: Source Git fetch failed\n"
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);

    let foreign = Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"))
        .args(["--export-source-git-pack-v1", "github", "file:///dev/null"])
        .arg(&destination)
        .args([fixture.revision.as_str(), "/usr/bin/false"])
        .output()
        .unwrap();
    rejected(foreign, "requires the enrolled GitHub URL");
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);
}

#[test]
fn export_requires_private_staging_and_preserves_existing_destinations() {
    let fixture = Fixture::new();
    let destination = fixture.staging.join("source.pack");
    fs::set_permissions(&fixture.staging, Permissions::from_mode(0o755)).unwrap();
    rejected(
        fixture.export(&destination, &fixture.revision),
        "private source staging directory",
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);
    fs::set_permissions(&fixture.staging, Permissions::from_mode(0o700)).unwrap();

    fs::write(&destination, b"existing pack").unwrap();
    rejected(fixture.export(&destination, &fixture.revision), "");
    assert_eq!(fs::read(&destination).unwrap(), b"existing pack");
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);

    fs::remove_file(&destination).unwrap();
    symlink("missing", &destination).unwrap();
    rejected(fixture.export(&destination, &fixture.revision), "");
    assert_eq!(destination.read_link().unwrap(), Path::new("missing"));
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
}

#[test]
fn restores_an_exact_shallow_pack() {
    let fixture = Fixture::new();
    let mirror = fixture.staging.join("fixture.git");
    let pack = fixture.pack("");
    let output = fixture.restore(
        &mirror,
        fixture.stage(&pack),
        &fixture.revision,
        &sha256(&pack),
        pack.len(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
    assert_eq!(
        git(&mirror, &["rev-list", "HEAD"], b""),
        format!("{}\n", fixture.revision).as_bytes()
    );
    assert_eq!(
        git(&mirror, &["show", "HEAD:source.txt"], b""),
        b"pinned source\n"
    );
}

#[test]
fn rejects_wrong_or_invalid_pack_bytes_and_cleans_staging() {
    let fixture = Fixture::new();
    let pack = fixture.pack("");
    let digest = sha256(&pack);
    let revision = &fixture.revision;
    fixture.reject(&pack, revision, &digest, pack.len() - 1, "declared size");
    fixture.reject(
        &pack,
        revision,
        &"0".repeat(64),
        pack.len(),
        "checksum changed",
    );
    fixture.reject(
        &pack,
        &"A".repeat(40),
        &digest,
        pack.len(),
        "full SHA-1 commit",
    );
    let truncated = &pack[..pack.len() - 1];
    fixture.reject(
        truncated,
        revision,
        &sha256(truncated),
        truncated.len(),
        "verification failed",
    );
    let mut trailing = pack;
    trailing.extend_from_slice(b"extra bytes");
    // Git may reject trailing data itself before the installed-size check.
    fixture.reject(
        &trailing,
        revision,
        &sha256(&trailing),
        trailing.len(),
        "pack",
    );
    let blob = String::from_utf8(git(
        &fixture.repository,
        &["hash-object", "-w", "--stdin"],
        b"unreachable",
    ))
    .unwrap();
    let extra = fixture.pack(&blob);
    fixture.reject(
        &extra,
        revision,
        &sha256(&extra),
        extra.len(),
        "objects outside its pinned revision",
    );
}

#[test]
fn requires_private_staging_and_preserves_existing_destinations() {
    let fixture = Fixture::new();
    let pack = fixture.pack("");
    let digest = sha256(&pack);
    let revision = &fixture.revision;
    let mirror = fixture.staging.join("fixture.git");
    let mut input = fixture.stage(&pack);
    input.seek(SeekFrom::Start(1)).unwrap();
    rejected(
        fixture.restore(&mirror, input, revision, &digest, pack.len()),
        "unread ordinary source pack",
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);
    fs::set_permissions(&fixture.staging, Permissions::from_mode(0o755)).unwrap();
    rejected(
        fixture.restore(&mirror, fixture.stage(&pack), revision, &digest, pack.len()),
        "private source staging directory",
    );
    fs::set_permissions(&fixture.staging, Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(&mirror).unwrap();
    let inode = mirror.metadata().unwrap().ino();
    rejected(
        fixture.restore(&mirror, fixture.stage(&pack), revision, &digest, pack.len()),
        "",
    );
    assert_eq!(mirror.metadata().unwrap().ino(), inode);
    assert_eq!(mirror.read_dir().unwrap().count(), 0);
    fs::remove_dir(&mirror).unwrap();
    symlink("missing", &mirror).unwrap();
    rejected(
        fixture.restore(&mirror, fixture.stage(&pack), revision, &digest, pack.len()),
        "",
    );
    assert_eq!(mirror.read_link().unwrap(), Path::new("missing"));
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
}
