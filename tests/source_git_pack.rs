#![cfg(unix)]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{Cursor, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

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

    fn commit(&mut self) {
        git(&self.repository, &["add", "--all"], b"");
        git(
            &self.repository,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-m",
                "guest source fixture",
            ],
            b"",
        );
        self.revision = String::from_utf8(git(&self.repository, &["rev-parse", "HEAD"], b""))
            .unwrap()
            .trim_end()
            .into();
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

    fn export_batch(&self, destination: &Path, plan: Value) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"))
            .arg("--export-source-git-packs-v1")
            .arg(destination)
            .stdin(self.stage(&serde_json::to_vec(&plan).unwrap()))
            .output()
            .unwrap()
    }

    fn pack_export(&self, name: &str, revision: &str) -> Value {
        json!({
            "name": name,
            "origin": self.repository.as_os_str().as_encoded_bytes(),
            "revision": revision,
        })
    }

    fn install_tart(&self, directory: &Path, archive: &[u8], size: usize, digest: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"))
            .arg("--install-tart-sources-v1")
            .arg(directory)
            .args([size.to_string().as_str(), digest])
            .stdin(self.stage(archive))
            .output()
            .unwrap()
    }

    fn prepare(&self, mode: &str, path: &Path, policy: &str, protected: &[&str]) -> Command {
        let exported = self.staging.join("fixture.pack");
        let output = self.export(&exported, &self.revision);
        assert!(output.status.success(), "{output:?}");
        let pack = fs::read(&exported).unwrap();
        fs::remove_file(exported).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"));
        command
            .args(["--prepare-source-git-pack-v1", mode])
            .arg(path)
            .args([
                &self.revision,
                &sha256(&pack),
                &pack.len().to_string(),
                policy,
            ])
            .args(protected)
            .stdin(self.stage(&pack));
        command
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

fn hosted_manifest(fixture: &Fixture, pack: &[u8]) -> Value {
    let digest = sha256(pack);
    Value::Array(
        ["first", "second"]
            .into_iter()
            .enumerate()
            .map(|(index, name)| {
                json!({
                    "repository": format!("fixture/{name}"),
                    "url": format!("https://github.com/fixture/{name}.git"),
                    "revision": fixture.revision,
                    "sha256": digest,
                    "pack": format!("{index}.pack"),
                })
            })
            .collect(),
    )
}

fn hosted_zip(manifest: &[u8], members: &[(&str, &[u8])]) -> Vec<u8> {
    source_zip(manifest, members, CompressionMethod::Stored)
}

fn source_zip(manifest: &[u8], members: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(method);
    for &(name, data) in members
        .iter()
        .chain(std::iter::once(&("manifest.json", manifest)))
    {
        archive.start_file(name, options).unwrap();
        archive.write_all(data).unwrap();
    }
    archive.finish().unwrap().into_inner()
}

#[test]
fn hosted_tart_installs_the_exact_manifest_and_rewrites_every_pin() {
    let fixture = Fixture::new();
    let pack = fixture.pack("");
    let manifest = hosted_manifest(&fixture, &pack);
    let mut encoded = serde_json::to_vec(&manifest).unwrap();
    encoded.extend(std::iter::repeat_n(b' ', 17 * 1024));
    let archive = hosted_zip(&encoded, &[("0.pack", &pack), ("1.pack", &pack)]);
    let job = fixture.staging.join("job % 日本語");
    DirBuilder::new().mode(0o700).create(&job).unwrap();
    let installed = fixture.install_tart(&job, &archive, archive.len(), &sha256(&archive));
    assert!(installed.status.success(), "{installed:?}");
    assert_eq!(
        fs::read(job.join("sources/manifest.json")).unwrap(),
        encoded
    );
    assert_eq!(job.read_dir().unwrap().count(), 2);
    assert_eq!(job.join("sources").read_dir().unwrap().count(), 3);
    let config = format!("include.path={}", job.join("gitconfig").display());
    for (index, item) in manifest.as_array().unwrap().iter().enumerate() {
        let url = item["url"].as_str().unwrap();
        assert_eq!(
            git(
                &job,
                &[
                    "-c",
                    &config,
                    "-c",
                    "protocol.https.allow=never",
                    "ls-remote",
                    url,
                    "HEAD"
                ],
                b"",
            ),
            format!("{}\tHEAD\n", fixture.revision).as_bytes()
        );
        assert_eq!(
            git(
                &job.join(format!("sources/{index}.git")),
                &["rev-list", "HEAD"],
                b""
            ),
            format!("{}\n", fixture.revision).as_bytes()
        );
    }
}

#[test]
fn tart_installs_the_exact_verified_offline_manifest() {
    let fixture = Fixture::new();
    let pack = fixture.pack("");
    let mut manifest = hosted_manifest(&fixture, &pack);
    let origin = "https://example.org/team/source.git";
    manifest[0]["url"] = json!(origin);
    manifest[0]["repository"] = json!(origin);
    let mut encoded = serde_json::to_vec(&manifest).unwrap();
    encoded.extend(std::iter::repeat_n(b' ', 8 * 1024));
    let members = [("0.pack", pack.as_slice()), ("1.pack", pack.as_slice())];
    let deflated = source_zip(&encoded, &members, CompressionMethod::Deflated);
    assert!(encoded.len() > deflated.len());
    let source = fixture.root.join("offline-input.zip");
    let pins = json!({origin: fixture.revision, "https://github.com/fixture/second.git": fixture.revision});
    for (name, archive) in [
        ("stored", hosted_zip(&encoded, &members)),
        ("deflated", deflated),
    ] {
        let job = fixture.staging.join(name);
        DirBuilder::new().mode(0o700).create(&job).unwrap();
        let verified = job.join("verified.zip");
        fs::write(&source, &archive).unwrap();
        let captured = Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"))
            .arg("--verify-offline-source-zip-v3")
            .arg(&source)
            .arg(&verified)
            .arg("65536")
            .stdin(fixture.stage(&serde_json::to_vec(&pins).unwrap()))
            .output()
            .unwrap();
        assert!(captured.status.success(), "{name}: {captured:?}");
        let receipt: Value = serde_json::from_slice(&captured.stdout[4..]).unwrap();
        assert_eq!(receipt["manifest"], manifest, "{name}");
        assert_eq!(receipt["manifestSHA256"], sha256(&encoded), "{name}");
        let staged = verified.symlink_metadata().unwrap();
        assert_eq!(staged.mode() & 0o777, 0o400, "{name}");
        assert_eq!(
            receipt["stagedIdentity"],
            json!([
                staged.dev(),
                staged.ino(),
                staged.mode(),
                staged.len(),
                staged.mtime() * 1_000_000_000 + staged.mtime_nsec(),
                staged.ctime() * 1_000_000_000 + staged.ctime_nsec(),
            ]),
            "{name}"
        );
        let installed = fixture.install_tart(
            &job,
            &fs::read(verified).unwrap(),
            receipt["bytes"].as_u64().unwrap() as usize,
            receipt["sha256"].as_str().unwrap(),
        );
        assert!(installed.status.success(), "{name}: {installed:?}");
        assert_eq!(
            fs::read(job.join("sources/manifest.json")).unwrap(),
            encoded
        );
    }
}

#[test]
fn hosted_tart_requires_exact_archive_length_and_digest() {
    let fixture = Fixture::new();
    let pack = fixture.pack("");
    let manifest = serde_json::to_vec(&hosted_manifest(&fixture, &pack)).unwrap();
    let archive = hosted_zip(&manifest, &[("0.pack", &pack), ("1.pack", &pack)]);
    let digest = sha256(&archive);
    for size in [archive.len() + 1, archive.len() - 1] {
        rejected(
            fixture.install_tart(&fixture.staging, &archive, size, &digest),
            "Source archive size differs from its writer receipt",
        );
        assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);
    }
    rejected(
        fixture.install_tart(&fixture.staging, &archive, archive.len(), &"0".repeat(64)),
        "Source archive checksum mismatch",
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);
}

#[test]
fn hosted_tart_rejects_unlisted_members_and_late_pack_failure_without_publishing() {
    let fixture = Fixture::new();
    let pack = fixture.pack("");
    let mut manifest = hosted_manifest(&fixture, &pack);
    let encoded = serde_json::to_vec(&manifest).unwrap();
    let extra = hosted_zip(
        &encoded,
        &[("0.pack", &pack), ("1.pack", &pack), ("extra", b"data")],
    );
    rejected(
        fixture.install_tart(&fixture.staging, &extra, extra.len(), &sha256(&extra)),
        "Source archive members differ from its manifest",
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);

    manifest[1]["sha256"] = json!("0".repeat(64));
    let encoded = serde_json::to_vec(&manifest).unwrap();
    let archive = hosted_zip(&encoded, &[("0.pack", &pack), ("1.pack", &pack)]);
    rejected(
        fixture.install_tart(&fixture.staging, &archive, archive.len(), &sha256(&archive)),
        "Source pack checksum changed: 1.pack",
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);

    let blob = String::from_utf8(git(
        &fixture.repository,
        &["hash-object", "-w", "--stdin"],
        b"unreachable",
    ))
    .unwrap();
    let extra = fixture.pack(&blob);
    manifest[1]["sha256"] = json!(sha256(&extra));
    let archive = hosted_zip(
        &serde_json::to_vec(&manifest).unwrap(),
        &[("0.pack", &pack), ("1.pack", &extra)],
    );
    rejected(
        fixture.install_tart(&fixture.staging, &archive, archive.len(), &sha256(&archive)),
        "objects outside its pinned revision",
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);
}

#[test]
fn hosted_tart_preserves_preexisting_targets_and_rejects_mismatched_origins() {
    let fixture = Fixture::new();
    let config = fixture.staging.join("gitconfig");
    symlink("missing", &config).unwrap();
    rejected(
        fixture.install_tart(&fixture.staging, b"zip", 3, &sha256(b"zip")),
        "Source installation destination already exists: gitconfig",
    );
    assert_eq!(config.read_link().unwrap(), Path::new("missing"));
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
    fs::remove_file(config).unwrap();

    let pack = fixture.pack("");
    let mut manifest = hosted_manifest(&fixture, &pack);
    manifest[1]["url"] = json!("https://github.com/fixture/other.git");
    let archive = hosted_zip(
        &serde_json::to_vec(&manifest).unwrap(),
        &[("0.pack", &pack), ("1.pack", &pack)],
    );
    rejected(
        fixture.install_tart(&fixture.staging, &archive, archive.len(), &sha256(&archive)),
        "Expected distinct canonical URLs in source manifest",
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);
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
fn batch_export_matches_single_pack_bytes_and_digests() {
    let fixture = Fixture::new();
    let other = Fixture::new();
    let older = git(&other.repository, &["rev-parse", "HEAD~1"], b"");
    let older = str::from_utf8(&older).unwrap().trim();
    let mut recent = fixture.pack_export("recent.pack", &fixture.revision);
    recent["policy"] = json!(r#"{"label":"Fixture"}"#);

    let destination = fixture.staging.join("packs");
    let output = fixture.export_batch(
        &destination,
        json!([recent, other.pack_export("older.pack", older)]),
    );
    assert!(output.status.success(), "{output:?}");
    let digests: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
    assert_eq!(destination.read_dir().unwrap().count(), 2);
    for (source, name, revision) in [
        (&fixture, "recent.pack", fixture.revision.as_str()),
        (&other, "older.pack", older),
    ] {
        let single = source.staging.join("single.pack");
        let output = source.export(&single, revision);
        assert!(output.status.success(), "{output:?}");
        let pack = fs::read(destination.join(name)).unwrap();
        assert_eq!(pack, fs::read(single).unwrap());
        assert_eq!(digests[name], sha256(&pack));
        let metadata = fs::symlink_metadata(destination.join(name)).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.nlink(), 1);
    }
}

#[test]
fn batch_export_preserves_destination_on_policy_fetch_and_name_failures() {
    let fixture = Fixture::new();
    let destination = fixture.staging.join("packs");
    let first = fixture.pack_export("first.pack", &fixture.revision);
    let missing = fixture.pack_export("missing.pack", &"1".repeat(40));
    let mut denied = fixture.pack_export("denied.pack", &fixture.revision);
    denied["policy"] = json!(r#"{"label":"Fixture","reservedBasenames":["source.txt"]}"#);

    for (plan, diagnostic) in [
        (
            json!([missing, denied]),
            "Unsafe captured Fixture source path: source.txt",
        ),
        (json!([first, missing]), "Source Git fetch failed"),
        (
            json!([first, fixture.pack_export("FIRST.pack", &fixture.revision)]),
            "Invalid or duplicate source pack name",
        ),
        (
            json!([fixture.pack_export("../escape.pack", &fixture.revision)]),
            "Invalid or duplicate source pack name",
        ),
        (json!([]), "Invalid number of source Git pack exports"),
    ] {
        rejected(fixture.export_batch(&destination, plan), diagnostic);
        assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);
    }

    fs::create_dir(&destination).unwrap();
    fs::write(destination.join("keep"), b"existing data").unwrap();
    rejected(
        fixture.export_batch(&destination, json!([first])),
        "Source pack destination already exists",
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
    assert_eq!(destination.read_dir().unwrap().count(), 1);
    assert_eq!(
        fs::read(destination.join("keep")).unwrap(),
        b"existing data"
    );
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
fn restores_a_bounded_archive_pack_only_after_committed_tree_validation() {
    let mut fixture = Fixture::new();
    let mirror = fixture.staging.join("fixture.git");
    fs::create_dir(fixture.repository.join("docs")).unwrap();
    let mut state = 17u32;
    let data: Vec<_> = (0..256 * 1024)
        .map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            (state >> 24) as u8
        })
        .collect();
    fs::write(fixture.repository.join("docs/data"), data).unwrap();
    fs::write(
        fixture.repository.join("source.txt"),
        b"new pinned source\n",
    )
    .unwrap();
    fixture.commit();
    let pack = fixture.pack("");
    assert!(pack.len() > 65536);
    let digest = sha256(&pack);
    let prefix = b"previous TAR contents";
    let archive = [prefix, pack.as_slice(), b"next TAR contents"].concat();
    let mut input = fixture.stage(&archive);
    let start = prefix.len() as u64;
    let size = pack.len() as u64;
    input.seek(SeekFrom::Start(5)).unwrap();
    let policy = r#"{"label":"Fixture"}"#;
    let restore = |start: u64, size: u64, revision: &str, digest: &str, policy: &str| {
        Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"))
            .arg("--restore-tart-source-git-pack-v1")
            .arg(&mirror)
            .args([
                revision,
                digest,
                &start.to_string(),
                &size.to_string(),
                policy,
            ])
            .stdin(input.try_clone().unwrap())
            .output()
            .unwrap()
    };
    for (offset, size) in [(start, 0), (u64::MAX, 1), (start, archive.len() as u64)] {
        rejected(
            restore(offset, size, &fixture.revision, &digest, policy),
            "bounded Git pack range",
        );
    }
    rejected(
        restore(start, size, &fixture.revision, &"0".repeat(64), policy),
        "checksum changed",
    );
    rejected(
        restore(start, size, &"a".repeat(40), &digest, policy),
        "verification failed",
    );
    rejected(
        restore(
            start,
            size,
            &fixture.revision,
            &digest,
            r#"{"label":"Fixture","reservedRoots":["docs"]}"#,
        ),
        "Unsafe captured Fixture source path: docs/data",
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 0);

    let output = restore(start, size, &fixture.revision, &digest, policy);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"docs": true, "docs/data": false, "source.txt": false}),
    );
    rejected(
        restore(start, size, &fixture.revision, &digest, policy),
        "exist",
    );
    assert_eq!(input.stream_position().unwrap(), 5);
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
    assert_eq!(
        git(&mirror, &["rev-list", "HEAD"], b""),
        format!("{}\n", fixture.revision).as_bytes()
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
fn rejects_null_and_non_commit_pack_revisions() {
    let fixture = Fixture::new();
    let empty_pack = git(&fixture.repository, &["pack-objects", "--stdout"], b"");
    fixture.reject(
        &empty_pack,
        &"0".repeat(40),
        &sha256(&empty_pack),
        empty_pack.len(),
        "full SHA-1 commit",
    );

    let tree =
        String::from_utf8(git(&fixture.repository, &["rev-parse", "HEAD^{tree}"], b"")).unwrap();
    let pack = git(
        &fixture.repository,
        &["pack-objects", "--stdout", "--revs"],
        tree.as_bytes(),
    );
    fixture.reject(
        &pack,
        tree.trim_end(),
        &sha256(&pack),
        pack.len(),
        "verification failed",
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

const POLICY: &str = r#"{
    "label":"Fixture",
    "reservedRoots":["Artifacts"],
    "attributes": {
        "export-ignore":{"deniedValues":["set"]},
        "eol":{"allowedValues":["unset","unspecified","lf"]}
    }
}"#;

fn prepare_guest_sources(fixture: &Fixture, root: &Path, plan: &Value) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"))
        .arg("--prepare-guest-git-sources-v1")
        .arg(root)
        .env("GIT_DIR", fixture.repository.join(".git"))
        .env("GIT_ALLOW_PROTOCOL", "https")
        .stdin(fixture.stage(&serde_json::to_vec(plan).unwrap()))
        .output()
        .unwrap()
}

fn guest_source_fixture(fixture: &Fixture, root: &Path) -> Value {
    DirBuilder::new()
        .mode(0o700)
        .create(root.join("packs"))
        .unwrap();
    let source = |name: &str| {
        let path = format!("packs/{name}.pack");
        let output = fixture.export(&root.join(&path), &fixture.revision);
        assert!(output.status.success(), "{output:?}");
        json!({"path": path, "revision": fixture.revision, "sha256": sha256(&fs::read(root.join(&path)).unwrap())})
    };
    let policy: Value = serde_json::from_str(POLICY).unwrap();
    json!({
        "checkout": {
            "directory": "app", "protected": ["Artifacts"], "source": source("app"), "policy": policy,
        },
        "mirrors": {
            "directory": "repositories", "config": "gitconfig", "policy": policy,
            "checkout": {"directory": "tools", "name": "runner"},
            "packs": [
                {"name": "runner", "url": "https://example.invalid/runner.git", "source": source("runner")},
                {"name": "sdk", "url": "https://example.invalid/sdk.git", "source": source("sdk")},
            ],
        },
    })
}

#[test]
fn prepares_a_guest_checkout_mirrors_and_a_detached_tool_at_the_captured_commit() {
    let mut fixture = Fixture::new();
    fs::write(fixture.repository.join(".gitignore"), "/Artifacts/\n").unwrap();
    fixture.commit();
    let root = fixture.staging.join("guest # 日本語");
    let artifacts = root.join("app/Artifacts");
    fs::create_dir_all(&artifacts).unwrap();
    fs::write(artifacts.join("receipt"), b"captured artifacts").unwrap();
    let inode = artifacts.metadata().unwrap().ino();
    let plan = guest_source_fixture(&fixture, &root);

    let output = prepare_guest_sources(&fixture, &root, &plan);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty());
    assert_eq!(root.read_dir().unwrap().count(), 5);
    assert_eq!(artifacts.metadata().unwrap().ino(), inode);
    assert_eq!(
        fs::read(artifacts.join("receipt")).unwrap(),
        b"captured artifacts"
    );
    for name in ["runner", "sdk"] {
        let output = Command::new("/usr/bin/git")
            .env_clear()
            .env("GIT_CONFIG_GLOBAL", root.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .args([
                "ls-remote",
                &format!("https://example.invalid/{name}.git"),
                "HEAD",
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            output.stdout,
            format!("{}\tHEAD\n", fixture.revision).as_bytes()
        );
    }
    for path in [root.join("app"), root.join("tools/runner")] {
        assert_eq!(
            git(&path, &["rev-parse", "--is-shallow-repository"], b""),
            b"true\n"
        );
        assert_eq!(
            fs::read(path.join(".git/HEAD")).unwrap(),
            format!("{}\n", fixture.revision).as_bytes()
        );
        assert_eq!(
            fs::read(path.join("source.txt")).unwrap(),
            b"pinned source\n"
        );
    }
    let app = root.join("app");
    let runner = root.join("tools/runner");
    let mirror = root.join("repositories/runner.git");
    assert!(git(&app, &["for-each-ref"], b"").is_empty());
    assert_eq!(
        git(&runner, &["remote", "get-url", "origin"], b""),
        format!("{}\n", mirror.display()).as_bytes()
    );
    fs::remove_dir_all(mirror).unwrap();
    assert_eq!(
        git(&runner, &["rev-list", "HEAD"], b""),
        format!("{}\n", fixture.revision).as_bytes()
    );
}

#[test]
fn guest_source_failures_leave_protected_artifacts_and_existing_destinations_in_place() {
    let fixture = Fixture::new();
    let root = fixture.staging.join("guest");
    let artifacts = root.join("app/Artifacts");
    fs::create_dir_all(&artifacts).unwrap();
    fs::write(artifacts.join("receipt"), b"keep in place").unwrap();
    let inode = artifacts.metadata().unwrap().ino();
    let plan = guest_source_fixture(&fixture, &root);
    let assert_unmodified = || {
        assert_eq!(root.read_dir().unwrap().count(), 2);
        assert_eq!(root.join("app").read_dir().unwrap().count(), 1);
        assert_eq!(artifacts.metadata().unwrap().ino(), inode);
        assert_eq!(
            fs::read(artifacts.join("receipt")).unwrap(),
            b"keep in place"
        );
    };
    let mut invalid = plan.clone();
    invalid["mirrors"]["packs"][1]["source"]["sha256"] = json!("0".repeat(64));
    rejected(
        prepare_guest_sources(&fixture, &root, &invalid),
        "Source pack checksum changed",
    );
    assert_unmodified();
    // App checkout validation runs after the mirrors have been published.
    rejected(
        prepare_guest_sources(&fixture, &root, &plan),
        "Captured source checkout must be clean",
    );
    assert_unmodified();
    let config = root.join("gitconfig");
    fs::write(&config, b"leave this alone").unwrap();
    rejected(
        prepare_guest_sources(&fixture, &root, &plan),
        "Guest source destination already exists",
    );
    assert_eq!(fs::read(&config).unwrap(), b"leave this alone");
    fs::remove_file(config).unwrap();
    let pack = root.join("packs/sdk.pack");
    fs::remove_file(&pack).unwrap();
    symlink("runner.pack", pack).unwrap();
    rejected(
        prepare_guest_sources(&fixture, &root, &plan),
        "Missing or unsafe captured Git source pack",
    );
    assert_unmodified();
}

#[test]
fn prepares_a_clean_shallow_checkout_with_existing_artifacts_and_git_isolation() {
    let mut fixture = Fixture::new();
    fs::write(fixture.repository.join(".gitignore"), "/Artifacts/\n").unwrap();
    fs::write(
        fixture.repository.join(".gitattributes"),
        "* text=auto eol=lf\nnotice.txt -text\n",
    )
    .unwrap();
    let notice = b"keeps the committed newline\r\n";
    fs::write(fixture.repository.join("notice.txt"), notice).unwrap();
    let script = fixture.repository.join("run.sh");
    fs::write(&script, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&script, Permissions::from_mode(0o755)).unwrap();
    fixture.commit();

    let checkout = fixture.staging.join("checkout");
    let artifacts = checkout.join("Artifacts");
    fs::create_dir_all(&artifacts).unwrap();
    fs::write(artifacts.join("receipt.json"), b"prepared artifact").unwrap();
    let inode = artifacts.metadata().unwrap().ino();
    fs::write(
        fixture.root.join(".gitconfig"),
        "[core]\n    autocrlf = true\n[init]\n    templateDir = /dev/null\n",
    )
    .unwrap();
    let output = fixture
        .prepare("checkout", &checkout, POLICY, &["Artifacts"])
        .env("HOME", &fixture.root)
        .env("GIT_DIR", fixture.repository.join(".git"))
        .env("GIT_WORK_TREE", &fixture.repository)
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "core.autocrlf")
        .env("GIT_CONFIG_VALUE_0", "true")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert!(output.stdout.is_empty());
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
    assert_eq!(artifacts.metadata().unwrap().ino(), inode);
    assert_eq!(
        fs::read(artifacts.join("receipt.json")).unwrap(),
        b"prepared artifact"
    );
    assert_eq!(fs::read(checkout.join("notice.txt")).unwrap(), notice);
    assert_eq!(
        fs::read(checkout.join("source.txt")).unwrap(),
        b"pinned source\n"
    );
    assert_ne!(
        checkout.join("run.sh").metadata().unwrap().mode() & 0o111,
        0
    );
    assert_eq!(
        git(&checkout, &["rev-parse", "--is-shallow-repository"], b""),
        b"true\n"
    );
    assert_eq!(
        git(&checkout, &["rev-list", "HEAD"], b""),
        format!("{}\n", fixture.revision).as_bytes()
    );
    assert_eq!(
        fs::read(checkout.join(".git/HEAD")).unwrap(),
        format!("{}\n", fixture.revision).as_bytes()
    );
    assert!(git(&checkout, &["for-each-ref"], b"").is_empty());
    assert!(
        git(
            &checkout,
            &["status", "--porcelain", "--untracked-files=all"],
            b""
        )
        .is_empty()
    );
}

#[test]
fn rejects_dirty_destinations_and_rolls_back_a_checkout_when_artifacts_are_unignored() {
    let fixture = Fixture::new();
    let checkout = fixture.staging.join("checkout");
    let artifacts = checkout.join("Artifacts");
    fs::create_dir_all(&artifacts).unwrap();
    fs::write(artifacts.join("value"), b"protected").unwrap();
    let inode = artifacts.metadata().unwrap().ino();
    rejected(
        fixture
            .prepare("checkout", &checkout, POLICY, &["Artifacts"])
            .output()
            .unwrap(),
        "Captured source checkout must be clean",
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
    assert_eq!(checkout.read_dir().unwrap().count(), 1);
    assert_eq!(artifacts.metadata().unwrap().ino(), inode);
    assert_eq!(fs::read(artifacts.join("value")).unwrap(), b"protected");

    let existing = checkout.join("source.txt");
    fs::write(&existing, b"do not overwrite").unwrap();
    rejected(
        fixture
            .prepare("checkout", &checkout, POLICY, &["Artifacts"])
            .output()
            .unwrap(),
        "Expected only the protected directories",
    );
    assert_eq!(fs::read(existing).unwrap(), b"do not overwrite");
    assert!(!checkout.join(".git").exists());
}

#[test]
fn discards_prepared_checkout_with_a_mismatched_pack_digest() {
    let fixture = Fixture::new();
    let pack = fixture.pack("");
    let checkout = fixture.staging.join("checkout");
    let artifacts = checkout.join("Artifacts");
    fs::create_dir_all(&artifacts).unwrap();
    fs::write(artifacts.join("retained"), b"protected").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"))
        .args(["--prepare-source-git-pack-v1", "checkout"])
        .arg(&checkout)
        .args([
            &fixture.revision,
            &"0".repeat(64),
            &pack.len().to_string(),
            POLICY,
            "Artifacts",
        ])
        .stdin(fixture.stage(&pack))
        .output()
        .unwrap();
    rejected(output, "Source pack checksum changed");
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
    assert_eq!(checkout.read_dir().unwrap().count(), 1);
    assert_eq!(fs::read(artifacts.join("retained")).unwrap(), b"protected");
}

#[test]
fn admits_bare_mirrors_and_rejects_a_policy_violation_before_installing() {
    let mut fixture = Fixture::new();
    let mirror = fixture.staging.join("verified.git");
    let output = fixture
        .prepare("mirror", &mirror, POLICY, &[])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(
        git(&mirror, &["symbolic-ref", "HEAD"], b""),
        b"refs/heads/ci-source\n"
    );

    fs::write(
        fixture.repository.join(".gitattributes"),
        "source.txt export-ignore\n",
    )
    .unwrap();
    fixture.commit();
    let rejected_mirror = fixture.staging.join("rejected.git");
    rejected(
        fixture
            .prepare("mirror", &rejected_mirror, POLICY, &[])
            .output()
            .unwrap(),
        "Git pack would carry an export-ignored Fixture path: source.txt",
    );
    assert_eq!(fixture.staging.read_dir().unwrap().count(), 1);
}
