#![cfg(unix)]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const SELECTION: &str = ".vm-runner-source-files.json";
// Known results from the Python verifier for this fixture.
const SHA1_CONTENT: &str = "087f6c70211434eb3fe889bc9ecadafde40ce5b0f0fae6278d85399204805a98";
const SHA256_CONTENT: &str = "5d75a4bc241d47f8234d238f8394034dde420f54ed12c491557cb0f5306fd5cc";
const MANIFEST: &str = concat!(
    r#"{"version":1,"files":["current","src/\u00e9.txt"]}"#,
    "\n"
);

struct Fixture {
    temp: PathBuf,
    source: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "vm-runner-source-check-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&temp).unwrap();
        fs::create_dir_all(temp.join("actual/source/src")).unwrap();
        symlink(temp.join("actual"), temp.join("alias")).unwrap();
        let source = temp.join("alias/source");
        fs::write(source.join("src/é.txt"), b"fixture").unwrap();
        fs::set_permissions(source.join("src/é.txt"), Permissions::from_mode(0o755)).unwrap();
        symlink("src/é.txt", source.join("current")).unwrap();
        fs::write(source.join(SELECTION), MANIFEST).unwrap();
        Self { temp, source }
    }

    fn selection_sha(&self) -> String {
        let mut hex = String::with_capacity(64);
        for byte in Sha256::digest(fs::read(self.source.join(SELECTION)).unwrap()) {
            write!(hex, "{byte:02x}").unwrap();
        }
        hex
    }

    fn verify(&self, commit: &str, content: &str, limit: &str) -> Command {
        let selection_sha = self.selection_sha();
        let mut command = Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"));
        command
            .env_clear()
            .env("PATH", "/no-tools")
            .env("VM_RUNNER_SOURCE_COMMIT", commit)
            .env("VM_RUNNER_SOURCE_FINGERPRINT", content)
            .env("VM_RUNNER_SOURCE_FILES_SHA256", &selection_sha)
            .env("VM_RUNNER_SOURCE_FILES", self.source.join(SELECTION))
            .arg("--verify-selected-source-v1")
            .arg(&self.source)
            .args([commit, content, &selection_sha, limit]);
        command
    }

    fn check(&self) -> Command {
        self.verify(&"a".repeat(40), SHA1_CONTENT, "17")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.temp).unwrap();
    }
}

fn report(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn rejected(command: &mut Command, message: &str) {
    let output = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(stderr.contains(message), "{stderr}");
}

#[test]
fn checks_legacy_content_digests_without_git_or_python() {
    let fixture = Fixture::new();
    for (length, content) in [(40, SHA1_CONTENT), (64, SHA256_CONTENT)] {
        let commit = "a".repeat(length);
        let verified = fixture.verify(&commit, content, "17").output().unwrap();
        assert_eq!(
            report(verified),
            json!({
                "commit": commit, "contentSha256": content, "selectionSHA256": fixture.selection_sha(),
                "files": 2, "bytes": 17,
            })
        );
    }
    rejected(
        &mut fixture.verify(&"a".repeat(40), SHA1_CONTENT, "16"),
        "exceeds size limit",
    );
}

#[test]
fn checks_provenance_and_selected_metadata() {
    let fixture = Fixture::new();
    for key in [
        "VM_RUNNER_SOURCE_COMMIT",
        "VM_RUNNER_SOURCE_FINGERPRINT",
        "VM_RUNNER_SOURCE_FILES_SHA256",
    ] {
        rejected(fixture.check().env_remove(key), key);
        rejected(fixture.check().env(key, "different"), key);
    }
    rejected(
        fixture
            .check()
            .env("VM_RUNNER_SOURCE_FILES", fixture.temp.join(SELECTION)),
        "must be at the guest workspace root",
    );
    let executable = fixture.source.join("src/é.txt");
    fs::set_permissions(&executable, Permissions::from_mode(0o644)).unwrap();
    rejected(&mut fixture.check(), "Selected source digest differs");
    fs::set_permissions(&executable, Permissions::from_mode(0o755)).unwrap();
    fs::write(executable, b"changed").unwrap();
    rejected(&mut fixture.check(), "Selected source digest differs");
}

#[test]
fn checks_exact_tree_and_only_allows_explicit_generated_directories() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.source.join("src/.build")).unwrap();
    fs::write(fixture.source.join("src/.build/result"), b"result").unwrap();
    rejected(&mut fixture.check(), "Unexpected source entry: src/.build");
    report(
        fixture
            .check()
            .args(["src/.build", ".absent"])
            .output()
            .unwrap(),
    );
    rejected(fixture.check().arg("src"), "Generated roots overlap");
    fs::create_dir(fixture.source.join("src/.build-old")).unwrap();
    rejected(
        fixture.check().arg("src/.build"),
        "Unexpected source entry: src/.build-old",
    );
    fs::remove_dir(fixture.source.join("src/.build-old")).unwrap();
    fs::remove_dir_all(fixture.source.join("src/.build")).unwrap();
    symlink(&fixture.temp, fixture.source.join("src/.build")).unwrap();
    rejected(
        fixture.check().arg("src/.build"),
        "Expected an ordinary source directory",
    );
}

#[test]
fn checks_selection_bytes_and_schema() {
    let fixture = Fixture::new();
    let mut previous = fixture.check();
    for (data, error) in [
        (r#"[1, []]"#, "Invalid source selection manifest"),
        (r#"{"version":1,"files":["z","a"]}"#, "sorted and unique"),
        (r#"{"version":1,"files":["a","a"]}"#, "sorted and unique"),
        (r#"{"version":2,"version":1,"files":[]}"#, "duplicate field"),
        (r#"{"version":true,"files":[]}"#, "invalid type"),
        (r#"{"version":1.0,"files":[]}"#, "invalid type"),
        (r#"{"version":1,"files":[],"extra":1}"#, "unknown field"),
        (
            r#"{"version":1,"files":["src/../outside"]}"#,
            "exact relative POSIX paths",
        ),
    ] {
        fs::write(fixture.source.join(SELECTION), data).unwrap();
        rejected(&mut fixture.check(), error);
    }
    rejected(&mut previous, "Source selection SHA-256");
    fs::hard_link(
        fixture.source.join(SELECTION),
        fixture.temp.join("manifest-copy"),
    )
    .unwrap();
    rejected(
        &mut fixture.check(),
        "Source selection must be an ordinary file",
    );
}
