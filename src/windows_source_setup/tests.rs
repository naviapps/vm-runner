use super::{Request, SETUP_TIME, State, start_setup_watchdog};
use crate::Check;
use crate::digest::hex_digest;
use crate::source_git_pack::configure_offline_git;
use crate::source_manifest::MANIFEST;
use crate::windows::{process_manifest, tests::fixture_git, tests::fixture_pack};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Threading::WaitForSingleObject;

struct Fixture {
    root: tempfile::TempDir,
    request: Request,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let request = Request {
            directory: root.path().join("runner % #"),
            work: root.path().join("work"),
            workspace: root.path().join("workspace"),
            lease: "source-lease".into(),
            bytes: 123,
            sha256: "a".repeat(64),
            manifest_sha256: "b".repeat(64),
            git: fixture_git(),
            helper_lease: "helper-lease".into(),
            source_helper_sha256: "c".repeat(64),
        };
        for directory in [&request.directory, &request.work, &request.workspace] {
            fs::create_dir(directory).unwrap();
        }
        let helper = request.directory.join(".windows-helper");
        fs::create_dir(&helper).unwrap();
        for (directory, lease) in [
            (&request.work, &request.lease),
            (&request.workspace, &request.lease),
            (&helper, &request.helper_lease),
        ] {
            fs::write(
                directory.join("lease.json"),
                serde_json::to_vec(&json!({ "lease": lease })).unwrap(),
            )
            .unwrap();
        }
        fs::write(
            request.workspace.join(".source-upload.json"),
            serde_json::to_vec(&json!({
                "lease": request.lease,
                "bytes": request.bytes,
                "sha256": request.sha256,
            }))
            .unwrap(),
        )
        .unwrap();
        Self { root, request }
    }

    fn control(&self) -> PathBuf {
        self.request.directory.join(".source-setup")
    }

    fn sources(&self) -> PathBuf {
        self.request.directory.join("sources")
    }

    fn install_fixtures(&mut self, urls: &[&str]) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(30);
        let manifest: Vec<_> = urls
            .iter()
            .enumerate()
            .map(|(index, url)| {
                let (mut item, pack) =
                    fixture_pack(&self.request.git, self.root.path(), index, deadline);
                item.url = (*url).into();
                item.repository = (*url).into();
                fs::write(self.request.workspace.join(&item.pack), pack).unwrap();
                item
            })
            .collect();
        let bytes = serde_json::to_vec(&manifest).unwrap();
        self.request.manifest_sha256 = hex_digest(&Sha256::digest(&bytes));
        fs::write(self.request.workspace.join(MANIFEST), bytes).unwrap();
        manifest.into_iter().map(|entry| entry.revision).collect()
    }

    fn setup(
        &self,
        process: impl FnOnce(&Path, &Path, &str, Instant, bool) -> Check<Vec<String>>,
    ) -> Check<State> {
        self.request.setup(Instant::now() + SETUP_TIME, process)
    }

    fn verify(&self) -> Check<State> {
        self.setup(|git, source, digest, deadline, prepare| {
            assert!(!prepare);
            process_manifest(git, source, digest, deadline, prepare)
        })
    }
}

fn unexpected_git(_: &Path, _: &Path, _: &str, _: Instant, _: bool) -> Check<Vec<String>> {
    panic!("Source setup unexpectedly called Git")
}

#[test]
fn setup_watchdog_terminates_a_blocked_read() {
    const CHILD: &str = "VM_RUNNER_TEST_SOURCE_SETUP_WATCHDOG_CHILD";
    if std::env::var_os(CHILD).is_some() {
        start_setup_watchdog(Instant::now() + Duration::from_millis(100)).unwrap();
        io::stdin().read_exact(&mut [0]).unwrap();
        panic!("Source setup stdin unexpectedly became readable");
    }

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            concat!(module_path!(), "::setup_watchdog_terminates_a_blocked_read")
                .split_once("::")
                .unwrap()
                .1,
        ])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let _input = child.stdin.take().unwrap();
    // SAFETY: The child owns the live process handle for the duration of the wait.
    if unsafe { WaitForSingleObject(child.as_raw_handle(), 10_000) } != WAIT_OBJECT_0 {
        child.kill().unwrap();
        child.wait().unwrap();
        panic!("Source setup watchdog did not terminate the blocked child");
    }
    assert_eq!(child.wait().unwrap().code(), Some(1));
}

#[test]
fn partial_and_foreign_claims_never_move_the_workspace() {
    let fixture = Fixture::new();
    let control = fixture.control();
    fs::create_dir(&control).unwrap();
    let temporary = control.join("owner.tmp");
    fs::write(&temporary, b"{").unwrap();
    assert_eq!(fixture.setup(unexpected_git).unwrap(), State::Pending);
    assert_eq!(fs::read(&temporary).unwrap(), b"{");

    let owner = control.join("owner.json");
    fs::write(&owner, b"{").unwrap();
    assert!(fixture.setup(unexpected_git).is_err());
    assert_eq!(fs::read(&owner).unwrap(), b"{");
    let mut foreign = serde_json::to_value(&fixture.request).unwrap();
    foreign["lease"] = json!("foreign");
    fs::write(&owner, serde_json::to_vec(&foreign).unwrap()).unwrap();
    assert!(fixture.setup(unexpected_git).is_err());
    assert!(fixture.request.workspace.is_dir());
    assert!(!fixture.sources().exists());
}

#[test]
fn missing_manifest_digest_does_not_claim_the_workspace() {
    let mut fixture = Fixture::new();
    fixture.request.manifest_sha256.clear();
    assert!(fixture.setup(unexpected_git).is_err());
    assert!(fixture.request.workspace.is_dir());
    assert!(!fixture.control().exists());
    assert!(!fixture.sources().exists());
}

#[test]
fn source_transfer_and_helper_records_must_match_exactly() {
    for (marker, changed) in [
        ("work/lease.json", json!({ "lease": "foreign" })),
        ("workspace/lease.json", json!({ "lease": "foreign" })),
        (
            "runner % #/.windows-helper/lease.json",
            json!({ "lease": "source-lease" }),
        ),
        (
            "workspace/.source-upload.json",
            json!({ "lease": "source-lease", "bytes": 124, "sha256": "a".repeat(64) }),
        ),
        (
            "workspace/.source-upload.json",
            json!({
                "lease": "source-lease", "bytes": 123, "sha256": "a".repeat(64), "extra": true,
            }),
        ),
    ] {
        let fixture = Fixture::new();
        fs::write(
            fixture.root.path().join(marker),
            serde_json::to_vec(&changed).unwrap(),
        )
        .unwrap();
        assert!(fixture.setup(unexpected_git).is_err(), "{marker}");
        assert!(fixture.request.workspace.is_dir(), "{marker}");
        assert!(!fixture.sources().exists(), "{marker}");
    }
}

#[test]
fn failed_pack_preparation_retains_the_only_claim() {
    let mut fixture = Fixture::new();
    fixture.install_fixtures(&["https://git.example.org/team/repository"]);
    let staged = fixture.request.workspace.join("0.pack");
    let original = fs::read(&staged).unwrap();
    let mut damaged = original.clone();
    damaged[0] ^= 1;
    fs::write(staged, damaged).unwrap();

    assert!(fixture.setup(process_manifest).is_err());
    assert!(fixture.control().join("owner.json").is_file());
    assert!(!fixture.control().join("complete.json").exists());
    assert!(!fixture.request.directory.join("gitconfig").exists());
    assert!(!fixture.sources().join("0.git").exists());
    fs::write(fixture.sources().join("0.pack"), original).unwrap();
    assert_eq!(fixture.setup(unexpected_git).unwrap(), State::Pending);
}

#[test]
fn completed_replay_verifies_pinned_mirrors_without_publishing_again() {
    let mut fixture = Fixture::new();
    let urls = [
        "https://git.example.org/team/repository",
        "https://localhost:8443/team/repository",
    ];
    let revisions = fixture.install_fixtures(&urls);
    assert_ne!(revisions[0], revisions[1]);
    assert_eq!(
        fixture
            .setup(|git, source, digest, deadline, prepare| {
                assert!(prepare);
                assert_eq!(fixture.setup(unexpected_git).unwrap(), State::Pending);
                process_manifest(git, source, digest, deadline, prepare)
            })
            .unwrap(),
        State::Complete,
    );
    assert!(!fixture.request.workspace.exists());

    let configuration = fixture.request.directory.join("gitconfig");
    let content = fs::read_to_string(&configuration).unwrap();
    for (index, (url, revision)) in urls.iter().zip(&revisions).enumerate() {
        assert!(content.contains(&format!("runner%20%25%20%23/sources/{index}.git")));
        let mut git = Command::new(&fixture.request.git);
        git.current_dir(fixture.root.path());
        for (key, _) in std::env::vars_os() {
            if key
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("GIT_")
            {
                git.env_remove(key);
            }
        }
        configure_offline_git(&mut git, "NUL");
        let output = git
            .env("GIT_ALLOW_PROTOCOL", "file")
            .env("GIT_CONFIG_GLOBAL", &configuration)
            .args(["ls-remote", url, "HEAD"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim_end(),
            format!("{revision}\tHEAD")
        );
    }

    let owner = fixture.control().join("owner.json");
    let complete = fixture.control().join("complete.json");
    let mirror = fixture.sources().join("0.git");
    let snapshot = || {
        [&owner, &complete, &configuration, &mirror.join("shallow")].map(|path| {
            (
                fs::read(path).unwrap(),
                fs::metadata(path).unwrap().modified().unwrap(),
            )
        })
    };
    let published = snapshot();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&published[1].0).unwrap(),
        json!({
            "lease": fixture.request.lease,
            "bytes": fixture.request.bytes,
            "sha256": fixture.request.sha256,
            "manifestSHA256": fixture.request.manifest_sha256,
            "configurationSHA256": hex_digest(&Sha256::digest(content.as_bytes())),
        }),
    );
    assert_eq!(fixture.verify().unwrap(), State::Complete);
    assert_eq!(snapshot(), published);

    let upload = fixture.sources().join(".source-upload.json");
    let receipt = fs::read(&upload).unwrap();
    let mut changed: serde_json::Value = serde_json::from_slice(&receipt).unwrap();
    changed["sha256"] = json!("d".repeat(64));
    fs::write(&upload, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(fixture.setup(unexpected_git).is_err());
    fs::write(&upload, receipt).unwrap();

    let manifest = fixture.sources().join(MANIFEST);
    let original = fs::read(&manifest).unwrap();
    let mut changed = original.clone();
    changed.push(b'\n');
    fs::write(&manifest, &changed).unwrap();
    assert!(fixture.verify().is_err());
    let expected = fixture.request.manifest_sha256.clone();
    fixture.request.manifest_sha256 = hex_digest(&Sha256::digest(&changed));
    assert!(fixture.setup(unexpected_git).is_err());
    fixture.request.manifest_sha256 = expected;
    fs::write(&manifest, original).unwrap();

    let pack = fixture.sources().join("0.pack");
    let original = fs::read(&pack).unwrap();
    let mut changed = original.clone();
    changed[0] ^= 1;
    fs::write(&pack, changed).unwrap();
    assert!(fixture.verify().is_err());
    fs::write(&pack, original).unwrap();

    fs::write(&configuration, b"changed").unwrap();
    assert!(fixture.verify().is_err());
    assert_eq!(fs::read(&configuration).unwrap(), b"changed");
    fs::write(&configuration, content).unwrap();

    let mut changed: serde_json::Value = serde_json::from_slice(&published[1].0).unwrap();
    changed["extra"] = json!(true);
    fs::write(&complete, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(fixture.verify().is_err());
}
