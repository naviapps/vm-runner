#![cfg(unix)]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Fixture {
    _root: tempfile::TempDir,
    directory: PathBuf,
    plan: Value,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().canonicalize().unwrap();
        let source = directory.join("source.tar");
        let file_content = b"fixture\n";
        let mut archive = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(file_content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, "source.txt", &file_content[..])
            .unwrap();
        let bytes = archive.into_inner().unwrap();
        fs::write(&source, &bytes).unwrap();
        let sha256: String = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let plan = json!({
            "schema": 1,
            "source": {"kind":"tar","path":source,"bytes":bytes.len(),"sha256":sha256},
            "steps": [{"argv":["/usr/bin/true"],"timeout":1}]
        });
        // The absent Tart executable makes this fixture incapable of booting or
        // creating a VM on any host. A failed setup should still close its lease.
        fs::write(
            directory.join("config.toml"),
            format!(
                r#"
[host]
state = "{}/state"
tart_home = "{}/store"
tart = "{}/missing-tart"
[profiles.fixture]
enabled = false
provider = "tart"
image = "ghcr.io/example/base@sha256:{}"
os_major = 27
cpu = 2
memory = 4096
tools_root = "/Users/runner/tools"
"#,
                directory.display(),
                directory.display(),
                directory.display(),
                "a".repeat(64)
            ),
        )
        .unwrap();
        Self {
            _root: root,
            directory,
            plan,
        }
    }

    fn run(&self, plan: &Value) -> Output {
        self.run_candidate(plan, None)
    }

    fn run_candidate(&self, plan: &Value, candidate: Option<&Path>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vm-runner"));
        command.args([
            "--config",
            self.directory.join("config.toml").to_str().unwrap(),
            "run-local-plan",
            "fixture",
            "--results",
            self.directory.join("results").to_str().unwrap(),
        ]);
        if let Some(candidate) = candidate {
            command.arg("--candidate-config").arg(candidate);
        }
        let mut child = command
            .env_clear()
            .env("HOME", &self.directory)
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(plan).unwrap())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn assert_no_job(&self) {
        assert!(!self.directory.join("state").exists());
        assert!(!self.directory.join("results").exists());
    }
}

#[test]
fn malformed_plan_and_mismatched_archive_are_rejected_before_host_lease() {
    let fixture = Fixture::new();
    let mut incorrect = fixture.plan.clone();
    incorrect["steps"][0]["timeout"] = json!(0);
    let output = fixture.run(&incorrect);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Invalid local job timeout"));
    fixture.assert_no_job();

    let mut incorrect = fixture.plan.clone();
    incorrect["source"]["sha256"] = json!("0".repeat(64));
    let output = fixture.run(&incorrect);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("SHA-256 differs"));
    fixture.assert_no_job();
}

#[test]
fn failed_provider_admission_publishes_a_finished_failure_and_releases_lease() {
    let fixture = Fixture::new();
    let output = fixture.run(&fixture.plan);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let path = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
    assert!(path.starts_with(fixture.directory.join("results")));
    let receipt: Value =
        serde_json::from_slice(&fs::read(path.join("lease.json")).unwrap()).unwrap();
    assert_eq!(receipt["state"], "finished");
    assert_eq!(receipt["exitCode"], 1);
    assert!(
        receipt["error"]
            .as_str()
            .unwrap()
            .contains("host.tart must be an executable file")
    );
    assert_ne!(receipt["cloneAttempted"], true);
    let state = fixture
        .directory
        .join("state/jobs")
        .join(path.file_name().unwrap());
    assert_eq!(
        fs::read(state.join("lease.json")).unwrap(),
        fs::read(path.join("lease.json")).unwrap()
    );
    assert!(!state.join("active-lease.json").exists());
    let lock = fs::File::open(fixture.directory.join("state/controller.lock")).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
}

#[test]
fn candidate_publication_validates_options_before_taking_host_lease() {
    let fixture = Fixture::new();
    let mut plan = fixture.plan.clone();
    plan.as_object_mut().unwrap().remove("source");
    assert!(!fixture.run(&plan).status.success());
    fixture.assert_no_job();

    for publication in [
        json!({"name":"../candidate"}),
        json!({"name":"candidate","manifestSha256":"bad"}),
        json!({"name":"candidate","seed":{"name":"seed","identity":{}}}),
        json!({"name":"candidate","seed":{"name":"CANDIDATE","identity":{
            "path":"/inventory/CANDIDATE","device":1,"inode":2,"ecid":"3","macAddress":"00:00"
        }}}),
    ] {
        plan["publishBase"] = publication;
        let output = fixture.run(&plan);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Invalid"));
        fixture.assert_no_job();
    }
}

#[test]
fn source_free_provisioning_plan_retains_exact_input_identity_on_failure() {
    let fixture = Fixture::new();
    let mut plan = fixture.plan.clone();
    plan.as_object_mut().unwrap().remove("source");
    plan["publishBase"] = json!({"name":"candidate"});
    let recipe = b"exit 0\n";
    let path = fixture.directory.join("recipe.sh");
    fs::write(&path, recipe).unwrap();
    let recipe_sha256: String = Sha256::digest(recipe)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    plan["commandInput"] = json!({"path":path,"bytes":recipe.len(),"sha256":recipe_sha256});
    plan["steps"][0]["argv"] = json!(["/bin/sh"]);
    plan["steps"][0]["stdin"] = json!(true);
    let plan_sha256: String = Sha256::digest(serde_json::to_vec(&plan).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let output = fixture.run(&plan);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let path = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
    let receipt: Value =
        serde_json::from_slice(&fs::read(path.join("lease.json")).unwrap()).unwrap();
    assert_eq!(receipt["state"], "finished");
    assert_eq!(receipt["exitCode"], 1);
    assert_eq!(receipt["profileName"], "fixture");
    assert_eq!(receipt["configuredProfile"], receipt["vmProfile"]);
    assert_eq!(receipt["basePublication"]["name"], "candidate");
    assert_eq!(receipt["provisioningInputs"]["planSha256"], plan_sha256);
    assert_eq!(
        receipt["provisioningInputs"]["commandInput"]["sha256"],
        recipe_sha256
    );
    assert!(receipt["provisioningInputs"]["source"].is_null());
    assert!(receipt["cacheCreateAttempted"].is_null());
    assert!(receipt["publishedClone"].is_null());
}

#[test]
fn candidate_configuration_preflight_and_failed_run_preserve_destination() {
    let fixture = Fixture::new();
    let destination = fixture.directory.join("candidate.toml");
    let output = fixture.run_candidate(&fixture.plan, Some(&destination));
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires publishBase"));
    assert!(!destination.exists());
    fixture.assert_no_job();

    let mut plan = fixture.plan.clone();
    plan["publishBase"] = json!({"name":"candidate"});
    fs::write(&destination, "existing candidate").unwrap();
    let output = fixture.run_candidate(&plan, Some(&destination));
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("already exists"));
    assert_eq!(
        fs::read_to_string(&destination).unwrap(),
        "existing candidate"
    );
    fixture.assert_no_job();
    fs::remove_file(&destination).unwrap();

    std::os::unix::fs::symlink(fixture.directory.join("missing"), &destination).unwrap();
    let output = fixture.run_candidate(&plan, Some(&destination));
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("already exists"));
    assert!(fs::symlink_metadata(&destination).unwrap().is_symlink());
    fixture.assert_no_job();
    fs::remove_file(&destination).unwrap();

    let output = fixture.run_candidate(&plan, Some(&destination));
    assert_eq!(output.status.code(), Some(1), "{:?}", output.stderr);
    let path = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
    let record: Value =
        serde_json::from_slice(&fs::read(path.join("lease.json")).unwrap()).unwrap();
    assert_eq!(record["state"], "finished");
    assert_eq!(record["exitCode"], 1);
    assert!(!destination.exists());
}
