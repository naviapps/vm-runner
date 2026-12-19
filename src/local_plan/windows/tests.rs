//! Exercise host lifecycle and transfer decisions against a disposable CLI fixture.

use super::*;
use crate::digest::hex_digest;
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::os::unix::fs::PermissionsExt;

struct Fixture {
    root: tempfile::TempDir,
    windows: Windows,
    job: Job,
    details: Value,
}

impl Fixture {
    fn new(state: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        let home = path.join("vm.pvm");
        fs::create_dir(&home).unwrap();
        let prlctl = path.join("prlctl");
        fs::write(
            &prlctl,
            r#"#!/bin/sh
set -eu
root=${0%/*}
printf '%s\n' "$1" >> "$root/calls"
case "$1" in
list) /bin/cat "$root/details";;
snapshot-list)
  /bin/cat "$root/snapshots"
  if [ -f "$root/next-details" ]; then /bin/mv "$root/next-details" "$root/details"; fi;;
snapshot-switch)
  if [ -f "$root/expect-absent-pid" ] && /bin/ps -p "$(/bin/cat "$root/expect-absent-pid")" >/dev/null 2>&1; then
    exit 91
  fi;;
exec)
  n=0
  if [ -f "$root/exec-count" ]; then n=$(/bin/cat "$root/exec-count"); fi
  n=$((n+1)); printf '%s' "$n" > "$root/exec-count"
  /bin/cat > "$root/exec-$n-input"
  /bin/cat "$root/exec-$n-output"
  exit "$(/bin/cat "$root/exec-$n-status")";;
*) exit 90;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&prlctl, fs::Permissions::from_mode(0o700)).unwrap();
        let vm_id = "00000000-0000-4000-8000-000000000001";
        let baseline = "00000000-0000-4000-8000-000000000002";
        let lease = "00000000-0000-4000-8000-000000000003";
        let work = r"C:\work\vm-job-00000000-0000-4000-8000-000000000003";
        let workspace = r"C:\source\vm-job-00000000-0000-4000-8000-000000000003";
        let digest = "a".repeat(64);
        let windows = Windows {
            prlctl,
            environment: BTreeMap::new(),
            vm_id: vm_id.into(),
            vm_name: "vm-runner-test".into(),
            home: home.clone(),
            baseline: baseline.into(),
            work_root: r"C:\work".into(),
            workspace_root: r"C:\source".into(),
            git: Some(r"C:\tools\git.exe".into()),
            paths: GuestPaths {
                workspace: workspace.into(),
                artifacts: guest::join(work, "artifacts"),
                work: work.into(),
                tools_root: None,
                lease: lease.into(),
            },
            helper: Some(WindowsHelper {
                program: b"reviewed executable".to_vec(),
                sha256: digest.clone(),
            }),
            initialized: false,
        };
        let details = json!({
            "ID": vm_id, "Name": windows.vm_name, "Home": home, "State": state,
            "Host Shared Folders": {"enabled": false}, "Guest Shared Folders": {"enabled": false},
            "Shared Profile": {"enabled": false}, "SmartMount": {"enabled": false},
            "Miscellaneous Sharing": {"Shared clipboard mode": "off", "Shared cloud": "off"},
            "Shared Applications": {"Host-to-guest apps sharing": "off", "Guest-to-host apps sharing": "off"},
            "USB and Bluetooth": {"Automatic sharing cameras": "off", "Automatic sharing bluetooth": "off", "Automatic sharing smart cards": "off", "Automatic sharing gamepads": "off"},
            "Advanced": {"Share host location": "off", "Public SSH keys synchronization": "off"},
            "Hardware": {}, "Security": {"TPM enabled": "yes"}, "EFI Secure boot": "on"
        });
        fs::write(
            path.join("details"),
            serde_json::to_vec(&json!([details])).unwrap(),
        )
        .unwrap();
        fs::write(
            path.join("snapshots"),
            serde_json::to_vec(&json!({baseline:{"state":"poweroff","current":true}})).unwrap(),
        )
        .unwrap();
        let directory = path.join("job");
        fs::create_dir(&directory).unwrap();
        let job = Job {
            host: json!({"windows_source_helper_sha256": digest}),
            profile: json!({"git": windows.git, "os_build": 26100}),
            receipt: json!({"name": format!("vm-job-{lease}"), "lease": lease}),
            directory: directory.clone(),
            state_directory: directory,
            log: File::create(path.join("vm.log")).unwrap(),
            executable_sha256: "b".repeat(64),
            uploaded: false,
            command_input: None,
        };
        Self {
            root,
            windows,
            job,
            details,
        }
    }

    fn own_running(&mut self) {
        self.job.receipt["vmIdentity"] = self.windows.identity(&self.details).unwrap();
        let pid = std::process::id();
        let process_identity::Observation::Identity(identity) =
            process_identity::observe(&pid.to_string(), true, Some(DEFAULT_TIMEOUT)).unwrap()
        else {
            panic!("missing test process")
        };
        self.job.receipt["vmProcess"] = json!({"pid": pid,"identity": identity});
    }

    fn ready_helper(&mut self) {
        self.own_running();
        self.job.receipt["windowsHelper"] = json!({"lease": self.windows.paths.lease,"sha256": self.job.host["windows_source_helper_sha256"],"protocol": HELPER_PROTOCOL});
        self.windows.initialized = true;
        self.job.uploaded = true;
    }

    fn guest(&self, index: u32, status: i32, stdout: &[u8]) {
        fs::write(
            self.root.path().join(format!("exec-{index}-status")),
            status.to_string(),
        )
        .unwrap();
        fs::write(
            self.root.path().join(format!("exec-{index}-output")),
            stdout,
        )
        .unwrap();
    }

    fn request(&self, index: u32) -> (String, Vec<u8>) {
        let framed = fs::read(self.root.path().join(format!("exec-{index}-input"))).unwrap();
        let newline = framed.iter().position(|byte| *byte == b'\n').unwrap();
        (
            String::from_utf8(STANDARD.decode(&framed[..newline]).unwrap()).unwrap(),
            framed[newline + 1..].to_vec(),
        )
    }

    fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.root.path().join("calls"))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

#[test]
fn running_or_replaced_machine_is_not_claimed_or_restored() {
    let mut running = Fixture::new("running");
    assert!(running.windows.create(&mut running.job).is_err());
    assert!(running.job.receipt.get("vmIdentity").is_none());
    assert_eq!(running.calls(), ["list"]);

    let mut changed = Fixture::new("stopped");
    changed.details["State"] = json!("running");
    fs::write(
        changed.root.path().join("next-details"),
        serde_json::to_vec(&json!([changed.details])).unwrap(),
    )
    .unwrap();
    assert!(changed.windows.create(&mut changed.job).is_err());
    assert!(changed.job.receipt.get("vmIdentity").is_none());
    changed.windows.cleanup(&mut changed.job).unwrap();
    assert_eq!(changed.calls(), ["list", "snapshot-list", "list"]);
}

#[test]
fn stopped_owned_machine_is_restored_and_recovery_requires_the_same_baseline() {
    let mut fixture = Fixture::new("stopped");
    fixture.windows.create(&mut fixture.job).unwrap();
    fixture.windows.cleanup(&mut fixture.job).unwrap();
    assert_eq!(
        fixture.job.receipt["restoredBaseline"],
        fixture.windows.baseline
    );
    fixture.windows.cleanup(&mut fixture.job).unwrap();
    assert_eq!(
        fixture
            .calls()
            .iter()
            .filter(|call| call.as_str() == "snapshot-switch")
            .count(),
        2
    );
    fs::write(
        fixture.root.path().join("snapshots"),
        serde_json::to_vec(
            &json!({fixture.windows.baseline.clone():{"state":"poweroff", "current":false}}),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(fixture.windows.cleanup(&mut fixture.job).is_err());
    assert_eq!(
        fixture
            .calls()
            .iter()
            .filter(|call| call.as_str() == "snapshot-switch")
            .count(),
        2
    );
}

#[test]
fn lost_native_command_response_is_never_replayed() {
    let mut fixture = Fixture::new("running");
    fixture.ready_helper();
    fixture.guest(1, 255, b"unacknowledged output");
    let command = GuestCommand {
        argv: vec![r"C:\tools\git.exe".into(), "--version".into()],
        cwd: None,
        env: serde_json::Map::new(),
        stdin: false,
        timeout: 10.0,
    };
    assert!(
        fixture
            .windows
            .execute(&mut fixture.job, &command, true)
            .is_err()
    );
    assert_eq!(
        fixture.job.receipt["windowsNativeExecutionFailure"],
        json!({"kind":"exit", "exitStatus":255})
    );
    assert_eq!(
        fixture
            .calls()
            .iter()
            .filter(|call| call.as_str() == "exec")
            .count(),
        1
    );
    let (_, payload) = fixture.request(1);
    let request: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(request["argv"], json!(command.argv));
    assert_eq!(request["cwd"], fixture.windows.paths.workspace);
}

#[test]
fn source_upload_repeats_only_the_exact_chunk_and_records_verified_extraction() {
    let mut fixture = Fixture::new("running");
    fixture.ready_helper();
    let path = fixture
        .root
        .path()
        .canonicalize()
        .unwrap()
        .join("source.zip");
    let mut zip = zip::ZipWriter::new(File::create(&path).unwrap());
    zip.start_file("source.txt", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(b"content").unwrap();
    zip.finish().unwrap();
    let data = fs::read(&path).unwrap();
    let source = VerifiedInput::seal(
        &path,
        data.len() as u64,
        &hex_digest(&Sha256::digest(&data)),
        "zip",
        false,
        None,
    )
    .unwrap();
    fixture.guest(1, 75, b"");
    fixture.guest(2, 0, b"");
    fixture.guest(3, 255, b"");
    fixture.guest(4, 0, b"");
    fixture
        .windows
        .upload_source(
            &mut fixture.job,
            &source,
            &fixture.windows.paths,
            false,
            Instant::now() + Duration::from_secs(15),
        )
        .unwrap_or_else(|error| {
            panic!(
                "source upload failed: {error}; receipt: {}; calls: {:?}",
                fixture.job.receipt,
                fs::read_to_string(fixture.root.path().join("calls"))
            )
        });
    assert_eq!(fixture.request(1), fixture.request(2));
    let (_, first) = fixture.request(1);
    let first: Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(first["action"], "chunk");
    assert_eq!(
        STANDARD.decode(first["data"].as_str().unwrap()).unwrap(),
        data
    );
    let (_, extracted) = fixture.request(4);
    assert_eq!(
        serde_json::from_slice::<Value>(&extracted).unwrap()["action"],
        "extracted"
    );
    assert_eq!(fixture.job.receipt["sourceArchive"]["complete"], true);
    assert_eq!(
        fixture.job.receipt["sourceArchive"]["extractionRecovery"],
        "completed"
    );
    assert_eq!(
        fixture.job.receipt["sourceArchive"]["transportRetries"],
        json!([{"offset":0,"attempt":1}])
    );
}

#[test]
fn artifact_publication_accepts_only_complete_checksummed_batches() {
    for valid in [true, false] {
        let mut fixture = Fixture::new("running");
        fixture.ready_helper();
        let data = b"fixture artifact";
        let digest = hex_digest(&Sha256::digest(data));
        let archive = json!({"bytes": data.len(), "sha256": if valid { digest.clone() } else { "0".repeat(64) }});
        fixture.guest(1, 0, &serde_json::to_vec(&archive).unwrap());
        fixture.guest(2, 0, format!("{}\n", STANDARD.encode(data)).as_bytes());
        let destination = fixture.job.directory.join("artifacts.zip");
        let result = fixture.windows.collect_archive(
            &mut fixture.job,
            &destination,
            archive::MAXIMUM_BYTES,
            Instant::now() + Duration::from_secs(10),
        );
        if valid {
            assert_eq!(result.unwrap(), Some(archive));
            assert_eq!(fs::read(destination).unwrap(), data);
        } else {
            assert!(result.unwrap_err().to_string().contains("checksum differs"));
            assert!(!destination.exists());
        }
    }
}

#[test]
fn cleanup_refuses_a_reused_pid_even_when_the_machine_reports_stopped() {
    for state in ["running", "stopped"] {
        let mut fixture = Fixture::new(state);
        fixture.own_running();
        fixture.job.receipt["vmProcess"]["identity"] = json!("previous process at the same PID");
        assert!(
            fixture
                .windows
                .cleanup(&mut fixture.job)
                .unwrap_err()
                .to_string()
                .contains("process ownership changed")
        );
        assert!(fixture.job.receipt.get("restoredBaseline").is_none());
        assert!(fixture.calls().iter().all(|call| call == "list"));
    }
}

#[test]
fn stopped_vm_is_restored_only_after_its_owned_process_exits() {
    let mut fixture = Fixture::new("stopped");
    fixture.job.receipt["vmIdentity"] = fixture.windows.identity(&fixture.details).unwrap();
    let mut process = Command::new("/bin/sleep").arg("2").spawn().unwrap();
    let pid = process.id();
    let process_identity::Observation::Identity(identity) =
        process_identity::observe(&pid.to_string(), true, Some(DEFAULT_TIMEOUT)).unwrap()
    else {
        panic!("fixture process could not be observed")
    };
    fixture.job.receipt["vmProcess"] = json!({"pid":pid,"identity":identity});
    fs::write(
        fixture.root.path().join("expect-absent-pid"),
        pid.to_string(),
    )
    .unwrap();
    let reaper = std::thread::spawn(move || process.wait().unwrap());
    fixture.windows.cleanup(&mut fixture.job).unwrap();
    reaper.join().unwrap();
    assert_eq!(
        fixture.job.receipt["restoredBaseline"],
        fixture.windows.baseline
    );
    assert_eq!(
        process_identity::observe(&pid.to_string(), true, Some(DEFAULT_TIMEOUT)).unwrap(),
        process_identity::Observation::Absent
    );
    let calls = fixture.calls();
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.as_str() == "snapshot-switch")
            .count(),
        1
    );
}

#[test]
fn rejected_stop_records_the_attempt_without_restoring_the_running_machine() {
    let mut fixture = Fixture::new("running");
    fixture.own_running();
    assert!(fixture.windows.cleanup(&mut fixture.job).is_err());
    assert_eq!(
        fixture.job.receipt["windowsStopAttempt"],
        json!({"outcome":"exit", "exitStatus":90})
    );
    assert!(fixture.job.receipt.get("restoredBaseline").is_none());
    let calls = fixture.calls();
    assert_eq!(
        calls.iter().filter(|call| call.as_str() == "stop").count(),
        1
    );
    assert!(!calls.iter().any(|call| call == "snapshot-switch"));
}
