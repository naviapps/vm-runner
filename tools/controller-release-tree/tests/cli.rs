use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

mod support;

use support::{ReleaseFixture, TemporaryDirectory, require_success};

fn fingerprint(fixture: &ReleaseFixture) -> Output {
    Command::new(env!("CARGO_BIN_EXE_controller-release-tree"))
        .arg("fingerprint")
        .arg(&fixture.repo)
        .arg(&fixture.commit)
        .arg(&fixture.release)
        .output()
        .unwrap()
}

#[test]
fn fingerprint_cli_emits_a_receipt_digest_only_after_verifying_the_tree() {
    let fixture = ReleaseFixture::new();
    let output = fingerprint(&fixture);
    assert_eq!(output.status.code(), Some(0), "{:?}", output.stderr);
    assert_eq!(
        output.stdout,
        b"cc9f71e56f42692ceab8b34226e6c3ed74f8db60b89d3ddd7fbfb6f0a5d372de\n"
    );
    assert!(output.stderr.is_empty());

    // A changed non-Python file cannot alter the module digest, but must block it.
    fs::write(
        fixture.release.join("run.sh"),
        b"changed outside the modules\n",
    )
    .unwrap();
    let output = fingerprint(&fixture);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"Release file differs from Git: run.sh\n");
}

struct ControllerArchive {
    _temporary: TemporaryDirectory,
    root: PathBuf,
    repository: PathBuf,
    revision: String,
    release: PathBuf,
    staged_fingerprint: String,
}

impl ControllerArchive {
    fn new() -> Self {
        let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let revision = require_success(
            Command::new("git")
                .arg("-C")
                .arg(&repository)
                .args(["rev-parse", "--verify", "HEAD^{commit}"])
                .env_clear()
                .env("PATH", env::var_os("PATH").unwrap())
                .output()
                .unwrap(),
        );
        let revision = std::str::from_utf8(&revision).unwrap().trim().to_owned();
        let temporary = TemporaryDirectory::new();
        let root = temporary.0.canonicalize().unwrap();
        let releases = root.join("releases");
        fs::create_dir(&releases).unwrap();
        let mut fixture = Self {
            _temporary: temporary,
            root,
            repository,
            release: releases.join(&revision),
            revision,
            staged_fingerprint: String::new(),
        };
        let output = fixture.tree("stage-with-fingerprint", &releases);
        let (archive, fingerprint) = std::str::from_utf8(&output)
            .unwrap()
            .trim_end()
            .split_once(' ')
            .unwrap();
        assert_eq!(archive.len(), 64);
        let staged = releases.join(format!("{}.tar", fixture.revision));
        let checked = require_success(
            Command::new("shasum")
                .args(["-a", "256"])
                .arg(staged)
                .output()
                .unwrap(),
        );
        assert_eq!(archive.as_bytes(), &checked[..64]);
        fixture.staged_fingerprint = format!("{fingerprint}\n");
        fixture
    }

    fn tree(&self, operation: &str, path: &Path) -> Vec<u8> {
        require_success(
            Command::new(env!("CARGO_BIN_EXE_controller-release-tree"))
                .arg(operation)
                .arg(&self.repository)
                .arg(&self.revision)
                .arg(path)
                .output()
                .unwrap(),
        )
    }

    fn write_config(&self) -> PathBuf {
        let config = self.root.join("configuration with spaces.toml");
        fs::write(
            &config,
            format!(
                "[host]\nstate = {:?}\ntart_home = {:?}\ntart = \"/usr/bin/false\"\n[repositories]\n[runner]\n[profiles]\n",
                self.root.join("state"),
                self.root.join("tart"),
            ),
        )
        .unwrap();
        config
    }

    fn python_command(&self, executable: &Path) -> Command {
        let mut command = Command::new(executable);
        command
            .env_clear()
            .env("PATH", env::var_os("PATH").unwrap())
            .env("HOME", &self.root)
            .current_dir(&self.release);
        command
    }
}

fn assert_idle_switch_guard_requires_terminal(fixture: &ControllerArchive, config: &Path) {
    let missing = fixture.root.join("missing.toml");
    let malformed = fixture.root.join("malformed.toml");
    fs::write(&malformed, "[host\n").unwrap();

    for config in [config, &missing, &malformed] {
        let output = fixture
            .python_command(Path::new("python3"))
            .args([
                "-B",
                "-s",
                "-m",
                "tools.controller_release",
                "hold-idle",
                "--config",
            ])
            .arg(config)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{config:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{config:?}: {output:?}");
        assert!(
            output
                .stderr
                .ends_with(b"The idle-switch guard needs an interactive terminal\n"),
            "{config:?}: {output:?}"
        );
        assert!(!fixture.root.join("state").exists());
        assert!(!fixture.root.join("tart").exists());
    }
}

#[test]
fn staged_controller_preserves_fingerprint_launch_and_idle_guard_behavior() {
    let fixture = ControllerArchive::new();
    let environment = fixture.root.join("environment");
    let config = fixture.write_config();
    require_success(
        fixture
            .python_command(Path::new("python3"))
            .args(["-I", "-B", "-m", "venv", "--without-pip"])
            .arg(&environment)
            .output()
            .unwrap(),
    );
    let python = environment.join("bin/python");
    assert!(fs::symlink_metadata(&python).unwrap().is_symlink());
    let plist = fixture.root.join("controller.plist");
    fs::write(
        &plist,
        require_success(
            fixture
                .python_command(&python)
                .args(["-B", "-m", "vm_runner", "--config"])
                .arg(&config)
                .arg("launch-agent")
                .output()
                .unwrap(),
        ),
    )
    .unwrap();

    let fields = require_success(
        fixture
            .python_command(&python)
            .args([
                "-I",
                "-B",
                "-c",
                r#"
import plistlib, sys
with open(sys.argv[1], "rb") as stream:
    agent = plistlib.load(stream)
fields = [agent["WorkingDirectory"], *agent["ProgramArguments"]]
sys.stdout.buffer.write("\0".join(fields).encode())
"#,
            ])
            .arg(&plist)
            .output()
            .unwrap(),
    );
    let fields = std::str::from_utf8(&fields).unwrap();
    let arguments: Vec<_> = fields.split('\0').collect();
    assert_eq!(
        arguments,
        [
            fixture.release.to_str().unwrap(),
            python.to_str().unwrap(),
            "-B",
            "-m",
            "vm_runner",
            "--config",
            config.to_str().unwrap(),
            "serve",
        ]
    );
    let help = require_success(
        fixture
            .python_command(Path::new(arguments[1]))
            .current_dir(arguments[0])
            .args(&arguments[2..])
            .arg("--help")
            .output()
            .unwrap(),
    );
    assert!(std::str::from_utf8(&help).unwrap().contains("--once"));
    let runtime_digest = require_success(
        fixture.python_command(&python)
            .args([
                "-B",
                "-c",
                "from vm_runner.state import controller_fingerprint; print(controller_fingerprint())",
            ])
            .output()
            .unwrap(),
    );
    assert!(!fixture.root.join("state").exists());
    assert_idle_switch_guard_requires_terminal(&fixture, &config);
    assert_eq!(fixture.staged_fingerprint.as_bytes(), runtime_digest);
    // The fingerprint command also verifies that the archived commands left the release intact.
    assert_eq!(
        fixture.tree("fingerprint", &fixture.release),
        runtime_digest
    );
}
