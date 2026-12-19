#![cfg(unix)]

use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

const RUNNER: &str = env!("CARGO_BIN_EXE_vm-runner");
const RECEIPT: &str = env!("CARGO_BIN_EXE_vm-runner-receipt");

fn run(root: &Path, arguments: &[&str]) -> Output {
    Command::new(RUNNER)
        .args(arguments)
        .current_dir(root)
        .env_clear()
        .env("HOME", root)
        .env("PATH", root.join("missing-host-tools"))
        .output()
        .unwrap()
}

#[test]
fn native_example_and_config_only_preflight_require_no_runtime_or_host_state() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let example = run(path, &["config-example"]);
    assert!(example.status.success(), "{:?}", example.stderr);
    assert_eq!(example.stdout, include_bytes!("../config.example.toml"));
    assert_eq!(fs::read_dir(path).unwrap().count(), 0);

    let config = path.join("local.toml");
    fs::write(&config, "[host]\nstate = \"~/state\"\n[profiles]\n").unwrap();
    let arguments = [
        "--config",
        config.to_str().unwrap(),
        "preflight",
        "--config-only",
    ];
    let result = run(path, &arguments);
    assert!(result.status.success(), "{:?}", result.stderr);
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap(),
        json!({"repositories": [], "profiles": []})
    );
    assert!(!path.join("state").exists());
    fs::write(&config, "[host]\nstate = \"relative\"\n[profiles]\n").unwrap();
    let rejected = run(path, &arguments);
    assert_eq!(rejected.status.code(), Some(2));
    assert!(rejected.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("host.state must be an absolute path")
    );
    assert!(!path.join("state").exists());
}

#[test]
fn native_launch_agent_uses_its_executable_and_explicit_environment() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("local.toml");
    fs::write(&config, "[host]\nstate = \"~/state\"\ntart_home = \"${TART_HOME}\"\nlaunch_agent_label = \"com.fixture.runner\"\n[profiles]\n").unwrap();
    let tart_home = root.path().join("external tart");
    let result = Command::new(RUNNER)
        .args(["--config", config.to_str().unwrap(), "launch-agent"])
        .env_clear()
        .env("HOME", root.path())
        .env("TART_HOME", &tart_home)
        .env("GH_TOKEN", "management-secret")
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result.stderr);
    assert!(!String::from_utf8_lossy(&result.stdout).contains("management-secret"));
    let agent: Value = plist::from_bytes(&result.stdout).unwrap();
    let executable = Path::new(RUNNER).canonicalize().unwrap();
    assert_eq!(
        agent["ProgramArguments"],
        json!([
            executable,
            "--config",
            config.canonicalize().unwrap(),
            "serve"
        ])
    );
    assert_eq!(
        agent["WorkingDirectory"],
        json!(executable.parent().unwrap())
    );
    assert_eq!(agent["Label"], "com.fixture.runner");
    assert_eq!(agent["EnvironmentVariables"]["TART_HOME"], json!(tart_home));
    assert_eq!(agent["EnvironmentVariables"].as_object().unwrap().len(), 2);
    assert_eq!(
        agent["StandardOutPath"],
        json!(root.path().join("Library/Logs/vm-runner/controller.log"))
    );
    assert!(!root.path().join("state").exists());
}

#[test]
fn native_host_operations_do_not_require_an_installed_interpreter() {
    let root = tempfile::tempdir().unwrap();
    let installation = root.path().join("installation/bin");
    let outside = root.path().join("outside");
    fs::create_dir_all(&installation).unwrap();
    fs::create_dir(&outside).unwrap();
    let executable = installation.join("vm-runner");
    let receipt = installation.join("vm-runner-receipt");
    fs::copy(RUNNER, &executable).unwrap();
    fs::copy(RECEIPT, &receipt).unwrap();
    let interpreter = installation.join("python");
    fs::write(&interpreter, "#!/bin/sh\nexit 23\n").unwrap();
    fs::set_permissions(&interpreter, fs::Permissions::from_mode(0o700)).unwrap();
    let config = root.path().join("config.toml");
    fs::write(&config, "[host]\nstate = \"~/state\"\n[profiles]\n").unwrap();
    let call = |arguments: &[&str]| {
        Command::new(&executable)
            .args(["--config", config.to_str().unwrap()])
            .args(arguments)
            .current_dir(&outside)
            .env_clear()
            .env("HOME", root.path())
            .env("PATH", root.path().join("missing-host-tools"))
            .output()
            .unwrap()
    };
    let help = call(&["--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("verify-workspace"));
    let companion = Command::new(&receipt)
        .arg("--tart-extractor-protocol")
        .current_dir(&outside)
        .env_clear()
        .env("HOME", root.path())
        .env("PATH", root.path().join("missing-host-tools"))
        .output()
        .unwrap();
    assert!(companion.status.success(), "{:?}", companion.stderr);
    assert!(
        String::from_utf8_lossy(&companion.stdout)
            .trim()
            .parse::<u32>()
            .unwrap()
            > 0
    );
    for arguments in [vec!["preflight"], vec!["recover"], vec!["serve", "--once"]] {
        let result = call(&arguments);
        assert!(
            result.status.success(),
            "{arguments:?}: {:?}",
            result.stderr
        );
    }
    let result = call(&["probe", "missing"]);
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("Unknown VM profile"));
    let guard = call(&["hold-idle"]);
    assert_eq!(guard.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&guard.stderr).contains("interactive terminal"));
    let queue = call(&["queue-status", "test/disabled", "1"]);
    assert_eq!(queue.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&queue.stderr).contains("Repository is not enabled"));

    let worker = fs::OpenOptions::new()
        .write(true)
        .open(root.path().join("state/controller.lock"))
        .unwrap();
    rustix::fs::flock(
        &worker,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )
    .unwrap();
    let blocked = call(&["serve", "--once"]);
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("owns this host: controller.lock"));
    let daemon = fs::OpenOptions::new()
        .write(true)
        .open(root.path().join("state/daemon.lock"))
        .unwrap();
    rustix::fs::flock(
        &daemon,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )
    .unwrap();
    let blocked = call(&["serve", "--once"]);
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("owns this host: daemon.lock"));
}
