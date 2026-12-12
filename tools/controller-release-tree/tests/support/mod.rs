use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) struct TemporaryDirectory(pub(crate) PathBuf);

impl TemporaryDirectory {
    pub(crate) fn new() -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        loop {
            let directory = std::env::temp_dir().join(format!(
                "vm-runner-release-tree-test-{}-{}",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&directory) {
                Ok(()) => return Self(directory),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("Could not create a fixture directory: {error}"),
            }
        }
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) struct ReleaseFixture {
    pub(crate) temporary: TemporaryDirectory,
    pub(crate) repo: PathBuf,
    pub(crate) release: PathBuf,
    pub(crate) commit: String,
}

impl ReleaseFixture {
    pub(crate) fn new() -> Self {
        let temporary = TemporaryDirectory::new();
        let repo = temporary.0.join("source repo");
        let release = temporary.0.join("staged release");
        fs::create_dir(&repo).unwrap();
        fs::create_dir(&release).unwrap();
        let mut fixture = Self {
            temporary,
            repo,
            release,
            commit: String::new(),
        };
        fixture.git(&["init", "--quiet", "--template=", "--object-format=sha1"]);
        fs::create_dir(fixture.repo.join("vm_runner")).unwrap();
        fs::write(fixture.repo.join("vm_runner/__init__.py"), []).unwrap();
        fs::write(
            fixture.repo.join("vm_runner/controller.py"),
            b"raise AssertionError('candidate code must not be imported')\n",
        )
        .unwrap();
        fs::write(fixture.repo.join("release notes.txt"), b"Fixture notes\n").unwrap();
        let script = fixture.repo.join("run.sh");
        fs::write(&script, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        fixture.commit = fixture.record_commit();

        let archive = fixture.temporary.0.join("release.tar");
        fixture.git(&[
            "archive",
            "--format=tar",
            "--output",
            archive.to_str().unwrap(),
            &fixture.commit,
        ]);
        require_success(
            Command::new("tar")
                .arg("-xf")
                .arg(&archive)
                .arg("-C")
                .arg(&fixture.release)
                .output()
                .unwrap(),
        );
        fixture
    }

    pub(crate) fn git(&self, arguments: &[&str]) -> Vec<u8> {
        let mut command = Command::new("git");
        command
            .arg("-C")
            .arg(&self.repo)
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.fileMode=true",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "user.name=Release Fixture",
                "-c",
                "user.email=fixture@example.invalid",
            ])
            .args(arguments)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_COUNT", "0");
        for key in [
            "GIT_DIR",
            "GIT_COMMON_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        ] {
            command.env_remove(key);
        }
        require_success(command.output().unwrap())
    }

    pub(crate) fn record_commit(&self) -> String {
        self.git(&["add", "."]);
        self.git(&["commit", "--quiet", "-m", "Fixture"]);
        String::from_utf8(self.git(&["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned()
    }
}

pub(crate) fn require_success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}
