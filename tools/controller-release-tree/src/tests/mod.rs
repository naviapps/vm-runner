use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;

use super::{controller_fingerprint, stage::stage_release, verify_tree};

#[path = "../../tests/support/mod.rs"]
mod support;

use support::{ReleaseFixture, require_success};

impl ReleaseFixture {
    fn verify(&self) -> Result<PathBuf, String> {
        verify_tree(&self.repo, &self.commit, &self.release)
    }
}

fn assert_rejected(result: Result<PathBuf, String>, message: &str) {
    let error = result.expect_err("Invalid staged release was accepted");
    assert!(error.contains(message), "{error}");
}

#[test]
fn keeps_blob_paths_and_hashes_paired_across_batches() {
    let fixture = ReleaseFixture::new();
    let directory = fixture.repo.join("long release paths");
    fs::create_dir(&directory).unwrap();
    let prefix = "a".repeat(230);
    for index in 0..150 {
        fs::write(
            directory.join(format!("{prefix}{index}")),
            index.to_string(),
        )
        .unwrap();
    }
    let special = "line\nbreak 日本語.txt";
    fs::write(directory.join(special), b"Distinct Git blob\n").unwrap();
    let commit = fixture.record_commit();
    let releases = fixture.temporary.0.join("private releases");
    fs::create_dir(&releases).unwrap();
    stage_release(&fixture.repo, &commit, &releases).unwrap();
    let release = releases.join(&commit);
    verify_tree(&fixture.repo, &commit, &release).unwrap();

    fs::write(
        release.join("long release paths").join(special),
        b"Replaced Git blob\n",
    )
    .unwrap();
    assert_rejected(
        verify_tree(&fixture.repo, &commit, &release),
        "Release file differs from Git: long release paths/line\nbreak 日本語.txt",
    );
}

#[test]
fn hashes_only_sorted_top_level_python_modules_in_the_controller_receipt_format() {
    let fixture = ReleaseFixture::new();
    let modules = fixture.release.join("vm_runner");
    fs::create_dir(modules.join("nested")).unwrap();
    for (name, body) in [
        ("文.py", b"UTF-8 filename\n".as_slice()),
        ("zzz.py", b"no trailing newline"),
        (".hidden.py", b"hidden\0module\n"),
        ("resources.toml", b"ignored"),
        ("uppercase.PY", b"ignored"),
        ("nested/not_a_top_level_module.py", b"ignored"),
    ] {
        fs::write(modules.join(name), body).unwrap();
    }
    assert_eq!(
        controller_fingerprint(&fixture.release).unwrap(),
        "5ed954b4e45b700f875295fa25904a74a6fad1e0393ca7f71e97403533f2a67c"
    );
}

#[test]
fn rejects_a_python_module_that_cannot_be_read() {
    let fixture = ReleaseFixture::new();
    fs::create_dir(fixture.release.join("vm_runner/directory.py")).unwrap();
    let error = controller_fingerprint(&fixture.release).unwrap_err();
    assert!(
        error.contains("Could not read the controller modules"),
        "{error}"
    );
}

#[test]
fn rejects_a_changed_blob_or_executable_bit() {
    let fixture = ReleaseFixture::new();
    let script = fixture.release.join("run.sh");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o644)).unwrap();
    assert_rejected(fixture.verify(), "differs from Git");

    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(&script, b"#!/bin/sh\nexit 1\n").unwrap();
    assert_rejected(fixture.verify(), "differs from Git");
}

#[test]
fn rejects_linked_release_roots_and_unexpected_entries() {
    let fixture = ReleaseFixture::new();
    let linked = fixture.release.with_file_name("linked release");
    symlink(&fixture.release, &linked).unwrap();
    for alias in [&linked, &linked.join(".")] {
        assert_rejected(
            verify_tree(&fixture.repo, &fixture.commit, alias),
            "ordinary directory",
        );
    }

    let extra = fixture.release.join("unexpected");
    symlink(fixture.release.join("run.sh"), &extra).unwrap();
    assert_rejected(fixture.verify(), "Unexpected release entry");
    fs::remove_file(&extra).unwrap();
    fs::create_dir(&extra).unwrap();
    assert_rejected(fixture.verify(), "Unexpected release entry");
}

#[test]
fn rejects_a_link_in_place_of_an_expected_file() {
    let fixture = ReleaseFixture::new();
    let expected = fixture.release.join("run.sh");
    let counterpart = fixture.repo.join("run.sh");
    fs::remove_file(&expected).unwrap();
    symlink(counterpart, expected).unwrap();
    assert_rejected(fixture.verify(), "Unexpected release entry");
}

#[test]
fn rejects_missing_entries_and_noncanonical_revisions() {
    let fixture = ReleaseFixture::new();
    for revision in ["HEAD", &fixture.commit[..9]] {
        assert_rejected(
            verify_tree(&fixture.repo, revision, &fixture.release),
            "full Git commit ID",
        );
    }
    fs::remove_file(fixture.release.join("run.sh")).unwrap();
    assert_rejected(fixture.verify(), "files are missing");
}

#[test]
fn rejects_a_symlink_tracked_in_git() {
    let fixture = ReleaseFixture::new();
    symlink("run.sh", fixture.repo.join("tracked link")).unwrap();
    let commit = fixture.record_commit();
    assert_rejected(
        verify_tree(&fixture.repo, &commit, &fixture.release),
        "non-file Git entry",
    );
}

#[test]
fn stages_the_original_git_archive_and_private_tree() {
    let fixture = ReleaseFixture::new();
    let releases = fixture.temporary.0.join("private releases");
    fs::create_dir(&releases).unwrap();
    let (digest, _) = stage_release(&fixture.repo, &fixture.commit, &releases).unwrap();
    let archive = releases.join(format!("{}.tar", fixture.commit));
    let release = releases.join(&fixture.commit);
    assert_eq!(
        fs::read(&archive).unwrap(),
        fs::read(fixture.temporary.0.join("release.tar")).unwrap()
    );
    let checksum = require_success(
        Command::new("/usr/bin/shasum")
            .args(["-a", "256"])
            .arg(&archive)
            .output()
            .unwrap(),
    );
    assert_eq!(digest.as_bytes(), &checksum[..64]);
    for (path, mode) in [
        (archive, 0o600),
        (release.clone(), 0o700),
        (release.join("vm_runner"), 0o700),
        (release.join("vm_runner/controller.py"), 0o600),
        (release.join("run.sh"), 0o700),
    ] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            mode
        );
    }
    assert_eq!(
        verify_tree(&fixture.repo, &fixture.commit, &release).unwrap(),
        release.canonicalize().unwrap()
    );
}

#[test]
fn rejects_invalid_stage_inputs_before_writing() {
    let fixture = ReleaseFixture::new();
    let releases = fixture.temporary.0.join("private releases");
    fs::create_dir(&releases).unwrap();
    let linked = releases.with_file_name("linked releases");
    symlink(&releases, &linked).unwrap();
    let short_commit = &fixture.commit[..9];
    for (commit, parent, reason) in [
        (short_commit, &releases, "full Git commit ID"),
        (&fixture.commit, &linked, "ordinary directory"),
    ] {
        let error = stage_release(&fixture.repo, commit, parent).unwrap_err();
        assert!(error.contains(reason), "{error}");
    }
    symlink("run.sh", fixture.repo.join("tracked link")).unwrap();
    let commit = fixture.record_commit();
    let error = stage_release(&fixture.repo, &commit, &releases).unwrap_err();
    assert!(error.contains("non-file Git entry"), "{error}");
    assert_eq!(fs::read_dir(releases).unwrap().count(), 0);
}

#[test]
fn preserves_an_existing_archive_and_release() {
    let fixture = ReleaseFixture::new();
    let releases = fixture.temporary.0.join("private releases");
    fs::create_dir(&releases).unwrap();
    let archive = releases.join(format!("{}.tar", fixture.commit));
    let release = releases.join(&fixture.commit);

    let unrelated_archive = releases.join("old archive");
    fs::write(&unrelated_archive, b"saved archive").unwrap();
    symlink(&unrelated_archive, &archive).unwrap();
    let error = stage_release(&fixture.repo, &fixture.commit, &releases).unwrap_err();
    assert!(error.contains("archive already exists"), "{error}");
    assert_eq!(fs::read(&unrelated_archive).unwrap(), b"saved archive");
    assert!(!release.exists());

    fs::remove_file(&archive).unwrap();
    fs::create_dir(&release).unwrap();
    fs::write(release.join("saved"), b"saved release").unwrap();
    let error = stage_release(&fixture.repo, &fixture.commit, &releases).unwrap_err();
    assert!(error.contains("new release directory"), "{error}");
    assert_eq!(fs::read(release.join("saved")).unwrap(), b"saved release");
    assert!(!archive.exists());
}

#[test]
fn reports_no_digest_when_archive_attributes_omit_a_tracked_file() {
    let fixture = ReleaseFixture::new();
    let releases = fixture.temporary.0.join("private releases");
    fs::create_dir(&releases).unwrap();
    fs::write(
        fixture.repo.join(".gitattributes"),
        b"run.sh export-ignore\n",
    )
    .unwrap();
    let commit = fixture.record_commit();
    let error = stage_release(&fixture.repo, &commit, &releases).unwrap_err();
    assert!(error.contains("files are missing"), "{error}");
}

#[test]
fn stage_and_verification_use_the_commit_bytes_despite_local_replace_refs() {
    let fixture = ReleaseFixture::new();
    let releases = fixture.temporary.0.join("private releases");
    fs::create_dir(&releases).unwrap();
    fs::write(fixture.repo.join("run.sh"), b"#!/bin/sh\nexit 42\n").unwrap();
    let replacement = fixture.record_commit();
    fixture.git(&["replace", &fixture.commit, &replacement]);

    stage_release(&fixture.repo, &fixture.commit, &releases).unwrap();
    assert_eq!(
        fs::read(releases.join(&fixture.commit).join("run.sh")).unwrap(),
        b"#!/bin/sh\n"
    );
    fixture.verify().unwrap();
}
