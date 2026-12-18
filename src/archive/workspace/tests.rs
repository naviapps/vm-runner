use super::*;
use crate::archive::test_support::TestRoot;
use std::fs;
use std::os::unix::fs::symlink;
use std::process::Command;

const LIMIT: u64 = 64 * 1024;

#[test]
fn workspace_rejects_same_bytes_replacement_during_streaming() {
    struct ReplaceOnFileHeader<'a>(Option<(&'a Path, &'a Path)>);

    impl Write for ReplaceOnFileHeader<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if (bytes.starts_with(b"source/body.txt\0") || bytes.starts_with(b"PK\x03\x04"))
                && let Some((original, replacement)) = self.0.take()
            {
                fs::rename(replacement, original)?;
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let root = TestRoot::new();
    let original = root.0.join("body.txt");
    let replacement = root.0.join("replacement");
    for (kind, format) in [(Kind::Tar, "tar"), (Kind::Zip, "zip")] {
        fs::write(&original, b"data").unwrap();
        fs::write(&replacement, b"data").unwrap();
        let mut output = ReplaceOnFileHeader(Some((&original, &replacement)));
        let source = open_root(&root.0).unwrap();
        let member = SourceMember::open(&source, "body.txt").unwrap();
        let files = BTreeMap::from([(
            "body.txt".into(),
            capture_member(member, LIMIT, None).unwrap(),
        )]);
        let capture = Capture {
            files,
            ..Capture::default()
        };
        let mut selection = Vec::new();
        select(&capture.files, kind, &mut selection).unwrap();
        let directories = check_links(&capture.files).unwrap();
        let members = match kind {
            Kind::Tar => ArchiveMembers::Tar(directories),
            Kind::Zip => ArchiveMembers::Zip,
        };
        let error = write(
            &source,
            &capture,
            &selection,
            members,
            None,
            &mut output,
            LIMIT,
        )
        .unwrap_err();
        assert!(output.0.is_none(), "{format}: did not replace the file");
        assert!(
            error.to_string().contains("file metadata changed"),
            "{format}: {error}"
        );
    }
}

fn fixture_git(root: &Path, arguments: &[&str]) {
    let result = Command::new("/usr/bin/git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "VM Runner")
        .env("GIT_AUTHOR_EMAIL", "runner@example.invalid")
        .env("GIT_COMMITTER_NAME", "VM Runner")
        .env("GIT_COMMITTER_EMAIL", "runner@example.invalid")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn repository() -> (TestRoot, Request) {
    let root = TestRoot::new();
    fixture_git(&root.0, &["init", "--quiet", "--template="]);
    fs::write(root.0.join("tracked"), b"tracked").unwrap();
    fs::write(root.0.join("missing"), b"tracked").unwrap();
    fs::write(root.0.join(".gitignore"), format!("/{SELECTION_NAME}\n")).unwrap();
    fixture_git(&root.0, &["add", "."]);
    fixture_git(&root.0, &["commit", "-qm", "fixture"]);
    let metadata = root.0.metadata().unwrap();
    let request = Request {
        root: (metadata.dev(), metadata.ino()),
        expect_content_sha256: None,
        expect_snapshot_sha256: None,
        source_manifest: None,
    };
    (root, request)
}

fn captured(path: &Path, request: &Request) -> Observation {
    capture(
        path,
        &checked_root(path, request.root).unwrap(),
        request.root,
        LIMIT,
    )
    .unwrap()
}

fn named_link(path: &Path, target: &str) {
    if path.is_symlink() {
        fs::remove_file(path).unwrap();
    }
    symlink(target, path).unwrap();
}

#[test]
fn snapshot_independently_confirms_source_bytes_and_links() {
    for mutate_link in [false, true] {
        let (root, request) = repository();
        let link = root.0.join("alias");
        named_link(&link, "tracked");
        let first = captured(&root.0, &request);
        if mutate_link {
            named_link(&link, "missing");
        } else {
            fs::write(root.0.join("tracked"), b"changed").unwrap();
        }
        let second = observe(
            &root.0,
            &checked_root(&root.0, request.root).unwrap(),
            request.root,
            &first.boundary,
            LIMIT,
            None,
        )
        .unwrap();
        assert!(
            confirm(&first.capture, &second)
                .unwrap_err()
                .to_string()
                .contains("Source changed while snapshotting")
        );
    }
}

#[test]
fn archive_rejects_mutated_selected_files_or_missing_members() {
    for kind in [Kind::Tar, Kind::Zip] {
        for (member, diagnostic) in [
            ("contents", "Source archive file contents changed"),
            ("pins", "Source archive file contents changed"),
            ("mode", "Source archive file metadata changed"),
            ("link", "Source archive link changed"),
            ("missing", "Missing workspace source appeared"),
        ] {
            let (root, mut request) = repository();
            if member == "pins" {
                request.source_manifest = Some("tracked".into());
            }
            let framework = root.0.join("F.framework");
            fs::create_dir(&framework).unwrap();
            let link = framework.join("alias");
            named_link(&link, "../tracked");
            fs::remove_file(root.0.join("missing")).unwrap();
            let first = captured(&root.0, &request);
            let tracked = root.0.join("tracked");
            match member {
                "contents" | "pins" => fs::write(tracked, b"changed").unwrap(),
                "mode" => {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(tracked, fs::Permissions::from_mode(0o755)).unwrap();
                }
                "link" => named_link(&link, "../missing"),
                "missing" => fs::write(root.0.join("missing"), b"tracked").unwrap(),
                _ => unreachable!(),
            }
            let err =
                prepare_observed(&root.0, request, first, io::sink(), LIMIT, kind).unwrap_err();
            assert!(err.to_string().contains(diagnostic), "{member}: {err}");
        }
    }
}

#[test]
fn rejects_replaced_workspace_with_the_same_bytes_before_capture_or_archive() {
    let (root, request) = repository();
    let destination = root.0.join("checkout");
    fs::create_dir(&destination).unwrap();
    for item in [".git", "tracked", "missing", ".gitignore"] {
        fs::rename(root.0.join(item), destination.join(item)).unwrap();
    }
    let metadata = destination.metadata().unwrap();
    let request = Request {
        root: (metadata.dev(), metadata.ino()),
        ..request
    };
    let first = captured(&destination, &request);
    let previous = root.0.join("previous");
    fs::rename(&destination, &previous).unwrap();
    fs::create_dir(&destination).unwrap();
    for item in [".git", "tracked", "missing", ".gitignore"] {
        fs::rename(previous.join(item), destination.join(item)).unwrap();
    }
    let error = checked_root(&destination, request.root).unwrap_err();
    assert_eq!(
        error.to_string(),
        "Workspace source directory changed while capturing source"
    );
    let error =
        prepare_observed(&destination, request, first, io::sink(), LIMIT, Kind::Tar).unwrap_err();
    assert_eq!(
        error.to_string(),
        "Workspace source directory changed while capturing source"
    );
}

#[test]
fn archive_confirms_git_selection_and_ownership_after_writing() {
    struct WriteOnFlush<'a>(Option<&'a Path>);

    impl Write for WriteOnFlush<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if let Some(path) = self.0.take() {
                fs::write(path, b"changed during archive")?;
            }
            Ok(())
        }
    }

    for (name, diagnostic) in [
        ("new", "Git selection or source directory changed"),
        (SELECTION_NAME, "workspace ownership record"),
    ] {
        let (root, request) = repository();
        let first = captured(&root.0, &request);
        let path = root.0.join(name);
        let err = prepare_observed(
            &root.0,
            request,
            first,
            WriteOnFlush(Some(&path)),
            LIMIT,
            Kind::Tar,
        )
        .unwrap_err();
        assert!(err.to_string().contains(diagnostic), "{name}: {err}");
    }
}

#[test]
fn rejects_ambiguous_link_parents_and_archive_paths() {
    let (root, request) = repository();
    let mut first = captured(&root.0, &request);
    let member = || {
        capture_member(
            SourceMember::open(&checked_root(&root.0, request.root).unwrap(), "tracked").unwrap(),
            LIMIT,
            None,
        )
        .unwrap()
    };
    first.capture.files.insert("tracked/file".into(), member());
    let err = check_links(&first.capture.files).unwrap_err();
    assert!(err.to_string().contains("symlink parent"));
    first.capture.files.remove("tracked/file");
    for names in [("Report", "report"), ("café", "cafe\u{301}")] {
        first
            .capture
            .files
            .insert(format!("{}/file", names.0), member());
        first
            .capture
            .files
            .insert(format!("{}/file", names.1), member());
        let root = checked_root(&root.0, request.root).unwrap();
        let mut selection = Vec::new();
        select(&first.capture.files, Kind::Tar, &mut selection).unwrap();
        let directories = check_links(&first.capture.files).unwrap();
        let err = write(
            &root,
            &first.capture,
            &selection,
            ArchiveMembers::Tar(directories),
            None,
            Vec::new(),
            LIMIT,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("archive has ambiguous member names")
        );
        first.capture.files.remove(&format!("{}/file", names.0));
        first.capture.files.remove(&format!("{}/file", names.1));
    }
}

#[test]
fn relative_links_resolve_admitted_parents_and_reject_reserved_target_components() {
    let name = "folder/lease.json/nested/alias";
    reject_private_name(name).unwrap();
    assert_eq!(
        link_target(name, "../target").unwrap(),
        ["folder", "lease.json", "target"]
    );
    for target in [
        "../LeAsE.JsOn/target",
        "../.source-upload.json/target",
        "../.VM-RUNNER-SOURCE-FILES.JSON/target",
    ] {
        let error = link_target(name, target).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Source collides with a workspace ownership record"
        );
    }
}

#[test]
fn manifest_matches_existing_ascii_wire_format_and_bounds() {
    let (root, request) = repository();
    let member = || {
        capture_member(
            SourceMember::open(&checked_root(&root.0, request.root).unwrap(), "tracked").unwrap(),
            LIMIT,
            None,
        )
        .unwrap()
    };
    let files = BTreeMap::from([
        ("ASCII\u{7f}text".into(), member()),
        ("café".into(), member()),
        ("🤞".into(), member()),
        ("quote \"".into(), member()),
    ]);
    let mut selection = Vec::new();
    let (record, omitted) = select(&files, Kind::Tar, &mut selection).unwrap();
    assert!(omitted.is_empty());
    assert_eq!(
        selection,
        b"{\"version\":1,\"files\":[\"ASCII\\u007ftext\",\"caf\\u00e9\",\"quote \\\"\",\"\\ud83e\\udd1e\"]}\n"
    );
    assert_eq!(record["sha256"], hex_digest(&Sha256::digest(&selection)));
    assert_eq!(record["bytes"], selection.len());
    assert_eq!(select(&files, Kind::Tar, io::sink()).unwrap().0, record);

    let long_component = "a".repeat(1024);
    let too_many_bytes = (0..16384)
        .map(|i| (format!("{i}/{long_component}"), member()))
        .collect();
    assert_eq!(
        select(&too_many_bytes, Kind::Tar, io::sink())
            .unwrap_err()
            .to_string(),
        "Source file selection exceeds size limit",
    );
}

#[test]
fn provenance_expectations_and_pin_admission_precede_archive_bytes() {
    let (root, request) = repository();
    let expected = "a".repeat(64);
    let mut archive = Vec::new();
    for (content, snapshot, source_manifest, diagnostic) in [
        (
            Some(expected.clone()),
            None,
            None,
            "Workspace content SHA-256 differs",
        ),
        (
            None,
            Some(expected.clone()),
            None,
            "Workspace snapshot SHA-256 differs",
        ),
        (
            None,
            None,
            Some("never-selected".into()),
            "Source manifest must be a selected regular file",
        ),
    ] {
        let first = captured(&root.0, &request);
        let candidate = Request {
            expect_content_sha256: content,
            expect_snapshot_sha256: snapshot,
            source_manifest,
            ..request
        };
        let error = prepare_observed(&root.0, candidate, first, &mut archive, LIMIT, Kind::Tar)
            .unwrap_err();
        assert!(archive.is_empty());
        assert!(error.to_string().contains(diagnostic), "{error}");
    }
}
