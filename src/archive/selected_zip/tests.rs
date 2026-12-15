use super::write;
use crate::archive::hex_digest;
use crate::archive::test_support::TestRoot;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use zip::ZipArchive;

const LIMIT: u64 = 64 * 1024;

fn digest(bytes: &[u8]) -> String {
    hex_digest(&Sha256::digest(bytes))
}

fn member(name: &str, contents: &[u8]) -> Value {
    json!({"name": name, "sha256": digest(contents)})
}

fn alias(source: &Path, name: &str, contents: &[u8]) -> Value {
    json!({"source": source, "name": name, "sha256": digest(contents)})
}

fn request(root: &Path, members: &[Value], aliases: &[Value]) -> Vec<u8> {
    let mut plan = json!({"root": root, "members": members});
    if !aliases.is_empty() {
        plan["aliases"] = json!(aliases);
    }
    serde_json::to_vec(&plan).unwrap()
}

#[test]
fn writes_exact_members_in_deterministic_order_and_reports_the_stream() {
    let root = TestRoot::new();
    let source = root.0.join("source");
    let metadata = root.0.join("staged-metadata");
    let details = root.0.join("staged-details");
    fs::create_dir_all(source.join("tests/output")).unwrap();
    fs::write(source.join("tests/output/run"), b"script").unwrap();
    fs::set_permissions(
        source.join("tests/output/run"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(source.join("tests/output/blank"), []).unwrap();
    fs::write(source.join("tests/output/ignored"), b"unselected").unwrap();
    fs::write(&metadata, b"{}").unwrap();
    fs::write(&details, b"details").unwrap();

    let mut members = [
        member("tests/output/run", b"script"),
        member("tests/output/blank", b""),
    ];
    let mut aliases = [
        alias(&details, "verification.txt", b"details"),
        alias(&metadata, "manifest.json", b"{}"),
    ];
    let mut captured = Vec::new();
    let receipt = write(
        request(&source, &members, &aliases).as_slice(),
        &mut captured,
        LIMIT,
    )
    .unwrap();
    assert_eq!(receipt.bytes, captured.len() as u64);
    assert_eq!(receipt.sha256, digest(&captured));

    members.reverse();
    aliases.reverse();
    let mut repeated = Vec::new();
    write(
        request(&source, &members, &aliases).as_slice(),
        &mut repeated,
        LIMIT,
    )
    .unwrap();
    assert_eq!(repeated, captured);

    let mut archive = ZipArchive::new(Cursor::new(captured)).unwrap();
    let expected = [
        ("manifest.json", b"{}".as_slice()),
        ("tests/output/blank", b"".as_slice()),
        ("tests/output/run", b"script".as_slice()),
        ("verification.txt", b"details".as_slice()),
    ];
    assert_eq!(archive.len(), expected.len());
    for (index, (name, contents)) in expected.into_iter().enumerate() {
        let mut entry = archive.by_index(index).unwrap();
        assert_eq!(entry.name().unwrap(), name);
        assert_eq!(entry.unix_mode(), Some(0o100600));
        let mut actual = Vec::new();
        entry.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, contents);
    }
}

#[test]
fn denies_unsafe_or_conflicting_windows_aliases() {
    let root = TestRoot::new();
    fs::create_dir(root.0.join("Output")).unwrap();
    fs::write(root.0.join("Output/café"), b"payload").unwrap();
    let staged = root.0.join("staged");
    fs::write(&staged, b"metadata").unwrap();
    let members = [member("Output/café", b"payload")];

    for name in [
        "/absolute",
        "../escape",
        "a//b",
        "a\\b",
        "AUX.txt",
        "trailing.",
        "Output/café",
        "Output/CAFÉ",
        "Output/cafe\u{301}",
        "output/another-file",
        "Output/café/child",
        "Output",
    ] {
        let aliases = [alias(&staged, name, b"metadata")];
        let plan = request(&root.0, &members, &aliases);
        assert!(write(plan.as_slice(), io::sink(), LIMIT).is_err(), "{name}");
    }
}

#[test]
fn requires_regular_unlinked_sources_and_matching_digests() {
    let root = TestRoot::new();
    fs::create_dir(root.0.join("real")).unwrap();
    fs::write(root.0.join("real/payload"), b"contents").unwrap();
    symlink("real/payload", root.0.join("file-link")).unwrap();
    symlink("real", root.0.join("directory-link")).unwrap();
    fs::write(root.0.join("shared"), b"contents").unwrap();
    fs::hard_link(root.0.join("shared"), root.0.join("hard-link")).unwrap();

    for (name, contents) in [
        ("real", b"contents".as_slice()),
        ("file-link", b"contents".as_slice()),
        ("directory-link/payload", b"contents".as_slice()),
        ("hard-link", b"contents".as_slice()),
        ("real/payload", b"different digest".as_slice()),
    ] {
        let plan = request(&root.0, &[member(name, contents)], &[]);
        assert!(write(plan.as_slice(), io::sink(), LIMIT).is_err(), "{name}");
    }

    let members = [member("real/payload", b"contents")];
    for name in [
        "file-link",
        "directory-link/payload",
        "hard-link",
        "real/payload",
    ] {
        let aliases = [alias(&root.0.join(name), "staged", b"contents")];
        let plan = request(&root.0, &members, &aliases);
        assert!(write(plan.as_slice(), io::sink(), LIMIT).is_err(), "{name}");
    }
}

#[test]
fn limits_the_number_of_independent_aliases() {
    let root = TestRoot::new();
    fs::write(root.0.join("payload"), b"contents").unwrap();
    let aliases = ["a", "b", "c"].map(|name| {
        let path = root.0.join(name);
        fs::write(&path, b"details").unwrap();
        alias(&path, name, b"details")
    });
    let plan = request(&root.0, &[member("payload", b"contents")], &aliases);
    assert!(write(plan.as_slice(), io::sink(), LIMIT).is_err());
}

#[test]
fn bounds_the_combined_expanded_size_before_writing() {
    let root = TestRoot::new();
    let staged = root.0.join("staged");
    let contents = vec![0; 40 * 1024];
    fs::write(root.0.join("payload"), &contents).unwrap();
    fs::write(&staged, &contents).unwrap();
    let plan = request(
        &root.0,
        &[member("payload", &contents)],
        &[alias(&staged, "metadata", &contents)],
    );
    let mut output = Vec::new();
    assert!(write(plan.as_slice(), &mut output, LIMIT).is_err());
    assert!(output.is_empty());
}

#[test]
fn bounds_the_serialized_zip_independently_of_member_sizes() {
    let root = TestRoot::new();
    fs::write(root.0.join("payload"), b"small").unwrap();
    let plan = request(&root.0, &[member("payload", b"small")], &[]);
    let receipt = write(plan.as_slice(), io::sink(), LIMIT).unwrap();
    let mut output = Vec::new();
    let limit = receipt.bytes - 1;
    assert!(write(plan.as_slice(), &mut output, limit).is_err());
    assert!(output.len() as u64 <= limit);
}

#[test]
fn detects_a_selected_path_replaced_during_streaming() {
    struct OnFirstWrite<F>(Option<F>);

    impl<F: FnOnce()> Write for OnFirstWrite<F> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if !bytes.is_empty()
                && let Some(trigger) = self.0.take()
            {
                trigger();
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let root = TestRoot::new();
    let path = root.0.join("payload");
    fs::write(&path, b"same contents").unwrap();
    let plan = request(&root.0, &[member("payload", b"same contents")], &[]);
    let mut output = OnFirstWrite(Some(|| {
        fs::rename(&path, root.0.join("original")).unwrap();
        fs::write(&path, b"same contents").unwrap();
    }));
    let result = write(plan.as_slice(), &mut output, LIMIT);
    assert!(output.0.is_none());
    assert!(result.is_err());
}
