#![cfg(unix)]

use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File, FileTimes, Metadata, Permissions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::SystemTime;
use tempfile::TempDir;

struct Workspace {
    _temporary: TempDir,
    root: PathBuf,
    input: PathBuf,
    output: PathBuf,
}

impl Workspace {
    fn new(data: &[u8]) -> Self {
        let temporary = TempDir::new().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let input = root.join("bin/launcher.gz");
        let output = root.join("launcher/tool");
        fs::create_dir(input.parent().unwrap()).unwrap();
        let output_parent = output.parent().unwrap();
        fs::create_dir(output_parent).unwrap();
        fs::set_permissions(output_parent, Permissions::from_mode(0o700)).unwrap();
        fs::write(&input, compress(data)).unwrap();
        Self {
            _temporary: temporary,
            root,
            input,
            output,
        }
    }

    fn restore(&self, size: usize, digest: &str) -> Output {
        restore(&self.input, &self.output, size, digest)
    }

    fn assert_no_output(&self) {
        assert_eq!(
            fs::read_dir(self.output.parent().unwrap()).unwrap().count(),
            0
        );
    }
}

fn restore(input: &Path, output: &Path, size: usize, digest: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"))
        .arg("restore-gzip")
        .arg(input)
        .arg(output)
        .arg(size.to_string())
        .arg(digest)
        .output()
        .unwrap()
}

fn capture(input: &Path, output: &Path, limit: u64, original: &Metadata) -> Output {
    let identity = json!([
        original.dev(),
        original.ino(),
        original.len(),
        original.mtime(),
        original.mtime_nsec(),
        original.ctime(),
        original.ctime_nsec(),
    ]);
    Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"))
        .arg("capture-gzip")
        .arg(input)
        .arg(output)
        .arg(limit.to_string())
        .arg(identity.to_string())
        .output()
        .unwrap()
}

fn compress(data: &[u8]) -> Vec<u8> {
    let mut member = GzEncoder::new(Vec::new(), Compression::fast());
    member.write_all(data).unwrap();
    member.finish().unwrap()
}

fn digest(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn publishes_verified_members_with_padding_and_mode_0700() {
    let fixture = Workspace::new(b"first");
    let mut archive = fs::read(&fixture.input).unwrap();
    archive.extend_from_slice(&compress(b""));
    archive.resize(archive.len() + 16 * 1024, 0);
    archive.extend_from_slice(&compress(b"second"));
    archive.extend_from_slice(&compress(b""));
    archive.extend_from_slice(&[0; 3]);
    fs::write(&fixture.input, archive).unwrap();

    let data = b"firstsecond";
    let result = fixture.restore(data.len(), &digest(data));
    assert!(result.status.success(), "{:?}", result);
    assert!(result.stdout.is_empty());
    assert_eq!(fs::read(&fixture.output).unwrap(), data);
    let mode = fs::metadata(&fixture.output).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o700);
}

#[test]
fn rejects_wrong_size_and_checksum_without_leaving_an_output() {
    let data = b"verified executable";
    let fixture = Workspace::new(data);
    let sha256 = digest(data);
    for (size, expected) in [
        (0, sha256.as_str()),
        (data.len() - 1, &sha256),
        (data.len() + 1, &sha256),
        (data.len(), &digest(b"wrong executable")),
        (data.len(), &sha256.to_uppercase()),
    ] {
        assert!(!fixture.restore(size, expected).status.success());
        fixture.assert_no_output();
    }
}

#[test]
fn checks_the_entire_gzip_stream_before_publication() {
    let data = b"verified executable";
    let fixture = Workspace::new(data);
    let archive = fs::read(&fixture.input).unwrap();
    let sha256 = digest(data);
    let mut bad_crc = archive.clone();
    bad_crc[archive.len() - 8] ^= 1;
    let mut bad_length = archive.clone();
    bad_length[archive.len() - 4] ^= 1;
    let mut truncated_member = [archive.as_slice(), &compress(b"")].concat();
    truncated_member.pop();
    for broken in [
        archive[..archive.len() - 1].to_vec(),
        bad_crc,
        bad_length,
        truncated_member,
        [archive.as_slice(), &[0, 0, b'x']].concat(),
        [&[0], archive.as_slice()].concat(),
        [archive.as_slice(), &compress(b"extra byte")].concat(),
    ] {
        fs::write(&fixture.input, broken).unwrap();
        assert!(!fixture.restore(data.len(), &sha256).status.success());
        fixture.assert_no_output();
    }
}

#[test]
fn rejects_unsafe_paths_and_preserves_existing_destination_entries() {
    let data = b"verified executable";
    let fixture = Workspace::new(data);
    let sha256 = digest(data);
    let link = fixture.root.join("link.gz");
    symlink(&fixture.input, &link).unwrap();
    let input_parent = fixture.input.parent().unwrap();
    let linked_input_parent = fixture.root.join("linked-bin");
    symlink(input_parent, &linked_input_parent).unwrap();
    let fifo = fixture.root.join("fifo.gz");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    for path in [link, linked_input_parent.join("launcher.gz"), fifo] {
        assert!(
            !restore(&path, &fixture.output, data.len(), &sha256)
                .status
                .success()
        );
    }

    let output_parent = fixture.output.parent().unwrap();
    let linked_output_parent = fixture.root.join("linked-launcher");
    symlink(output_parent, &linked_output_parent).unwrap();
    let linked_output = linked_output_parent.join("tool");
    assert!(
        !restore(&fixture.input, &linked_output, data.len(), &sha256)
            .status
            .success()
    );
    fs::set_permissions(output_parent, Permissions::from_mode(0o755)).unwrap();
    assert!(!fixture.restore(data.len(), &sha256).status.success());
    fixture.assert_no_output();
    fs::set_permissions(output_parent, Permissions::from_mode(0o700)).unwrap();

    let missing = fixture.root.join("missing");
    symlink(&missing, &fixture.output).unwrap();
    assert!(!fixture.restore(data.len(), &sha256).status.success());
    assert_eq!(fs::read_link(&fixture.output).unwrap(), missing);
    assert!(!missing.exists());
    fs::remove_file(&fixture.output).unwrap();
    fs::write(&fixture.output, b"existing").unwrap();
    assert!(!fixture.restore(data.len(), &sha256).status.success());
    assert_eq!(fs::read(&fixture.output).unwrap(), b"existing");
    assert_eq!(fs::read_dir(output_parent).unwrap().count(), 1);
}

#[test]
fn concurrent_restorations_publish_only_once() {
    let data = b"verified executable";
    let fixture = Workspace::new(data);
    let sha256 = digest(data);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| fixture.restore(data.len(), &sha256));
        let second = scope.spawn(|| fixture.restore(data.len(), &sha256));
        let first = first.join().unwrap();
        let second = second.join().unwrap();
        assert_ne!(first.status.success(), second.status.success());
    });
    assert_eq!(fs::read(&fixture.output).unwrap(), data);
    assert_eq!(
        fs::read_dir(fixture.output.parent().unwrap())
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn captures_deterministically_and_restores_the_original_bytes() {
    let fixture = Workspace::new(b"unused archive");
    // Incompressible input spanning multiple buffers exercises the gzip expansion allowance.
    let mut state = 1_u32;
    let data: Vec<u8> = (0..320_000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    let mut compressed = Vec::new();
    for index in 0..2 {
        let input = fixture.root.join(format!("source-{index}"));
        let output = fixture.output.with_file_name(format!("capture-{index}.gz"));
        fs::write(&input, &data).unwrap();
        let original = File::open(&input).unwrap();
        let before = original.metadata().unwrap();
        let result = capture(&input, &output, before.len(), &before);
        assert!(result.status.success(), "{result:?}");
        let receipt: Value = serde_json::from_slice(&result.stdout).unwrap();
        let captured = fs::read(&output).unwrap();
        assert_eq!(
            receipt,
            json!({ "bytes": data.len(), "sha256": digest(&data), "gzipSha256": digest(&captured) })
        );
        assert_eq!(&captured[..8], &[31, 139, 8, 0, 0, 0, 0, 0]);
        assert_eq!(captured[9], 255);
        assert_eq!(fs::metadata(&output).unwrap().mode() & 0o7777, 0o600);
        if index == 0 {
            assert!(
                restore(&output, &fixture.output, data.len(), &digest(&data))
                    .status
                    .success()
            );
            assert_eq!(fs::read(&fixture.output).unwrap(), data);
        }
        compressed.push(captured);
    }
    assert_eq!(compressed[0], compressed[1]);
}

#[test]
fn capture_checks_source_identity_and_never_replaces_an_existing_output() {
    let data = b"expected input";
    let fixture = Workspace::new(b"unused archive");
    fs::write(&fixture.input, data).unwrap();
    let original = File::open(&fixture.input).unwrap();
    let before = original.metadata().unwrap();
    let fail = |input, limit, identity| {
        let result = capture(input, &fixture.output, limit, identity);
        assert!(!result.status.success(), "{result:?}");
        assert!(result.stdout.is_empty());
        fixture.assert_no_output();
        String::from_utf8(result.stderr).unwrap()
    };
    fail(&fixture.input, before.len() - 1, &before);
    let link = fixture.input.with_file_name("source-link");
    symlink(&fixture.input, &link).unwrap();
    fail(&link, before.len(), &before);
    fail(fixture.input.parent().unwrap(), before.len(), &before);

    original
        .set_times(FileTimes::new().set_modified(SystemTime::UNIX_EPOCH))
        .unwrap();
    let error = fail(&fixture.input, before.len(), &before);
    assert!(
        error.contains("Input capture changed while reading"),
        "{error}"
    );
    let same_inode = original.metadata().unwrap();

    let replaced = fixture.input.with_file_name("replacement");
    fs::write(&replaced, data).unwrap();
    fs::rename(replaced, &fixture.input).unwrap();
    let error = fail(&fixture.input, same_inode.len(), &same_inode);
    assert!(
        error.contains("Input capture changed while reading"),
        "{error}"
    );

    let current = fs::metadata(&fixture.input).unwrap();
    fs::write(&fixture.output, b"existing").unwrap();
    let result = capture(&fixture.input, &fixture.output, current.len(), &current);
    assert!(!result.status.success(), "{result:?}");
    assert_eq!(fs::read(&fixture.output).unwrap(), b"existing");
    assert_eq!(
        fs::read_dir(fixture.output.parent().unwrap())
            .unwrap()
            .count(),
        1
    );
}
