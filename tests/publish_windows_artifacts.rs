#![cfg(unix)]

use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::fs::{self, Permissions};
use std::io::{Read, Seek, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Duration;
use tempfile::{TempDir, tempfile};

const CHUNK_BYTES: usize = 1024 * 1024;

struct Publication {
    _root: TempDir,
    staging: PathBuf,
    destination: PathBuf,
}

impl Publication {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let path = root.path().canonicalize().unwrap();
        let staging = path.join("staging");
        fs::create_dir(&staging).unwrap();
        fs::set_permissions(&staging, Permissions::from_mode(0o700)).unwrap();
        Self {
            _root: root,
            staging,
            destination: path.join("artifact.zip"),
        }
    }

    fn command(&self, data: &[u8], expected: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vm-runner-receipt"));
        command
            .arg("--publish-windows-artifacts-v2")
            .arg(&self.staging)
            .arg(self.destination.file_name().unwrap())
            .arg(data.len().to_string())
            .arg(expected);
        command
    }

    fn rejected(&self, data: &[u8], expected: &str, frame: &[u8]) -> Output {
        let mut input = tempfile().unwrap();
        input.write_all(frame).unwrap();
        input.rewind().unwrap();
        let result = self
            .command(data, expected)
            .stdin(Stdio::from(input))
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(!self.destination.exists());
        result
    }
}

fn digest(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn encode(data: &[u8]) -> Vec<u8> {
    let mut batch = String::new();
    for chunk in data.chunks(CHUNK_BYTES) {
        STANDARD.encode_string(chunk, &mut batch);
        batch.push('\n');
    }
    batch.into_bytes()
}

fn frame(batch: &[u8]) -> Vec<u8> {
    let mut frame = (batch.len() as u64).to_le_bytes().to_vec();
    frame.extend_from_slice(batch);
    frame
}

fn assert_response(reader: &mut UnixStream, expected: u8) {
    let mut response = [0];
    reader.read_exact(&mut response).unwrap();
    assert_eq!(response, [expected]);
}

#[test]
fn acknowledges_each_batch_before_approving_publication() {
    let publication = Publication::new();
    let mut data = Vec::new();
    for index in 0..4 {
        data.resize(data.len() + CHUNK_BYTES, index);
    }
    data.extend_from_slice(b"final chunk");
    let (mut controller, companion) = UnixStream::pair().unwrap();
    let timeout = Some(Duration::from_secs(10));
    controller.set_read_timeout(timeout).unwrap();
    controller.set_write_timeout(timeout).unwrap();
    let child = publication
        .command(&data, &digest(&data))
        .stdin(Stdio::from(OwnedFd::from(companion.try_clone().unwrap())))
        .stdout(Stdio::from(OwnedFd::from(companion)))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    for batch in data.chunks(4 * CHUNK_BYTES) {
        controller.write_all(&frame(&encode(batch))).unwrap();
        assert_response(&mut controller, b'+');
        assert!(!publication.destination.exists());
    }
    controller.write_all(&0u64.to_le_bytes()).unwrap();
    assert_response(&mut controller, b'\n');
    assert!(!publication.destination.exists());
    controller.write_all(b"\n").unwrap();
    controller.shutdown(Shutdown::Write).unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(controller.read(&mut [0]).unwrap(), 0);
    assert_eq!(fs::read(&publication.destination).unwrap(), data);
}

#[test]
fn rejects_later_bad_chunk_without_acknowledging_the_batch() {
    let publication = Publication::new();
    let data = vec![b'a'; CHUNK_BYTES + 1];
    let mut batch = encode(&data);
    *batch.last_mut().unwrap() = b'\r';
    let result = publication.rejected(&data, &digest(&data), &frame(&batch));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("truncated or malformed"));
}

#[test]
fn rejects_invalid_batch_lengths_and_logical_chunks_without_acknowledgment() {
    for (frame, diagnostic) in [
        (frame(b"YQ=="), "truncated or malformed"),
        (frame(b"*Q==\n"), "invalid Base64"),
        (frame(b"YWJj\n"), "truncated or malformed"),
        (u64::MAX.to_le_bytes().to_vec(), "encoded batch size limit"),
        (5u64.to_le_bytes().to_vec(), "transfer truncated"),
        (0u64.to_le_bytes().to_vec(), "truncated or malformed"),
    ] {
        let publication = Publication::new();
        let result = publication.rejected(b"a", &digest(b"a"), &frame);
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(diagnostic),
            "{result:?}"
        );
    }
}

#[test]
fn rejects_wrong_digest_after_acknowledgment_without_publication_readiness() {
    let publication = Publication::new();
    let mut payload = frame(b"YQ==\n");
    payload.extend_from_slice(&0u64.to_le_bytes());
    let result = publication.rejected(b"a", &digest(b"b"), &payload);
    assert_eq!(result.stdout, b"+");
    assert!(String::from_utf8_lossy(&result.stderr).contains("size or checksum differs"));
}
