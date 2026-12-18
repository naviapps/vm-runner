use super::*;

struct Fixture {
    _temporary: tempfile::TempDir,
    work: PathBuf,
    workspace: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let _temporary = tempfile::tempdir().unwrap();
        let root = _temporary.path().canonicalize().unwrap();
        let work = root.join("work");
        let workspace = root.join("workspace");
        fs::create_dir_all(work.join("chunks")).unwrap();
        fs::create_dir(&workspace).unwrap();
        for directory in [&work, &workspace] {
            fs::write(directory.join(LEASE_NAME), br#"{"lease":"fixture"}"#).unwrap();
        }
        File::create(work.join(ARCHIVE_NAME)).unwrap();
        Self {
            _temporary,
            work,
            workspace,
        }
    }

    fn store(&self, offset: u64, data: &[u8]) -> Check<u8> {
        store_chunk(&self.work, "fixture", offset, &digest(data), data)
    }

    fn upload(&self, data: &[u8]) -> Check<Upload> {
        self.upload_as("fixture", data.len() as u64, &digest(data))
    }

    fn upload_as(&self, lease: &str, bytes: u64, sha256: &str) -> Check<Upload> {
        Upload::open(&self.work, &self.workspace, lease, bytes, sha256)
    }
}

fn digest(data: &[u8]) -> String {
    hex_digest(&Sha256::digest(data))
}

#[test]
fn refuses_wrong_bounds_leases_digests_and_pending_ranges() {
    let fixture = Fixture::new();
    let data = b"source bytes";
    let checksum = digest(data);
    for (lease, offset, sha256, bytes) in [
        ("fixture", 0, "", &data[..]),
        ("fixture", 1, checksum.as_str(), &data[..]),
        ("fixture", MAXIMUM_BYTES, checksum.as_str(), &data[..]),
        ("fixture", 0, checksum.as_str(), &[][..]),
        ("wrong", 0, checksum.as_str(), &data[..]),
    ] {
        assert!(store_chunk(&fixture.work, lease, offset, sha256, bytes).is_err());
    }
    assert!(fixture.upload_as("wrong", 1, &checksum).is_err());
    assert!(fixture.upload_as("fixture", 0, &checksum).is_err());
    let chunks = fixture.work.join("chunks");
    let pending = chunks.join("0.pending");
    File::create(&pending).unwrap();
    assert_eq!(fixture.store(0, data).unwrap(), NOT_STARTED);
    assert!(!chunks.join("0").exists());
    assert_eq!(fixture.work.join(ARCHIVE_NAME).metadata().unwrap().len(), 0);
    fs::remove_file(&pending).unwrap();
    assert_eq!(fixture.store(0, data).unwrap(), COMPLETE);
    assert!(!pending.exists());
    assert!(fixture.store(0, b"other bytes!").is_err());
    assert_eq!(fixture.store(0, data).unwrap(), COMPLETE);
    fs::write(fixture.work.join(ARCHIVE_NAME), b"other bytes!").unwrap();
    assert!(fixture.store(0, data).is_err());
}

#[test]
fn receives_out_of_order_chunks_and_only_materializes_once() {
    let fixture = Fixture::new();
    let mut bytes = vec![b'x'; CHUNK_BYTES as usize];
    bytes.extend_from_slice(b"tail");
    let data = bytes.as_slice();
    let first = &data[..CHUNK_BYTES as usize];
    let tail = &data[CHUNK_BYTES as usize..];
    assert_eq!(fixture.store(CHUNK_BYTES, tail).unwrap(), COMPLETE);
    assert_eq!(fixture.store(0, first).unwrap(), COMPLETE);
    let upload = fixture.upload(data).unwrap();
    assert_eq!(upload.state().unwrap(), NOT_STARTED);
    assert_eq!(
        upload
            .extract(|mut file, workspace| {
                let mut copied = Vec::new();
                file.read_to_end(&mut copied)?;
                assert_eq!(copied, data);
                fs::write(workspace.join("source"), b"fixture")?;
                Ok(())
            })
            .unwrap(),
        COMPLETE
    );
    assert_eq!(upload.state().unwrap(), COMPLETE);
    assert_eq!(upload.extract(|_, _| unreachable!()).unwrap(), COMPLETE);
    assert_eq!(fixture.store(0, first).unwrap(), COMPLETE);
    assert!(fixture.store(2 * CHUNK_BYTES, b"late").is_err());
    let completed = fs::read(fixture.workspace.join(UPLOAD_RECORD)).unwrap();
    let claim = fs::read(fixture.work.join(EXTRACTION_CLAIM)).unwrap();
    assert_eq!(completed, claim);
    // A complete marker still requires the original archive bytes.
    fs::write(fixture.work.join(ARCHIVE_NAME), vec![0; data.len()]).unwrap();
    assert!(upload.state().is_err());
}

#[test]
fn a_pending_writer_or_failed_materialization_preserves_the_claim() {
    for pending in [false, true] {
        let fixture = Fixture::new();
        let data = b"source";
        fixture.store(0, data).unwrap();
        let upload = fixture.upload(data).unwrap();
        if pending {
            File::create(fixture.work.join("chunks/8388608.pending")).unwrap();
        }
        let result = upload.extract(|_, _| {
            assert!(!pending);
            // A late original request cannot write while extraction owns the claim.
            assert_eq!(upload.extract(|_, _| unreachable!()).unwrap(), INCOMPLETE);
            Err("fixture materialization failed".into())
        });
        assert!(result.is_err());
        assert_eq!(upload.state().unwrap(), INCOMPLETE);
        assert_eq!(upload.extract(|_, _| unreachable!()).unwrap(), INCOMPLETE);
        assert!(!fixture.workspace.join(UPLOAD_RECORD).exists());
    }
}

#[test]
fn invalid_raw_archive_and_existing_workspace_data_fail_closed() {
    let data = b"source";
    for (bytes, diagnostic) in [
        (b"change".as_slice(), "Source archive checksum changed"),
        (
            b"source plus trailing data",
            "Source archive byte count changed",
        ),
    ] {
        let fixture = Fixture::new();
        fixture.store(0, data).unwrap();
        fs::write(fixture.work.join(ARCHIVE_NAME), bytes).unwrap();
        let upload = fixture.upload(data).unwrap();
        let unexpected = fixture.workspace.join("existing");
        fs::write(&unexpected, b"keep").unwrap();
        assert!(upload.extract(|_, _| unreachable!()).is_err());
        assert_eq!(fs::read(&unexpected).unwrap(), b"keep");
        assert!(!fixture.work.join(EXTRACTION_CLAIM).exists());
        fs::remove_file(unexpected).unwrap();
        assert_eq!(
            upload
                .extract(|_, _| unreachable!())
                .unwrap_err()
                .to_string(),
            diagnostic
        );
        assert_eq!(upload.state().unwrap(), INCOMPLETE);
        assert!(!fixture.workspace.join(UPLOAD_RECORD).exists());
    }
}

#[test]
fn rejects_hard_linked_chunk_records() {
    let fixture = Fixture::new();
    let data = b"source";
    fixture.store(0, data).unwrap();
    fs::hard_link(fixture.work.join("chunks/0"), fixture.work.join("linked")).unwrap();
    assert!(fixture.store(0, data).is_err());
    assert!(
        fixture
            .upload(data)
            .unwrap()
            .extract(|_, _| unreachable!())
            .is_err()
    );
}

#[cfg(not(windows))]
#[test]
fn rejects_linked_payloads_and_claims() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let data = b"source";
    let archive = fixture.work.join(ARCHIVE_NAME);
    let target = fixture.work.join("other");
    fs::rename(&archive, &target).unwrap();
    symlink(&target, &archive).unwrap();
    assert!(fixture.store(0, data).is_err());
    let upload = fixture.upload(data).unwrap();
    assert!(upload.state().is_err());
    fs::remove_file(&archive).unwrap();
    fs::rename(&target, &archive).unwrap();
    symlink(&archive, fixture.work.join(EXTRACTION_CLAIM)).unwrap();
    assert!(upload.state().is_err());
}
