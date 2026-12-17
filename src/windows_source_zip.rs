//! Materialize a verified source ZIP inside the caller's leased Windows workspace.

use crate::Check;
use crate::archive_policy::{invalid_source_zip, visit_source_zip};
use crate::archive_writer::MAXIMUM_BYTES;
use crate::digest::DigestReader;
use crate::windows::require_ordinary_file;
use crate::windows_artifacts::{open_plain, open_with_share, pin_directories, verbatim};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek};
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
use zip::ZipArchive;

pub(super) fn extract(
    source: &Path,
    destination: &Path,
    expected_digest: &str,
    size: u64,
    reserved: &[String],
) -> Check<()> {
    let source = verbatim(source)?;
    let destination = verbatim(destination)?;
    let source_parent = source.parent().ok_or("Expected a source ZIP directory")?;
    let _source_directories = pin_directories(source_parent, source_parent)?;
    let _workspace_directories = pin_directories(&destination, &destination)?;
    let (mut input, _) = open_plain(&source)?;
    require_ordinary_file(&input)?;
    if size == 0 || size > MAXIMUM_BYTES || input.metadata()?.len() != size {
        return Err("Source archive byte count changed".into());
    }
    // The same handle denies writes and deletion while verifying and reading the archive.
    if DigestReader::new(BufReader::new(&input), size).finish()? != expected_digest {
        return Err("Source archive checksum changed".into());
    }
    input.rewind()?;

    let mut archive = ZipArchive::new(BufReader::new(input)).map_err(invalid_source_zip)?;
    let mut members = Vec::new();
    visit_source_zip(
        &mut archive,
        MAXIMUM_BYTES,
        reserved,
        |index, name, directory, _| {
            let mut target = destination.clone();
            target.extend(name.split('/'));
            match fs::symlink_metadata(target) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
                Ok(_) => return Err("Source archive would replace workspace data".into()),
            }
            members.push((index, name.to_owned(), directory));
            Ok(())
        },
    )?;

    let mut created = HashSet::new();
    for (index, name, directory) in members {
        let mut path = destination.clone();
        let mut parents = Vec::new();
        let mut parts = name.split('/').peekable();
        while let Some(part) = parts.next() {
            path.push(part);
            if !directory && parts.peek().is_none() {
                break;
            }
            if created.insert(path.clone()) {
                // An existing directory at a different spelling can be an NTFS short alias.
                fs::create_dir(&path)?;
            }
            let (parent, identity) = open_with_share(&path, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
            if !identity.is_directory() {
                return Err("Source archive parent is not a directory".into());
            }
            parents.push(parent);
        }
        if !directory {
            let mut entry = archive.by_index(index).map_err(invalid_source_zip)?;
            let mut output = File::options().write(true).create_new(true).open(path)?;
            let expected_size = entry.size();
            if io::copy(&mut (&mut entry).take(expected_size), &mut output)? != expected_size {
                return Err("Source archive member is truncated".into());
            }
            // Read through EOF so the ZIP reader also verifies the member checksum.
            if entry.read(&mut [0])? != 0 {
                return Err("Source archive member exceeds declared size".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::hex_digest;
    use sha2::{Digest, Sha256};
    use std::io::{Cursor, Write};
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    fn fixture(bytes: &[(&str, &[u8])]) -> Vec<u8> {
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .add_directory("empty/", SimpleFileOptions::default())
            .unwrap();
        for (name, content) in bytes {
            let method = if name.ends_with(".txt") {
                CompressionMethod::Deflated
            } else {
                CompressionMethod::Stored
            };
            archive
                .start_file(
                    *name,
                    SimpleFileOptions::default().compression_method(method),
                )
                .unwrap();
            archive.write_all(content).unwrap();
        }
        archive.finish().unwrap().into_inner()
    }

    #[test]
    fn materializes_stored_and_deflated_members_in_the_leased_workspace() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("payload.zip");
        let workspace = directory.path().join("workspace");
        let reserved = ["lease.json".to_owned()];
        fs::create_dir(&workspace).unwrap();
        fs::write(workspace.join("lease.json"), b"owner").unwrap();
        let archive = fixture(&[
            ("one/nested.txt", b"some text"),
            ("one/other.bin", b"stored"),
        ]);
        fs::write(&source, &archive).unwrap();
        let digest = hex_digest(&Sha256::digest(&archive));
        extract(
            &source,
            &workspace,
            &digest,
            archive.len() as u64,
            &reserved,
        )
        .unwrap();
        assert_eq!(
            fs::read(workspace.join("one/nested.txt")).unwrap(),
            b"some text"
        );
        assert_eq!(
            fs::read(workspace.join("one/other.bin")).unwrap(),
            b"stored"
        );
        assert_eq!(fs::read(workspace.join("lease.json")).unwrap(), b"owner");
        assert!(workspace.join("empty").is_dir());
    }

    #[test]
    fn verifies_all_members_and_exact_archive_before_writing() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("payload.zip");
        let workspace = directory.path().join("workspace");
        let reserved = ["lease.json".to_owned()];
        fs::create_dir(&workspace).unwrap();
        fs::write(workspace.join("lease.json"), b"owner").unwrap();
        fs::create_dir(workspace.join("existing")).unwrap();
        fs::write(workspace.join("existing/nested.txt"), b"original").unwrap();
        for (member, error) in [
            ("LEASE.JSON", "workspace ownership record"),
            ("existing/nested.txt", "would replace workspace data"),
        ] {
            let archive = fixture(&[("new.txt", b"some text"), (member, b"replacement")]);
            fs::write(&source, &archive).unwrap();
            let size = archive.len() as u64;
            let digest = hex_digest(&Sha256::digest(&archive));
            let extract =
                |digest: &str, size| super::extract(&source, &workspace, digest, size, &reserved);
            assert!(
                extract(&"0".repeat(64), size)
                    .unwrap_err()
                    .to_string()
                    .contains("checksum")
            );
            assert!(
                extract(&digest, size - 1)
                    .unwrap_err()
                    .to_string()
                    .contains("byte count")
            );
            assert!(
                extract(&digest, size)
                    .unwrap_err()
                    .to_string()
                    .contains(error)
            );
            assert!(!workspace.join("new.txt").exists());
            assert!(!workspace.join("empty").exists());
        }
        assert_eq!(
            fs::read(workspace.join("existing/nested.txt")).unwrap(),
            b"original"
        );
    }

    #[test]
    fn rejects_corrupted_member_data_even_with_a_matching_archive_digest() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("payload.zip");
        let workspace = directory.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let payload = b"stored bytes with a CRC";
        let mut archive = fixture(&[("file.bin", payload)]);
        let start = archive
            .windows(payload.len())
            .position(|bytes| bytes == payload)
            .unwrap();
        archive[start] ^= 1;
        fs::write(&source, &archive).unwrap();
        let digest = hex_digest(&Sha256::digest(&archive));
        assert!(extract(&source, &workspace, &digest, archive.len() as u64, &[]).is_err());
    }
}
