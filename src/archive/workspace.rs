//! Write the verified source inventory to the private Tart upload stream.

use super::{
    DIRECTORY_FLAGS, DigestReader, Kind, MAXIMUM_BYTES, Paths, Result, hex_digest, open_directory,
    open_member, open_member_parent,
};
use rustix::fs::{Mode, openat, readlinkat};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use tar::{Builder, EntryType, Header};

const SELECTION_NAME: &str = ".vm-runner-source-files.json";
const SOURCE_MTIME: u64 = 946_684_800; // 2000-01-01 UTC, representable in ZIP.

#[derive(Deserialize)]
struct Request {
    files: BTreeMap<String, CapturedMember>,
    selection: String,
}

#[derive(Deserialize)]
struct CapturedMember {
    bytes: u64,
    sha256: String,
    mode: String,
    link: Option<String>,
}

#[derive(Deserialize)]
struct Selection {
    version: u8,
    files: Vec<String>,
}

struct BoundedWriter<W> {
    output: W,
    limit: u64,
    bytes: u64,
    digest: Sha256,
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() as u64 > self.limit - self.bytes {
            return Err(io::Error::other("Source archive exceeds size limit"));
        }
        let count = self.output.write(data)?;
        self.bytes += count as u64;
        self.digest.update(&data[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

fn header(kind: EntryType, mode: u32, size: u64) -> Header {
    let mut header = Header::new_ustar();
    header.set_entry_type(kind);
    header.set_mode(mode);
    header.set_size(size);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(SOURCE_MTIME);
    header
}

pub(crate) fn write(
    source: &Path,
    input: impl Read,
    output: impl Write,
    limit: u64,
) -> Result<(u64, String)> {
    let mut bytes = Vec::new();
    input.take(2 * MAXIMUM_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > 2 * MAXIMUM_BYTES {
        return Err("Tart workspace inventory exceeds size limit".into());
    }
    let Request { files, selection } = serde_json::from_slice(&bytes)?;
    drop(bytes);
    let mut paths = Paths::default();
    paths.add(SELECTION_NAME, false, Kind::Tar)?;
    let mut directories = BTreeSet::new();
    for name in files.keys() {
        paths.add(name, false, Kind::Tar)?;
        directories.extend(name.match_indices('/').map(|(index, _)| &name[..index]));
    }
    let selected: Selection = serde_json::from_str(&selection)?;
    if selected.version != 1 || selected.files.iter().ne(files.keys()) {
        return Err("Source file selection metadata changed".into());
    }

    let root = open_directory(source)?;
    let mut archive = Builder::new(BoundedWriter {
        output,
        limit,
        bytes: 0,
        digest: Sha256::new(),
    });
    let mut directory = header(EntryType::Directory, root.metadata()?.mode() & 0o7777, 0);
    archive.append_data(&mut directory, "source", io::empty())?;
    for name in directories {
        let (parent, leaf) = open_member_parent(&root, name)?;
        let mode = openat(&parent, leaf, DIRECTORY_FLAGS, Mode::empty())?;
        let mode = std::fs::File::from(mode).metadata()?.mode() & 0o7777;
        let mut directory = header(EntryType::Directory, mode, 0);
        archive.append_data(&mut directory, format!("source/{name}"), io::empty())?;
    }

    for (name, captured) in files {
        let archive_path = format!("source/{name}");
        if let Some(target) = captured.link {
            let (parent, leaf) = open_member_parent(&root, &name)?;
            let actual = readlinkat(&parent, leaf, Vec::new())?;
            if captured.mode != "120000" || target.as_bytes() != actual.as_bytes() {
                return Err("Source archive link changed".into());
            }
            let mut link = header(EntryType::Symlink, 0o777, 0);
            if target.len() <= 100 {
                link.set_link_name_literal(target.as_bytes())?;
                archive.append_data(&mut link, archive_path, io::empty())?;
            } else {
                // Keep both names in one PAX header for native TAR readers.
                archive.append_pax_extensions([
                    ("path", archive_path.as_bytes()),
                    ("linkpath", target.as_bytes()),
                ])?;
                link.set_path("source/pax-link")?;
                // BSD tar needs a nonempty legacy field before applying linkpath.
                link.set_link_name_literal(b".")?;
                link.set_cksum();
                archive.append(&link, io::empty())?;
            }
        } else {
            let mode = match captured.mode.as_str() {
                "100644" => 0o644,
                "100755" => 0o755,
                _ => return Err("Unexpected source archive file mode".into()),
            };
            let file = open_member(&root, &name)?;
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.len() != captured.bytes
                || metadata.mode() & 0o7777 != mode
            {
                return Err("Source archive file metadata changed".into());
            }
            let mut content = DigestReader::new(file, captured.bytes);
            let mut entry = header(EntryType::Regular, mode, captured.bytes);
            archive.append_data(&mut entry, archive_path, &mut content)?;
            if content.finish()? != captured.sha256 {
                return Err("Source archive file contents changed".into());
            }
        }
    }

    let mut entry = header(EntryType::Regular, 0o600, selection.len() as u64);
    archive.append_data(
        &mut entry,
        format!("source/{SELECTION_NAME}"),
        selection.as_bytes(),
    )?;
    let mut writer = archive.into_inner()?;
    writer.flush()?;
    Ok((writer.bytes, hex_digest(&writer.digest.finalize())))
}
