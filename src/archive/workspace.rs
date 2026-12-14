//! Write the verified source inventory to the private Tart upload stream.

use super::writer::TarWriter;
use super::{
    DIRECTORY_FLAGS, DigestReader, Kind, MAXIMUM_BYTES, Paths, Result, open_directory, open_member,
    open_member_parent,
};
use rustix::fs::{Mode, openat, readlinkat};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const SELECTION_NAME: &str = ".vm-runner-source-files.json";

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
    let mut archive = TarWriter::new(output, limit);
    archive.directory("source", root.metadata()?.mode() & 0o7777)?;
    for name in directories {
        let (parent, leaf) = open_member_parent(&root, name)?;
        let mode = openat(&parent, leaf, DIRECTORY_FLAGS, Mode::empty())?;
        let mode = std::fs::File::from(mode).metadata()?.mode() & 0o7777;
        archive.directory(&format!("source/{name}"), mode)?;
    }

    for (name, captured) in files {
        let archive_path = format!("source/{name}");
        if let Some(target) = captured.link {
            let (parent, leaf) = open_member_parent(&root, &name)?;
            let actual = readlinkat(&parent, leaf, Vec::new())?;
            if captured.mode != "120000" || target.as_bytes() != actual.as_bytes() {
                return Err("Source archive link changed".into());
            }
            archive.link(&archive_path, target.as_bytes())?;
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
            archive.file(&archive_path, mode, captured.bytes, &mut content)?;
            if content.finish()? != captured.sha256 {
                return Err("Source archive file contents changed".into());
            }
        }
    }

    archive.file(
        &format!("source/{SELECTION_NAME}"),
        0o600,
        selection.len() as u64,
        selection.as_bytes(),
    )?;
    archive.finish()
}
