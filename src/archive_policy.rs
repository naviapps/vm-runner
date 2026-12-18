//! Shared ZIP admission and exact archive path policy.

use crate::Check;
use caseless::Caseless;
use std::collections::HashMap;
use std::io::{Read, Seek};
use unicode_normalization::UnicodeNormalization;
use zip::{CompressionMethod, ZipArchive};

pub(crate) const MAXIMUM_ZIP_ENTRIES: usize = 100_000;
pub(crate) const WINDOWS_SOURCE_CHUNK_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const LEASE_NAME: &str = "lease.json";
pub(crate) const UPLOAD_RECORD: &str = ".source-upload.json";
pub(crate) const UPLOAD_PENDING: &str = ".source-upload.json.pending";

pub(crate) fn windows_source_record(name: &str) -> bool {
    [LEASE_NAME, UPLOAD_RECORD, UPLOAD_PENDING]
        .into_iter()
        .any(|record| case_fold(name.chars()).eq(record.chars()))
}

pub(crate) fn exact_parts(name: &str) -> Check<impl Iterator<Item = &str> + Clone> {
    let parts = name.split('/');
    if name.contains(['\\', '\0']) || parts.clone().any(|part| matches!(part, "" | "." | "..")) {
        return Err("Artifact members require exact relative POSIX paths".into());
    }
    Ok(parts)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    #[cfg(unix)]
    Tar,
    Zip,
}

struct PathEntry {
    spelling: String,
    directory: Option<bool>,
    id: usize,
    has_children: bool,
}

#[derive(Default)]
pub(crate) struct Paths(HashMap<(usize, String), PathEntry>);

pub(crate) fn case_fold(value: impl Iterator<Item = char>) -> impl Iterator<Item = char> {
    // Use full folds from caseless and the additional case pairs in Rust's Unicode 17 tables.
    value.default_case_fold().flat_map(char::to_lowercase)
}

impl Paths {
    pub(crate) fn add(&mut self, name: &str, directory: bool, kind: Kind) -> Check<()> {
        self.add_parts(name, exact_parts(name)?, directory, kind)
    }

    // The caller passes the parts already validated by exact_parts(name).
    pub(crate) fn add_parts<'a>(
        &mut self,
        name: &'a str,
        parts: impl Iterator<Item = &'a str>,
        directory: bool,
        kind: Kind,
    ) -> Check<()> {
        let mut parts = parts.peekable();
        let mut parent = 0;
        while let Some(part) = parts.next() {
            let last = parts.peek().is_none();
            if kind == Kind::Zip && !valid_windows_part(part) {
                return Err(format!("Unsafe Windows source archive member: {name}").into());
            }
            let folded = case_fold(part.chars().nfd()).nfd().collect();
            let id = self.0.len() + 1;
            let entry = self.0.entry((parent, folded)).or_insert_with(|| PathEntry {
                spelling: part.to_owned(),
                directory: None,
                id,
                has_children: false,
            });
            let same_case_fold = || case_fold(entry.spelling.chars()).eq(case_fold(part.chars()));
            if last
                && entry.directory.is_some()
                && (entry.spelling == part || kind == Kind::Zip && same_case_fold())
            {
                return Err(match kind {
                    #[cfg(unix)]
                    Kind::Tar => "Retained Tart archive has an unsafe or duplicate member",
                    Kind::Zip => "Duplicate Windows source archive path",
                }
                .into());
            }
            if entry.spelling != part {
                return Err(match kind {
                    #[cfg(unix)]
                    Kind::Tar => "Retained Tart archive has ambiguous member names",
                    Kind::Zip if same_case_fold() => {
                        "Source archive has ambiguous Windows directory names"
                    }
                    Kind::Zip => "Retained Windows archive has ambiguous member names",
                }
                .into());
            }
            if !last && entry.directory == Some(false) || last && !directory && entry.has_children {
                return Err("Retained archive has a file as a parent".into());
            }
            if last {
                entry.directory = Some(directory);
            } else {
                entry.has_children = true;
            }
            parent = entry.id;
        }
        Ok(())
    }
}

fn valid_windows_part(part: &str) -> bool {
    if part.ends_with(['.', ' ']) || part.chars().any(|ch| ch < ' ' || "<>:\"|?*".contains(ch)) {
        return false;
    }
    let stem = part
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let port = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !port.is_some_and(|suffix| {
        matches!(suffix.as_bytes(), [b'1'..=b'9']) || matches!(suffix, "¹" | "²" | "³")
    })
}

pub(crate) fn visit_windows_zip<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    maximum_bytes: u64,
    invalid: impl Fn(zip::result::ZipError) -> String,
    mut visit: impl FnMut(usize, &str, bool, &zip::read::ZipFile<'_, R>) -> Check<()>,
) -> Check<()> {
    if archive.has_duplicate_names() {
        return Err("Duplicate Windows source archive path".into());
    }
    if archive.len() > MAXIMUM_ZIP_ENTRIES {
        return Err("Source archive has too many entries".into());
    }
    archive.validate_header_consistency().map_err(&invalid)?;
    let mut paths = Paths::default();
    let mut total = 0u64;
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index).map_err(&invalid)?;
        // VM Runner archives have one spelling per member, directly in the ZIP header.
        if entry
            .extra_data_fields()
            .any(|field| matches!(field, zip::ExtraField::UnicodePath(_)))
        {
            return Err("Windows artifact members require exact relative POSIX paths".into());
        }
        let raw_name = entry.name().map_err(&invalid)?;
        let directory = raw_name.ends_with('/');
        let name = raw_name.strip_suffix('/').unwrap_or(&raw_name);
        let attributes = entry.external_attributes();
        let mode = (attributes >> 16) & 0o170000;
        if entry.encrypted() || attributes & 0x400 != 0 || !matches!(mode, 0 | 0o100000 | 0o040000)
        {
            return Err(format!("Unsafe Windows source archive member: {name}").into());
        }
        paths.add(name, directory, Kind::Zip)?;
        total = total
            .checked_add(entry.size())
            .filter(|&bytes| bytes <= maximum_bytes)
            .ok_or("Expanded source archive exceeds size limit")?;
        visit(index, name, directory, &entry)?;
    }
    Ok(())
}

pub(crate) fn invalid_source_zip(error: impl std::fmt::Display) -> String {
    format!("Invalid source ZIP: {error}")
}

pub(crate) fn supported_zip_compression(method: CompressionMethod) -> bool {
    matches!(
        method,
        CompressionMethod::Stored | CompressionMethod::Deflated
    )
}

#[cfg(unix)]
pub(crate) fn regular_zip_member(
    entry: &zip::read::ZipFile<'_, impl Read>,
    directory: bool,
) -> bool {
    let attributes = entry.external_attributes();
    // DOS directory and volume-label bits can describe a non-file without a slash.
    !directory && attributes & 0x18 == 0 && (attributes >> 16) & 0o170000 != 0o040000
}

pub(crate) fn visit_source_zip<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    maximum_bytes: u64,
    mut visit: impl FnMut(usize, &str, bool, &zip::read::ZipFile<'_, R>) -> Check<()>,
) -> Check<()> {
    visit_windows_zip(
        archive,
        maximum_bytes,
        invalid_source_zip,
        |index, name, directory, entry| {
            if !directory && !supported_zip_compression(entry.compression()) {
                return Err(format!("Unsupported source ZIP compression: {name}").into());
            }
            let root = name
                .split('/')
                .next()
                .expect("validated relative member path");
            if windows_source_record(root) {
                return Err("Source archive collides with a workspace ownership record".into());
            }
            visit(index, name, directory, entry)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{Kind, Paths};

    #[test]
    fn rejects_windows_device_names_at_any_archive_depth() {
        for name in ["com¹.txt", "parent/LpT²/letter", "CONOUT$", "CON .txt"] {
            assert!(
                Paths::default().add(name, false, Kind::Zip).is_err(),
                "{name}"
            );
        }
        Paths::default()
            .add("other/COM10.txt", false, Kind::Zip)
            .unwrap();
    }
}
