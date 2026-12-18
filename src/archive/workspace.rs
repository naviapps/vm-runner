//! Capture and archive selected workspace files without following links.

pub(crate) mod guest;

use super::sources::MAXIMUM_PIN_BYTES;
use super::workspace_git as git;
use super::writer::{ArchiveStream, TarWriter, ZipWriter};
use super::{
    Kind, MAXIMUM_ZIP_ENTRIES, Paths, Result, SourceMember, case_fold, exact_parts, hex_digest,
    open_root,
};
use rustix::fs::{AtFlags, Dir, FileType, statat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::ser::Formatter;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const SELECTION_LIMIT: usize = 16 * 1024 * 1024;
const SELECTION_NAME: &str = ".vm-runner-source-files.json";
const WINDOWS_RESERVED_ROOTS: &[&str] = &[
    "lease.json",
    ".source-upload.json",
    ".source-upload.json.pending",
];

#[derive(Serialize, PartialEq, Eq)]
struct CapturedMember {
    bytes: u64,
    sha256: String,
    mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    link: Option<String>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum GitFormat {
    Sha1,
    Sha256,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    root: (u64, u64),
    expect_content_sha256: Option<String>,
    expect_snapshot_sha256: Option<String>,
    source_manifest: Option<String>,
}

struct Observation {
    boundary: git::Selection,
    capture: Capture,
    dirty: bool,
    index_dirty: bool,
}

#[derive(Serialize)]
struct CaptureRecord {
    #[serde(flatten)]
    member: CapturedMember,
    #[serde(rename = "gitBlob")]
    git_blob: Option<String>,
}

#[derive(Default)]
struct Capture {
    files: BTreeMap<String, CaptureRecord>,
    missing: Vec<String>,
    bytes: u64,
}

enum ArchiveMembers<'a> {
    Tar(BTreeSet<&'a str>),
    Zip,
}

enum WorkspaceArchive<W: Write> {
    Tar(TarWriter<W>),
    Zip(Box<ZipWriter<W>>),
}

impl<W: Write> WorkspaceArchive<W> {
    fn file(&mut self, name: &str, mode: u32, size: u64, source: impl Read) -> Result<()> {
        match self {
            Self::Tar(archive) => {
                Ok(archive.file(&format!("source/{name}"), mode, size, source)?)
            }
            Self::Zip(archive) => archive.file(name, mode, source).map(|_| ()),
        }
    }

    fn finish(self) -> Result<(u64, String)> {
        match self {
            Self::Tar(archive) => archive.finish(),
            Self::Zip(archive) => archive.finish(),
        }
    }
}

fn checked_root(path: &Path, expected: (u64, u64)) -> Result<File> {
    let root = open_root(path)?;
    let metadata = root.metadata()?;
    if (metadata.dev(), metadata.ino()) != expected {
        return Err("Workspace source directory changed while capturing source".into());
    }
    Ok(root)
}

fn source_parts(name: &str) -> Result<impl Iterator<Item = &str> + Clone> {
    if name.bytes().any(|byte| byte.is_ascii_control()) {
        return Err("Unsafe source path".into());
    }
    exact_parts(name)
}

fn check_missing(root: &File, name: &str) -> Result<()> {
    let _ = source_parts(name)?;
    match SourceMember::open(root, name) {
        Ok(_) => Err("Missing workspace source appeared while capturing source".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn regular_mode(member: &SourceMember<'_>) -> Option<&'static str> {
    if FileType::from_raw_mode(member.before.st_mode) != FileType::RegularFile
        || member.before.st_nlink != 1
    {
        return None;
    }
    Some(if member.before.st_mode & 0o111 == 0 {
        "100644"
    } else {
        "100755"
    })
}

fn link_digest(target: &str) -> String {
    let digest = Sha256::new().chain_update(b"symlink:").chain_update(target);
    hex_digest(&digest.finalize())
}

fn check_link(root: &File, name: &str, target: &str) -> Result<()> {
    let changed = "Source archive link changed";
    let member = SourceMember::open(root, name).map_err(|_| changed)?;
    let actual = member.read_link(changed)?;
    if actual.as_bytes() != target.as_bytes() {
        return Err(changed.into());
    }
    Ok(())
}

fn write_file(
    root: &File,
    name: &str,
    captured: &CapturedMember,
    archive: &mut WorkspaceArchive<impl Write>,
    pin_bytes: Option<&mut Vec<u8>>,
) -> Result<()> {
    let mode = match captured.mode.as_str() {
        "100644" => 0o644,
        "100755" => 0o755,
        _ => return Err("Unexpected source archive file mode".into()),
    };
    let changed = "Source archive file metadata changed";
    let member = SourceMember::open(root, name).map_err(|_| changed)?;
    if regular_mode(&member) != Some(captured.mode.as_str())
        || u64::try_from(member.before.st_size)? != captured.bytes
    {
        return Err(changed.into());
    }
    let (_, digest) = member.read_file(changed, |size, content| {
        if let Some(pins) = pin_bytes {
            // Offline verification consumes the same bytes placed in the workspace archive.
            content.read_to_end(pins)?;
            archive.file(name, mode, size, pins.as_slice())
        } else {
            archive.file(name, mode, size, content)
        }
    })?;
    if digest != captured.sha256 {
        return Err("Source archive file contents changed".into());
    }
    Ok(())
}

fn read_request(input: impl Read) -> Result<Request> {
    const REQUEST_LIMIT: u64 = 64 * 1024;
    let mut bytes = Vec::new();
    input.take(REQUEST_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > REQUEST_LIMIT {
        return Err("Workspace capture request exceeds size limit".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn git_blob<D: Digest>(mut input: impl Read, size: u64) -> io::Result<String> {
    let mut digest = D::new();
    digest.update(format!("blob {size}\0").as_bytes());
    let mut buffer = [0; 65536];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex_digest(&digest.finalize()))
}

fn blob_for(format: Option<&GitFormat>, input: impl Read, size: u64) -> io::Result<Option<String>> {
    match format {
        Some(GitFormat::Sha1) => git_blob::<Sha1>(input, size).map(Some),
        Some(GitFormat::Sha256) => git_blob::<Sha256>(input, size).map(Some),
        None => Ok(None),
    }
}

fn check_size(size: u64, remaining: u64) -> Result<()> {
    if size > remaining {
        return Err("Expanded source exceeds size limit".into());
    }
    Ok(())
}

fn capture_member(
    member: SourceMember<'_>,
    remaining: u64,
    format: Option<&GitFormat>,
) -> Result<CaptureRecord> {
    if FileType::from_raw_mode(member.before.st_mode) == FileType::Symlink {
        let target = member.read_link("Source link changed while being captured")?;
        let target = target.to_str()?;
        let bytes = target.len() as u64;
        if !(1..=4096).contains(&bytes) {
            return Err("Source link must have a bounded internal relative target".into());
        }
        check_size(bytes, remaining)?;
        return Ok(CaptureRecord {
            member: CapturedMember {
                bytes,
                sha256: link_digest(target),
                mode: "120000".into(),
                link: Some(target.into()),
            },
            git_blob: blob_for(format, target.as_bytes(), bytes)?,
        });
    }
    let changed = "Source changed while being captured";
    let mode = regular_mode(&member).ok_or(
        "Source requires regular files or bounded relative symlinks; hard links are not supported",
    )?;
    let bytes = u64::try_from(member.before.st_size)?;
    check_size(bytes, remaining)?;
    let (git_blob, sha256) = member.read_file(changed, |size, content| {
        Ok(blob_for(format, content, size)?)
    })?;
    Ok(CaptureRecord {
        member: CapturedMember {
            bytes,
            sha256,
            mode: mode.into(),
            link: None,
        },
        git_blob,
    })
}

fn check_collision(root: &File) -> Result<()> {
    for entry in Dir::read_from(root)? {
        let entry = entry?;
        if let Ok(name) = entry.file_name().to_str()
            && case_fold(name.chars()).eq(SELECTION_NAME.chars())
        {
            return Err("Source collides with a workspace ownership record".into());
        }
    }
    Ok(())
}

fn reject_private_name(name: &str) -> Result<()> {
    const PRIVATE: &[&str] = &[
        ".git",
        ".jj",
        ".hg",
        ".svn",
        ".ssh",
        ".aws",
        ".gnupg",
        ".azure",
        ".kube",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        ".gitconfig",
        "release.env",
        "sparkle_private_key",
        ".env",
    ];
    const SENSITIVE_SUFFIXES: &[&str] = &[
        ".pem",
        ".key",
        ".p8",
        ".p12",
        ".pfx",
        ".keystore",
        ".local.xcconfig",
    ];
    const SECRET_NAMES: &[&str] = &[
        "credential",
        "credentials",
        "secret",
        "secrets",
        "token",
        "tokens",
    ];
    const SECRET_EXTENSIONS: &[&str] = &["json", "toml", "yaml", "yml", "ini", "txt", "env"];
    const KEY_NAMES: &[&str] = &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
    for (index, part) in source_parts(name)?.enumerate() {
        let part: String = case_fold(part.chars()).collect();
        let (stem, suffix) = part.split_once('.').unwrap_or((&part, ""));
        let named_secret = SECRET_NAMES.contains(&stem)
            && (!part.contains('.') || SECRET_EXTENSIONS.contains(&suffix));
        if PRIVATE.contains(&part.as_str())
            || part.starts_with(".env.")
            || named_secret
            || KEY_NAMES.contains(&stem)
            || SENSITIVE_SUFFIXES.iter().any(|text| part.ends_with(text))
        {
            return Err("Secret or repository metadata filename is not exportable".into());
        }
        if index == 0
            && ["lease.json", ".source-upload.json", SELECTION_NAME].contains(&part.as_str())
        {
            return Err("Source collides with a workspace ownership record".into());
        }
    }
    Ok(())
}

fn observe(
    source: &Path,
    root: &File,
    expected_root: (u64, u64),
    boundary: &git::Selection,
    limit: u64,
    format: Option<&GitFormat>,
) -> Result<Capture> {
    let names: BTreeSet<_> = boundary
        .index_entries
        .keys()
        .chain(&boundary.untracked)
        .collect();
    if names.len() > MAXIMUM_ZIP_ENTRIES {
        return Err("Source has too many entries".into());
    }
    check_collision(root)?;
    for name in &names {
        reject_private_name(name)?;
    }
    let mut captured = Capture::default();
    for name in names {
        match SourceMember::open(root, name) {
            Ok(member) => {
                let record = capture_member(member, limit - captured.bytes, format)?;
                captured.bytes += record.member.bytes;
                captured.files.insert(name.to_owned(), record);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if boundary.untracked.contains(name) {
                    return Err("Untracked source changed while being captured".into());
                }
                captured.missing.push(name.to_owned());
            }
            Err(error) => return Err(error.into()),
        }
    }
    for name in &captured.missing {
        check_missing(root, name)?;
    }
    if git::state(source)? != *boundary {
        return Err("Git selection changed while capturing source".into());
    }
    let _ = checked_root(source, expected_root)?;
    Ok(captured)
}

fn capture(
    source: &Path,
    root: &File,
    expected_root: (u64, u64),
    limit: u64,
) -> Result<Observation> {
    git::validate_root(source)?;
    let boundary = git::state(source)?;
    let captured = observe(
        source,
        root,
        expected_root,
        &boundary,
        limit,
        Some(&boundary.object_format),
    )?;
    let committed = git::committed(source, &boundary.commit)?;
    let index_dirty = committed != boundary.index_entries;
    let content_dirty = committed.len() != captured.files.len()
        || committed.iter().any(|(name, entry)| {
            captured.files.get(name).is_none_or(|file| {
                file.member.mode != entry.mode || file.git_blob.as_deref() != Some(&entry.git_blob)
            })
        });
    Ok(Observation {
        boundary,
        capture: captured,
        dirty: index_dirty || content_dirty,
        index_dirty,
    })
}

fn verify_state(source: &Path, root: (u64, u64), boundary: &git::Selection) -> Result<()> {
    let _ = checked_root(source, root)?;
    if git::state(source)? != *boundary {
        return Err("Git selection or source directory changed while capturing source".into());
    }
    check_collision(&checked_root(source, root)?)
}

fn confirm(first: &Capture, second: &Capture) -> Result<()> {
    if first.missing != second.missing
        || first.files.len() != second.files.len()
        || !first
            .files
            .iter()
            .zip(&second.files)
            .all(|((name, first), (other, second))| name == other && first.member == second.member)
    {
        return Err("Source changed while snapshotting; retry with a stable workspace".into());
    }
    Ok(())
}

fn link_target<'a>(name: &'a str, target: &'a str) -> Result<Vec<&'a str>> {
    if !(1..=4096).contains(&target.len())
        || target.starts_with('/')
        || target.contains('\\')
        || matches!(target.as_bytes(), [b'A'..=b'Z' | b'a'..=b'z', b':', ..])
    {
        return Err("Source link must have a bounded internal relative target".into());
    }
    // The captured name's components have already passed source path admission.
    let mut parts: Vec<_> = name
        .rsplit_once('/')
        .map(|(p, _)| p.split('/').collect())
        .unwrap_or_default();
    let mut descended = false;
    for part in target.split('/').filter(|p| !matches!(*p, "" | ".")) {
        if part == ".." {
            if descended || parts.pop().is_none() {
                return Err("Source link escapes the workspace".into());
            }
        } else {
            descended = true;
            reject_private_name(part)?;
            parts.push(part);
        }
    }
    if parts.is_empty() {
        return Err("Source link targets the workspace root".into());
    }
    Ok(parts)
}

fn parents(name: &str) -> impl Iterator<Item = &str> {
    name.match_indices('/').map(|(index, _)| &name[..index])
}

fn check_links(files: &BTreeMap<String, CaptureRecord>) -> Result<BTreeSet<&str>> {
    let mut directories = BTreeSet::new();
    let mut links = BTreeMap::new();
    let mut entries = 1; // The TAR root or the ZIP selection manifest.
    for (name, record) in files {
        entries += 1;
        for parent in parents(name) {
            if files.contains_key(parent) {
                return Err("Source entry has a file or symlink parent".into());
            }
            entries += usize::from(directories.insert(parent));
        }
        if entries > MAXIMUM_ZIP_ENTRIES {
            return Err("Source has too many entries".into());
        }
        if let Some(target) = record.member.link.as_deref() {
            links.insert(name.as_str(), link_target(name, target)?);
        }
    }
    for (name, target) in &links {
        let mut destination = target.clone();
        let mut seen = BTreeSet::from([name.to_string()]);
        for step in 0..40 {
            let mut prefix = String::new();
            let mut found = None;
            for (index, part) in destination.iter().enumerate() {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                if let Some(target) = links.get(prefix.as_str()) {
                    found = Some((index + 1, target));
                    break;
                }
            }
            if let Some((length, target)) = found {
                if !seen.insert(prefix) {
                    return Err("Cyclic source link".into());
                }
                if step == 39 {
                    return Err("Source link chain exceeds limit".into());
                }
                destination.splice(..length, target.iter().copied());
            } else {
                if !files.contains_key(prefix.as_str()) && !directories.contains(prefix.as_str()) {
                    return Err("Dangling or unselected source link target".into());
                }
                if prefix == *name
                    || name
                        .strip_prefix(&prefix)
                        .is_some_and(|suffix| suffix.starts_with('/'))
                {
                    return Err("Cyclic source directory link".into());
                }
                break;
            }
        }
    }
    Ok(directories)
}

// Source receipts use the original compact ASCII JSON wire format.
// Strings are UTF-16 escaped for non-ASCII Unicode, including the DEL code point.
struct AsciiJson;

impl Formatter for AsciiJson {
    fn write_string_fragment<W: Write + ?Sized>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        let mut start = 0;
        if !fragment.is_ascii() || fragment.as_bytes().contains(&0x7f) {
            for (index, ch) in fragment.char_indices().filter(|&(_, ch)| ch >= '\u{7f}') {
                writer.write_all(&fragment.as_bytes()[start..index])?;
                for unit in ch.encode_utf16(&mut [0; 2]) {
                    write!(writer, "\\u{unit:04x}")?;
                }
                start = index + ch.len_utf8();
            }
        }
        writer.write_all(&fragment.as_bytes()[start..])
    }
}

fn digest(value: &mut Value) -> Result<String> {
    value.sort_all_objects();
    let mut writer = BufWriter::new(ArchiveStream::new(
        io::sink(),
        u64::MAX,
        "Source JSON exceeds size limit",
    ));
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut writer,
        AsciiJson,
    ))?;
    let stream = writer.into_inner().map_err(|error| error.into_error())?;
    stream.finish().map(|(_, sha256)| sha256)
}

fn select(
    files: &BTreeMap<String, CaptureRecord>,
    kind: Kind,
    output: impl Write,
) -> Result<(Value, Vec<&str>)> {
    const LIMIT_ERROR: &str = "Source file selection exceeds size limit";
    let mut selection = ArchiveStream::new(output, SELECTION_LIMIT as u64, LIMIT_ERROR);
    selection.write_all(br#"{"version":1,"files":["#)?;
    let tail = b"]}\n";
    let mut omitted = Vec::new();
    let mut encoded = Vec::new();
    let mut separator: &[u8] = b"";
    for (name, record) in files {
        if kind == Kind::Zip && record.member.link.is_some() {
            let framework = name.rsplit_once('/').is_some_and(|(parent, _)| {
                parent.split('/').any(|part| part.ends_with(".framework"))
            });
            if !framework {
                return Err("Windows source links outside macOS frameworks are unsupported".into());
            }
            omitted.push(name.as_str());
        } else {
            encoded.clear();
            encoded.extend_from_slice(separator);
            name.serialize(&mut serde_json::Serializer::with_formatter(
                &mut encoded,
                AsciiJson,
            ))?;
            if selection.position() + (encoded.len() + tail.len()) as u64 > SELECTION_LIMIT as u64 {
                return Err(LIMIT_ERROR.into());
            }
            selection.write_all(&encoded)?;
            separator = b",";
        }
    }
    selection.write_all(tail)?;
    let (bytes, sha256) = selection.finish()?;
    Ok((
        json!({ "file": SELECTION_NAME, "sha256": sha256, "bytes": bytes }),
        omitted,
    ))
}

fn summary(observation: &Observation, content_sha256: &str, selection: Value) -> Result<Value> {
    let mut summary = json!({
        "commit": observation.boundary.commit,
        "dirty": observation.dirty,
        "contentSha256": content_sha256,
        "fileCount": observation.capture.files.len(),
        "sourceBytes": observation.capture.bytes,
        "sourceFiles": selection,
    });
    summary["snapshotSha256"] = json!(digest(&mut summary)?);
    Ok(summary)
}

fn expect(expected: Option<&str>, actual: &str, kind: &str, field: &str) -> Result<()> {
    if let Some(expected) = expected
        && expected != actual
    {
        return Err(format!(
            "Workspace {kind} SHA-256 differs: expected {expected}, captured {actual}. \
             Use workspace.source.{field} from the lease receipt."
        )
        .into());
    }
    Ok(())
}

pub(crate) fn snapshot(source: &Path, limit: u64) -> Result<Value> {
    let source = source.canonicalize()?;
    let root = open_root(&source)?;
    match statat(&root, ".git", AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => {
            return Err("Select the root of a Git worktree (the directory containing .git)".into());
        }
        result => result?,
    };
    let metadata = root.metadata()?;
    snapshot_at(&source, &root, (metadata.dev(), metadata.ino()), limit)
}

pub(crate) fn snapshot_requested(source: &Path, input: impl Read, limit: u64) -> Result<Value> {
    let request = read_request(input)?;
    let root = checked_root(source, request.root)?;
    snapshot_at(source, &root, request.root, limit)
}

fn snapshot_at(source: &Path, root: &File, identity: (u64, u64), limit: u64) -> Result<Value> {
    let observation = capture(source, root, identity, limit)?;
    let confirmation = observe(source, root, identity, &observation.boundary, limit, None)?;
    confirm(&observation.capture, &confirmation)?;
    let files = &observation.capture.files;
    check_links(files)?;
    let content_sha256 = digest(&mut serde_json::to_value(files)?)?;
    let (selection_record, _) = select(files, Kind::Tar, io::sink())?;
    summary(&observation, &content_sha256, selection_record)
}

pub(crate) fn prepare(
    source: &Path,
    input: impl Read,
    output: impl Write,
    limit: u64,
    format: &str,
) -> Result<(Value, Vec<u8>)> {
    let kind = match format {
        "tar" => Kind::Tar,
        "zip" => Kind::Zip,
        _ => return Err("Invalid workspace archive format".into()),
    };
    let request = read_request(input)?;
    let root = checked_root(source, request.root)?;
    let observation = capture(source, &root, request.root, limit)?;
    prepare_observed(source, request, observation, output, limit, kind)
}

fn prepare_observed(
    source: &Path,
    request: Request,
    observation: Observation,
    output: impl Write,
    limit: u64,
    kind: Kind,
) -> Result<(Value, Vec<u8>)> {
    let files = &observation.capture.files;
    let directories = check_links(files)?;
    let mut file_value = serde_json::to_value(files)?;
    let content_sha256 = digest(&mut file_value)?;
    expect(
        request.expect_content_sha256.as_deref(),
        &content_sha256,
        "content",
        "contentSha256",
    )?;
    let mut selection = Vec::new();
    let (selection_record, omitted) = select(files, kind, &mut selection)?;
    let snapshot = if kind == Kind::Tar {
        let summary = summary(&observation, &content_sha256, selection_record.clone())?;
        let sha256 = summary["snapshotSha256"]
            .as_str()
            .ok_or("Missing snapshot digest")?;
        expect(
            request.expect_snapshot_sha256.as_deref(),
            sha256,
            "snapshot",
            "snapshotSha256",
        )?;
        Some(sha256.to_string())
    } else {
        None
    };
    if let Some(name) = &request.source_manifest {
        let member = files
            .get(name)
            .map(|record| &record.member)
            .filter(|member| member.link.is_none())
            .ok_or("Source manifest must be a selected regular file")?;
        if member.bytes > MAXIMUM_PIN_BYTES as u64 {
            return Err("Source manifest exceeds size limit".into());
        }
    }
    let root = checked_root(source, request.root)?;
    let members = match kind {
        Kind::Tar => ArchiveMembers::Tar(directories),
        Kind::Zip => ArchiveMembers::Zip,
    };
    let (bytes, sha256, pin_bytes) = write(
        &root,
        &observation.capture,
        &selection,
        members,
        request.source_manifest.as_deref(),
        output,
        limit,
    )?;
    verify_state(source, request.root, &observation.boundary)?;
    let format = if kind == Kind::Tar { "tar" } else { "zip" };
    let mut source = json!({
        "commit": observation.boundary.commit,
        "indexSha256": observation.boundary.index_sha256,
        "tracked": observation.boundary.index_entries.keys().collect::<Vec<_>>(),
        "indexEntries": observation.boundary.index_entries,
        "untracked": observation.boundary.untracked,
        "files": file_value,
        "missing": observation.capture.missing,
        "bytes": observation.capture.bytes,
        "dirty": observation.dirty,
        "indexDirty": observation.index_dirty,
        "contentSha256": content_sha256,
    });
    source["fingerprint"] = json!(digest(&mut source)?);
    if let Some(snapshot) = snapshot {
        source["snapshotSha256"] = json!(snapshot);
    }
    source["sourceFiles"] = selection_record;
    source["archive"] =
        json!({ "sha256": sha256, "bytes": bytes, "format": format, "omittedLinks": omitted });
    Ok((source, pin_bytes))
}

fn write(
    root: &File,
    capture: &Capture,
    selection: &[u8],
    members: ArchiveMembers<'_>,
    source_manifest: Option<&str>,
    output: impl Write,
    limit: u64,
) -> Result<(u64, String, Vec<u8>)> {
    let kind = match &members {
        ArchiveMembers::Tar(_) => Kind::Tar,
        ArchiveMembers::Zip => Kind::Zip,
    };
    let files = &capture.files;
    let mut paths = Paths::default();
    paths.add(SELECTION_NAME, false, kind)?;
    let mut expanded = selection.len() as u64;
    for (name, record) in files {
        if kind == Kind::Zip && record.member.link.is_some() {
            continue;
        }
        let mut parts = source_parts(name)?;
        paths.add_parts(name, parts.clone(), false, kind)?;
        expanded = expanded.saturating_add(record.member.bytes);
        if kind == Kind::Zip
            && parts.next().is_some_and(|part| {
                WINDOWS_RESERVED_ROOTS
                    .iter()
                    .any(|root| case_fold(part.chars()).eq(root.chars()))
            })
        {
            return Err("Source archive collides with a workspace ownership record".into());
        }
    }
    if expanded > limit {
        return Err("Expanded source archive exceeds size limit".into());
    }

    let mut archive = match members {
        ArchiveMembers::Tar(directories) => {
            let mut archive = TarWriter::new(output, limit);
            archive.directory("source", 0o700)?;
            for name in directories {
                archive.directory(&format!("source/{name}"), 0o700)?;
            }
            WorkspaceArchive::Tar(archive)
        }
        ArchiveMembers::Zip => WorkspaceArchive::Zip(Box::new(ZipWriter::new(
            output,
            limit,
            "Source archive exceeds size limit",
        ))),
    };
    let mut pin_bytes = Vec::new();
    for (name, record) in files {
        let captured = &record.member;
        if let Some(target) = &captured.link {
            check_link(root, name, target)?;
            if let WorkspaceArchive::Tar(archive) = &mut archive {
                archive.link(&format!("source/{name}"), target.as_bytes())?;
            }
        } else {
            let pins = (source_manifest == Some(name.as_str())).then_some(&mut pin_bytes);
            write_file(root, name, captured, &mut archive, pins)?;
        }
    }
    archive.file(SELECTION_NAME, 0o600, selection.len() as u64, selection)?;
    let (bytes, sha256) = archive.finish()?;
    for name in &capture.missing {
        check_missing(root, name)?;
    }
    Ok((bytes, sha256, pin_bytes))
}

#[cfg(test)]
mod tests;
