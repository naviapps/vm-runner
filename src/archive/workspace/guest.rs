//! Verify an extracted Tart source tree using a trusted host capture.

use super::*;
use crate::archive::{AtFlags, DIRECTORY_FLAGS, Mode, open_member_parent, openat, statat};
use crate::receipt::lower_hex;
use std::ffi::OsStr;
use std::{env, fs};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    version: u64,
    files: Vec<String>,
}

fn read_selection(root: &File, expected: &str) -> Result<Vec<String>> {
    let changed = "Source selection SHA-256 or file identity differs";
    let member = SourceMember::open(root, SELECTION_NAME)?;
    if regular_mode(&member).is_none() {
        return Err("Source selection must be an ordinary file".into());
    }
    let (data, actual) = member.read_file(changed, |size, input| {
        if size > SELECTION_LIMIT as u64 {
            return Err("Source selection exceeds size limit".into());
        }
        let mut data = Vec::with_capacity(size as usize);
        input.read_to_end(&mut data)?;
        Ok(data)
    })?;
    if actual != expected {
        return Err(changed.into());
    }
    if data.trim_ascii_start().first() != Some(&b'{') {
        return Err("Invalid source selection manifest".into());
    }
    let selection: Selection = serde_json::from_slice(&data)
        .map_err(|error| format!("Invalid source selection manifest: {error}"))?;
    if selection.version != 1 || selection.files.len() > MAXIMUM_ZIP_ENTRIES {
        return Err("Invalid source selection manifest".into());
    }
    if selection.files.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("Source selection names must be sorted and unique".into());
    }
    Ok(selection.files)
}

fn selection_root(source: &Path) -> Result<File> {
    let filename = source
        .file_name()
        .filter(|_| source.is_absolute())
        .ok_or("Select an absolute guest workspace root")?;
    // Tart names workspaces below /tmp, which is a symlink on macOS. Keep the
    // workspace's final component and all member opens anchored and no-follow.
    let source =
        fs::canonicalize(source.parent().expect("absolute source has a parent"))?.join(filename);
    let selection = env::var_os("VM_RUNNER_SOURCE_FILES").unwrap_or_default();
    let selection = Path::new(&selection);
    if !selection.is_absolute()
        || selection.file_name() != Some(OsStr::new(SELECTION_NAME))
        || fs::canonicalize(selection.parent().expect("absolute selection has a parent"))? != source
    {
        return Err("Source selection must be at the guest workspace root".into());
    }
    open_root(&source)
}

pub(crate) fn list(source: &Path, selection_sha256: &str) -> Result<Vec<String>> {
    read_selection(&selection_root(source)?, selection_sha256)
}

fn check_tree<'a>(
    root: &File,
    files: &BTreeMap<String, CaptureRecord>,
    mut directories: BTreeSet<&'a str>,
    generated: &[&'a str],
) -> Result<()> {
    let generated: BTreeSet<_> = generated.iter().copied().collect();
    for name in &generated {
        reject_private_name(name)?;
        if files.contains_key(*name)
            || directories.contains(name)
            || parents(name).any(|parent| files.contains_key(parent) || generated.contains(parent))
        {
            return Err("Generated roots overlap selected source or one another".into());
        }
    }
    directories.extend(generated.iter().flat_map(|name| parents(name)));

    let mut remaining: BTreeSet<_> = files.keys().map(String::as_str).collect();
    remaining.insert(SELECTION_NAME);
    let mut pending = vec![String::new()];
    while let Some(directory) = pending.pop() {
        let handle = if directory.is_empty() {
            root.try_clone()?
        } else {
            let (parent, leaf) = open_member_parent(root, Path::new(&directory))?;
            File::from(openat(&parent, leaf, DIRECTORY_FLAGS, Mode::empty())?)
        };
        for entry in Dir::read_from(&handle)? {
            let entry = entry?;
            let leaf = entry.file_name().to_str()?;
            if matches!(leaf, "." | "..") {
                continue;
            }
            let name = if directory.is_empty() {
                leaf.to_owned()
            } else {
                format!("{directory}/{leaf}")
            };
            let is_generated = generated.contains(name.as_str());
            if is_generated || directories.contains(name.as_str()) {
                if is_generated {
                    let _ = openat(&handle, leaf, DIRECTORY_FLAGS, Mode::empty())
                        .map_err(|_| format!("Expected an ordinary source directory: {name}"))?;
                } else {
                    pending.push(name);
                }
                continue;
            }
            let expected = match files.get(&name) {
                Some(record) if record.member.link.is_some() => FileType::Symlink,
                Some(_) => FileType::RegularFile,
                None if name == SELECTION_NAME => FileType::RegularFile,
                None => return Err(format!("Unexpected source entry: {name}").into()),
            };
            let stat = statat(&handle, leaf, AtFlags::SYMLINK_NOFOLLOW)?;
            if FileType::from_raw_mode(stat.st_mode) != expected || !remaining.remove(name.as_str())
            {
                return Err(format!("Selected source entry type differs: {name}").into());
            }
        }
    }
    if !remaining.is_empty() {
        return Err("Selected source paths differ from the manifest".into());
    }
    Ok(())
}

pub(crate) fn verify(
    source: &Path,
    commit: &str,
    content_sha256: &str,
    selection_sha256: &str,
    limit: u64,
    generated: &[&str],
) -> Result<Value> {
    if !lower_hex(commit, &[40, 64])
        || !lower_hex(content_sha256, &[64])
        || !lower_hex(selection_sha256, &[64])
        || limit == 0
    {
        return Err(
            "Selected source verification requires exact expected hashes and a byte limit".into(),
        );
    }
    for (name, expected) in [
        ("VM_RUNNER_SOURCE_COMMIT", commit),
        ("VM_RUNNER_SOURCE_FINGERPRINT", content_sha256),
        ("VM_RUNNER_SOURCE_FILES_SHA256", selection_sha256),
    ] {
        if env::var_os(name).as_deref() != Some(OsStr::new(expected)) {
            return Err(format!("Workspace source environment differs: {name}").into());
        }
    }

    let root = selection_root(source)?;
    let format = if commit.len() == 40 {
        GitFormat::Sha1
    } else {
        GitFormat::Sha256
    };
    let (mut files, mut bytes) = (BTreeMap::new(), 0);
    for name in read_selection(&root, selection_sha256)? {
        reject_private_name(&name)?;
        let member = SourceMember::open(&root, &name)?;
        let record = capture_member(member, limit - bytes, Some(&format))?;
        bytes += record.member.bytes;
        files.insert(name, record);
    }
    let directories = check_links(&files)?;
    if digest(&mut serde_json::to_value(&files)?)? != content_sha256 {
        return Err("Selected source digest differs".into());
    }
    check_tree(&root, &files, directories, generated)?;
    Ok(json!({
        "commit": commit,
        "contentSha256": content_sha256,
        "selectionSHA256": selection_sha256,
        "files": files.len(),
        "bytes": bytes,
    }))
}
