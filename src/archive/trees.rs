//! Write selected local files directly to a Tart source archive.

use super::writer::TarWriter;
use super::{
    Kind, MAXIMUM_BYTES, Paths, Result, SourceMember, exact_parts, open_root, private_file,
    staged_identity,
};
use crate::receipt::lower_hex;
use rustix::fs::{FileType, Mode, fstat};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufWriter, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    trees: Vec<Tree>,
    #[serde(default)]
    files: Vec<AliasedFile>,
    #[serde(default)]
    include_members: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tree {
    root: PathBuf,
    prefix: String,
    members: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AliasedFile {
    source: PathBuf,
    name: String,
    sha256: String,
    mode: Option<u32>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Archive {
    bytes: u64,
    sha256: String,
    trees: Vec<BTreeMap<String, String>>,
    files: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    members: Option<Members>,
}

#[derive(Serialize)]
pub(crate) struct SealedArchive {
    #[serde(flatten)]
    archive: Archive,
    #[serde(rename = "stagedIdentity")]
    staged_identity: Value,
}

pub(super) type Members = BTreeMap<String, Member>;

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Member {
    Directory,
    File { size: u64, offset: u64, mode: u32 },
    Symlink { target: String, destination: String },
}

#[derive(Default)]
pub(super) struct MemberInventory {
    members: Members,
    bytes: u64,
}

impl MemberInventory {
    pub(super) fn add(&mut self, path: String, member: Member) -> Result<()> {
        // Include per-entry overhead so many tiny paths also count against the limit.
        self.bytes += path.len() as u64 + 12;
        if let Member::Symlink { target, .. } = &member {
            self.bytes += target.len() as u64;
        }
        if self.bytes > MAXIMUM_BYTES {
            return Err("Tart source TAR member inventory exceeds size limit".into());
        }
        self.members.insert(path, member);
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<Members> {
        resolve_links(&mut self.members)?;
        Ok(self.members)
    }
}

fn link_destination(path: &str, members: &Members) -> Result<String> {
    let mut resolved = PathBuf::from(path);
    let mut seen = BTreeSet::new();
    let mut directory_required = false;
    'resolve: loop {
        let mut prefix = PathBuf::new();
        for component in resolved.components() {
            prefix.push(component.as_os_str());
            if let Some((name, Member::Symlink { target, .. })) =
                members.get_key_value(prefix.to_str().expect("UTF-8 TAR path"))
            {
                if !seen.insert(name) {
                    return Err(format!("Cyclic Tart tree link: {path}").into());
                }
                let remaining = resolved.strip_prefix(&prefix)?;
                if remaining.as_os_str().is_empty() {
                    directory_required |= target.ends_with('/') || target.ends_with("/.");
                }
                let mut replacement = prefix
                    .parent()
                    .expect("TAR link has a parent")
                    .to_path_buf();
                replacement.extend(target.split('/').filter(|part| !matches!(*part, "" | ".")));
                resolved = replacement.join(remaining);
                continue 'resolve;
            }
        }
        let destination = prefix.to_str().expect("UTF-8 TAR path");
        match members.get(destination) {
            Some(Member::Directory) => return Ok(destination.to_owned()),
            Some(Member::File { .. }) if !directory_required => return Ok(destination.to_owned()),
            _ => return Err(format!("Dangling Tart tree link: {path}").into()),
        }
    }
}

fn resolve_links(members: &mut Members) -> Result<()> {
    let mut bytes = 0;
    let mut destinations = members
        .iter()
        .filter(|(_, entry)| matches!(entry, Member::Symlink { .. }))
        .map(|(path, _)| {
            let destination = link_destination(path, members)?;
            bytes += destination.len() as u64;
            if bytes > MAXIMUM_BYTES {
                return Err("Tart tree link inventory exceeds size limit".into());
            }
            Ok((path.clone(), destination))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    for (path, entry) in members {
        if let Member::Symlink { destination, .. } = entry {
            *destination = destinations.remove(path).expect("resolved TAR link");
        }
    }
    Ok(())
}

pub(super) fn validate_link_target(target: &str) -> Result<()> {
    if target.starts_with('/')
        || target.contains(['\\', '\0'])
        || target.split('/').any(|part| part == "..")
        || target.split('/').all(|part| matches!(part, "" | "."))
    {
        return Err("Tart tree links require a relative target within the archive".into());
    }
    Ok(())
}

fn permission_bits(mode: impl Into<u32>) -> u32 {
    mode.into() & 0o777
}

fn write_file(
    archive: &mut TarWriter<impl Write>,
    path: &str,
    member: &SourceMember<'_>,
    mode: u32,
) -> Result<(Member, String)> {
    let (size, digest) = member.read_file(
        "Tart tree member changed during capture",
        |size, content| {
            archive.file(path, mode, size, content)?;
            Ok(size)
        },
    )?;
    // Start at the emitted entry's end, after the payload length has been verified.
    let padding = (512 - size % 512) % 512;
    let offset = archive.position() - size - padding;
    Ok((Member::File { size, offset, mode }, digest))
}

fn write_aliased_file(
    file: AliasedFile,
    paths: &mut Paths,
    archive: &mut TarWriter<impl Write>,
    members: &mut Option<MemberInventory>,
) -> Result<(String, String)> {
    let AliasedFile {
        source,
        name,
        sha256,
        mode,
    } = file;
    if !lower_hex(&sha256, &[64]) {
        return Err("Tart source files require a lowercase SHA-256".into());
    }
    if mode.is_some_and(|mode| mode > 0o777) {
        return Err("Tart source file mode must contain only permission bits".into());
    }
    let path_error = "Tart source files require canonical absolute paths";
    let relative = source
        .to_str()
        .and_then(|path| path.strip_prefix('/'))
        .ok_or(path_error)?;
    if relative
        .split('/')
        .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(path_error.into());
    }
    paths.add(&name, false, Kind::Tar)?;
    let root = open_root(Path::new("/"))?;
    let member = SourceMember::open(&root, relative)?;
    if FileType::from_raw_mode(member.before.st_mode) != FileType::RegularFile {
        return Err("Tart source files must be regular files".into());
    }
    let mode = mode.unwrap_or_else(|| permission_bits(member.before.st_mode));
    let (entry, digest) = write_file(archive, &name, &member, mode)?;
    if digest != sha256 {
        return Err("Tart source file SHA-256 does not match the expected digest".into());
    }
    if let Some(members) = members {
        members.add(name.clone(), entry)?;
    }
    Ok((name, digest))
}

fn write_link(
    archive: &mut TarWriter<impl Write>,
    path: &str,
    member: &SourceMember<'_>,
) -> Result<String> {
    let target = member.read_link("Tart tree link changed during capture")?;
    let literal = target.to_str()?;
    validate_link_target(literal)?;
    archive.link(path, target.as_bytes())?;
    Ok(literal.to_owned())
}

fn write_tree(
    tree: Tree,
    paths: &mut Paths,
    archive: &mut TarWriter<impl Write>,
    inventory: &mut Option<MemberInventory>,
) -> Result<BTreeMap<String, String>> {
    let Tree {
        root,
        prefix,
        mut members,
    } = tree;
    let root = open_root(&root)?;
    if !prefix.is_empty() {
        paths.add(&prefix, true, Kind::Tar)?;
        archive.directory(&prefix, permission_bits(root.metadata()?.mode()))?;
        if let Some(inventory) = inventory {
            inventory.add(prefix.clone(), Member::Directory)?;
        }
    }
    members.sort_unstable();
    let mut states = BTreeMap::new();
    for name in members {
        let _ = exact_parts(&name)?;
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let member = SourceMember::open(&root, &name)?;
        let mode = permission_bits(member.before.st_mode);
        let kind = FileType::from_raw_mode(member.before.st_mode);
        paths.add(&path, kind == FileType::Directory, Kind::Tar)?;
        let entry = match kind {
            FileType::Directory => {
                archive.directory(&path, mode)?;
                Member::Directory
            }
            FileType::RegularFile => {
                let (entry, digest) = write_file(archive, &path, &member, mode)?;
                states.insert(name, digest);
                entry
            }
            FileType::Symlink => {
                let target = write_link(archive, &path, &member)?;
                states.insert(name, format!("link:{target}"));
                Member::Symlink {
                    target,
                    destination: String::new(),
                }
            }
            _ => {
                return Err(
                    "Tart tree members must be files, directories, or symbolic links".into(),
                );
            }
        };
        if let Some(inventory) = inventory {
            inventory.add(path, entry)?;
        }
    }
    Ok(states)
}

fn read_request(input: impl Read) -> Result<Request> {
    let mut inventory = Vec::new();
    input.take(MAXIMUM_BYTES + 1).read_to_end(&mut inventory)?;
    if inventory.len() as u64 > MAXIMUM_BYTES {
        return Err("Tart tree inventory exceeds size limit".into());
    }
    Ok(serde_json::from_slice(&inventory)?)
}

pub(crate) fn write(input: impl Read, output: impl Write, limit: u64) -> Result<Archive> {
    write_archive(read_request(input)?, output, limit)
}

pub(crate) fn write_sealed(
    input: impl Read,
    destination: &Path,
    limit: u64,
) -> Result<SealedArchive> {
    let path_error = "Expected an absolute Tart source output file";
    let parent = destination
        .parent()
        .filter(|path| path.is_absolute())
        .ok_or(path_error)?;
    let name = destination.file_name().ok_or(path_error)?;
    let mut request = read_request(input)?;
    request.include_members = true;
    let (archive, file) = private_file::publish(parent, name, Mode::RUSR, "Tart source", |file| {
        write_archive(request, BufWriter::new(file), limit)
    })?;
    Ok(SealedArchive {
        archive,
        staged_identity: staged_identity(&fstat(&file)?)?,
    })
}

fn write_archive(request: Request, output: impl Write, limit: u64) -> Result<Archive> {
    let mut paths = Paths::default();
    let mut archive = TarWriter::new(output, limit);
    let mut members = request.include_members.then(MemberInventory::default);
    let trees = request
        .trees
        .into_iter()
        .map(|tree| write_tree(tree, &mut paths, &mut archive, &mut members))
        .collect::<Result<_>>()?;
    let files = request
        .files
        .into_iter()
        .map(|file| write_aliased_file(file, &mut paths, &mut archive, &mut members))
        .collect::<Result<_>>()?;
    let members = members.map(MemberInventory::finish).transpose()?;
    let (bytes, sha256) = archive.finish()?;
    Ok(Archive {
        bytes,
        sha256,
        trees,
        files,
        members,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::hex_digest;
    use crate::archive::test_support::TestRoot;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::io::{self, Cursor};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    fn tree(root: &Path, prefix: &str, members: &[&str]) -> Value {
        json!({"root": root, "prefix": prefix, "members": members})
    }

    fn request(trees: &[Value]) -> Vec<u8> {
        serde_json::to_vec(&json!({"trees": trees})).unwrap()
    }

    fn digest(bytes: &[u8]) -> String {
        hex_digest(&Sha256::digest(bytes))
    }

    fn alias(source: &Path, name: &str, sha256: &str) -> Value {
        json!({"source": source, "name": name, "sha256": sha256})
    }

    #[test]
    fn writes_selected_tree_and_reports_state_of_exact_stream() {
        let root = TestRoot::new();
        let products = root.0.join("source");
        fs::create_dir_all(products.join("empty")).unwrap();
        fs::write(products.join("run"), b"script").unwrap();
        fs::set_permissions(products.join("run"), fs::Permissions::from_mode(0o751)).unwrap();
        fs::hard_link(products.join("run"), products.join("copy")).unwrap();
        fs::write(products.join("ignored"), b"unselected").unwrap();
        fs::write(root.0.join("manifest.json"), b"{}").unwrap();
        let long_target = "a".repeat(110);
        fs::write(products.join(&long_target), b"long link target").unwrap();
        symlink(&long_target, products.join("long-link")).unwrap();
        symlink("./run", products.join("short-link")).unwrap();
        let plan = request(&[
            tree(
                &products,
                "build/products",
                &[
                    "run",
                    "copy",
                    "empty",
                    "long-link",
                    "short-link",
                    &long_target,
                ],
            ),
            tree(&root.0, "", &["manifest.json"]),
        ]);
        let mut captured = Vec::new();
        let output = write(plan.as_slice(), &mut captured, 64 * 1024).unwrap();
        assert_eq!(output.bytes, captured.len() as u64);
        assert_eq!(output.sha256, digest(&captured));
        assert!(output.files.is_empty());
        assert_eq!(
            output.trees,
            vec![
                BTreeMap::from([
                    ("run".into(), digest(b"script")),
                    ("copy".into(), digest(b"script")),
                    ("long-link".into(), format!("link:{long_target}")),
                    ("short-link".into(), "link:./run".into()),
                    (long_target.clone(), digest(b"long link target")),
                ]),
                BTreeMap::from([("manifest.json".into(), digest(b"{}"))]),
            ],
        );
        let mut archive = tar::Archive::new(Cursor::new(captured));
        let entries = archive
            .entries()
            .unwrap()
            .map(|entry| {
                let mut entry = entry.unwrap();
                let name = entry.path().unwrap().into_owned();
                let link = entry.link_name_bytes().map(|name| name.into_owned());
                let mode = entry.header().mode().unwrap();
                let kind = entry.header().entry_type();
                let mut body = Vec::new();
                entry.read_to_end(&mut body).unwrap();
                (name, (kind, mode, link, body))
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(entries.len(), 8);
        assert!(entries[Path::new("build/products")].0.is_dir());
        assert!(entries[Path::new("build/products/empty")].0.is_dir());
        assert_eq!(
            entries[Path::new("build/products/run")],
            (tar::EntryType::Regular, 0o751, None, b"script".to_vec()),
        );
        assert_eq!(
            entries[Path::new("build/products/copy")],
            entries[Path::new("build/products/run")]
        );
        assert_eq!(
            entries[Path::new("build/products/long-link")].2.as_deref(),
            Some(long_target.as_bytes())
        );
        assert_eq!(
            entries[Path::new("build/products/short-link")].2.as_deref(),
            Some(b"./run".as_slice())
        );
        assert_eq!(entries[Path::new("manifest.json")].3, b"{}");
    }

    #[test]
    fn writes_verified_files_under_selected_names_and_modes() {
        let root = TestRoot::new();
        let source = root.0.join("outside-the-prefix");
        fs::write(&source, b"contents").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o751)).unwrap();
        let sha256 = digest(b"contents");
        let mut private = alias(&source, "bundle/private", &sha256);
        private["mode"] = json!(0o600);
        let plan = json!({
            "trees": [tree(&root.0, "bundle", &[])],
            "files": [private, alias(&source, "bundle/public", &sha256)],
        });
        let mut captured = Vec::new();
        let receipt = write(plan.to_string().as_bytes(), &mut captured, 64 * 1024).unwrap();
        assert_eq!(receipt.bytes, captured.len() as u64);
        assert_eq!(receipt.sha256, digest(&captured));
        assert_eq!(
            receipt.files,
            BTreeMap::from([
                ("bundle/private".into(), sha256.clone()),
                ("bundle/public".into(), sha256),
            ]),
        );
        let mut archive = tar::Archive::new(Cursor::new(captured));
        let mut entries = archive.entries().unwrap();
        assert!(
            entries
                .next()
                .unwrap()
                .unwrap()
                .header()
                .entry_type()
                .is_dir()
        );
        for (name, mode) in [("bundle/private", 0o600), ("bundle/public", 0o751)] {
            let mut entry = entries.next().unwrap().unwrap();
            assert_eq!(entry.path().unwrap(), Path::new(name));
            assert_eq!(entry.header().mode().unwrap(), mode);
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"contents");
        }
        assert!(entries.next().is_none());
    }

    #[test]
    fn inventories_exact_tar_entries_and_resolves_framework_links() {
        let root = TestRoot::new();
        let framework = root.0.join("Example.framework");
        let resources = framework.join("Versions/A/Resources");
        fs::create_dir_all(&resources).unwrap();
        let long_path = "r".repeat(180);
        fs::write(framework.join("Versions/A/Example"), vec![42; 512]).unwrap();
        fs::write(resources.join(&long_path), vec![21; 513]).unwrap();
        fs::write(resources.join("blank"), []).unwrap();
        symlink(&long_path, resources.join("Long")).unwrap();
        symlink("A", framework.join("Versions/Current")).unwrap();
        symlink("Versions/Current/Example", framework.join("Example")).unwrap();
        symlink("Versions/Current/Resources/", framework.join("Resources")).unwrap();
        symlink(
            "./Build//Products/Example.framework/Example",
            root.0.join("selected"),
        )
        .unwrap();
        let source = root.0.join("receipt");
        fs::write(&source, b"x").unwrap();
        let prefix = "Build/Products/Example.framework";
        let mut plan = json!({
            "trees": [tree(&framework, prefix, &[
                "Example", "Resources", "Versions", "Versions/A", "Versions/A/Example",
                "Versions/A/Resources", "Versions/A/Resources/Long", "Versions/A/Resources/blank",
                &format!("Versions/A/Resources/{long_path}"), "Versions/Current",
            ]), tree(&root.0, "", &["selected"])],
            "files": [alias(&source, "implicit/receipt", &digest(b"x"))],
        });
        let mut legacy = Vec::new();
        let legacy_receipt = write(plan.to_string().as_bytes(), &mut legacy, 64 * 1024).unwrap();
        assert!(legacy_receipt.members.is_none());
        plan["include_members"] = json!(true);
        let mut captured = Vec::new();
        let receipt = write(plan.to_string().as_bytes(), &mut captured, 64 * 1024).unwrap();
        assert_eq!(captured, legacy);
        assert_eq!(receipt.bytes, captured.len() as u64);
        assert_eq!(receipt.sha256, legacy_receipt.sha256);
        assert_eq!(receipt.sha256, digest(&captured));
        assert_eq!(receipt.trees, legacy_receipt.trees);
        assert_eq!(receipt.files, legacy_receipt.files);

        let mut inventory = receipt.members.unwrap();
        let links = BTreeMap::from([
            (
                format!("{prefix}/Example"),
                format!("{prefix}/Versions/A/Example"),
            ),
            (
                format!("{prefix}/Resources"),
                format!("{prefix}/Versions/A/Resources"),
            ),
            (
                format!("{prefix}/Versions/Current"),
                format!("{prefix}/Versions/A"),
            ),
            (
                format!("{prefix}/Versions/A/Resources/Long"),
                format!("{prefix}/Versions/A/Resources/{long_path}"),
            ),
            ("selected".into(), format!("{prefix}/Versions/A/Example")),
        ]);
        let mut archive = tar::Archive::new(captured.as_slice());
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().into_owned();
            let path = path.to_str().unwrap();
            let member = inventory.remove(path).expect(path);
            match member {
                Member::Directory => assert!(entry.header().entry_type().is_dir()),
                Member::File { size, offset, mode } => {
                    assert!(entry.header().entry_type().is_file());
                    assert_eq!(size, entry.size());
                    assert_eq!(offset, entry.raw_file_position());
                    assert_eq!(mode, entry.header().mode().unwrap());
                    let mut contents = Vec::new();
                    entry.read_to_end(&mut contents).unwrap();
                    assert_eq!(
                        &captured[offset as usize..(offset + size) as usize],
                        contents
                    );
                }
                Member::Symlink {
                    target,
                    destination,
                } => {
                    assert!(entry.header().entry_type().is_symlink());
                    assert_eq!(entry.link_name_bytes().unwrap().as_ref(), target.as_bytes());
                    assert_eq!(links[path], destination);
                }
            }
        }
        assert!(inventory.is_empty());
    }

    #[test]
    fn inventory_rejects_missing_and_cyclic_link_destinations() {
        let root = TestRoot::new();
        fs::write(root.0.join("file"), b"data").unwrap();
        symlink("file/.", root.0.join("requires-dir")).unwrap();
        symlink("missing", root.0.join("dangling")).unwrap();
        symlink("two/file", root.0.join("one")).unwrap();
        symlink("one", root.0.join("two")).unwrap();
        for (selected, diagnostic) in [
            (vec!["file", "requires-dir"], "Dangling"),
            (vec!["dangling"], "Dangling"),
            (vec!["one", "two"], "Cyclic"),
        ] {
            let mut plan = json!({"trees": [tree(&root.0, "", &selected)]});
            write(plan.to_string().as_bytes(), io::sink(), 64 * 1024).unwrap();
            plan["include_members"] = json!(true);
            let error = write(plan.to_string().as_bytes(), io::sink(), 64 * 1024).unwrap_err();
            assert!(error.to_string().contains(diagnostic), "{error}");
        }
    }

    #[test]
    fn rejects_unverified_or_conflicting_file_aliases() {
        let root = TestRoot::new();
        let source = root.0.join("blob");
        fs::write(&source, b"contents").unwrap();
        let leaf_link = root.0.join("link");
        symlink(&source, &leaf_link).unwrap();
        symlink(&root.0, root.0.join("linked-dir")).unwrap();
        let sha256 = digest(b"contents");
        let mut privileged = alias(&source, "extra", &sha256);
        privileged["mode"] = json!(0o4755);
        let cases = [
            (
                alias(&source, "extra", &sha256.to_uppercase()),
                "lowercase SHA-256",
            ),
            (
                alias(&source, "extra", &digest(b"changed")),
                "expected digest",
            ),
            (privileged, "permission bits"),
            (
                alias(&source, "selected/BLOB", &sha256),
                "ambiguous member names",
            ),
            (
                alias(&source, "selected/blob", &sha256),
                "unsafe or duplicate member",
            ),
            (
                alias(&source, "selected/blob/leaf", &sha256),
                "file as a parent",
            ),
            (
                alias(&source, "../extra", &sha256),
                "exact relative POSIX paths",
            ),
            (
                alias(Path::new("blob"), "extra", &sha256),
                "canonical absolute paths",
            ),
            (
                alias(&root.0.join("./blob"), "extra", &sha256),
                "canonical absolute paths",
            ),
            (alias(&leaf_link, "extra", &sha256), "regular files"),
        ];
        for (file, reason) in cases {
            let plan = json!({"trees": [tree(&root.0, "selected", &["blob"])], "files": [file]});
            let error = write(plan.to_string().as_bytes(), io::sink(), 64 * 1024).unwrap_err();
            assert!(error.to_string().contains(reason), "{file}: {error}");
        }
        let through_ancestor = json!({
            "trees": [],
            "files": [alias(&root.0.join("linked-dir/blob"), "extra", &sha256)],
        });
        assert!(
            write(
                through_ancestor.to_string().as_bytes(),
                io::sink(),
                64 * 1024
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_collisions_traversal_and_size_overflow() {
        let root = TestRoot::new();
        fs::write(root.0.join("case"), b"A").unwrap();
        fs::write(root.0.join("Case"), b"B").unwrap();
        let collision = request(&[
            tree(&root.0, "top", &["case"]),
            tree(&root.0, "", &["Case"]),
        ]);
        // The same names under distinct prefixes are valid.
        write(collision.as_slice(), io::sink(), 64 * 1024).unwrap();
        let collision = request(&[tree(&root.0, "", &["case"]), tree(&root.0, "", &["Case"])]);
        assert!(
            write(collision.as_slice(), io::sink(), 64 * 1024)
                .unwrap_err()
                .to_string()
                .contains("ambiguous member names")
        );
        let escape = request(&[tree(&root.0, "top", &["../case"])]);
        assert!(write(escape.as_slice(), io::sink(), 64 * 1024).is_err());
        let large = request(&[tree(&root.0, "", &["case"])]);
        assert!(
            write(large.as_slice(), io::sink(), 512)
                .unwrap_err()
                .to_string()
                .contains("size limit")
        );
    }

    #[test]
    fn rejects_aliased_roots_and_member_parents() {
        let root = TestRoot::new();
        let contents = root.0.join("products");
        fs::create_dir(&contents).unwrap();
        fs::write(contents.join("binary"), b"test").unwrap();
        symlink(&contents, root.0.join("alias")).unwrap();

        let through_root = request(&[tree(&root.0.join("alias"), "", &["binary"])]);
        assert!(write(through_root.as_slice(), io::sink(), 64 * 1024).is_err());
        let through_member = request(&[tree(&root.0, "", &["alias/binary"])]);
        assert!(write(through_member.as_slice(), io::sink(), 64 * 1024).is_err());
        let escaped_link = request(&[tree(&root.0, "", &["alias"])]);
        assert!(write(escaped_link.as_slice(), io::sink(), 64 * 1024).is_err());
    }

    #[test]
    fn rejects_parent_replacement_during_streaming() {
        struct ReplaceParent<'a>(Option<&'a Path>);

        impl Write for ReplaceParent<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if bytes.starts_with(b"bundle/products/file\0")
                    && let Some(root) = self.0.take()
                {
                    fs::rename(root.join("products"), root.join("original"))?;
                    fs::rename(root.join("replacement"), root.join("products"))?;
                }
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        for aliased in [false, true] {
            let root = TestRoot::new();
            for directory in ["products", "replacement"] {
                let directory = root.0.join(directory);
                fs::create_dir(&directory).unwrap();
                fs::write(directory.join("file"), b"data").unwrap();
            }
            let plan = if aliased {
                json!({"trees": [], "files": [alias(
                    &root.0.join("products/file"),
                    "bundle/products/file",
                    &digest(b"data"),
                )]})
            } else {
                json!({"trees": [tree(&root.0, "bundle", &["products/file"])]})
            };
            let mut output = ReplaceParent(Some(&root.0));
            let error = write(plan.to_string().as_bytes(), &mut output, 64 * 1024).unwrap_err();
            assert!(output.0.is_none(), "did not replace the parent");
            assert!(error.to_string().contains("member changed"), "{error}");
        }
    }

    #[test]
    fn rejects_same_size_changes_while_streaming() {
        struct ChangeOnWrite(Option<PathBuf>);
        impl Write for ChangeOnWrite {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if let Some(path) = self.0.take() {
                    fs::write(&path, b"other")?;
                    fs::File::open(path)?.set_modified(UNIX_EPOCH + Duration::from_secs(1))?;
                }
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let root = TestRoot::new();
        let path = root.0.join("binary");
        fs::write(&path, b"start").unwrap();
        let plan = request(&[tree(&root.0, "", &["binary"])]);
        assert!(
            write(plan.as_slice(), ChangeOnWrite(Some(path)), 64 * 1024)
                .unwrap_err()
                .to_string()
                .contains("changed during capture")
        );
    }
}
