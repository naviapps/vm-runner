//! Write the selected files of local trees directly to a Tart source archive.

use super::writer::TarWriter;
use super::{
    DIRECTORY_FLAGS, DigestReader, Kind, MAXIMUM_BYTES, Paths, Result, exact_parts, open_directory,
    open_file_at, open_member_parent,
};
use rustix::fs::{AtFlags, FileType, Mode, Stat, fstat, openat, readlinkat, statat};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    trees: Vec<Tree>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tree {
    root: PathBuf,
    prefix: String,
    members: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Archive {
    bytes: u64,
    sha256: String,
    trees: Vec<BTreeMap<String, String>>,
}

fn open_root(path: &Path) -> Result<File> {
    let relative = path
        .strip_prefix("/")
        .map_err(|_| "Tart tree root must be absolute")?;
    let mut directory = open_directory(Path::new("/"))?;
    for part in relative.components() {
        let Component::Normal(name) = part else {
            return Err("Tart tree root requires ordinary path components".into());
        };
        directory = openat(&directory, name, DIRECTORY_FLAGS, Mode::empty())?.into();
    }
    Ok(directory)
}

fn identity(stat: &Stat) -> impl PartialEq {
    (
        stat.st_dev,
        stat.st_ino,
        stat.st_mode,
        stat.st_size,
        stat.st_mtime,
        stat.st_mtime_nsec,
        stat.st_ctime,
        stat.st_ctime_nsec,
    )
}

fn permission_bits(mode: impl Into<u32>) -> u32 {
    mode.into() & 0o777
}

fn write_file(
    archive: &mut TarWriter<impl Write>,
    path: &str,
    parent: &File,
    name: &str,
    before: &Stat,
) -> Result<String> {
    let file = open_file_at(parent, name)?;
    if identity(&fstat(&file)?) != identity(before) {
        return Err("Tart tree member changed before capture".into());
    }
    let size = u64::try_from(before.st_size)?;
    let mut content = DigestReader::new(&file, size);
    archive.file(path, permission_bits(before.st_mode), size, &mut content)?;
    let digest = content.finish()?;
    if identity(&fstat(&file)?) != identity(before)
        || identity(&statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?) != identity(before)
    {
        return Err("Tart tree member changed during capture".into());
    }
    Ok(digest)
}

fn write_link(
    archive: &mut TarWriter<impl Write>,
    path: &str,
    parent: &File,
    name: &str,
    before: &Stat,
) -> Result<String> {
    let target = readlinkat(parent, name, Vec::new())?;
    let literal = target.to_str()?;
    if literal.starts_with('/')
        || literal.contains('\\')
        || literal.split('/').any(|part| part == "..")
        || literal.split('/').all(|part| matches!(part, "" | "."))
    {
        return Err("Tart tree links require a relative target within the archive".into());
    }
    if identity(&statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?) != identity(before) {
        return Err("Tart tree link changed during capture".into());
    }
    archive.link(path, target.as_bytes())?;
    Ok(format!("link:{literal}"))
}

fn write_tree(
    tree: Tree,
    paths: &mut Paths,
    archive: &mut TarWriter<impl Write>,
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
        let (parent, leaf) = open_member_parent(&root, &name)?;
        let metadata = statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW)?;
        let kind = FileType::from_raw_mode(metadata.st_mode);
        paths.add(&path, kind == FileType::Directory, Kind::Tar)?;
        let state = match kind {
            FileType::Directory => {
                archive.directory(&path, permission_bits(metadata.st_mode))?;
                continue;
            }
            FileType::RegularFile => write_file(archive, &path, &parent, leaf, &metadata)?,
            FileType::Symlink => write_link(archive, &path, &parent, leaf, &metadata)?,
            _ => {
                return Err(
                    "Tart tree members must be files, directories, or symbolic links".into(),
                );
            }
        };
        states.insert(name, state);
    }
    Ok(states)
}

pub(crate) fn write(input: impl Read, output: impl Write, limit: u64) -> Result<Archive> {
    let mut inventory = Vec::new();
    input.take(MAXIMUM_BYTES + 1).read_to_end(&mut inventory)?;
    if inventory.len() as u64 > MAXIMUM_BYTES {
        return Err("Tart tree inventory exceeds size limit".into());
    }
    let request: Request = serde_json::from_slice(&inventory)?;
    drop(inventory);
    let mut paths = Paths::default();
    let mut archive = TarWriter::new(output, limit);
    let trees = request
        .trees
        .into_iter()
        .map(|tree| write_tree(tree, &mut paths, &mut archive))
        .collect::<Result<_>>()?;
    let (bytes, sha256) = archive.finish()?;
    Ok(Archive {
        bytes,
        sha256,
        trees,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::hex_digest;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::io::{self, Cursor};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new() -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("vm-runner-tar-test-{}-{stamp}", std::process::id(),));
            fs::create_dir(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tree(root: &Path, prefix: &str, members: &[&str]) -> Value {
        json!({"root": root, "prefix": prefix, "members": members})
    }

    fn request(trees: &[Value]) -> Vec<u8> {
        serde_json::to_vec(&json!({"trees": trees})).unwrap()
    }

    fn digest(bytes: &[u8]) -> String {
        hex_digest(&Sha256::digest(bytes))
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
