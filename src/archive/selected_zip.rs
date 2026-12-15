//! Stream a source ZIP from an explicit inventory of verified local files.

use super::writer::ZipWriter;
use super::{
    Kind, MAXIMUM_BYTES, MAXIMUM_ZIP_ENTRIES, Paths, Result, SourceMember, open_root,
    require_directory_owner, stat_identity,
};
use crate::receipt::lower_hex;
use rustix::fs::{Stat, fstat};
use rustix::process::{RawUid, getuid};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAXIMUM_ALIASES: usize = 2;
const CHANGED: &str = "Source ZIP member changed during capture";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    root: PathBuf,
    members: Vec<Member>,
    #[serde(default)]
    aliases: Vec<Alias>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Alias {
    source: PathBuf,
    name: String,
    sha256: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct Archive {
    bytes: u64,
    sha256: String,
}

fn require_absolute(path: &Path) -> Result<()> {
    let error = "Source ZIP inputs require canonical absolute paths";
    let relative = path
        .to_str()
        .and_then(|path| path.strip_prefix('/'))
        .ok_or(error)?;
    if !relative.is_empty()
        && relative
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(error.into());
    }
    Ok(())
}

struct Directory<'a> {
    path: &'a Path,
    file: File,
}

impl<'a> Directory<'a> {
    fn open(path: &'a Path, owner: RawUid) -> Result<Self> {
        require_absolute(path)?;
        let file = open_root(path)?;
        require_directory_owner(&file, owner)?;
        Ok(Self { path, file })
    }

    fn recheck(&self, owner: RawUid) -> Result<()> {
        let current = Self::open(self.path, owner).map_err(|_| CHANGED)?;
        let before = fstat(&self.file)?;
        let after = fstat(&current.file)?;
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino) {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

struct Entry<'a> {
    name: &'a str,
    sha256: &'a str,
    directory: &'a Directory<'a>,
    source: &'a Path,
}

impl Entry<'_> {
    fn open(&self, owner: RawUid) -> Result<SourceMember<'_>> {
        Ok(SourceMember::open_with_owner(
            &self.directory.file,
            self.source,
            Some(owner),
        )?)
    }

    fn reopen(&self, owner: RawUid, before: &Stat) -> Result<SourceMember<'_>> {
        let member = self.open(owner).map_err(|_| CHANGED)?;
        if stat_identity(before) != stat_identity(&member.before) {
            return Err(CHANGED.into());
        }
        Ok(member)
    }
}

pub(crate) fn write(input: impl Read, output: impl Write, limit: u64) -> Result<Archive> {
    let mut inventory = Vec::new();
    input.take(MAXIMUM_BYTES + 1).read_to_end(&mut inventory)?;
    if inventory.len() as u64 > MAXIMUM_BYTES {
        return Err("Source ZIP inventory exceeds size limit".into());
    }
    let request: Request = serde_json::from_slice(&inventory)?;
    drop(inventory);
    if request.aliases.len() > MAXIMUM_ALIASES {
        return Err("Source ZIP inventory has too many aliases".into());
    }
    if request.members.len() + request.aliases.len() > MAXIMUM_ZIP_ENTRIES {
        return Err("Source ZIP inventory has too many entries".into());
    }

    let owner = getuid().as_raw();
    let root = Directory::open(&request.root, owner)?;
    let mut entries: Vec<_> = request
        .members
        .iter()
        .map(|member| Entry {
            name: &member.name,
            sha256: &member.sha256,
            directory: &root,
            source: Path::new(&member.name),
        })
        .collect();
    let aliases = request
        .aliases
        .iter()
        .map(|alias| {
            require_absolute(&alias.source)?;
            let parent = alias
                .source
                .parent()
                .ok_or("Source ZIP alias requires a file")?;
            let leaf = alias
                .source
                .file_name()
                .ok_or("Source ZIP alias requires a file")?;
            Ok((alias, Directory::open(parent, owner)?, Path::new(leaf)))
        })
        .collect::<Result<Vec<_>>>()?;
    entries.extend(aliases.iter().map(|(alias, directory, source)| Entry {
        name: &alias.name,
        sha256: &alias.sha256,
        directory,
        source,
    }));
    entries.sort_unstable_by_key(|entry| entry.name);

    let mut paths = Paths::default();
    let mut sources = HashSet::new();
    let mut remaining = limit;
    let planned = entries
        .iter()
        .map(|entry| {
            paths.add(entry.name, false, Kind::Zip)?;
            if !lower_hex(entry.sha256, &[64]) {
                return Err("Source ZIP members require a lowercase SHA-256".into());
            }
            let member = entry.open(owner)?;
            let before = member.before;
            if !sources.insert((before.st_dev, before.st_ino)) {
                return Err("Source ZIP inventory selects the same file more than once".into());
            }
            remaining = remaining
                .checked_sub(u64::try_from(before.st_size)?)
                .ok_or("Expanded source archive exceeds size limit")?;
            Ok((entry, before))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut archive = ZipWriter::new(output, limit, "Source archive exceeds size limit");
    for (entry, before) in &planned {
        let member = entry.reopen(owner, before)?;
        let (_, sha256) = member.read_file(CHANGED, |_, content| {
            archive.file(entry.name, 0o600, content)
        })?;
        if sha256 != entry.sha256 {
            return Err(format!(
                "Source ZIP member SHA-256 does not match the expected digest: {}",
                entry.name
            )
            .into());
        }
    }
    let (bytes, sha256) = archive.finish()?;
    for (entry, before) in &planned {
        entry.reopen(owner, before)?;
    }
    root.recheck(owner)?;
    for (_, directory, _) in &aliases {
        directory.recheck(owner)?;
    }
    Ok(Archive { bytes, sha256 })
}

#[cfg(test)]
mod tests;
