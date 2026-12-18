//! Restore a captured checkout and its offline dependencies as one guest operation.

use super::{
    EXPECTED_CHECKOUT, GitPack, check_clean, check_protected, install_checkout, owned_directory,
    protected_paths, publish_entry, require_directory_identity, restore_candidate,
    rollback_entries,
};
use crate::archive::sources::{MAXIMUM_PIN_BYTES, file_origin, private_directory};
use crate::archive::workspace_git::{clone_local_source, offline_query};
use crate::archive::{
    DIRECTORY_FLAGS, Kind, Paths, Result, SourceMember, exact_parts, new_private_file,
};
use crate::source_manifest::valid_url;
use rustix::fs::{AtFlags, Mode, mkdirat, openat, statat};
use rustix::io::Errno;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{File, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    checkout: Option<Checkout>,
    mirrors: Option<Mirrors>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Checkout {
    directory: String,
    protected: Vec<String>,
    source: Pack,
    policy: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Mirrors {
    directory: String,
    config: String,
    checkout: Option<MirrorCheckout>,
    packs: Vec<Mirror>,
    policy: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MirrorCheckout {
    directory: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mirror {
    name: String,
    url: String,
    source: Pack,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pack {
    path: String,
    revision: String,
    sha256: String,
}

impl Pack {
    fn restore(
        &self,
        workspace: &File,
        candidate: &Path,
        checkout: &File,
        protected: Option<Paths>,
        policy: &[u8],
    ) -> Result<()> {
        let _ = exact_parts(&self.path)?;
        let invalid = "Missing or unsafe captured Git source pack";
        let member = SourceMember::open_with_owner(
            workspace,
            Path::new(&self.path),
            Some(rustix::process::geteuid().as_raw()),
        )
        .map_err(|_| invalid)?;
        member.read_checked(invalid, |size, input| {
            restore_candidate(
                candidate,
                checkout,
                protected,
                GitPack {
                    input: input.try_clone()?,
                    size,
                    revision: &self.revision,
                    sha256: &self.sha256,
                    policy,
                },
            )
        })
    }
}

fn destination_name(paths: &mut Paths, name: &str, directory: bool) -> Result<()> {
    if exact_parts(name)?.count() != 1 {
        return Err("Expected a single guest source destination component".into());
    }
    paths.add(name, directory, Kind::Tar)
}

fn mirror_outputs<'a>(mirrors: &'a Mirrors, paths: &mut Paths) -> Result<Vec<&'a str>> {
    if mirrors.packs.is_empty() {
        return Err("Expected a nonempty list of guest mirrors".into());
    }
    destination_name(paths, &mirrors.directory, true)?;
    destination_name(paths, &mirrors.config, false)?;
    let mut outputs = vec![mirrors.directory.as_str(), mirrors.config.as_str()];
    if let Some(checkout) = &mirrors.checkout {
        destination_name(paths, &checkout.directory, true)?;
        if !mirrors
            .packs
            .iter()
            .any(|mirror| mirror.name == checkout.name)
        {
            return Err("Guest checkout requires a captured mirror".into());
        }
        outputs.push(&checkout.directory);
    }
    let mut names = Paths::default();
    let mut urls = BTreeSet::new();
    for mirror in &mirrors.packs {
        destination_name(&mut names, &mirror.name, true)?;
        if !valid_url(&mirror.url) || !urls.insert(mirror.url.as_str()) {
            return Err("Expected distinct canonical URLs for guest mirrors".into());
        }
    }
    Ok(outputs)
}

fn new_directory(parent: &File, name: &str) -> Result<File> {
    mkdirat(parent, name, Mode::RWXU)?;
    Ok(openat(parent, name, DIRECTORY_FLAGS, Mode::empty())?.into())
}

fn stage_mirrors(
    mirrors: &Mirrors,
    workspace: &File,
    root: &Path,
    stage: &File,
    staging: &Path,
) -> Result<()> {
    let policy = serde_json::to_vec(&mirrors.policy)?;
    let mut config = new_private_file(stage, &mirrors.config)?;
    let repositories = new_directory(stage, &mirrors.directory)?;
    for mirror in &mirrors.packs {
        let name = format!("{}.git", mirror.name);
        let relative = format!("{}/{name}", mirrors.directory);
        let repository = new_directory(&repositories, &name)?;
        mirror.source.restore(
            workspace,
            &staging.join(&relative),
            &repository,
            None,
            &policy,
        )?;
        let installed = root.join(&relative);
        let origin = file_origin(&installed)?;
        writeln!(config, "[url \"{origin}\"]\n\tinsteadOf = {}", mirror.url)?;
        if let Some(checkout) = &mirrors.checkout
            && checkout.name == mirror.name
        {
            let directory = new_directory(stage, &checkout.directory)?;
            let destination = format!("{}/{}", checkout.directory, checkout.name);
            clone_local_source(stage, &format!("./{relative}"), &destination)?;
            let detached =
                openat(&directory, &checkout.name, DIRECTORY_FLAGS, Mode::empty())?.into();
            offline_query(
                &detached,
                &[
                    "remote",
                    "set-url",
                    "origin",
                    installed.to_str().ok_or("Invalid Git mirror path")?,
                ],
                None,
                "Captured guest checkout origin",
            )?;
            offline_query(
                &detached,
                &["checkout", "--detach", &mirror.source.revision],
                None,
                "Captured guest checkout",
            )?;
            check_clean(&detached)?;
        }
    }
    Ok(())
}

pub(crate) fn prepare(root: &Path, request: impl Read) -> Result<()> {
    let mut bytes = Vec::new();
    request
        .take(MAXIMUM_PIN_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAXIMUM_PIN_BYTES {
        return Err("Guest Git source plan exceeds size limit".into());
    }
    let Plan { checkout, mirrors } = serde_json::from_slice(&bytes)?;
    let workspace = owned_directory(root)?;
    let mut names = Paths::default();
    let outputs = mirrors
        .as_ref()
        .map(|mirrors| mirror_outputs(mirrors, &mut names))
        .transpose()?
        .unwrap_or_default();
    for &name in &outputs {
        match statat(&workspace, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => (),
            Ok(_) => return Err(format!("Guest source destination already exists: {name}").into()),
            Err(error) => return Err(error.into()),
        }
    }
    let temporary = tempfile::Builder::new()
        .prefix(".vm-runner-source-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(root)?;
    let stage = private_directory(temporary.path())?;
    let checkout = if let Some(checkout) = checkout {
        destination_name(&mut names, &checkout.directory, true)?;
        let (protected, expected) = protected_paths(checkout.protected.iter().map(OsStr::new))?;
        let retained = File::from(
            openat(
                &workspace,
                &checkout.directory,
                DIRECTORY_FLAGS,
                Mode::empty(),
            )
            .map_err(|_| EXPECTED_CHECKOUT)?,
        );
        check_protected(&retained, &expected)?;
        let staged = new_directory(&stage, &checkout.directory)?;
        let candidate = temporary.path().join(&checkout.directory);
        checkout.source.restore(
            &workspace,
            &candidate,
            &staged,
            Some(protected),
            &serde_json::to_vec(&checkout.policy)?,
        )?;
        Some((checkout.directory, retained, expected, staged))
    } else {
        None
    };
    if let Some(mirrors) = &mirrors {
        stage_mirrors(mirrors, &workspace, root, &stage, temporary.path())?;
    }

    require_directory_identity(root, &workspace)?;
    require_directory_identity(temporary.path(), &stage)?;
    let mut published = Vec::new();
    let result: Result<()> = (|| {
        for &name in &outputs {
            let identity = publish_entry(&stage, &workspace, name.as_ref())?;
            published.push((name, identity));
        }
        if let Some((name, retained, expected, staged)) = checkout {
            require_directory_identity(&root.join(&name), &retained)?;
            check_protected(&retained, &expected)?;
            require_directory_identity(&temporary.path().join(name), &staged)?;
            install_checkout(&staged, &retained)?;
        }
        Ok(())
    })();
    if result.is_err() {
        rollback_entries(&workspace, &stage, published)?;
    }
    result?;
    temporary.close()?;
    Ok(())
}
