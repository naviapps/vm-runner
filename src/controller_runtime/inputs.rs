//! Prepare the immutable Actions runner and allowlisted source inputs on the host.

use crate::archive::{sources, workspace};
use crate::github_runtime::Client;
use crate::{Check, local_plan, receipt, runner_archive};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use serde_json::Value;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt::Write;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) use runner_archive::RunnerArchive;
pub(crate) use sources::SourceArchive;

fn cancelled(cancel: &AtomicBool) -> bool {
    cancel.load(Ordering::Relaxed) || local_plan::cancelled()
}

pub(crate) fn runner(config: &Value, platform: &str, cancel: &AtomicBool) -> Check<RunnerArchive> {
    if cancelled(cancel) {
        return Err("Official runner download interrupted".into());
    }
    let state = Path::new(
        config["host"]["state"]
            .as_str()
            .ok_or("Missing host state")?,
    );
    let asset = &config["runner"][platform];
    runner_archive::cached(
        state,
        platform,
        asset["url"].as_str().ok_or("Missing runner archive URL")?,
        asset["sha256"]
            .as_str()
            .ok_or("Missing runner archive digest")?,
        || cancelled(cancel),
    )
}

fn decode_manifest(document: &Value) -> Check<Vec<u8>> {
    const INVALID: &str = "Source manifest response must be a bounded file";
    let size = document["size"]
        .as_u64()
        .filter(|size| *size <= sources::MAXIMUM_PIN_BYTES as u64)
        .ok_or(INVALID)?;
    let content = document["content"].as_str().ok_or(INVALID)?;
    if document["encoding"] != "base64" {
        return Err(INVALID.into());
    }
    let compact: String = content.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() > sources::MAXIMUM_PIN_BYTES.div_ceil(3) * 4 {
        return Err(INVALID.into());
    }
    let bytes = BASE64_STANDARD.decode(compact).map_err(|_| INVALID)?;
    if bytes.len() as u64 != size {
        return Err("Source manifest length differs".into());
    }
    Ok(bytes)
}

fn manifest_endpoint(repository: &str, path: &str, head: &str) -> Check<String> {
    if !receipt::lower_hex(head, &[40]) {
        return Err("Source job must have an exact Git commit".into());
    }
    workspace::reject_private_name(path)?;
    let mut encoded = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            encoded.push(byte as char);
        } else {
            write!(encoded, "%{byte:02X}")?;
        }
    }
    Ok(format!("repos/{repository}/contents/{encoded}?ref={head}"))
}

fn host_gh(name: &str) -> Check<PathBuf> {
    const INVALID: &str = "Expected an executable GitHub CLI for source export";
    if name.is_empty()
        || name.starts_with('-')
        || name.bytes().any(|byte| byte < 32 || byte == 127)
        || (name.contains('/') && !Path::new(name).is_absolute())
    {
        return Err(INVALID.into());
    }
    let executable = |path: &Path| {
        fs::metadata(path).ok().is_some_and(|metadata| {
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
        })
    };
    let path = if Path::new(name).is_absolute() {
        executable(Path::new(name)).then(|| PathBuf::from(name))
    } else {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|path| path.join(name))
            .find(|path| executable(path))
    };
    let path = path.ok_or(INVALID)?;
    Ok(std::path::absolute(path)?)
}

pub(crate) fn prepare_sources(
    config: &Value,
    repository: &str,
    head: &str,
    directory: &Path,
    windows: bool,
    client: &Client<'_>,
    cancel: &AtomicBool,
) -> Check<Option<SourceArchive>> {
    let identity = &config["repositories"][repository];
    let Some(allowed) = identity["sources"]
        .as_object()
        .filter(|allowed| !allowed.is_empty())
    else {
        return Ok(None);
    };
    let manifest = identity["source_manifest"]
        .as_str()
        .ok_or("Missing source manifest")?;
    let endpoint = manifest_endpoint(repository, manifest, head)?;
    let document = client.request(&endpoint, "GET", None, false, cancel)?;
    let pin_bytes = decode_manifest(&document)?;
    let names: HashSet<_> = allowed.keys().cloned().collect();
    let gh = host_gh(config["host"]["gh"].as_str().unwrap_or("gh"))?;
    let source = sources::write_hosted(
        &directory.join("sources.zip"),
        &names,
        &pin_bytes,
        OsStr::new(&gh),
        windows,
        |batch| {
            for repository in batch {
                let expected = allowed
                    .get(*repository)
                    .ok_or("Source repository was removed from scope")?;
                client.verify_repository(repository, expected, cancel)?;
            }
            Ok(())
        },
        || cancelled(cancel),
    )?;
    Ok(Some(source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn manifest_response_requires_the_exact_bounded_content() {
        let response = json!({"encoding":"base64", "size":3, "content":"YW\nJj\n"});
        assert_eq!(decode_manifest(&response).unwrap(), b"abc");
        for bad in [
            json!({"encoding":"utf8", "size":3,"content":"YWJj"}),
            json!({"encoding":"base64", "size":-1,"content":"YWJj"}),
            json!({"encoding":"base64", "size":sources::MAXIMUM_PIN_BYTES+1,"content":""}),
            json!({"encoding":"base64", "size":4,"content":"YWJj"}),
            json!({"encoding":"base64", "size":3,"content":"YWJ!"}),
        ] {
            assert!(decode_manifest(&bad).is_err());
        }
    }

    #[test]
    fn manifest_path_uses_the_exact_commit_and_escapes_query_characters() {
        let head = "a".repeat(40);
        assert_eq!(
            manifest_endpoint("owner/project", "tools/pins #.json", &head).unwrap(),
            format!("repos/owner/project/contents/tools/pins%20%23.json?ref={head}")
        );
        assert!(manifest_endpoint("owner/project", "pins.json", "main").is_err());
        assert!(manifest_endpoint("owner/project", "../pins.json", &head).is_err());
    }
}
