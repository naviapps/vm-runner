//! The manifest written by the host and rechecked by offline source consumers.

use crate::Check;
use crate::source_git_pack::lower_hex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub(crate) const MANIFEST: &str = "manifest.json";
// Limit for the manifest staged in the Windows guest.
pub(crate) const MAXIMUM_MANIFEST_BYTES: u64 = 16 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pack {
    pub(crate) repository: String,
    pub(crate) revision: String,
    pub(crate) url: String,
    pub(crate) pack: String,
    pub(crate) sha256: String,
}

impl Pack {
    pub(crate) fn check(&self, index: usize) -> Check<()> {
        if self.pack != format!("{index}.pack")
            || !lower_hex(&self.revision, 40)
            || !lower_hex(&self.sha256, 64)
        {
            return Err("Source manifest identity changed".into());
        }
        let repository = github_repository(&self.url).unwrap_or(&self.url);
        if !valid_url(&self.url) || self.repository != repository {
            return Err("Expected distinct canonical URLs in source manifest".into());
        }
        Ok(())
    }
}

pub(crate) fn parse(bytes: &[u8]) -> Check<Vec<Pack>> {
    let manifest: Vec<Pack> =
        serde_json::from_slice(bytes).map_err(|_| "Source manifest identity changed")?;
    if manifest.is_empty() {
        return Err("Source manifest must be a nonempty list".into());
    }
    let mut urls = HashSet::new();
    for (index, item) in manifest.iter().enumerate() {
        item.check(index)?;
        if !urls.insert(item.url.as_str()) {
            return Err("Expected distinct canonical URLs in source manifest".into());
        }
    }
    Ok(manifest)
}

pub(crate) fn valid_url(url: &str) -> bool {
    let Some((authority, path)) = url
        .strip_prefix("https://")
        .and_then(|value| value.split_once('/'))
    else {
        return false;
    };
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(host, port)| (host, Some(port)));
    let host_character = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    host.len() <= 253
        && host.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().is_some_and(host_character)
                && bytes.last().is_some_and(host_character)
                && bytes
                    .iter()
                    .all(|byte| *byte == b'-' || host_character(byte))
        })
        && port.is_none_or(|port| {
            !port.starts_with('0')
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 443)
        })
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && !part.eq_ignore_ascii_case(".git")
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte))
        })
}

pub(crate) fn github_repository(url: &str) -> Option<&str> {
    let name = url
        .strip_prefix("https://github.com/")?
        .strip_suffix(".git")?;
    let (owner, repository) = name.split_once('/')?;
    let repository_character = |byte: u8| byte.is_ascii_alphanumeric() || b"_-".contains(&byte);
    (!owner.is_empty()
        && owner.bytes().all(repository_character)
        && !repository.is_empty()
        && repository != "."
        && !repository.contains("..")
        && repository
            .bytes()
            .all(|byte| repository_character(byte) || byte == b'.'))
    .then_some(name)
}
