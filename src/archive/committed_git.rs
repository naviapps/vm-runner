//! Admit a committed source tree and its Git attributes without consulting its checkout.

use super::workspace_git::CommittedTree;
use super::{Kind, MAXIMUM_BYTES, Paths, Result, case_fold, exact_parts};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

#[cfg(test)]
mod tests;

const MAXIMUM_POLICY_BYTES: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Policy {
    label: String,
    #[serde(default)]
    reserved_roots: Vec<String>,
    #[serde(default)]
    reserved_components: Vec<String>,
    #[serde(default)]
    reserved_basenames: Vec<String>,
    #[serde(default)]
    reserved_suffixes: Vec<String>,
    #[serde(default)]
    attributes: Map<String, Value>,
    #[serde(default)]
    path_prefix: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum AttributeRule {
    AllowedValues(Vec<String>),
    DeniedValues(Vec<String>),
}

impl AttributeRule {
    fn rejects(&self, value: &str) -> bool {
        match self {
            Self::AllowedValues(values) => !values.iter().any(|allowed| allowed == value),
            Self::DeniedValues(values) => values.iter().any(|denied| denied == value),
        }
    }
}

fn fold_names(names: &mut [String]) {
    for name in names {
        *name = case_fold(name.chars()).collect();
    }
}

fn validate_attributes(
    tree: &CommittedTree<'_>,
    paths: &BTreeMap<String, bool>,
    policy: &Policy,
    rules: &[(String, AttributeRule)],
) -> Result<()> {
    if rules.is_empty()
        || !paths
            .keys()
            .any(|path| path.rsplit('/').next() == Some(".gitattributes"))
    {
        return Ok(());
    }
    let names: Vec<_> = rules.iter().map(|(name, _)| name.as_str()).collect();
    let bytes = tree.attributes(paths.keys().map(String::as_str), &names)?;
    let mut fields = bytes
        .strip_suffix(b"\0")
        .ok_or("Incomplete Git source attribute results")?
        .split(|byte| *byte == 0);
    for path in paths.keys() {
        for (attribute, rule) in rules {
            let (Some(observed_path), Some(observed_attribute), Some(value)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err("Incomplete Git source attribute results".into());
            };
            if observed_path != path.as_bytes() || observed_attribute != attribute.as_bytes() {
                return Err("Unexpected Git source attribute result".into());
            }
            let value = std::str::from_utf8(value)?;
            if rule.rejects(value) {
                let label = &policy.label;
                if attribute == "export-ignore" && value == "set" {
                    let prefix = &policy.path_prefix;
                    return Err(format!(
                        "Git pack would carry an export-ignored {label} path: {prefix}{path}"
                    )
                    .into());
                }
                return Err(format!(
                    "{label} check requires committed source bytes: {path} has {attribute}={value}"
                )
                .into());
            }
        }
    }
    if fields.next().is_some() {
        return Err("Unexpected Git source attribute result".into());
    }
    Ok(())
}

pub(crate) fn validate(
    root: &Path,
    revision: &str,
    input: impl Read,
) -> Result<BTreeMap<String, bool>> {
    let mut bytes = Vec::new();
    input
        .take(MAXIMUM_POLICY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAXIMUM_POLICY_BYTES {
        return Err("Committed Git tree policy exceeds size limit".into());
    }
    let mut policy: Policy = serde_json::from_slice(&bytes)?;
    let rules = std::mem::take(&mut policy.attributes)
        .into_iter()
        .map(|(name, value)| {
            if name.is_empty()
                || name.starts_with('-')
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            {
                return Err("Invalid Git attribute name".into());
            }
            Ok((name, serde_json::from_value::<AttributeRule>(value)?))
        })
        .collect::<Result<Vec<_>>>()?;
    fold_names(&mut policy.reserved_roots);
    fold_names(&mut policy.reserved_components);
    fold_names(&mut policy.reserved_basenames);
    fold_names(&mut policy.reserved_suffixes);

    let tree = CommittedTree::new(root, revision)?;
    let mut paths = BTreeMap::new();
    let mut archive_paths = Paths::default();
    let mut inventory_bytes = 0;
    let label = &policy.label;
    for (name, entry) in tree.entries()? {
        let unsafe_path = || format!("Unsafe captured {label} source path: {name}");
        let folded: String = case_fold(name.chars()).collect();
        let parts = exact_parts(&folded).map_err(|_| unsafe_path())?;
        let basename = folded
            .rsplit('/')
            .next()
            .expect("a nonempty path has a basename");
        if !matches!(entry.mode.as_str(), "100644" | "100755")
            || policy
                .reserved_roots
                .iter()
                .any(|root| parts.clone().next() == Some(root))
            || parts
                .clone()
                .any(|part| policy.reserved_components.iter().any(|name| name == part))
            || policy
                .reserved_basenames
                .iter()
                .any(|name| name == basename)
            || policy
                .reserved_suffixes
                .iter()
                .any(|suffix| folded.ends_with(suffix))
        {
            return Err(unsafe_path().into());
        }
        archive_paths
            .add(&name, false, Kind::Tar)
            .map_err(|_| format!("Ambiguous captured {label} source path: {name}"))?;

        let mut path = name.as_str();
        let mut directory = false;
        loop {
            if paths.contains_key(path) {
                break;
            }
            inventory_bytes += path.len() as u64 + 1;
            if inventory_bytes > MAXIMUM_BYTES {
                return Err("Committed Git tree path inventory exceeds size limit".into());
            }
            paths.insert(path.to_owned(), directory);
            let Some((parent, _)) = path.rsplit_once('/') else {
                break;
            };
            path = parent;
            directory = true;
        }
    }
    if paths.is_empty() {
        return Err(format!("Captured {label} source tree is empty").into());
    }
    validate_attributes(&tree, &paths, &policy, &rules)?;
    Ok(paths)
}
