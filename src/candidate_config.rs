//! Generate a separate configuration for verifying a published Tart base.

use crate::{Check, cli_policy, config, receipt};
use serde_json::Value;
use std::io::Write;
use std::path::Path;

pub(crate) fn write(
    config_path: &Path,
    profile_name: &str,
    receipt_path: &Path,
    mut output: impl Write,
) -> Check<()> {
    let record = receipt::read(receipt::Location::Exact(receipt_path.to_path_buf()))?.record;
    if record["state"] != "finished" || record["exitCode"] != 0 {
        return Err("Base publication requires a finished, successful receipt".into());
    }
    if record["backend"] != "tart" || record["profileName"] != profile_name {
        return Err("Base publication receipt belongs to a different provider or profile".into());
    }

    let mut table = cli_policy::read_configuration(config_path)?;
    let (loaded, _) = cli_policy::normalize_configuration(table.clone())?;
    let configured = loaded["profiles"]
        .get(profile_name)
        .filter(|profile| profile["provider"] == "tart")
        .ok_or("Select a configured Tart profile")?;
    if record["configuredProfile"] != *configured {
        return Err("Base publication receipt belongs to a different profile configuration".into());
    }
    if ["state", "tart_home", "tart", "tart_volume_uuid"]
        .iter()
        .any(|field| record["host"][*field] != loaded["host"][*field])
    {
        return Err("Base publication receipt belongs to a different host configuration".into());
    }

    let publication = &record["basePublication"];
    let prepared = &record["publishedClone"];
    if !prepared.is_object()
        || prepared["name"] != publication["name"]
        || (!publication["manifestSha256"].is_null()
            && prepared["manifest_sha256"] != publication["manifestSha256"])
    {
        return Err("Receipt lacks the requested published base".into());
    }
    let seed = &publication["seed"];
    let from_seed = !seed.is_null();
    if from_seed
        && (!seed["name"].as_str().is_some_and(receipt::valid_vm_name)
            || !config::tart_base_identity(&seed["identity"]))
    {
        return Err("Invalid base publication seed identity".into());
    }

    let mut effective = record["vmProfile"]
        .as_object()
        .ok_or("Receipt lacks the executed profile")?
        .clone();
    let mut expected = configured.as_object().expect("validated profile").clone();
    // The plan may override the guest command's path and environment temporarily.
    for field in ["path", "environment"] {
        if let Some(value) = effective.get(field) {
            expected.insert(field.into(), value.clone());
        }
    }
    if effective != expected {
        return Err("Executed profile differs from the configured profile".into());
    }
    if from_seed {
        effective.remove("image");
    }
    effective.insert("prepared_base".into(), prepared.clone());
    if record["candidateProfile"] != Value::Object(effective) {
        return Err("Candidate profile differs from the published base".into());
    }

    let profile = table["profiles"][profile_name]
        .as_table_mut()
        .expect("validated profile");
    if from_seed {
        profile.remove("image");
    }
    profile.insert(
        "prepared_base".into(),
        serde_json::from_value::<toml::Value>(prepared.clone())
            .map_err(|_| "Published base cannot be represented in TOML")?,
    );
    cli_policy::normalize_configuration(table.clone())?;
    let candidate = toml::to_string_pretty(&table)?;
    output.write_all(candidate.as_bytes())?;
    Ok(())
}
