//! Generate a separate configuration for verifying a published Tart base.

use crate::{Check, cli_policy, config, receipt};
use serde_json::Value;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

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

/// Resolve the requested output before taking an execution lease. A dangling
/// symlink also counts as an existing destination.
pub(crate) fn new_destination(path: &Path) -> Check<PathBuf> {
    let name = path
        .file_name()
        .ok_or("Invalid candidate configuration output path")?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    if !parent.is_dir() {
        return Err("Candidate configuration output parent must be a directory".into());
    }
    let destination = parent.join(name);
    match fs::symlink_metadata(&destination) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(destination),
        Ok(_) => Err("Candidate configuration output already exists".into()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn write_new(
    config_path: &Path,
    profile_name: &str,
    receipt_path: &Path,
    destination: &Path,
) -> Check<()> {
    let mut contents = Vec::new();
    write(config_path, profile_name, receipt_path, &mut contents)?;
    // Stage complete contents before creating the requested name exclusively.
    // A concurrent creator or a failed write cannot replace existing data.
    let parent = destination
        .parent()
        .ok_or("Missing candidate configuration output parent")?;
    let mut pending = tempfile::Builder::new()
        .prefix(".vm-runner-candidate-")
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile_in(parent)?;
    pending.write_all(&contents)?;
    pending
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    pending.as_file().sync_all()?;
    pending.persist_noclobber(destination)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn new_candidate_is_private_complete_and_never_replaces_an_existing_file() -> Check<()> {
        let scratch = tempfile::tempdir()?;
        let root = scratch.path().canonicalize()?;
        let config = root.join("local.toml");
        let receipt = root.join("lease.json");
        let destination = new_destination(&root.join("candidate.toml"))?;
        let original = format!(
            r#"
[host]
state = "{0}/state"
tart_home = "{0}/tart"
tart = "/missing/tart"
[profiles.fixture]
provider = "tart"
enabled = false
image = "ghcr.io/example/image@sha256:{1}"
os_major = 26
cpu = 6
memory = 16384
tools_root = "/opt/tools"
"#,
            root.display(),
            "a".repeat(64)
        );
        fs::write(&config, &original)?;
        let (loaded, _) =
            cli_policy::normalize_configuration(cli_policy::read_configuration(&config)?)?;
        let profile = &loaded["profiles"]["fixture"];
        let prepared = json!({
            "name":"candidate",
            "identity":{"path":root.join("tart/vms/candidate"),"device":17,"inode":1234,"ecid":"ecid","macAddress":"mac"},
            "manifest_sha256":"b".repeat(64),
            "image":profile["image"],
        });
        let mut candidate = profile.clone();
        candidate["prepared_base"] = prepared.clone();
        let mut record = json!({
            "schema":1,"lease":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "state":"finished","exitCode":1,"backend":"tart","profileName":"fixture",
            "host":loaded["host"],"configuredProfile":profile,"vmProfile":profile,
            "basePublication":{"name":"candidate"},"publishedClone":prepared,
            "candidateProfile":candidate,
        });
        fs::write(&receipt, serde_json::to_vec(&record)?)?;
        assert!(write_new(&config, "fixture", &receipt, &destination).is_err());
        assert!(!destination.exists());

        record["exitCode"] = json!(0);
        let record_bytes = serde_json::to_vec(&record)?;
        fs::write(&receipt, &record_bytes)?;
        let mut expected = Vec::new();
        write(&config, "fixture", &receipt, &mut expected)?;
        write_new(&config, "fixture", &receipt, &destination)?;
        assert_eq!(fs::read(&destination)?, expected);
        assert_eq!(
            fs::metadata(&destination)?.permissions().mode() & 0o777,
            0o600
        );

        fs::write(&destination, "concurrent output")?;
        assert!(write_new(&config, "fixture", &receipt, &destination).is_err());
        assert_eq!(fs::read_to_string(&destination)?, "concurrent output");
        assert_eq!(fs::read(&receipt)?, record_bytes);
        assert_eq!(fs::read_to_string(&config)?, original);
        Ok(())
    }
}
