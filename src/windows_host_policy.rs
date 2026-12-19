//! Validate Windows guest observations without issuing VM or guest commands.

use crate::Check;
use serde_json::{Map, Value, json};
use std::io::{Read, Write};

const OWNER_FIELDS: [&str; 2] = ["nonce", "sourceSHA256"];
const PROCESS_FIELDS: [&str; 2] = ["supervisor", "runner"];
const TERMINAL_PHASES: [&str; 3] = ["exited", "failed", "lost"];

fn runner_state(value: &Value) -> Check<Value> {
    let state = &value["state"];
    let fields = state.as_object().ok_or("Invalid Windows runner state")?;
    if fields.keys().any(|key| {
        !OWNER_FIELDS.contains(&key.as_str())
            && !PROCESS_FIELDS.contains(&key.as_str())
            && !matches!(key.as_str(), "phase" | "returncode")
    }) {
        return Err("Invalid Windows runner state".into());
    }
    if OWNER_FIELDS
        .iter()
        .any(|key| value["owner"].get(key).is_none() || state.get(key) != value["owner"].get(key))
    {
        return Err("Windows runner state ownership changed".into());
    }
    let phase = state["phase"]
        .as_str()
        .filter(|phase| {
            TERMINAL_PHASES.contains(phase) || matches!(*phase, "absent" | "starting" | "running")
        })
        .ok_or("Unknown Windows runner state")?;
    if phase != "exited" && fields.contains_key("returncode") {
        return Err("Unexpected Windows runner exit code".into());
    }
    if phase == "absent" && PROCESS_FIELDS.iter().any(|key| fields.contains_key(*key)) {
        return Err("Absent Windows runner has process identities".into());
    }
    let previous = &value["previous"];
    if !previous.is_null() {
        let previous_phase = previous["phase"]
            .as_str()
            .ok_or("Invalid previous Windows runner state")?;
        if TERMINAL_PHASES.contains(&previous_phase) && previous != state {
            return Err("Windows runner terminal state changed".into());
        }
        if (previous_phase != "absent" && phase == "absent")
            || (previous_phase == "running" && phase == "starting")
        {
            return Err("Windows runner state regressed".into());
        }
    }

    let mut identities = value["identities"]
        .as_object()
        .ok_or("Invalid previous Windows runner identities")?
        .clone();
    for key in PROCESS_FIELDS {
        let identity = &state[key];
        if identity.is_null() {
            continue;
        }
        if !identity.as_object().is_some_and(|fields| fields.len() == 2)
            || !["pid", "created"]
                .iter()
                .all(|key| identity[*key].as_u64().is_some_and(|value| value > 0))
        {
            return Err("Invalid Windows runner process identity".into());
        }
        if identities
            .get(key)
            .is_some_and(|previous| previous != identity)
        {
            return Err("Windows runner process ownership changed".into());
        }
        identities.insert(key.to_owned(), identity.clone());
    }
    if matches!(phase, "running" | "exited")
        && PROCESS_FIELDS.iter().any(|key| state[*key].is_null())
    {
        return Err("Windows runner process identities missing".into());
    }
    if phase == "exited" && state["returncode"].as_i64().is_none() {
        return Err("Windows runner exit code missing".into());
    }
    Ok(json!({"phase": phase, "identities": identities}))
}

fn sharing_policy(details: &Value) -> Check<()> {
    let hardware = details["Hardware"].as_object();
    let audio_enabled = match hardware {
        None => true,
        Some(hardware) => match hardware.get("sound0") {
            None => false,
            Some(sound) => {
                sound.as_object().is_none()
                    || sound
                        .get("enabled")
                        .is_some_and(|enabled| !disabled(enabled))
            }
        },
    };
    if [
        "Host Shared Folders",
        "Guest Shared Folders",
        "Shared Profile",
        "SmartMount",
    ]
    .iter()
    .any(|section| !disabled(&details[*section]["enabled"]))
        || [
            ("Miscellaneous Sharing", "Shared clipboard mode"),
            ("Miscellaneous Sharing", "Shared cloud"),
            ("Shared Applications", "Host-to-guest apps sharing"),
            ("Shared Applications", "Guest-to-host apps sharing"),
            ("USB and Bluetooth", "Automatic sharing cameras"),
            ("USB and Bluetooth", "Automatic sharing bluetooth"),
            ("USB and Bluetooth", "Automatic sharing smart cards"),
            ("USB and Bluetooth", "Automatic sharing gamepads"),
            ("Advanced", "Share host location"),
            ("Advanced", "Public SSH keys synchronization"),
        ]
        .iter()
        .any(|(section, field)| details[*section][*field] != "off")
        || audio_enabled
    {
        return Err("CI guest sharing policy changed".into());
    }
    if details["Security"]["TPM enabled"] != "yes" || details["EFI Secure boot"] != "on" {
        return Err("Windows CI TPM/Secure Boot policy changed".into());
    }
    Ok(())
}

fn disabled(value: &Value) -> bool {
    value == false || value.as_u64() == Some(0)
}

fn guest_mismatch(value: &Value) -> Option<&'static str> {
    let guest = &value["guest"];
    if guest["architecture"] != "Arm64" {
        Some("architecture")
    } else if !guest["session"].as_u64().is_some_and(|session| session > 0) {
        Some("session")
    } else if guest["activated"] != true {
        Some("activated")
    } else if guest["build"].as_str().is_none() || guest["build"] != value["build"] {
        Some("build")
    } else if guest["workEntries"].as_u64() != Some(0) {
        Some("workEntries")
    } else if guest["workspaceEntries"].as_u64() != Some(0) {
        Some("workspaceEntries")
    } else if guest["toolsPythonPresent"] != true {
        Some("toolsPythonPresent")
    } else {
        None
    }
}

fn baseline_snapshot(value: &Value) -> Check<Value> {
    let invalid = "Windows baseline must be an existing powered-off snapshot";
    let baseline = value["baseline"].as_str().ok_or(invalid)?;
    let snapshot = &value["snapshots"][baseline];
    if snapshot["state"] != "poweroff" {
        return Err(invalid.into());
    }
    Ok(snapshot.clone())
}

fn publication_name(value: &Value) -> Check<()> {
    let invalid = "Explicit bounded baseline name and description are required";
    if !value["name"]
        .as_str()
        .is_some_and(|name| (1..=128).contains(&name.chars().count()) && !name.contains('\0'))
        || !value["description"].as_str().is_some_and(|description| {
            description.chars().count() <= 1024 && !description.contains('\0')
        })
    {
        return Err(invalid.into());
    }
    Ok(())
}

fn snapshot_name_exists(value: &Value) -> Check<bool> {
    let snapshots = value["snapshots"]
        .as_object()
        .ok_or("Invalid Windows snapshot inventory")?;
    let name = value["name"]
        .as_str()
        .ok_or("Invalid Windows baseline publication name")?;
    let mut exists = false;
    for snapshot in snapshots.values() {
        let item_name = snapshot["name"]
            .as_str()
            .ok_or("Invalid Windows snapshot inventory")?;
        exists |= item_name == name;
    }
    Ok(exists)
}

fn published_snapshot(value: &Value) -> Check<Value> {
    let inventory = |field: &str| -> Check<&Map<String, Value>> {
        value[field]
            .as_object()
            .ok_or("Invalid Windows snapshot inventory".into())
    };
    let before = inventory("before")?;
    let after = inventory("after")?;
    let mut added = after.iter().filter(|(key, _)| !before.contains_key(*key));
    let unknown = "Unknown snapshot outcome; inspect the recorded publication attempt";
    let (baseline, snapshot) = added.next().ok_or(unknown)?;
    if added.next().is_some() {
        return Err(unknown.into());
    }
    let valid_baseline = baseline
        .strip_prefix('{')
        .and_then(|id| id.strip_suffix('}'))
        .is_some_and(|id| {
            id.len() == 36
                && id
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'f' | b'0'..=b'9' | b'-'))
        });
    if !valid_baseline || snapshot["name"] != value["name"] || snapshot["state"] != "poweroff" {
        return Err("Published baseline identity or stopped state differs".into());
    }
    Ok(json!(baseline))
}

pub(crate) fn command(input: impl Read, output: impl Write) -> Check<()> {
    let (operation, value): (String, Value) =
        serde_json::from_reader(input).map_err(|_| "Invalid Windows host policy request")?;
    let result = match operation.as_str() {
        "runner-state" => runner_state(&value)?,
        "sharing-policy" => {
            sharing_policy(&value)?;
            Value::Null
        }
        "guest-mismatch" => json!(guest_mismatch(&value)),
        "baseline-snapshot" => baseline_snapshot(&value)?,
        "publication-name" => {
            publication_name(&value)?;
            Value::Null
        }
        "snapshot-name-exists" => json!(snapshot_name_exists(&value)?),
        "published-snapshot" => published_snapshot(&value)?,
        _ => return Err("Unknown Windows host policy command".into()),
    };
    serde_json::to_writer(output, &result)?;
    Ok(())
}
