//! Summarize bounded queue observations without exporting private receipt or process fields.

use super::ACTIVE;
use crate::{Check, digest::hex_digest};
use serde::Serialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

pub(super) type Fields = BTreeMap<String, Box<RawValue>>;

const STATES: &[&str] = &[
    "preparing",
    "creating",
    "booting",
    "registering",
    "running",
    "collecting",
    "publishing-base",
    "cancelling",
    "cleanup-required",
    "finished",
];
const OUTCOMES: &[&str] = &[
    "action_required",
    "cancelled",
    "controller-failed",
    "controller-lost",
    "diagnostic-collected",
    "diagnostics-collected",
    "failed",
    "failure",
    "image-prepared",
    "neutral",
    "no-longer-queued",
    "passed",
    "probe-completed",
    "skipped",
    "stale",
    "startup_failure",
    "storage-unavailable",
    "success",
    "timed_out",
];

#[derive(Clone, Serialize)]
struct Summary {
    job_id: Option<i64>,
    state: String,
    outcome: Option<String>,
}

pub(super) struct Request {
    pub host: Fields,
    pub repository: String,
    pub run_id: i64,
    pub attempt: i64,
    pub maximum_jobs: usize,
    pub maximum_bytes: u64,
}

impl Request {
    pub fn state(&self) -> Check<String> {
        field(&self.host, "state").ok_or_else(|| "Missing diagnostic host state".into())
    }
}

#[derive(Serialize)]
struct Active {
    #[serde(flatten)]
    summary: Summary,
    kind: &'static str,
    owner: &'static str,
}

struct Pending {
    summary: Summary,
    owner: Option<Fields>,
    allow_digest: bool,
}

#[derive(Default)]
pub(super) struct Observation {
    pub uncertain: bool,
    target_receipts: Vec<Summary>,
    local: Vec<Pending>,
    actions: Vec<Pending>,
}

#[derive(Serialize)]
pub(super) struct Report {
    status: &'static str,
    target_receipts: Vec<Summary>,
    active: Vec<Active>,
}

fn field<T: serde::de::DeserializeOwned>(fields: &Fields, name: &str) -> Option<T> {
    serde_json::from_str(fields.get(name)?.get()).ok()
}

fn positive_integer(fields: &Fields, name: &str) -> Option<i64> {
    field::<i64>(fields, name).filter(|value| *value > 0)
}

fn same_value(left: &Fields, right: &Fields, key: &str) -> bool {
    let value = |fields: &Fields| field::<serde_json::Value>(fields, key);
    value(left).is_some_and(|value| Some(value) == field(right, key))
}

pub(super) fn validate_local(name: &str, fields: &Fields, host: &Fields) -> Check<()> {
    let invalid = "Invalid canonical local job receipt";
    let backend: String = field(fields, "backend").ok_or(invalid)?;
    let keys: &[&str] = match backend.as_str() {
        "parallels" => &["state", "prlctl"],
        "tart" => &["state", "tart_home", "tart"],
        _ => return Err(invalid.into()),
    };
    let recorded: Fields = field(fields, "host").ok_or(invalid)?;
    let volume = backend == "tart" && host.contains_key("tart_volume_uuid");
    if recorded.len() != keys.len() + usize::from(volume)
        || keys.iter().any(|key| {
            field::<String>(host, key).is_none_or(|path| !Path::new(&path).is_absolute())
                || !same_value(&recorded, host, key)
        })
        || volume && !same_value(&recorded, host, "tart_volume_uuid")
    {
        return Err(invalid.into());
    }
    let profile: Fields = field(fields, "vmProfile").ok_or(invalid)?;
    let provider = if profile.contains_key("provider") {
        field::<String>(&profile, "provider")
    } else {
        Some("tart".into())
    };
    let owner: Fields = field(fields, "owner").ok_or(invalid)?;
    let identity = process_identity_field(&owner, backend == "tart").is_some();
    // The recovery decoder accepts arbitrary-size integer PIDs. Observation
    // applies its own platform bound before consulting the process table.
    let positive_pid = owner.get("pid").is_some_and(|value| {
        let bytes = value.get().as_bytes();
        matches!(bytes.first(), Some(b'1'..=b'9')) && bytes.iter().all(u8::is_ascii_digit)
    });
    let vm_name = if backend == "tart" {
        field::<String>(fields, "vmName").as_deref() == Some(name)
    } else {
        field::<serde_json::Value>(fields, "vmName")
            .is_some_and(|value| Some(value) == field(&profile, "vm_name"))
    };
    if field::<u64>(fields, "schema") != Some(1)
        || field::<String>(fields, "name").as_deref() != Some(name)
        || field::<String>(fields, "lease").as_deref() != super::local_job_lease(name)
        || provider.as_deref() != Some(&backend)
        || !vm_name
        || field::<String>(fields, "state").is_none()
        || !positive_pid
        || !identity
    {
        return Err(invalid.into());
    }
    Ok(())
}

fn action_id(fields: &Fields, state: &str) -> Check<Option<i64>> {
    if ["repository", "runID", "jobID"]
        .iter()
        .any(|key| fields.contains_key(*key))
    {
        if field::<String>(fields, "repository").is_none_or(|value| value.is_empty())
            || positive_integer(fields, "runID").is_none()
            || positive_integer(fields, "attempt").is_none()
        {
            return Err("Invalid Actions receipt identity".into());
        }
        return Ok(Some(
            positive_integer(fields, "jobID").ok_or("Invalid Actions receipt identity")?,
        ));
    }
    if fields.contains_key("attempt")
        && (state != "finished" || positive_integer(fields, "attempt").is_none())
    {
        return Err("Invalid standalone receipt attempt".into());
    }
    Ok(None)
}

// Receipts written before the Rust inventory was introduced may use the legacy
// UTF-8 BOM, UTF-16 or UTF-32 encodings accepted by the earlier decoder.
pub(super) fn decode(data: &[u8]) -> Check<Cow<'_, str>> {
    enum Encoding {
        Utf8,
        Utf16(bool),
        Utf32(bool),
    }
    use Encoding::*;
    let (encoding, data) = match data {
        [0, 0, 0xfe, 0xff, rest @ ..] => (Utf32(false), rest),
        [0xff, 0xfe, 0, 0, rest @ ..] => (Utf32(true), rest),
        [0xfe, 0xff, rest @ ..] => (Utf16(false), rest),
        [0xff, 0xfe, rest @ ..] => (Utf16(true), rest),
        [0xef, 0xbb, 0xbf, rest @ ..] => (Utf8, rest),
        [0, 0, _, _, ..] => (Utf32(false), data),
        [_, 0, 0, 0, ..] => (Utf32(true), data),
        [0, _, ..] => (Utf16(false), data),
        [_, 0, ..] => (Utf16(true), data),
        _ => (Utf8, data),
    };
    let invalid = "Invalid job receipt encoding";
    match encoding {
        Utf8 => Ok(Cow::Borrowed(std::str::from_utf8(data)?)),
        Utf16(little) => {
            let (units, remainder) = data.as_chunks::<2>();
            if !remainder.is_empty() {
                return Err(invalid.into());
            }
            let decode = if little {
                u16::from_le_bytes
            } else {
                u16::from_be_bytes
            };
            Ok(Cow::Owned(String::from_utf16(
                &units.iter().copied().map(decode).collect::<Vec<_>>(),
            )?))
        }
        Utf32(little) => {
            let (units, remainder) = data.as_chunks::<4>();
            if !remainder.is_empty() {
                return Err(invalid.into());
            }
            let decode = if little {
                u32::from_le_bytes
            } else {
                u32::from_be_bytes
            };
            let decoded: Option<String> = units
                .iter()
                .copied()
                .map(decode)
                .map(char::from_u32)
                .collect();
            Ok(Cow::Owned(decoded.ok_or(invalid)?))
        }
    }
}

pub(super) fn document(data: &[u8]) -> Check<Fields> {
    // Keep raw values for fields later checked by the existing local recovery
    // validator. Parsing every value as f64 would round historic large numbers.
    Ok(serde_json::from_str(&decode(data)?)?)
}

pub(super) fn host_fields(host: &serde_json::Value) -> Check<Fields> {
    ["state", "prlctl", "tart_home", "tart", "tart_volume_uuid"]
        .into_iter()
        .filter_map(|key| host.get(key).map(|value| (key, value)))
        .map(|(key, value)| Ok((key.to_owned(), serde_json::value::to_raw_value(value)?)))
        .collect()
}

impl Observation {
    pub fn append(&mut self, mut observed: Self) {
        self.target_receipts.append(&mut observed.target_receipts);
        self.local.append(&mut observed.local);
        self.actions.append(&mut observed.actions);
    }

    pub fn record(
        &mut self,
        name: &str,
        filename: &str,
        data: &[u8],
        request: &Request,
    ) -> Check<()> {
        let fields = document(data)?;
        if field::<String>(&fields, "name").as_deref() != Some(name) {
            return Err("Receipt directory identity differs".into());
        }
        if field::<u64>(&fields, "schema") != Some(1) {
            return Err("Invalid receipt schema".into());
        }
        let state: String = field(&fields, "state")
            .filter(|state: &String| STATES.contains(&state.as_str()))
            .ok_or("Invalid receipt state")?;
        let outcome =
            field(&fields, "outcome").filter(|state: &String| OUTCOMES.contains(&state.as_str()));
        let local = filename == ACTIVE;
        let job_id = if local {
            validate_local(name, &fields, &request.host)?;
            None
        } else {
            action_id(&fields, &state)?
        };
        let summary = Summary {
            job_id,
            state,
            outcome,
        };
        if !local
            && field::<String>(&fields, "repository").as_deref() == Some(&request.repository)
            && positive_integer(&fields, "runID") == Some(request.run_id)
            && positive_integer(&fields, "attempt") == Some(request.attempt)
        {
            self.target_receipts.push(summary.clone());
        }
        if local || summary.state != "finished" {
            let row = Pending {
                summary,
                owner: field(&fields, "owner"),
                allow_digest: local
                    && field::<String>(&fields, "backend").as_deref() == Some("tart"),
            };
            if local {
                self.local.push(row);
            } else {
                self.actions.push(row);
            }
        }
        Ok(())
    }

    pub fn report(self) -> Report {
        self.report_with(observe_process)
    }

    fn report_with(self, mut observe: impl FnMut(i32) -> Check<Option<String>>) -> Report {
        let mut observations = BTreeMap::new();
        let mut active = Vec::new();
        for (kind, rows) in [("local", self.local), ("actions", self.actions)] {
            for row in rows {
                let owner = observe_owner(&row, &mut observations, &mut observe);
                active.push(Active {
                    summary: row.summary,
                    kind,
                    owner,
                });
            }
        }
        let status = if self.uncertain || active.iter().any(|row| row.owner == "unknown") {
            "unknown"
        } else if active
            .iter()
            .any(|row| row.owner == "current" && row.summary.state != "cleanup-required")
        {
            "busy"
        } else if !active.is_empty() {
            "recovery_pending"
        } else {
            "no_active_execution_observed"
        };
        Report {
            status,
            target_receipts: self.target_receipts,
            active,
        }
    }
}

enum ProcessIdentity {
    Raw(String),
    Digest(String),
}

fn process_identity_field(owner: &Fields, allow_digest: bool) -> Option<ProcessIdentity> {
    if let Some(identity) = field::<String>(owner, "identity").filter(|value| !value.is_empty()) {
        return Some(ProcessIdentity::Raw(identity));
    }
    if allow_digest {
        let identity: Fields = field(owner, "identity")?;
        if identity.len() == 1 {
            return field::<String>(&identity, "sha256")
                .filter(|value| crate::receipt::lower_hex(value, &[64]))
                .map(ProcessIdentity::Digest);
        }
    }
    None
}

fn observe_owner(
    row: &Pending,
    observations: &mut BTreeMap<i32, Option<Option<String>>>,
    observe: &mut impl FnMut(i32) -> Check<Option<String>>,
) -> &'static str {
    let Some(owner) = &row.owner else {
        return "unknown";
    };
    let Some(pid) = field::<i32>(owner, "pid").filter(|pid| *pid > 0) else {
        return "unknown";
    };
    let Some(expected) = process_identity_field(owner, row.allow_digest) else {
        return "unknown";
    };
    if !observations.contains_key(&pid) && observations.len() >= 16 {
        return "unknown";
    }
    match observations.entry(pid).or_insert_with(|| observe(pid).ok()) {
        None => "unknown",
        Some(None) => "stale",
        Some(Some(actual)) => {
            let current = match expected {
                ProcessIdentity::Raw(identity) => *actual == identity,
                ProcessIdentity::Digest(digest) => {
                    hex_digest(&Sha256::digest(actual.as_bytes())) == digest
                }
            };
            if current { "current" } else { "stale" }
        }
    }
}

fn observe_process(pid: i32) -> Check<Option<String>> {
    use crate::process_identity::{Observation, observe};
    match observe(&pid.to_string(), true, Some(Duration::from_secs(2)))? {
        Observation::Identity(identity) => Ok(Some(identity)),
        Observation::Absent => Ok(None),
        Observation::Unobservable | Observation::Timeout => {
            Err("Could not observe process identity".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(pid: i32, identity: serde_json::Value, allow_digest: bool) -> Pending {
        Pending {
            summary: Summary {
                job_id: Some(1),
                state: "running".into(),
                outcome: None,
            },
            owner: Some(
                serde_json::from_value(serde_json::json!({
                    "pid": pid,
                    "identity": identity,
                }))
                .unwrap(),
            ),
            allow_digest,
        }
    }

    #[test]
    fn report_deduplicates_process_observation_and_bounds_distinct_pids() {
        let digest = hex_digest(&Sha256::digest(b"fixture"));
        let mut observation = Observation::default();
        observation
            .local
            .push(pending(1, serde_json::json!({"sha256": digest}), true));
        observation
            .actions
            .push(pending(1, serde_json::json!("fixture"), false));
        for pid in 2..=17 {
            observation
                .actions
                .push(pending(pid, serde_json::json!("fixture"), false));
        }
        let mut pids = Vec::new();
        let report = observation.report_with(|pid| {
            pids.push(pid);
            match pid {
                2 => Err("unobservable".into()),
                3 => Ok(None),
                _ => Ok(Some("fixture".into())),
            }
        });
        assert_eq!(pids, (1..=16).collect::<Vec<_>>());
        assert_eq!(report.status, "unknown");
        assert_eq!(report.active[0].owner, "current");
        assert_eq!(report.active[1].owner, "current");
        assert_eq!(report.active[2].owner, "unknown");
        assert_eq!(report.active[3].owner, "stale");
        assert_eq!(report.active.last().unwrap().owner, "unknown");
    }
}
