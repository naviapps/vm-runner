use crate::Check;
use crate::archive::{MAXIMUM_BYTES, hex_digest, open_directory, open_file_at};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, json};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const RECEIPT_NAME: &str = "lease.json";
const PHASES: [&str; 9] = [
    "create",
    "boot",
    "inspect-guest",
    "operation",
    "source-directory",
    "source-transfer",
    "source-marker",
    "artifacts",
    "cleanup-vm",
];

pub(crate) enum Location {
    Exact(PathBuf),
    ResultRoot(PathBuf),
}

pub(crate) struct Receipt {
    pub directory: PathBuf,
    pub summary: Value,
    pub record: Value,
}

fn lower_hex_byte(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

pub(crate) fn lower_hex(value: &str, lengths: &[usize]) -> bool {
    lengths.contains(&value.len()) && value.bytes().all(lower_hex_byte)
}

fn canonical_uuid(value: &str) -> bool {
    value
        .split('-')
        .map(|part| {
            if part.bytes().all(lower_hex_byte) {
                part.len()
            } else {
                0
            }
        })
        .eq([8, 4, 4, 4, 12])
}

pub(crate) fn valid_vm_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && !name.contains("..")
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

pub(crate) fn local_job_lease(name: &str) -> Option<&str> {
    let bytes = name.as_bytes();
    if bytes.len() < 36 || !valid_vm_name(name) {
        return None;
    }
    let suffix = &name[bytes.len() - 36..];
    canonical_uuid(suffix).then_some(suffix)
}

fn is_link(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|data| data.is_symlink())
}

type JobIdentity = (String, String);

fn receipt_path(location: Location) -> Check<(PathBuf, Option<JobIdentity>)> {
    match location {
        Location::Exact(path) => {
            if path.file_name() == Some(OsStr::new(RECEIPT_NAME))
                && (is_link(&path) || !path.is_dir())
            {
                let parent = path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                if is_link(parent) {
                    return Err("Expected an ordinary local job directory".into());
                }
                Ok((parent.canonicalize()?.join(RECEIPT_NAME), None))
            } else {
                Ok((path.canonicalize()?.join(RECEIPT_NAME), None))
            }
        }
        Location::ResultRoot(root) => {
            if is_link(&root) || !root.is_dir() {
                return Err("Expected an ordinary result root directory".into());
            }
            let root = root.canonicalize()?;
            let mut count = 0;
            let mut candidate = None;
            // Count pending and linked jobs, so an incomplete newest run never selects an older one.
            for entry in fs::read_dir(&root)? {
                let entry = entry?;
                let leaf = entry.file_name();
                if let Some((name, lease)) = leaf
                    .to_str()
                    .and_then(|name| local_job_lease(name).map(|lease| (name, lease)))
                {
                    count += 1;
                    if count == 1 {
                        candidate = Some((entry, name.to_owned(), lease.to_owned()));
                    }
                }
            }
            let Some((entry, name, lease)) = candidate.filter(|_| count == 1) else {
                return Err(format!(
                    "Expected one local job directly in the result root, found {count}; select an exact job directory or lease.json"
                )
                .into());
            };
            if !entry.file_type()?.is_dir() {
                return Err("Expected an ordinary local job directory in the result root".into());
            }
            Ok((entry.path().join(RECEIPT_NAME), Some((name, lease))))
        }
    }
}

fn read_receipt(directory: &Path, path: &Path) -> Check<Vec<u8>> {
    let invalid_file = || {
        format!(
            "Expected an ordinary local lease receipt: {}",
            path.display()
        )
    };
    if is_link(path) || !path.is_file() {
        return Err(invalid_file().into());
    }
    let directory = open_directory(directory)?;
    let mut file = open_file_at(&directory, RECEIPT_NAME)?;
    if !file.metadata()?.is_file() {
        return Err(invalid_file().into());
    }
    // Parse and hash the same snapshot even if the runner atomically replaces the receipt.
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    Ok(data)
}

pub(crate) fn read(location: Location) -> Check<Receipt> {
    let (path, expected) = receipt_path(location)?;
    let directory = path
        .parent()
        .ok_or("Missing local lease receipt directory")?;
    let data = read_receipt(directory, &path)?;
    parse_receipt(&data, directory, &path, expected.as_ref()).map_err(|error| {
        format!("Invalid local lease receipt: {} ({error})", path.display()).into()
    })
}

fn parse_receipt(
    data: &[u8],
    directory: &Path,
    path: &Path,
    expected: Option<&JobIdentity>,
) -> Check<Receipt> {
    let UniqueValue(record) = serde_json::from_slice(data)?;
    let invalid = "Invalid lease metadata";
    let lease = record["lease"]
        .as_str()
        .filter(|lease| canonical_uuid(lease))
        .ok_or(invalid)?;
    let state = record["state"]
        .as_str()
        .filter(|state| !state.is_empty())
        .ok_or(invalid)?;
    let exit_code = &record["exitCode"];
    if record["schema"].as_u64() != Some(1) || !(exit_code.is_i64() || exit_code.is_u64()) {
        return Err(invalid.into());
    }
    if let Some((expected_name, expected_lease)) = expected
        && (lease != expected_lease || record["name"].as_str() != Some(expected_name))
    {
        return Err("Local job identity differs from its receipt".into());
    }
    let path = path.to_str().ok_or("Receipt path is not UTF-8")?;
    let mut summary = json!({
        "receipt": path,
        "receiptSHA256": hex_digest(&Sha256::digest(data)),
        "lease": lease,
        "state": state,
        "exitCode": exit_code,
    });
    if let Some(source) = source(&record)? {
        summary["source"] = source;
    }
    if let Some(source) = windows_source_archive(&record)? {
        summary["sourceArchive"] = source;
    }
    if let Some(baseline) = windows_baseline(&record)? {
        summary["windowsBaseline"] = baseline;
    }
    Ok(Receipt {
        directory: directory.to_path_buf(),
        summary,
        record,
    })
}

fn source(record: &Value) -> Check<Option<Value>> {
    let workspace = &record["workspace"];
    if workspace["kind"] != "direct-workspace" {
        return Ok(None);
    }
    let source = &workspace["source"];
    let invalid = "Invalid direct-workspace source";
    let commit = source["commit"]
        .as_str()
        .filter(|commit| lower_hex(commit, &[40, 64]))
        .ok_or(invalid)?;
    let digest = source["contentSha256"]
        .as_str()
        .filter(|digest| lower_hex(digest, &[64]))
        .ok_or(invalid)?;
    let dirty = source["dirty"].as_bool().ok_or(invalid)?;
    Ok(Some(json!({
        "kind": "direct-workspace",
        "commit": commit,
        "contentSha256": digest,
        "dirty": dirty,
    })))
}

fn windows_source_archive(record: &Value) -> Check<Option<Value>> {
    if record["backend"] != "parallels" {
        return Ok(None);
    }
    let Some(source) = record.get("sourceArchive") else {
        return Ok(None);
    };
    let invalid = "Invalid Windows source archive metadata";
    let size = source["bytes"]
        .as_u64()
        .filter(|size| (1..=MAXIMUM_BYTES).contains(size))
        .ok_or(invalid)?;
    let digest = source["sha256"]
        .as_str()
        .filter(|digest| lower_hex(digest, &[64]))
        .ok_or(invalid)?;
    let complete = source["complete"].as_bool().ok_or(invalid)?;
    Ok(Some(
        json!({"bytes": size, "sha256": digest, "complete": complete}),
    ))
}

fn windows_baseline(record: &Value) -> Check<Option<Value>> {
    let Some(baseline) = record.get("publishedBaseline") else {
        return Ok(None);
    };
    let invalid = "Invalid published Windows baseline identity";
    let vm_id = record["vmIdentity"]["id"]
        .as_str()
        .filter(|id| canonical_uuid(id))
        .ok_or(invalid)?;
    let baseline = baseline
        .as_str()
        .filter(|baseline| {
            baseline
                .strip_prefix('{')
                .and_then(|inner| inner.strip_suffix('}'))
                .is_some_and(canonical_uuid)
        })
        .ok_or(invalid)?;
    if record["backend"] != "parallels" {
        return Err(invalid.into());
    }
    Ok(Some(json!({"vmID": vm_id, "snapshot": baseline})))
}

pub(crate) fn diagnostics(directory: &Path, record: &Value) -> Check<Value> {
    let invalid = "Invalid local VM phase diagnostics";
    let timings: &[Value] = match record.get("timings") {
        Some(Value::Array(timings)) => timings,
        None => &[],
        _ => return Err(invalid.into()),
    };
    let mut phases = Vec::with_capacity(timings.len());
    for timing in timings {
        let name = timing["name"]
            .as_str()
            .filter(|name| PHASES.contains(name))
            .ok_or(invalid)?;
        let status = timing["status"]
            .as_str()
            .filter(|status| matches!(*status, "running" | "completed" | "failed"))
            .ok_or(invalid)?;
        let mut phase = json!({"name": name, "status": status});
        if let Some(seconds) = timing.get("seconds") {
            if !seconds
                .as_f64()
                .is_some_and(|seconds| seconds >= 0.0 && seconds.is_finite())
            {
                return Err("Invalid local VM phase duration".into());
            }
            phase["seconds"] = seconds.clone();
        }
        phases.push(phase);
    }
    let failure_fields: Vec<_> = ["error", "artifactError", "cleanupError"]
        .into_iter()
        .filter(|field| {
            record[field]
                .as_str()
                .is_some_and(|value| !value.is_empty())
        })
        .collect();
    let log = directory.join("vm.log");
    Ok(json!({
        "phases": phases,
        "failureFields": failure_fields,
        "vmLog": (!is_link(&log) && log.is_file()).then(|| log.to_str()).flatten(),
    }))
}

// serde_json::Value normally accepts duplicate object keys. Reject them even in ignored fields.
struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueVisitor).map(Self)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("Invalid JSON number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(UniqueValue(value)) = sequence.next_element()? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<Value, A::Error> {
        let mut fields = Map::new();
        while let Some((key, UniqueValue(value))) = object.next_entry()? {
            if fields.insert(key, value).is_some() {
                return Err(de::Error::custom(
                    "Local lease receipt contains duplicate JSON fields",
                ));
            }
        }
        Ok(Value::Object(fields))
    }
}
