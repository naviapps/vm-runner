//! Pure scheduling and queue-observation decisions over GitHub API snapshots.

use crate::Check;
use crate::config::repository_policy;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};

const DEFAULT_RUNNER_LABEL: &str = "vm-runner";
const DEFAULT_RUN_LABEL_PREFIX: &str = "vm-runner-run";
pub(crate) const QUEUE_STATUSES: &[&str] = &["queued", "in_progress", "pending"];
const INVALID: &str = "Invalid GitHub queue snapshot";

fn list(value: &Value) -> Check<&[Value]> {
    Ok(value.as_array().ok_or(INVALID)?)
}

fn string(value: &Value) -> Check<&str> {
    Ok(value.as_str().ok_or(INVALID)?)
}

fn integer(value: &Value) -> Check<i64> {
    Ok(value.as_i64().ok_or(INVALID)?)
}

fn positive_id(value: &Value) -> Check<i64> {
    Ok(value.as_i64().filter(|id| *id > 0).ok_or(INVALID)?)
}

pub(crate) fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}

fn job_attempt<'a>(run: &'a Value, job: &'a Value) -> (&'a Value, &'a Value) {
    (
        job.get("run_id").unwrap_or(&run["id"]),
        job.get("run_attempt").unwrap_or(&run["run_attempt"]),
    )
}

pub(crate) fn queued_job_reason(
    run: &Value,
    job: &Value,
    expected_id: Option<&Value>,
) -> Check<Option<&'static str>> {
    positive_id(&run["id"])?;
    positive_id(&run["run_attempt"])?;
    if expected_id.is_some_and(|id| job.get("id").unwrap_or(id) != id)
        || job_attempt(run, job) != (&run["id"], &run["run_attempt"])
    {
        return Ok(Some("job_identity_mismatch"));
    }
    if job.get("status").ok_or(INVALID)? != "queued" {
        return Ok(Some("job_not_queued"));
    }
    if truthy(&job["runner_id"]) {
        return Ok(Some("runner_already_assigned"));
    }
    Ok(None)
}

pub(crate) fn run_scope_reason(
    run: &Value,
    identity: &Value,
    expected_id: Option<&Value>,
) -> Check<Option<&'static str>> {
    if expected_id.is_some_and(|id| &run["id"] != id) {
        return Ok(Some("run_identity_mismatch"));
    }
    let (branch, _, events) = repository_policy(identity)?;
    let repository_id = positive_id(&identity["id"])?;
    for (field, reason) in [
        ("repository", "repository_identity_mismatch"),
        ("head_repository", "head_repository_mismatch"),
    ] {
        if !run[field].is_object() || run[field]["id"].as_i64() != Some(repository_id) {
            return Ok(Some(reason));
        }
    }
    if run["head_branch"] != branch {
        return Ok(Some("branch_not_allowed"));
    }
    if !run["event"]
        .as_str()
        .is_some_and(|event| events.contains(&event))
    {
        return Ok(Some("event_not_supported"));
    }
    if !list(&identity["workflows"])?.contains(&run["path"]) {
        return Ok(Some("workflow_not_allowed"));
    }
    Ok(None)
}

pub(crate) fn repository_matches(
    repository: &str,
    expected: &Value,
    actual: &Value,
) -> Check<bool> {
    let (branch, private, _) = repository_policy(expected)?;
    Ok(actual["id"].as_i64() == Some(positive_id(&expected["id"])?)
        && actual["full_name"] == repository
        && actual["private"].as_bool() == Some(private)
        && actual["default_branch"] == branch
        && !truthy(&actual["archived"]))
}

pub(crate) fn select_runs(identity: &Value, runs: &[Value]) -> Check<Vec<usize>> {
    let mut selected = Vec::new();
    let mut positions = HashMap::new();
    for (index, run) in runs.iter().enumerate() {
        if run_scope_reason(run, identity, None)?.is_some() {
            continue;
        }
        let id = positive_id(&run["id"])?;
        let attempt = positive_id(&run["run_attempt"])?;
        if let Some(&position) = positions.get(&id) {
            let previous: &Value = &runs[selected[position]];
            if attempt >= integer(&previous["run_attempt"])? {
                selected[position] = index;
            }
        } else {
            positions.insert(id, selected.len());
            selected.push(index);
        }
    }
    Ok(selected)
}

pub(crate) fn select_jobs(run: &Value, jobs: &[Value]) -> Check<Vec<usize>> {
    let mut selected = Vec::new();
    for (index, job) in jobs.iter().enumerate() {
        if queued_job_reason(run, job, None)?.is_none() {
            selected.push(index);
        }
    }
    Ok(selected)
}

pub(crate) fn match_profile<'a>(
    config: &'a Value,
    repository: &str,
    run: &Value,
    job: &Value,
) -> Check<Option<&'a str>> {
    let identity = &config["repositories"][repository];
    let (branch, _, events) = repository_policy(identity)?;
    if run.get("head_branch").ok_or(INVALID)? != branch
        || !events.contains(&string(run.get("event").ok_or(INVALID)?)?)
    {
        return Ok(None);
    }
    let host = &config["host"];
    let runner_label = host
        .get("runner_label")
        .map(string)
        .transpose()?
        .unwrap_or(DEFAULT_RUNNER_LABEL);
    let prefix = host
        .get("run_label_prefix")
        .map(string)
        .transpose()?
        .unwrap_or(DEFAULT_RUN_LABEL_PREFIX);
    let labels: HashSet<_> = list(&job["labels"])?
        .iter()
        .map(string)
        .collect::<Check<_>>()?;
    let enrolled = list(&identity["profiles"])?;
    let id = positive_id(&run["id"])?;
    let attempt = positive_id(&run["run_attempt"])?;
    for (name, profile) in config["profiles"].as_object().ok_or(INVALID)? {
        let platform = if profile.get("provider").ok_or(INVALID)? == "parallels" {
            "Windows"
        } else {
            "macOS"
        };
        let run_label = format!("{prefix}-{id}-{attempt}-{name}");
        let allowed = HashSet::from([
            "self-hosted",
            "ARM64",
            platform,
            runner_label,
            name,
            run_label.as_str(),
        ]);
        if enrolled.iter().any(|profile| profile == name)
            && truthy(&profile["enabled"])
            && labels == allowed
        {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

fn match_profiles(config: &Value, candidates: &[Value]) -> Check<Value> {
    let mut profiles = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let [repository, run, job] = list(candidate)? else {
            return Err(INVALID.into());
        };
        profiles.push(match_profile(config, string(repository)?, run, job)?);
    }
    Ok(json!(profiles))
}

fn ordered_jobs(jobs: &Value) -> Check<Vec<&Value>> {
    let mut ordered = list(jobs)?
        .iter()
        .map(|job| Ok((integer(&job["id"])?, job)))
        .collect::<Check<Vec<_>>>()?;
    ordered.sort_by_key(|(id, _)| *id);
    Ok(ordered.into_iter().map(|(_, job)| job).collect())
}

fn job_signature(run: &Value, jobs: &Value) -> Check<Value> {
    let mut signature = Vec::new();
    for job in ordered_jobs(jobs)? {
        let mut labels: Vec<_> = list(&job["labels"])?
            .iter()
            .map(string)
            .collect::<Check<_>>()?;
        labels.sort();
        let assignment = if truthy(&job["runner_id"]) {
            job["runner_id"].clone()
        } else {
            json!(0)
        };
        signature.push(json!([
            job["id"],
            job_attempt(run, job),
            job["status"],
            job["conclusion"],
            assignment,
            labels
        ]));
    }
    Ok(json!(signature))
}

fn summarize_run(run: &Value) -> Value {
    json!({"attempt": run["run_attempt"], "status": run["status"],
        "conclusion": run["conclusion"], "created_at": run["created_at"], "updated_at": run["updated_at"]})
}

pub(crate) fn diagnose(snapshot: &Value) -> Check<Value> {
    let config = &snapshot["config"];
    let repository = string(&snapshot["repository"])?;
    let identity = &config["repositories"][repository];
    let expected_id = Some(&snapshot["run_id"]);
    let run = &snapshot["run"];
    let current = &snapshot["current"];
    let jobs = &snapshot["jobs"];
    let job_scan = &snapshot["job_scan"];
    let final_job_scan = &snapshot["final_job_scan"];
    let host = &snapshot["host"];
    let attempt = integer(&run["run_attempt"])?;
    let scope = run_scope_reason(run, identity, expected_id)?;
    let mut indexes = snapshot["indexes"].clone();
    for index in indexes.as_object_mut().ok_or(INVALID)?.values_mut() {
        let entries: Vec<_> = list(&index["rows"])?
            .iter()
            .map(|row| {
                Ok(
                    json!({"attempt": row["run_attempt"], "status": row["status"],
                "reason": run_scope_reason(row, identity, expected_id)?}),
                )
            })
            .collect::<Check<_>>()?;
        let mut summary = index["summary"].clone();
        summary["entries"] = json!(entries);
        *index = summary;
    }
    let jobs_complete = job_scan["complete"] == true && final_job_scan["complete"] == true;
    let jobs_changed = if jobs_complete {
        Some(job_signature(run, jobs)? != job_signature(run, &snapshot["final_jobs"])?)
    } else {
        None
    };
    let changed = [
        "id",
        "run_attempt",
        "status",
        "conclusion",
        "head_sha",
        "updated_at",
    ]
    .iter()
    .any(|key| current[*key] != run[*key])
        || run_scope_reason(current, identity, expected_id)? != scope
        || jobs_changed == Some(true);
    let mut reports = Vec::new();
    let mut eligible = HashSet::new();
    let mut reasons = HashSet::new();
    for job in ordered_jobs(jobs)? {
        let id = integer(&job["id"])?;
        let mut reason = queued_job_reason(run, job, None)?;
        let mut profile = None;
        if reason.is_none() {
            profile = match_profile(config, repository, run, job)?;
            if profile.is_some() {
                eligible.insert(id);
            } else {
                reason = Some("job_profile_not_allowed");
            }
        }
        reasons.insert(reason);
        reports.push(
            json!({"job_id": id, "status": job["status"], "conclusion": job["conclusion"],
            "runner_assigned": truthy(&job["runner_id"]), "profile": profile, "reason": reason}),
        );
    }
    let index_values = indexes.as_object().ok_or(INVALID)?;
    let indexed = index_values
        .values()
        .map(|index| list(&index["entries"]))
        .collect::<Check<Vec<_>>>()?;
    let finding = if changed {
        "snapshot_changed"
    } else if let Some(scope) = scope {
        scope
    } else if run["status"] == "completed" {
        "run_completed"
    } else if !run["status"]
        .as_str()
        .is_some_and(|status| QUEUE_STATUSES.contains(&status))
    {
        "run_status_not_scanned"
    } else if !jobs_complete {
        "job_snapshot_incomplete"
    } else if eligible.is_empty() {
        [
            "job_identity_mismatch",
            "runner_already_assigned",
            "job_profile_not_allowed",
        ]
        .into_iter()
        .find(|reason| reasons.contains(&Some(*reason)))
        .unwrap_or("no_queued_jobs")
    } else if !index_values
        .values()
        .all(|summary| summary["complete"] == true)
    {
        "index_snapshot_incomplete"
    } else if indexed.iter().all(|rows| rows.is_empty()) {
        "not_in_controller_index"
    } else if indexed.iter().flat_map(|rows| rows.iter()).any(|row| {
        row["attempt"] != attempt || row["status"] != run["status"] || truthy(&row["reason"])
    }) {
        "index_entry_differs"
    } else {
        match string(&host["status"])? {
            "busy" => {
                if list(&host["active"])?.iter().any(|row| {
                    row["job_id"]
                        .as_i64()
                        .is_some_and(|id| eligible.contains(&id))
                        && row["owner"] == "current"
                }) {
                    "controller_already_handling"
                } else {
                    "worker_busy"
                }
            }
            "recovery_pending" => "host_recovery_pending",
            "unknown" => "host_state_unknown",
            "no_active_execution_observed" => "eligible_waiting",
            _ => return Err(INVALID.into()),
        }
    };
    Ok(
        json!({"run": summarize_run(run), "run_after": if changed { summarize_run(current) } else { Value::Null },
        "jobs_changed": jobs_changed, "jobs": reports, "job_scan": {"first": job_scan, "last": final_job_scan},
        "indexes": indexes, "finding": finding}),
    )
}

pub(crate) fn command(operation: &str, input: impl Read, mut output: impl Write) -> Check<()> {
    let request: Value = serde_json::from_reader(input)?;
    let expected_id = request.get("expected_id").filter(|value| !value.is_null());
    let result = match operation {
        "run-scope" => json!(run_scope_reason(
            &request["run"],
            &request["identity"],
            expected_id
        )?),
        "job-reason" => json!(queued_job_reason(
            &request["run"],
            &request["job"],
            expected_id
        )?),
        "verify-repository" => json!(repository_matches(
            string(&request["repository"])?,
            &request["expected"],
            &request["actual"]
        )?),
        "select-runs" => json!(select_runs(&request["identity"], list(&request["runs"])?)?),
        "select-jobs" => json!(select_jobs(&request["run"], list(&request["jobs"])?)?),
        "match-profiles" => match_profiles(&request["config"], list(&request["candidates"])?)?,
        "diagnose" => diagnose(&request)?,
        _ => return Err("Unknown GitHub queue policy operation".into()),
    };
    writeln!(output, "{result}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_non_numeric_repository_identity_cannot_authorize_an_observation() {
        let run = json!({"repository": {}, "head_repository": {}, "head_branch": "main",
            "event": "push", "path": ".github/workflows/check.yml"});
        let mut identity = json!({"workflows": [".github/workflows/check.yml"]});
        assert!(run_scope_reason(&run, &identity, None).is_err());
        identity["id"] = json!(1);
        assert_eq!(
            run_scope_reason(&run, &identity, None).unwrap(),
            Some("repository_identity_mismatch")
        );
        identity["id"] = json!(true);
        assert!(repository_matches("example/repo", &identity, &json!({"id": true})).is_err());
    }

    #[test]
    fn attempt_defaults_preserve_absence_but_reject_explicit_conflicts() {
        let run = json!({"id": 1, "run_attempt": 2});
        let job = json!({"status": "queued"});
        assert_eq!(
            queued_job_reason(&run, &job, Some(&json!(3))).unwrap(),
            None
        );
        for field in ["id", "run_id", "run_attempt"] {
            let mut rejected = job.clone();
            rejected[field] = Value::Null;
            assert_eq!(
                queued_job_reason(&run, &rejected, Some(&json!(3))).unwrap(),
                Some("job_identity_mismatch")
            );
        }
        assert!(queued_job_reason(&json!({}), &job, None).is_err());
    }
}
