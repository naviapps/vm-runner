use crate::Check;
use crate::archive::{DIRECTORY_FLAGS, open_directory, open_file_at, stat_identity};
use crate::receipt::{local_job_lease, valid_vm_name};
use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, Stat, fstat, openat, statat};
use rustix::io::Errno;
use rustix::process::getuid;
use serde_json::Value;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

mod diagnostic;

const ACTIVE: &str = "active-lease.json";
const ACTIONS: &str = "receipt.json";
const TERMINAL: &str = "lease.json";
const CHANGED_DIRECTORY: &str = "State directory changed while reading";
const CHANGED_FILE: &str = "State file changed while reading";

#[derive(Clone, Copy)]
enum Selection {
    Local,
    Actions,
    Diagnostic {
        maximum_jobs: usize,
        maximum_bytes: u64,
    },
}

impl Selection {
    fn diagnostic(self) -> bool {
        matches!(self, Self::Diagnostic { .. })
    }
}

fn directory_at(parent: &File, name: &OsStr) -> Result<File, Errno> {
    Ok(openat(parent, name, DIRECTORY_FLAGS, Mode::empty())?.into())
}

fn require_owner(directory: &Stat, private: bool) -> Check<()> {
    let mask = if private { 0o077 } else { 0o022 };
    if directory.st_uid != getuid().as_raw() || directory.st_mode & mask != 0 {
        return Err("Unsafe state directory".into());
    }
    Ok(())
}

fn child(parent: &File, name: impl AsRef<Path>) -> Result<Stat, Errno> {
    statat(parent, name.as_ref(), AtFlags::SYMLINK_NOFOLLOW)
}

fn optional_child(parent: &File, name: &str) -> Check<Option<Stat>> {
    match child(parent, name) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn directory_identity(stat: &Stat, current: &Stat) -> Check<()> {
    if FileType::from_raw_mode(current.st_mode) != FileType::Directory
        || (stat.st_dev, stat.st_ino) != (current.st_dev, current.st_ino)
    {
        return Err(CHANGED_DIRECTORY.into());
    }
    Ok(())
}

fn verify_version(initial: &Stat, current: &Stat, error: &'static str) -> Check<()> {
    if stat_identity(initial) != stat_identity(current) {
        return Err(error.into());
    }
    Ok(())
}

fn private_file(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && stat.st_uid == getuid().as_raw()
        && stat.st_mode & 0o077 == 0
        && stat.st_nlink == 1
}

fn read_document(job: &File, name: &str, initial: &Stat, bound: Option<u64>) -> Check<Vec<u8>> {
    let size = u64::try_from(initial.st_size)?;
    if !private_file(initial) || size == 0 || bound.is_some_and(|bound| size > bound) {
        return Err("Unsafe state file".into());
    }
    let mut file = open_file_at(job, name)?;
    verify_version(initial, &fstat(&file)?, CHANGED_FILE)?;
    let mut data = Vec::new();
    (&mut file).take(size + 1).read_to_end(&mut data)?;
    if data.len() as u64 != size {
        return Err(CHANGED_FILE.into());
    }
    verify_version(initial, &fstat(&file)?, CHANGED_FILE)?;
    verify_version(initial, &child(job, name)?, CHANGED_FILE)?;
    Ok(data)
}

struct Job<'name> {
    directory: File,
    initial: Stat,
    receipt: Option<JobReceipt<'name>>,
}

struct JobReceipt<'name> {
    name: &'name str,
    filename: &'static str,
    stat: Stat,
    body: Vec<u8>,
}

impl Job<'_> {
    fn verify(&self, jobs: &File, name: &OsStr) -> Check<()> {
        verify_version(&self.initial, &fstat(&self.directory)?, CHANGED_DIRECTORY)?;
        directory_identity(&self.initial, &child(jobs, name)?)?;
        if let Some(receipt) = &self.receipt {
            verify_version(
                &receipt.stat,
                &child(&self.directory, receipt.filename)?,
                CHANGED_FILE,
            )?;
        }
        Ok(())
    }
}

fn read_job<'name>(jobs: &File, name: &'name OsStr, selection: Selection) -> Check<Job<'name>> {
    let job = directory_at(jobs, name)?;
    let initial = fstat(&job)?;
    require_owner(&initial, selection.diagnostic())?;
    let mut receipt = None;
    for marker in [ACTIVE, ACTIONS, TERMINAL] {
        if let Some(stat) = optional_child(&job, marker)?
            && receipt.replace((marker, stat)).is_some()
        {
            return Err("Job directory contains conflicting recovery receipts".into());
        }
    }
    let row = if let Some((filename, stat)) = receipt {
        let name = name
            .to_str()
            .filter(|name| valid_vm_name(name))
            .ok_or("Invalid job directory name")?;
        match selection {
            Selection::Diagnostic { .. } if filename == TERMINAL => {
                if !private_file(&stat) {
                    return Err("Invalid terminal local job receipt".into());
                }
                None
            }
            Selection::Local if filename != ACTIVE => None,
            Selection::Actions if filename != ACTIONS => None,
            _ => {
                if filename == ACTIVE
                    && (local_job_lease(name).is_none() || initial.st_mode & 0o077 != 0)
                {
                    return Err("Active local receipt requires its private job directory".into());
                }
                let bound = match selection {
                    Selection::Local => None,
                    Selection::Actions => None,
                    Selection::Diagnostic { maximum_bytes, .. } => Some(maximum_bytes),
                };
                Some(JobReceipt {
                    name,
                    filename,
                    body: read_document(&job, filename, &stat, bound)?,
                    stat,
                })
            }
        }
    } else if selection.diagnostic() {
        return Err("Job directory has no receipt".into());
    } else {
        None
    };
    Ok(Job {
        directory: job,
        initial,
        receipt: row,
    })
}

fn job_names(jobs: &File, selection: Selection) -> Check<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(jobs)? {
        let entry = entry?;
        let bytes = entry.file_name().to_bytes();
        if matches!(bytes, b"." | b"..") {
            continue;
        }
        let name = OsStr::from_bytes(bytes);
        if let Selection::Diagnostic { maximum_jobs, .. } = selection {
            if names.len() == maximum_jobs {
                return Err("Too many job directories for bounded diagnosis".into());
            }
        } else if name.to_str().and_then(local_job_lease).is_none() {
            let mut kind = entry.file_type();
            if kind == FileType::Unknown {
                kind = FileType::from_raw_mode(child(jobs, name)?.st_mode);
            }
            if kind == FileType::RegularFile {
                continue;
            }
        }
        names.push(name.to_owned());
    }
    names.sort_unstable();
    Ok(names)
}

enum Target<'a> {
    Native {
        host: Option<&'a diagnostic::Fields>,
        records: &'a mut Vec<(PathBuf, Value)>,
    },
    Diagnostic {
        request: &'a diagnostic::Request,
        observed: &'a mut diagnostic::Observation,
    },
}

fn scan(configured: &Path, selection: Selection, mut target: Target<'_>) -> Check<()> {
    let ordinary = "Expected an absolute, ordinary local host state directory";
    if !configured.is_absolute()
        || configured
            .components()
            .any(|part| part == Component::ParentDir)
        || fs::symlink_metadata(configured)?.is_symlink()
    {
        return Err(ordinary.into());
    }
    let path = configured.canonicalize()?;
    let mut directories = vec![open_directory(Path::new("/"))?];
    let mut components = Vec::new();
    for part in path.components().skip(1) {
        let Component::Normal(name) = part else {
            return Err(ordinary.into());
        };
        directories.push(directory_at(directories.last().unwrap(), name)?);
        components.push(name);
    }
    if components.is_empty() {
        return Err(ordinary.into());
    }
    let state = directories.last().unwrap();
    let initial = fstat(state)?;
    require_owner(&initial, selection.diagnostic())?;
    if optional_child(state, "local-job.json")?.is_some() {
        return Err("Recover the legacy local job with its previous VM Runner version".into());
    }

    match directory_at(state, OsStr::new("jobs")) {
        Ok(jobs) => {
            let before = fstat(&jobs)?;
            require_owner(&before, false)?;
            for name in job_names(&jobs, selection)? {
                let job = match read_job(&jobs, &name, selection) {
                    Ok(job) => job,
                    Err(error) => {
                        if let Target::Diagnostic { observed, .. } = &mut target {
                            observed.uncertain = true;
                            continue;
                        }
                        return Err(error);
                    }
                };
                if let Target::Diagnostic { request, observed } = &mut target {
                    let mut row = diagnostic::Observation::default();
                    let result = if let Some(receipt) = job.receipt.as_ref() {
                        row.record(receipt.name, receipt.filename, &receipt.body, request)
                    } else {
                        Ok(())
                    };
                    if result.is_err() || job.verify(&jobs, &name).is_err() {
                        observed.uncertain = true;
                    } else {
                        observed.append(row);
                    }
                    continue;
                }
                if let Target::Native { host, records } = &mut target {
                    if let Some(receipt) = job.receipt.as_ref() {
                        let fields = diagnostic::document(&receipt.body)?;
                        if matches!(selection, Selection::Local) {
                            diagnostic::validate_local(
                                receipt.name,
                                &fields,
                                host.ok_or("Missing local host settings")?,
                            )?;
                        }
                        let document: Value = serde_json::from_str(&diagnostic::decode(&receipt.body)?)
                            .map_err(|_| "Invalid historical job receipt; recover using its compatible controller")?;
                        if !document.is_object()
                            || document
                                .get("name")
                                .is_some_and(|name| name != receipt.name)
                        {
                            return Err("Receipt directory identity differs".into());
                        }
                        let state = document["state"].as_str().ok_or("Invalid receipt state")?;
                        if !matches!(selection, Selection::Actions) || state != "finished" {
                            records.push((
                                path.join("jobs").join(&name).join(receipt.filename),
                                document,
                            ));
                        }
                    }
                    job.verify(&jobs, &name)?;
                }
            }
            verify_version(&before, &fstat(&jobs)?, CHANGED_DIRECTORY)?;
            directory_identity(&before, &child(state, "jobs")?)?;
        }
        Err(Errno::NOENT) if !selection.diagnostic() => {}
        Err(error) => return Err(error.into()),
    }
    verify_version(&initial, &fstat(state)?, CHANGED_DIRECTORY)?;
    for (parents, name) in directories.windows(2).zip(components).rev() {
        directory_identity(&fstat(&parents[1])?, &child(&parents[0], name)?)?;
    }
    directory_identity(
        &initial,
        &statat(CWD, configured, AtFlags::SYMLINK_NOFOLLOW)?,
    )?;
    Ok(())
}

/// Read and validate all unfinished canonical Actions receipts before any VM effect.
pub(crate) fn unfinished_actions(directory: &Path) -> Check<Vec<(PathBuf, Value)>> {
    let mut records = Vec::new();
    scan(
        directory,
        Selection::Actions,
        Target::Native {
            host: None,
            records: &mut records,
        },
    )?;
    Ok(records)
}

/// Read canonical local recovery receipts using stable descriptor checks.
/// Old nonstandard JSON remains untouched.
pub(crate) fn unfinished_local(host: &Value) -> Check<Vec<(PathBuf, Value)>> {
    let directory = Path::new(host["state"].as_str().ok_or("Missing local host state")?);
    let fields = diagnostic::host_fields(host)?;
    let mut records = Vec::new();
    scan(
        directory,
        Selection::Local,
        Target::Native {
            host: Some(&fields),
            records: &mut records,
        },
    )?;
    Ok(records)
}

pub(crate) fn observe(host: &Value, repository: &str, run_id: i64, attempt: i64) -> Check<Value> {
    let request = diagnostic::Request {
        host: diagnostic::host_fields(host)?,
        repository: repository.to_owned(),
        run_id,
        attempt,
        maximum_jobs: 4096,
        maximum_bytes: 1024 * 1024,
    };
    let mut observed = diagnostic::Observation::default();
    let selection = Selection::Diagnostic {
        maximum_jobs: request.maximum_jobs,
        maximum_bytes: request.maximum_bytes,
    };
    let result = request.state().and_then(|state| {
        scan(
            Path::new(&state),
            selection,
            Target::Diagnostic {
                request: &request,
                observed: &mut observed,
            },
        )
    });
    observed.uncertain |= result.is_err();
    Ok(serde_json::to_value(observed.report())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn private_write(path: &Path, data: &[u8]) {
        fs::write(path, data).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn receipt_replacement_is_detected_through_the_open_directory() {
        let job = tempfile::tempdir().unwrap();
        let file = job.path().join(ACTIONS);
        private_write(&file, b"{}\n");
        let directory = open_directory(job.path()).unwrap();
        let selected = child(&directory, ACTIONS).unwrap();
        let pending = job.path().join("next.json");
        private_write(&pending, b"{}\n");
        fs::rename(pending, file).unwrap();

        let error = read_document(&directory, ACTIONS, &selected, Some(32)).unwrap_err();
        assert_eq!(error.to_string(), CHANGED_FILE);
    }

    #[test]
    fn a_changed_inventory_directory_is_detected_before_recovery() {
        let state = tempfile::tempdir().unwrap();
        let jobs = state.path().join("jobs");
        fs::create_dir(&jobs).unwrap();
        let directory = open_directory(&jobs).unwrap();
        let before = fstat(&directory).unwrap();
        fs::create_dir(jobs.join("later")).unwrap();
        assert_eq!(
            verify_version(&before, &fstat(&directory).unwrap(), CHANGED_DIRECTORY)
                .unwrap_err()
                .to_string(),
            CHANGED_DIRECTORY
        );
    }

    #[test]
    fn finished_actions_are_excluded_from_recovery() {
        let state = tempfile::tempdir().unwrap();
        let job = state.path().join("jobs/fixture-job");
        fs::create_dir_all(&job).unwrap();
        private_write(
            &job.join(ACTIONS),
            br#"{"name":"fixture-job","state":"finished"}"#,
        );
        assert!(unfinished_actions(state.path()).unwrap().is_empty());
        private_write(
            &job.join(ACTIONS),
            br#"{"name":"fixture-job","state":"running"}"#,
        );
        let records = unfinished_actions(state.path()).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].1["state"], "running");
    }
}
