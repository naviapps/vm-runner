use crate::Check;
use crate::archive::{DIRECTORY_FLAGS, open_directory, open_file_at, stat_identity};
use crate::receipt::{local_job_lease, valid_vm_name};
use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, Stat, fstat, openat, statat};
use rustix::io::Errno;
use rustix::process::getuid;
use serde::Serialize;
use serde_json::Value;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{BufRead, Read, Write};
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
    Local(Option<u64>),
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

impl JobReceipt<'_> {
    fn is_finished_action(&self) -> bool {
        // Bound this fast path. Full inventory decoding handles historical encodings.
        if self.body.len() > 1024 * 1024 {
            return false;
        }
        let Ok(Value::Object(receipt)) = serde_json::from_slice(&self.body) else {
            return false;
        };
        receipt.get("state").and_then(Value::as_str) == Some("finished")
            && receipt
                .get("name")
                .is_none_or(|name| name.as_str() == Some(self.name))
    }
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
            Selection::Local(_) if filename != ACTIVE => None,
            Selection::Actions if filename != ACTIONS => None,
            _ => {
                if filename == ACTIVE
                    && (local_job_lease(name).is_none() || initial.st_mode & 0o077 != 0)
                {
                    return Err("Active local receipt requires its private job directory".into());
                }
                let bound = match selection {
                    Selection::Local(bound) => bound,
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

fn reply(output: &mut impl Write, value: impl Serialize) -> Check<()> {
    serde_json::to_writer(&mut *output, &value)?;
    output.write_all(b"\n")?;
    Ok(())
}

fn scan(
    configured: &Path,
    selection: Selection,
    host: Option<&diagnostic::Fields>,
    mut diagnosis: Option<(&diagnostic::Request, &mut diagnostic::Observation)>,
    mut native: Option<&mut Vec<(PathBuf, Value)>>,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Check<()> {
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

    if diagnosis.is_none() && native.is_none() {
        reply(&mut output, path.join("jobs").as_os_str().as_bytes())?;
    }
    match directory_at(state, OsStr::new("jobs")) {
        Ok(jobs) => {
            let before = fstat(&jobs)?;
            require_owner(&before, false)?;
            for name in job_names(&jobs, selection)? {
                let job = match read_job(&jobs, &name, selection) {
                    Ok(job) => job,
                    Err(error) => {
                        if let Some((_, observed)) = diagnosis.as_mut() {
                            observed.uncertain = true;
                            continue;
                        }
                        return Err(error);
                    }
                };
                if let Some((request, observed)) = diagnosis.as_mut() {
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
                if let Some(records) = native.as_mut() {
                    if let Some(receipt) = job.receipt.as_ref() {
                        let fields = diagnostic::document(&receipt.body)?;
                        if matches!(selection, Selection::Local(_)) {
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
                    continue;
                }
                let receipt_to_send = job.receipt.as_ref().filter(|receipt| {
                    !matches!(selection, Selection::Actions) || !receipt.is_finished_action()
                });
                if let Some(receipt) = receipt_to_send {
                    let body = &receipt.body;
                    reply(&mut output, (receipt.name, receipt.filename, body.len()))?;
                    output.write_all(body)?;
                    output.flush()?;
                    // Let recovery decode the existing receipt format before checking stability.
                    // Local recovery sends only the canonical fields, keeping historic opaque
                    // data and historical JSON encodings out of the canonical validator.
                    if matches!(selection, Selection::Local(_)) {
                        let mut identity = Vec::new();
                        input.read_until(b'\n', &mut identity)?;
                        let valid = (|| {
                            if !identity.ends_with(b"\n") {
                                return Err("Invalid job receipt acknowledgement".into());
                            }
                            let fields = diagnostic::document(&identity)?;
                            diagnostic::validate_local(
                                receipt.name,
                                &fields,
                                host.ok_or("Missing local host settings")?,
                            )
                        })();
                        if let Err(error) = valid {
                            reply(&mut output, false)?;
                            output.flush()?;
                            return Err(error);
                        }
                    } else {
                        let mut acknowledgement = [0];
                        input.read_exact(&mut acknowledgement)?;
                        if acknowledgement != *b"\n" {
                            return Err("Invalid job receipt acknowledgement".into());
                        }
                    }
                }
                let stable = job.verify(&jobs, &name);
                if receipt_to_send.is_some() {
                    reply(&mut output, stable.is_ok())?;
                    output.flush()?;
                }
                stable?;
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
    output.flush()?;
    Ok(())
}

pub(crate) fn command(
    arguments: impl Iterator<Item = OsString>,
    input: impl BufRead,
    output: impl Write,
) -> Check<()> {
    const USAGE: &str =
        "Expected --read-job-inventory-v1 STATE (actions | local [MAXIMUM_BYTES] HOST_JSON)";
    let args: Vec<_> = arguments.collect();
    let [state, kind, bounds @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let number = |arg: &OsString| -> Check<u64> {
        arg.to_str()
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| USAGE.into())
    };
    let mut host_settings = None;
    let selection = match (kind.to_str(), bounds) {
        (Some("actions"), []) => Selection::Actions,
        (Some("local"), [host]) => {
            host_settings = Some(serde_json::from_str(host.to_str().ok_or(USAGE)?)?);
            Selection::Local(None)
        }
        (Some("local"), [bytes, host]) => {
            host_settings = Some(serde_json::from_str(host.to_str().ok_or(USAGE)?)?);
            Selection::Local(Some(number(bytes)?))
        }
        _ => return Err(USAGE.into()),
    };
    scan(
        Path::new(state),
        selection,
        host_settings.as_ref(),
        None,
        None,
        input,
        output,
    )
}

/// Read and validate all unfinished canonical Actions receipts before any VM effect.
pub(crate) fn unfinished_actions(directory: &Path) -> Check<Vec<(PathBuf, Value)>> {
    let mut records = Vec::new();
    scan(
        directory,
        Selection::Actions,
        None,
        None,
        Some(&mut records),
        std::io::empty(),
        std::io::sink(),
    )?;
    Ok(records)
}

/// Read canonical local recovery receipts with the same stable descriptor checks
/// as the compatibility inventory stream. Old nonstandard JSON remains untouched.
pub(crate) fn unfinished_local(host: &Value) -> Check<Vec<(PathBuf, Value)>> {
    let directory = Path::new(host["state"].as_str().ok_or("Missing local host state")?);
    let fields = diagnostic::document(&serde_json::to_vec(host)?)?;
    let mut records = Vec::new();
    scan(
        directory,
        Selection::Local(None),
        Some(&fields),
        None,
        Some(&mut records),
        std::io::empty(),
        std::io::sink(),
    )?;
    Ok(records)
}

pub(crate) fn observe(input: impl Read, output: impl Write) -> Check<()> {
    let request: diagnostic::Request = serde_json::from_reader(input)?;
    let mut observed = diagnostic::Observation::default();
    let selection = Selection::Diagnostic {
        maximum_jobs: request.maximum_jobs,
        maximum_bytes: request.maximum_bytes,
    };
    let result = request.state().and_then(|state| {
        scan(
            Path::new(&state),
            selection,
            None,
            Some((&request, &mut observed)),
            None,
            std::io::empty(),
            std::io::sink(),
        )
    });
    observed.uncertain |= result.is_err();
    serde_json::to_writer(
        output,
        &serde_json::json!({
            "protocol": crate::HOST_ARCHIVE_PROTOCOL,
            "report": observed.report(),
        }),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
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
    fn a_changed_inventory_fails_after_streaming_an_earlier_receipt() {
        const BODY: &[u8] = b"{}\n";

        struct MutateAfterReceipt<'a>(&'a Path, bool);
        impl Write for MutateAfterReceipt<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if bytes == BODY {
                    fs::create_dir(self.0.join("later"))?;
                    self.1 = true;
                }
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let state = tempfile::tempdir().unwrap();
        let jobs = state.path().join("jobs");
        let job = jobs.join("fixture-job");
        fs::create_dir_all(&job).unwrap();
        private_write(&job.join(ACTIONS), BODY);
        let mut destination = MutateAfterReceipt(&jobs, false);

        let error = scan(
            state.path(),
            Selection::Actions,
            None,
            None,
            None,
            &b"\n"[..],
            &mut destination,
        )
        .unwrap_err();
        assert!(destination.1);
        assert_eq!(error.to_string(), CHANGED_DIRECTORY);
    }

    #[test]
    fn an_unacknowledged_receipt_fails_the_inventory() {
        let state = tempfile::tempdir().unwrap();
        let job = state.path().join("jobs/fixture-job");
        fs::create_dir_all(&job).unwrap();
        private_write(&job.join(ACTIONS), b"{}\n");

        let error = scan(
            state.path(),
            Selection::Actions,
            None,
            None,
            None,
            io::empty(),
            io::sink(),
        )
        .unwrap_err();
        assert_eq!(
            error.downcast::<io::Error>().unwrap().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn finished_actions_need_no_inventory_acknowledgement() {
        let state = tempfile::tempdir().unwrap();
        let jobs = state.path().join("jobs");
        let job = jobs.join("fixture-job");
        fs::create_dir_all(&job).unwrap();
        private_write(
            &job.join(ACTIONS),
            br#"{"name":"fixture-job","state":"finished"}"#,
        );

        let mut output = Vec::new();
        scan(
            state.path(),
            Selection::Actions,
            None,
            None,
            None,
            io::empty(),
            &mut output,
        )
        .unwrap();

        let mut expected = Vec::new();
        let jobs = jobs.canonicalize().unwrap();
        reply(&mut expected, jobs.as_os_str().as_bytes()).unwrap();
        assert_eq!(output, expected);
    }
}
