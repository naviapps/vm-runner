//! Finalize the leased Windows upload and publish the runner's offline Git configuration.

use crate::Check;
use crate::archive_policy::UPLOAD_RECORD;
use crate::archive_writer::MAXIMUM_BYTES;
use crate::digest::hex_digest;
use crate::source_git_pack::lower_hex;
use crate::windows::{process_manifest, protect_git_processes, publish, remaining};
use crate::windows_artifacts::{self, Identity};
use crate::windows_source_upload::{
    UploadRecord, open_regular, read_record, require_lease, write_record,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf, Prefix};
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};

const REQUEST_BYTES: u64 = 16 * 1024;
const SETUP_TIME: Duration = Duration::from_secs(90);
const GIT_CONFIGURATION: &str = "[core]\nlongpaths = true\nautocrlf = false\n";

#[derive(Debug, PartialEq)]
enum State {
    Pending,
    Complete,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    directory: PathBuf,
    work: PathBuf,
    workspace: PathBuf,
    lease: String,
    sha256: String,
    bytes: u64,
    #[serde(rename = "manifestSHA256")]
    manifest_sha256: String,
    git: PathBuf,
    helper_lease: String,
    #[serde(rename = "sourceHelperSHA256")]
    source_helper_sha256: String,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Completion {
    lease: String,
    bytes: u64,
    sha256: String,
    #[serde(rename = "manifestSHA256")]
    manifest_sha256: String,
    #[serde(rename = "configurationSHA256")]
    configuration_sha256: String,
}

pub(super) fn run() -> Check<Value> {
    let deadline = Instant::now() + SETUP_TIME;
    start_setup_watchdog(deadline)?;
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > REQUEST_BYTES {
        return Err("Source setup request exceeds limit".into());
    }
    let request: Request = serde_json::from_slice(&bytes)?;
    let state = request.setup(deadline, |git, source, digest, deadline, prepare| {
        protect_git_processes()?;
        process_manifest(git, source, digest, deadline, prepare)
    })?;
    Ok(match state {
        State::Pending => json!({"pending": true}),
        State::Complete => json!({"complete": true}),
    })
}

fn start_setup_watchdog(deadline: Instant) -> io::Result<()> {
    // This process serves one request. Keep the watchdog armed through the response write.
    drop(thread::Builder::new().spawn(move || {
        thread::sleep(deadline.saturating_duration_since(Instant::now()));
        // SAFETY: The current-process pseudo-handle is valid and has terminate access.
        unsafe { TerminateProcess(GetCurrentProcess(), 1) };
        std::process::abort();
    })?);
    Ok(())
}

impl Request {
    fn setup(
        &self,
        deadline: Instant,
        process: impl FnOnce(&Path, &Path, &str, Instant, bool) -> Check<Vec<String>>,
    ) -> Check<State> {
        remaining(deadline)?;
        if !(1..=MAXIMUM_BYTES).contains(&self.bytes)
            || [
                &self.sha256,
                &self.manifest_sha256,
                &self.source_helper_sha256,
            ]
            .into_iter()
            .any(|digest| !lower_hex(digest, 64))
            || self.lease.is_empty()
            || self.helper_lease.is_empty()
            || !self.git.is_absolute()
        {
            return Err("Invalid leased source setup request".into());
        }
        let directory = windows_artifacts::verbatim(&self.directory)?;
        let work = windows_artifacts::verbatim(&self.work)?;
        let workspace = windows_artifacts::verbatim(&self.workspace)?;
        let _job_directories = windows_artifacts::pin_directories(&directory, &directory)?;
        let helper = directory.join(".windows-helper");
        let _helper = open_directory(&helper)?.0;
        let _helper_lease = require_lease(&helper, &self.helper_lease)?;
        let _work_directories = windows_artifacts::pin_directories(&work, &work)?;
        let _work_lease = require_lease(&work, &self.lease)?;

        let control = directory.join(".source-setup");
        let claimed = match fs::create_dir(&control) {
            Ok(()) => true,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
            Err(error) => return Err(error.into()),
        };
        let _control = open_directory(&control)?.0;
        let recorded = if claimed {
            publish_record(&control, "owner", self)?;
            None
        } else {
            let Some(owner) = optional_record::<Request>(&control.join("owner.json"))? else {
                return Ok(State::Pending);
            };
            if owner != *self {
                return Err("Source setup ownership changed".into());
            }
            let Some(complete) = optional_record::<Completion>(&control.join("complete.json"))?
            else {
                return Ok(State::Pending);
            };
            Some(complete)
        };

        let upload = UploadRecord {
            lease: self.lease.clone(),
            bytes: self.bytes,
            sha256: self.sha256.clone(),
        };
        let source = directory.join("sources");
        let previous = if claimed {
            let parent = workspace
                .parent()
                .ok_or("Expected a source workspace parent")?;
            let _parents = windows_artifacts::pin_directories(parent, parent)?;
            let identity = {
                let (_workspace, identity) = open_directory(&workspace)?;
                let _lease = require_upload(&workspace, &upload)?;
                identity
            };
            // Windows does not allow the move while the upload directory and its lease are open.
            publish(&workspace, &source)?;
            Some(identity)
        } else {
            None
        };
        let (_source, identity) = open_directory(&source)?;
        if previous.is_some_and(|previous| !identity.same_file(previous)) {
            return Err("Source directory changed during setup".into());
        }
        let _source_upload = require_upload(&source, &upload)?;

        let urls = process(
            &self.git,
            &self.directory.join("sources"),
            &self.manifest_sha256,
            deadline,
            claimed,
        )?;
        let mut configuration = String::from(GIT_CONFIGURATION);
        for (index, url) in urls.iter().enumerate() {
            let mirror = file_origin(&source.join(format!("{index}.git")))?;
            writeln!(configuration, "[url \"{mirror}\"]\n insteadOf = {url}")?;
        }
        remaining(deadline)?;
        let configuration = configuration.as_bytes();
        let completion = Completion {
            lease: upload.lease,
            bytes: upload.bytes,
            sha256: upload.sha256,
            manifest_sha256: self.manifest_sha256.clone(),
            configuration_sha256: hex_digest(&Sha256::digest(configuration)),
        };
        let target = directory.join("gitconfig");
        if let Some(recorded) = recorded {
            let mut bytes = Vec::new();
            open_regular(&target, false, false)?
                .take(configuration.len() as u64 + 1)
                .read_to_end(&mut bytes)?;
            if recorded != completion || bytes != configuration {
                return Err("Completed source setup changed".into());
            }
        } else {
            match open_regular(&target, false, false) {
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
            let staged = control.join("gitconfig");
            let mut output = File::options().write(true).create_new(true).open(&staged)?;
            output.write_all(configuration)?;
            output.sync_all()?;
            drop(output);
            fs::rename(staged, target)?;
            publish_record(&control, "complete", &completion)?;
        }
        Ok(State::Complete)
    }
}

fn open_directory(path: &Path) -> Check<(File, Identity)> {
    let (file, identity) =
        windows_artifacts::open_with_share(path, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
    if !identity.is_directory() {
        return Err("Expected an ordinary source setup directory".into());
    }
    Ok((file, identity))
}

fn optional_record<T: serde::de::DeserializeOwned>(path: &Path) -> Check<Option<T>> {
    match open_regular(path, false, false) {
        Ok(file) => Ok(Some(read_record(&file)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn publish_record(directory: &Path, name: &str, value: &impl Serialize) -> Check<()> {
    let temporary = directory.join(format!("{name}.tmp"));
    let file = File::options()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    write_record(file, value)?;
    publish(&temporary, &directory.join(format!("{name}.json")))?;
    Ok(())
}

fn require_upload(directory: &Path, expected: &UploadRecord) -> Check<(File, File)> {
    let lease = require_lease(directory, &expected.lease)?;
    let record = open_regular(&directory.join(UPLOAD_RECORD), false, false)?;
    if read_record::<UploadRecord>(&record)? != *expected {
        return Err("Source upload ownership or digest changed".into());
    }
    Ok((lease, record))
}

fn file_origin(path: &Path) -> Check<String> {
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err("Expected a Windows source mirror path".into());
    };
    let Prefix::VerbatimDisk(drive) = prefix.kind() else {
        return Err("Expected a local Windows source mirror path".into());
    };
    if parts.next() != Some(Component::RootDir) {
        return Err("Expected an absolute source mirror path".into());
    }
    let mut url = format!("file:///{}:", char::from(drive));
    for part in parts {
        let component = part
            .as_os_str()
            .to_str()
            .ok_or("Invalid source mirror path")?;
        url.push('/');
        for &byte in component.as_bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                url.push(char::from(byte));
            } else {
                write!(url, "%{byte:02X}")?;
            }
        }
    }
    Ok(url)
}

#[cfg(test)]
mod tests;
