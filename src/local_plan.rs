//! Run one native local verification plan under the shared execution lease.

pub(crate) mod tart;
pub(crate) mod windows;

use crate::{
    Check, archive, candidate_config, cli_policy, config, digest::hex_digest, process_identity,
    receipt, state_inventory, state_journal,
};
use rustix::fs::{Mode, OFlags, openat};
use rustix::process::getuid;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ACTIVE: &str = "active-lease.json";
const MAXIMUM_PLAN_BYTES: u64 = 16 * 1024 * 1024;
const MAXIMUM_HOST_RESPONSE: u64 = 16 * 1024 * 1024;
static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static CLEANING: AtomicBool = AtomicBool::new(false);

pub(crate) fn cancelled() -> bool {
    INTERRUPTED.load(Ordering::Relaxed) && !CLEANING.load(Ordering::Relaxed)
}

pub(crate) fn check_cancelled() -> Check<()> {
    if cancelled() {
        Err("VM execution interrupted".into())
    } else {
        Ok(())
    }
}

extern "C" fn interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

pub(crate) fn install_signals() -> Check<()> {
    INTERRUPTED.store(false, Ordering::Relaxed);
    CLEANING.store(false, Ordering::Relaxed);
    unsafe {
        for signal in [libc::SIGTERM, libc::SIGINT] {
            if libc::signal(signal, interrupt as *const () as libc::sighandler_t) == libc::SIG_ERR {
                return Err(io::Error::last_os_error().into());
            }
        }
    }
    Ok(())
}

pub(crate) struct CleanupGuard(bool);
impl CleanupGuard {
    pub(crate) fn begin() -> Self {
        Self(CLEANING.swap(true, Ordering::Relaxed))
    }
}
impl Drop for CleanupGuard {
    fn drop(&mut self) {
        CLEANING.store(self.0, Ordering::Relaxed);
    }
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub(crate) fn new_lease() -> Check<String> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex_digest(&bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

fn default_prefix() -> String {
    "vm-job-".into()
}
fn default_timeout() -> f64 {
    300.0
}
fn default_maximum_bytes() -> u64 {
    archive::MAXIMUM_BYTES
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Plan {
    schema: u64,
    #[serde(default = "default_prefix")]
    prefix: String,
    #[serde(default)]
    context: Map<String, Value>,
    pub(super) source: Option<SourceSpec>,
    pub(super) git_sources: Option<GitSourceSpec>,
    profile_overrides: Option<ProfileOverrides>,
    #[serde(default)]
    pub(super) guest_offline: bool,
    #[serde(default)]
    pub(super) digest_owner_identity: bool,
    #[serde(default)]
    pub(super) announce_job_directory: bool,
    pub(super) workspace: Option<Value>,
    pub(super) command_input: Option<CommandInput>,
    #[serde(default)]
    probes: Vec<Probe>,
    #[serde(default)]
    receipt_checks: Vec<ReceiptCheck>,
    pub(super) steps: Vec<GuestCommand>,
    pub(super) collect: Option<Collection>,
    #[serde(default)]
    retained_files: Vec<RetainedFile>,
    postprocess: Option<Postprocess>,
    publish_base: Option<PublishBase>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PublishBase {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<LocalSeed>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LocalSeed {
    name: String,
    identity: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CommandInput {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SourceSpec {
    pub kind: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct GitSourceSpec {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
    pub manifest_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileOverrides {
    environment: Option<Map<String, Value>>,
    path: Option<Vec<String>>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GuestCommand {
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: Map<String, Value>,
    #[serde(default)]
    pub stdin: bool,
    pub timeout: f64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Probe {
    argv: Vec<String>,
    cwd: Option<String>,
    #[serde(default)]
    env: Map<String, Value>,
    timeout: f64,
    stdout: StdoutCheck,
    record: Option<Vec<String>>,
    record_value: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StdoutCheck {
    equals: Option<String>,
    trimmed_equals: Option<String>,
    version_major: Option<String>,
    contains_line: Option<String>,
}

impl StdoutCheck {
    fn validate(&self) -> Check<()> {
        if [
            self.equals.is_some(),
            self.trimmed_equals.is_some(),
            self.version_major.is_some(),
            self.contains_line.is_some(),
        ]
        .into_iter()
        .filter(|value| *value)
        .count()
            != 1
        {
            return Err("A probe requires exactly one stdout expectation".into());
        }
        if self.version_major.as_ref().is_some_and(|major| {
            major.is_empty() || !major.bytes().all(|byte| byte.is_ascii_digit())
        }) {
            return Err("Invalid probe version major".into());
        }
        Ok(())
    }

    fn verify(&self, bytes: &[u8]) -> Check<String> {
        let text = std::str::from_utf8(bytes)?
            .replace("\r\n", "\n")
            .replace('\r', "\n");
        let trimmed = text.trim();
        let valid = if let Some(expected) = &self.equals {
            &text == expected
        } else if let Some(expected) = &self.trimmed_equals {
            trimmed == expected
        } else if let Some(major) = &self.version_major {
            let parts = trimmed.split('.').collect::<Vec<_>>();
            (2..=3).contains(&parts.len())
                && parts[0] == major
                && parts
                    .iter()
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        } else if let Some(line) = &self.contains_line {
            text.lines().any(|candidate| candidate == line)
        } else {
            false
        };
        if !valid {
            return Err("Guest probe stdout differs from its expected value".into());
        }
        Ok(
            if self.trimmed_equals.is_some() || self.version_major.is_some() {
                trimmed.into()
            } else {
                text
            },
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptCheck {
    field: String,
    equals: Value,
    record: Option<Vec<String>>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Collection {
    pub kind: String,
    pub root: Option<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout: f64,
    #[serde(default = "default_maximum_bytes")]
    pub maximum_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedFile {
    name: String,
    path: PathBuf,
    bytes: u64,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Postprocess {
    argv: Vec<String>,
    timeout: f64,
}

#[derive(Clone)]
pub(super) struct GuestPaths {
    pub workspace: String,
    pub work: String,
    pub artifacts: String,
    pub tools_root: Option<String>,
    pub lease: String,
}

impl GuestPaths {
    fn expand(&self, text: &str) -> Check<String> {
        let mut output = text.to_owned();
        for (placeholder, value) in [
            ("{workspace}", Some(self.workspace.as_str())),
            ("{guest}", Some(self.workspace.as_str())),
            ("{work}", Some(self.work.as_str())),
            ("{artifacts}", Some(self.artifacts.as_str())),
            ("{lease}", Some(self.lease.as_str())),
            ("{tools_root}", self.tools_root.as_deref()),
        ] {
            if output.contains(placeholder) {
                output = output.replace(
                    placeholder,
                    value.ok_or("Guest tools_root is not configured")?,
                );
            }
        }
        Ok(output)
    }

    fn expanded(&self, command: &GuestCommand, windows: bool) -> Check<GuestCommand> {
        let argv = command
            .argv
            .iter()
            .map(|arg| self.expand(arg))
            .collect::<Check<Vec<_>>>()?;
        let cwd = command
            .cwd
            .as_ref()
            .map(|cwd| self.expand(cwd))
            .transpose()?;
        let mut env = Map::new();
        for (key, value) in &command.env {
            let value = match value {
                Value::Null => Value::Null,
                Value::String(value) => json!(self.expand(value)?),
                _ => return Err("Guest command environment requires string or null values".into()),
            };
            self.validate_env(key, &value, windows)?;
            env.insert(key.clone(), value);
        }
        Ok(GuestCommand {
            argv,
            cwd,
            env,
            stdin: command.stdin,
            timeout: command.timeout,
        })
    }

    fn validate_env(&self, name: &str, value: &Value, windows: bool) -> Check<()> {
        let name = name.to_ascii_uppercase();
        if matches!(
            name.as_str(),
            "GH_TOKEN" | "GITHUB_TOKEN" | "ACTIONS_RUNNER_INPUT_JITCONFIG" | "GIT_CONFIG"
        ) {
            return Err(format!("{name} is reserved for VM Runner").into());
        }
        if value.is_null() && config::RESERVED.contains(&name.as_str()) {
            return Ok(());
        }
        let join = |root: &str, leaf: &str| {
            if windows {
                format!("{root}\\{}", leaf.replace('/', "\\"))
            } else {
                format!("{root}/{leaf}")
            }
        };
        let expected = match name.as_str() {
            "VM_RUNNER_ARTIFACTS_DIR" => Some(self.artifacts.clone()),
            "VM_RUNNER_SOURCE_MANIFEST" => Some(join(&self.work, "sources/manifest.json")),
            "VM_RUNNER_SOURCE_FILES" => Some(join(&self.workspace, ".vm-runner-source-files.json")),
            "GIT_CONFIG_GLOBAL" => Some(join(&self.work, "gitconfig")),
            "GIT_CONFIG_NOSYSTEM" => Some("1".into()),
            "GIT_TERMINAL_PROMPT" => Some("0".into()),
            "VM_RUNNER_TOOLS_ROOT" => Some(
                self.tools_root
                    .clone()
                    .ok_or("Guest tools_root is not configured")?,
            ),
            "VM_RUNNER_SOURCE_COMMIT" => {
                if !value
                    .as_str()
                    .is_some_and(|v| receipt::lower_hex(v, &[40, 64]))
                {
                    return Err("Invalid guest source commit".into());
                }
                None
            }
            "VM_RUNNER_SOURCE_FINGERPRINT"
            | "VM_RUNNER_SOURCE_FILES_SHA256"
            | "VM_RUNNER_PREPARED_MANIFEST_SHA256" => {
                if !value.as_str().is_some_and(|v| receipt::lower_hex(v, &[64])) {
                    return Err("Invalid guest source digest".into());
                }
                None
            }
            _ if config::RESERVED.contains(&name.as_str()) || name.starts_with("GIT_CONFIG_") => {
                return Err(format!("{name} is reserved for VM Runner").into());
            }
            _ => None,
        };
        if let Some(expected) = expected {
            let actual = value
                .as_str()
                .ok_or("Invalid canonical guest environment value")?;
            if actual != expected && !(windows && actual.replace('/', "\\") == expected) {
                return Err(format!("{name} differs from the canonical job value").into());
            }
        }
        Ok(())
    }
}

pub(super) trait Provider {
    fn paths(&self) -> GuestPaths;
    fn create(&mut self, job: &mut Job) -> Check<()>;
    fn boot(
        &mut self,
        job: &mut Job,
        source: Option<&VerifiedInput>,
        guest_offline: bool,
    ) -> Check<()>;
    fn upload(
        &mut self,
        job: &mut Job,
        source: Option<&VerifiedInput>,
        git_sources: Option<&VerifiedInput>,
    ) -> Check<()>;
    fn execute(&mut self, job: &mut Job, command: &GuestCommand, capture: bool) -> Check<Vec<u8>>;
    fn collect(&mut self, job: &mut Job, collection: &Collection) -> Check<()>;
    fn publish_base(&mut self, _job: &mut Job, _publication: &PublishBase) -> Check<()> {
        Err("Prepared base publication requires Tart".into())
    }
    fn cleanup(&mut self, job: &mut Job) -> Check<()>;
}

struct FileIdentity {
    device: u64,
    inode: u64,
    owner: u32,
    mode: u32,
    bytes: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl FileIdentity {
    fn from(info: &Metadata) -> Self {
        Self {
            device: info.dev(),
            inode: info.ino(),
            owner: info.uid(),
            mode: info.mode(),
            bytes: info.len(),
            mtime: (info.mtime(), info.mtime_nsec()),
            ctime: (info.ctime(), info.ctime_nsec()),
        }
    }
    fn matches(&self, info: &Metadata) -> bool {
        info.is_file()
            && info.nlink() == 1
            && self.device == info.dev()
            && self.inode == info.ino()
            && self.owner == info.uid()
            && self.mode == info.mode()
            && self.bytes == info.len()
            && self.mtime == (info.mtime(), info.mtime_nsec())
    }
}

pub(crate) struct VerifiedInput {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
    pub manifest_sha256: Option<String>,
    pub read_only: bool,
    identity: FileIdentity,
    _staging: Option<tempfile::TempDir>,
}

fn digest_reader(mut input: impl Read) -> Check<String> {
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let bytes = input.read(&mut buffer)?;
        if bytes == 0 {
            break;
        }
        hash.update(&buffer[..bytes]);
    }
    Ok(hex_digest(&hash.finalize()))
}

pub(crate) fn digest_file(file: &File) -> Check<String> {
    digest_reader(file)
}

fn input_path(path: &Path) -> Check<PathBuf> {
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err("Expected an absolute input path".into());
    }
    let parent = path
        .parent()
        .ok_or("Expected an input parent directory")?
        .canonicalize()?;
    Ok(parent.join(path.file_name().ok_or("Expected an input filename")?))
}

fn open_input(path: &Path) -> Check<File> {
    let parent = archive::open_directory(path.parent().ok_or("Missing input parent")?)?;
    Ok(archive::open_file_at(
        &parent,
        path.file_name().ok_or("Missing input name")?,
    )?)
}

impl VerifiedInput {
    fn seal(
        path: &Path,
        bytes: u64,
        sha256: &str,
        kind: &str,
        read_only: bool,
        manifest_sha256: Option<String>,
    ) -> Check<Self> {
        if (bytes == 0 && kind != "file") || !receipt::lower_hex(sha256, &[64]) {
            return Err("Invalid source archive size or SHA-256".into());
        }
        let path = input_path(path)?;
        if kind == "zip" && bytes > archive::MAXIMUM_BYTES {
            return Err("Source archive exceeds size limit".into());
        }
        let (path, staging, digest) = if read_only && kind == "tar" {
            // App-produced sealed sources are already private and immutable.
            // Require the original single-file admission before borrowing.
            let parent = path.parent().unwrap();
            let directory = fs::symlink_metadata(parent)?;
            let entries = fs::read_dir(parent)?.collect::<io::Result<Vec<_>>>()?;
            let metadata = fs::symlink_metadata(&path)?;
            if !directory.is_dir()
                || directory.uid() != getuid().as_raw()
                || directory.mode() & 0o077 != 0
                || entries.len() != 1
                || entries[0].path() != path
                || path.as_os_str().as_encoded_bytes().contains(&b':')
                || metadata.mode() & 0o7777 != 0o400
                || metadata.uid() != getuid().as_raw()
                || metadata.nlink() != 1
                || !metadata.is_file()
                || metadata.len() != bytes
            {
                return Err("Expected a sealed read-only Tart source archive in its private single-file directory".into());
            }
            let file = open_input(&path)?;
            let before = FileIdentity::from(&metadata);
            let digest = digest_file(&file)?;
            if !before.matches(&file.metadata()?)
                || !before.matches(&fs::symlink_metadata(&path)?)
                || before.ctime != (file.metadata()?.ctime(), file.metadata()?.ctime_nsec())
            {
                return Err("Source archive changed during verification".into());
            }
            (path, None, digest)
        } else {
            let scratch = tempfile::Builder::new()
                .prefix(".vm-runner-input-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(path.parent().unwrap())?;
            let staged = scratch.path().join(match kind {
                "tar" => "source.tar",
                "zip" => "source.zip",
                _ => "command.stdin",
            });
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&staged)?;
            let evidence = if kind == "zip" {
                // The ZIP admission helper requires an unnamed, empty snapshot.
                // Seal the admitted bytes into our private named transfer file.
                let mut snapshot = tempfile::tempfile_in(scratch.path())?;
                let evidence = archive::windows_source::capture(
                    &path,
                    archive::MAXIMUM_BYTES,
                    snapshot.try_clone()?,
                )?;
                if evidence["bytes"].as_u64() != Some(bytes) {
                    return Err("Source archive size differs from capture".into());
                }
                snapshot.rewind()?;
                let mut reader = crate::digest::DigestReader::new(snapshot, bytes);
                io::copy(&mut reader, &mut file)?;
                if evidence["sha256"] != reader.finish_consumed()? {
                    return Err("Source ZIP snapshot changed before sealing".into());
                }
                evidence
            } else {
                archive::capture_file(&path, bytes.max(1), &mut file)?
            };
            if evidence["bytes"].as_u64() != Some(bytes) {
                return Err("Source archive size differs from capture".into());
            }
            let digest = evidence["sha256"]
                .as_str()
                .ok_or("Missing captured SHA-256")?
                .to_owned();
            file.set_permissions(fs::Permissions::from_mode(0o400))?;
            file.sync_all()?;
            (staged, Some(scratch), digest)
        };
        if digest != sha256 {
            return Err("Source archive SHA-256 differs from capture".into());
        }
        let file = open_input(&path)?;
        let metadata = file.metadata()?;
        if metadata.len() != bytes
            || metadata.nlink() != 1
            || metadata.uid() != getuid().as_raw()
            || metadata.mode() & 0o7777 != 0o400
        {
            return Err("Unsafe sealed source file".into());
        }
        let identity = FileIdentity::from(&metadata);
        let input = Self {
            path,
            bytes,
            sha256: sha256.into(),
            manifest_sha256,
            read_only,
            identity,
            _staging: staging,
        };
        if kind == "tar" {
            let _ = archive::tart_source::read(input.open()?)?;
        }
        if let Some(expected) = &input.manifest_sha256 {
            input.verify_manifest(expected)?;
        }
        input.verify()?;
        Ok(input)
    }

    fn verify_manifest(&self, expected: &str) -> Check<()> {
        if !receipt::lower_hex(expected, &[64]) {
            return Err("Invalid source manifest digest".into());
        }
        let mut archive = zip::ZipArchive::new(self.open()?)?;
        let mut manifest = Vec::new();
        archive
            .by_name(crate::source_manifest::MANIFEST)?
            .take(crate::source_manifest::MAXIMUM_MANIFEST_BYTES + 1)
            .read_to_end(&mut manifest)?;
        if manifest.len() as u64 > crate::source_manifest::MAXIMUM_MANIFEST_BYTES
            || hex_digest(&Sha256::digest(&manifest)) != expected
        {
            return Err("Source ZIP manifest differs from its capture".into());
        }
        let packs = crate::source_manifest::parse(&manifest)?;
        if archive.len() != packs.len() + 1 {
            return Err("Source ZIP has unexpected members".into());
        }
        for pack in packs {
            let member = archive.by_name(&pack.pack)?;
            if digest_reader(member)? != pack.sha256 {
                return Err("Source ZIP pack digest differs from manifest".into());
            }
        }
        Ok(())
    }

    pub fn open(&self) -> Check<File> {
        let mut file = open_input(&self.path)?;
        let before = file.metadata()?;
        if !self.identity.matches(&before)
            || !self.identity.matches(&fs::symlink_metadata(&self.path)?)
        {
            return Err("Verified source archive identity changed".into());
        }
        // A controlled Tart hard link/unlink changes ctime. Rehash when any
        // such change occurred; never accept modified bytes merely by stat.
        if self.identity.ctime != (before.ctime(), before.ctime_nsec())
            && digest_file(&file)? != self.sha256
        {
            return Err("Verified source archive changed".into());
        }
        let after = file.metadata()?;
        if !self.identity.matches(&after)
            || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
            || !self.identity.matches(&fs::symlink_metadata(&self.path)?)
        {
            return Err("Verified source archive changed during opening".into());
        }
        file.rewind()?;
        Ok(file)
    }

    pub fn verify(&self) -> Check<()> {
        self.open().map(drop)
    }
}

pub(crate) struct Job {
    pub host: Value,
    pub profile: Value,
    pub receipt: Value,
    pub directory: PathBuf,
    pub state_directory: PathBuf,
    pub log: File,
    pub executable_sha256: String,
    pub uploaded: bool,
    pub command_input: Option<VerifiedInput>,
}

impl Job {
    pub fn save(&self) -> Check<()> {
        let data = serde_json::to_vec_pretty(&self.receipt)?;
        state_journal::write_document(
            &self
                .state_directory
                .join(if self.receipt["kind"] == "actions" {
                    "receipt.json"
                } else {
                    ACTIVE
                }),
            data.as_slice().chain(b"\n".as_slice()),
            File::sync_all,
        )
    }
    pub(crate) fn state(&mut self, state: &str) -> Check<()> {
        self.receipt["state"] = json!(state);
        self.save()
    }
    pub(crate) fn phase<T>(
        &mut self,
        name: &str,
        action: impl FnOnce(&mut Self) -> Check<T>,
    ) -> Check<T> {
        let timings = self
            .receipt
            .as_object_mut()
            .ok_or("Invalid job receipt")?
            .entry("timings")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("Invalid receipt timings")?;
        let index = timings.len();
        timings.push(json!({"name":name,"started":now(),"status":"running"}));
        let start = Instant::now();
        let result = action(self);
        self.receipt["timings"][index]["status"] = json!(if result.is_ok() {
            "completed"
        } else {
            "failed"
        });
        self.receipt["timings"][index]["seconds"] = json!(start.elapsed().as_secs_f64());
        result
    }
}

fn validate_timeout(timeout: f64) -> Check<()> {
    if timeout.is_finite() && timeout > 0.0 && timeout <= 86400.0 {
        Ok(())
    } else {
        Err("Invalid local job timeout".into())
    }
}
fn validate_argv(argv: &[String]) -> Check<()> {
    if !argv.is_empty() && !argv[0].is_empty() && argv.iter().all(|arg| !arg.contains('\0')) {
        Ok(())
    } else {
        Err("Expected explicit command argv".into())
    }
}
fn validate_record(path: &Option<Vec<String>>) -> Check<()> {
    if path.as_ref().is_some_and(|parts| {
        parts.is_empty()
            || parts
                .iter()
                .any(|part| part.is_empty() || part.contains('\0'))
    }) {
        Err("Invalid probe context path".into())
    } else {
        Ok(())
    }
}

impl Plan {
    pub(super) fn direct_workspace(
        profile: &str,
        windows: bool,
        source: SourceSpec,
        workspace: Value,
        step: GuestCommand,
    ) -> Self {
        Self {
            schema: 1,
            prefix: "workspace-".into(),
            context: Map::from_iter([
                ("kind".into(), json!("direct-workspace")),
                ("profile".into(), json!(profile)),
            ]),
            source: Some(source),
            git_sources: None,
            profile_overrides: None,
            guest_offline: false,
            digest_owner_identity: false,
            announce_job_directory: false,
            workspace: Some(workspace),
            command_input: None,
            probes: Vec::new(),
            receipt_checks: Vec::new(),
            steps: vec![step],
            collect: Some(Collection {
                kind: if windows { "windows" } else { "tart" }.into(),
                root: (!windows).then(|| "artifacts".into()),
                exclude: Vec::new(),
                timeout: default_timeout(),
                maximum_bytes: default_maximum_bytes(),
            }),
            retained_files: Vec::new(),
            postprocess: None,
            publish_base: None,
        }
    }

    fn validate(&self, windows: bool) -> Check<()> {
        if self.schema != 1
            || !receipt::valid_vm_name(&format!(
                "{}00000000-0000-4000-8000-000000000000",
                self.prefix
            ))
            || self.steps.is_empty()
        {
            return Err("Invalid local job schema, prefix or steps".into());
        }
        if self.source.as_ref().map_or(
            windows || self.publish_base.is_none() || self.workspace.is_some(),
            |source| source.kind != if windows { "zip" } else { "tar" },
        ) || windows
            && (self.guest_offline
                || self.digest_owner_identity
                || self.source.as_ref().is_some_and(|source| source.read_only)
                || self.command_input.is_some())
        {
            return Err("Source archive or plan options do not match the VM provider".into());
        }
        if self
            .workspace
            .as_ref()
            .is_some_and(|value| !value.is_object())
            || self.steps.iter().any(|step| step.stdin) != self.command_input.is_some()
        {
            return Err("Invalid local workspace or command input declaration".into());
        }
        for step in &self.steps {
            validate_argv(&step.argv)?;
            validate_timeout(step.timeout)?;
        }
        for probe in &self.probes {
            validate_argv(&probe.argv)?;
            validate_timeout(probe.timeout)?;
            probe.stdout.validate()?;
            validate_record(&probe.record)?;
        }
        for check in &self.receipt_checks {
            if check.field.is_empty() {
                return Err("Invalid receipt check".into());
            }
            validate_record(&check.record)?;
        }
        if let Some(collection) = &self.collect {
            validate_timeout(collection.timeout)?;
            if collection.maximum_bytes == 0
                || collection.kind != if windows { "windows" } else { "tart" }
                || !windows
                    && collection
                        .root
                        .as_deref()
                        .is_none_or(|root| !receipt::valid_vm_name(root))
                || windows && (collection.root.is_some() || !collection.exclude.is_empty())
            {
                return Err("Invalid local artifact collection".into());
            }
        }
        let mut names = HashSet::new();
        for file in &self.retained_files {
            if !receipt::valid_vm_name(&file.name)
                || [
                    "vm.log",
                    "lease.json",
                    ACTIVE,
                    "guest-results.tar",
                    "artifacts.zip",
                    "workspace.json",
                ]
                .iter()
                .any(|name| file.name.eq_ignore_ascii_case(name))
                || self
                    .collect
                    .as_ref()
                    .and_then(|collection| collection.root.as_ref())
                    .is_some_and(|root| root.eq_ignore_ascii_case(&file.name))
                || !names.insert(file.name.to_ascii_lowercase())
                || file.bytes == 0
                || !receipt::lower_hex(&file.sha256, &[64])
            {
                return Err("Invalid retained job input name or identity".into());
            }
        }
        if let Some(post) = &self.postprocess {
            validate_argv(&post.argv)?;
            validate_timeout(post.timeout)?;
            if !Path::new(&post.argv[0]).is_absolute() {
                return Err("Host result checker must be an absolute executable".into());
            }
        }
        Ok(())
    }
}

impl PublishBase {
    fn validate(&self, config: &Value, profile: &Value, windows: bool) -> Check<()> {
        if windows {
            return Err("Prepared base publication requires Tart".into());
        }
        if !receipt::valid_vm_name(&self.name)
            || self
                .manifest_sha256
                .as_deref()
                .is_some_and(|digest| !receipt::lower_hex(digest, &[64]))
        {
            return Err("Invalid prepared base name or manifest SHA-256".into());
        }
        if !profile["tools_root"].is_string()
            || profile["os_major"].as_u64().is_none_or(|major| major == 0)
        {
            return Err("Prepared base publication requires tools_root and os_major".into());
        }
        if let Some(seed) = &self.seed
            && (!receipt::valid_vm_name(&seed.name)
                || !config::tart_base_identity(&seed.identity)
                || seed.name.eq_ignore_ascii_case(&self.name))
        {
            return Err("Invalid local Tart seed or candidate name".into());
        }
        if config["profiles"].as_object().is_some_and(|profiles| {
            profiles.values().any(|profile| {
                profile["prepared_base"]["name"]
                    .as_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case(&self.name))
            })
        }) {
            return Err("Candidate destination is a configured prepared base".into());
        }
        Ok(())
    }
}

fn put_context(receipt: &mut Value, path: &[String], value: Value) -> Check<()> {
    let mut target = &mut receipt["context"];
    for (index, key) in path.iter().enumerate() {
        let object = target
            .as_object_mut()
            .ok_or("Probe context path is not an object")?;
        if index + 1 == path.len() {
            object.insert(key.clone(), value);
            return Ok(());
        }
        target = object.entry(key).or_insert_with(|| json!({}));
    }
    Err("Invalid probe context path".into())
}

fn owner_matches(owner: &Value) -> Check<bool> {
    let pid = owner["pid"]
        .as_number()
        .map(ToString::to_string)
        .filter(|pid| {
            pid.starts_with(|c: char| ('1'..='9').contains(&c))
                && pid.bytes().all(|byte| byte.is_ascii_digit())
        })
        .ok_or("Invalid recorded job owner")?;
    if pid.parse::<i32>().is_err() {
        return Ok(false);
    }
    let observed = process_identity::observe(&pid, true, Some(Duration::from_secs(5)))?;
    match observed {
        process_identity::Observation::Absent => Ok(false),
        process_identity::Observation::Identity(actual) => {
            let expected = &owner["identity"];
            Ok(expected.as_str() == Some(&actual)
                || expected["sha256"].as_str()
                    == Some(hex_digest(&Sha256::digest(actual.as_bytes())).as_str()))
        }
        _ => Err("Recorded local job owner identity could not be observed".into()),
    }
}

fn local_host(host: &Value, windows: bool) -> Value {
    let keys = if windows {
        vec!["state", "prlctl"]
    } else {
        vec!["state", "tart_home", "tart", "tart_volume_uuid"]
    };
    Value::Object(
        keys.into_iter()
            .filter_map(|key| host.get(key).cloned().map(|value| (key.into(), value)))
            .collect(),
    )
}
fn provider(
    job: &Job,
    windows_helper: Option<windows::WindowsHelper>,
    tart_helper: Option<tart::TartHelper>,
    guest_offline: bool,
) -> Check<Box<dyn Provider>> {
    match job.receipt["backend"].as_str() {
        Some("tart") => tart::provider(job, tart_helper, guest_offline),
        Some("parallels") => windows::provider(job, windows_helper),
        _ => Err("Unsupported local VM provider".into()),
    }
}

pub(crate) fn private_log(directory: &Path, existing: bool) -> Check<File> {
    let parent = archive::open_directory(directory)?;
    let mut flags = OFlags::WRONLY
        | OFlags::APPEND
        | OFlags::NOFOLLOW
        | OFlags::NONBLOCK
        | OFlags::CLOEXEC
        | OFlags::CREATE;
    if !existing {
        flags |= OFlags::EXCL;
    }
    let file = File::from(openat(
        &parent,
        "vm.log",
        flags,
        Mode::from_raw_mode(0o600),
    )?);
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != getuid().as_raw()
        || info.nlink() != 1
        || info.mode() & 0o077 != 0
    {
        return Err("Unsafe local VM log".into());
    }
    Ok(file)
}

pub(crate) fn recover_local(host: &Value, executable_sha256: &str) -> Check<()> {
    let mut pending = state_inventory::unfinished_local(host)
        .map_err(|error| format!("Cannot read canonical local job state: {error}"))?;
    if pending.len() > 1 {
        return Err("Multiple active local jobs require inspection".into());
    }
    let Some((path, mut receipt)) = pending.pop() else {
        return Ok(());
    };
    if owner_matches(&receipt["owner"])? {
        return Err("Recorded local job owner is still alive".into());
    }
    let finished = receipt["state"] == "finished";
    receipt["recovered"] = json!(now());
    receipt["exitCode"] = json!(1);
    receipt
        .as_object_mut()
        .ok_or("Invalid local receipt")?
        .entry("error")
        .or_insert(json!(
            "Local job owner lost; recovered results cannot be accepted"
        ));
    if finished {
        let data = serde_json::to_vec_pretty(&receipt)?;
        state_journal::write_document(
            &path,
            data.as_slice().chain(b"\n".as_slice()),
            File::sync_all,
        )?;
        state_journal::finish_local(&path)?;
        return Ok(());
    }
    let directory = path
        .parent()
        .ok_or("Invalid recovery directory")?
        .to_owned();
    let mut job = Job {
        host: host.clone(),
        profile: receipt["vmProfile"].clone(),
        receipt,
        directory: directory.clone(),
        state_directory: directory.clone(),
        log: private_log(&directory, true)?,
        executable_sha256: executable_sha256.into(),
        uploaded: false,
        command_input: None,
    };
    let _guard = CleanupGuard::begin();
    let cleanup = provider(&job, None, None, false)
        .and_then(|mut vm| job.phase("cleanup-vm", |job| vm.cleanup(job)));
    finalize(&mut job, cleanup)?;
    if job.receipt["state"] != "finished" {
        return Err(format!(
            "Local cleanup incomplete: {}",
            job.receipt["cleanupError"]
                .as_str()
                .unwrap_or("unknown error")
        )
        .into());
    }
    Ok(())
}

fn finalize(job: &mut Job, cleanup: Check<()>) -> Check<()> {
    let receipt = job
        .receipt
        .as_object_mut()
        .ok_or("Invalid local job receipt")?;
    match cleanup {
        Ok(()) => {
            receipt.insert("state".into(), json!("finished"));
            receipt.remove("cleanupError");
        }
        Err(error) => {
            receipt.insert("state".into(), json!("cleanup-required"));
            receipt.insert("cleanupError".into(), json!(error.to_string()));
            receipt.insert("exitCode".into(), json!(1));
        }
    }
    receipt.insert("finished".into(), json!(now()));
    job.log.sync_all()?;
    job.save()?;
    if job.receipt["state"] == "finished" {
        state_journal::finish_local(&job.state_directory.join(ACTIVE))?;
    }
    Ok(())
}

fn output_path(path: &Path, state: &Path) -> Check<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    if absolute
        .components()
        .any(|part| part == Component::ParentDir)
    {
        return Err("Expected ordinary local results path".into());
    }
    let mut existing = absolute.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        tail.push(
            existing
                .file_name()
                .ok_or("Invalid local results path")?
                .to_owned(),
        );
        existing = existing.parent().ok_or("Invalid local results path")?;
    }
    let mut resolved = existing.canonicalize()?;
    for name in tail.iter().rev() {
        resolved.push(name);
    }
    if resolved.starts_with(state) {
        return Err("Local results must stay outside controller state".into());
    }
    if fs::symlink_metadata(&resolved).is_ok_and(|info| !info.is_dir()) {
        return Err("Local result path collides with existing data".into());
    }
    Ok(resolved)
}

fn collect_retained(job: &Job, files: &[RetainedFile]) -> Check<()> {
    if let Some(workspace) = job.receipt.get("workspace") {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(job.directory.join("workspace.json"))?;
        serde_json::to_writer_pretty(&mut output, workspace)?;
        writeln!(output)?;
        output.sync_all()?;
    }
    for file in files {
        let destination = job.directory.join(&file.name);
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(destination)?;
        let evidence = archive::capture_file(&input_path(&file.path)?, file.bytes, &mut output)?;
        if evidence["bytes"].as_u64() != Some(file.bytes) || evidence["sha256"] != file.sha256 {
            return Err("Retained local input differs from capture".into());
        }
        output.sync_all()?;
    }
    Ok(())
}

fn execute_probes(
    job: &mut Job,
    vm: &mut dyn Provider,
    paths: &GuestPaths,
    plan: &Plan,
    windows: bool,
) -> Check<()> {
    for check in &plan.receipt_checks {
        let actual =
            job.receipt.get(&check.field).cloned().ok_or_else(|| {
                format!("Required guest receipt field {} is missing", check.field)
            })?;
        if actual != check.equals {
            return Err(format!(
                "Guest receipt field {} differs from expectation",
                check.field
            )
            .into());
        }
        if let Some(path) = &check.record {
            put_context(&mut job.receipt, path, actual)?;
        }
    }
    for probe in &plan.probes {
        check_cancelled()?;
        let command = paths.expanded(
            &GuestCommand {
                argv: probe.argv.clone(),
                cwd: probe.cwd.clone(),
                env: probe.env.clone(),
                stdin: false,
                timeout: probe.timeout,
            },
            windows,
        )?;
        let output = vm.execute(job, &command, true)?;
        if output.len() as u64 > MAXIMUM_HOST_RESPONSE {
            return Err("Guest probe output exceeds size limit".into());
        }
        let observed = probe.stdout.verify(&output)?;
        if let Some(path) = &probe.record {
            put_context(
                &mut job.receipt,
                path,
                probe.record_value.clone().unwrap_or(json!(observed)),
            )?;
        }
        job.save()?;
    }
    Ok(())
}

fn run_postprocess(job: &mut Job, paths: &GuestPaths, post: &Postprocess) -> Check<()> {
    let request = json!({"directory":job.directory,"receipt":job.receipt,"workspace":paths.workspace,"guest":paths.workspace,"work":paths.work,"artifacts":paths.artifacts,"profile":job.profile});
    // The explicitly selected host checker receives the private result context on stdin.
    // Do not inherit host management credentials.
    let mut command = Command::new(&post.argv[0]);
    command
        .args(&post.argv[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin");
    for key in ["HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let mut input = tempfile::tempfile()?;
    serde_json::to_writer(&mut input, &request)?;
    input.rewind()?;
    command
        .stdin(Stdio::from(input))
        .stdout(Stdio::piped())
        .stderr(Stdio::from(job.log.try_clone()?));
    let output = crate::process_supervisor::capture(
        &mut command,
        None::<fn(&mut std::process::ChildStdin) -> io::Result<()>>,
        Instant::now() + Duration::from_secs_f64(post.timeout),
        cancelled,
        MAXIMUM_HOST_RESPONSE,
        0,
    )
    .map_err(|error| match error {
        crate::process_supervisor::Failure::Timeout { .. } => {
            "Host result checker exceeded its deadline"
        }
        crate::process_supervisor::Failure::Interrupted => "Host result checker interrupted",
        crate::process_supervisor::Failure::Transport => "Host result checker output failed",
    })?;
    if !output.status.success() || output.stdout_oversized {
        return Err("Host result checker failed; see vm.log".into());
    }
    let data = output.stdout;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Response {
        #[serde(default)]
        context: Map<String, Value>,
        artifacts_collected: Option<bool>,
        exit_code: Option<u8>,
        error: Option<String>,
    }
    let response: Response =
        serde_json::from_slice(&data).map_err(|_| "Invalid host result checker response")?;
    job.receipt["context"]
        .as_object_mut()
        .ok_or("Invalid receipt context")?
        .extend(response.context);
    if let Some(collected) = response.artifacts_collected {
        job.receipt["artifactsCollected"] = json!(collected);
    }
    if response.exit_code.is_some_and(|code| code > 1) {
        return Err("Invalid host result checker exit code".into());
    }
    if response.exit_code == Some(1) {
        job.receipt["exitCode"] = json!(1);
    }
    if let Some(error) = response.error {
        return Err(error.into());
    }
    Ok(())
}

fn execute(
    job: &mut Job,
    vm: &mut dyn Provider,
    source: Option<&VerifiedInput>,
    git: Option<&VerifiedInput>,
    plan: &Plan,
    windows: bool,
) -> Check<()> {
    collect_retained(job, &plan.retained_files)?;
    if let Some(source) = source {
        source.verify()?;
    }
    if let Some(git) = git {
        git.verify()?;
    }
    if let Some(input) = &job.command_input {
        input.verify()?;
    }
    check_cancelled()?;
    job.state("creating")?;
    job.phase("create", |job| vm.create(job))?;
    check_cancelled()?;
    job.state("booting")?;
    job.phase("boot", |job| vm.boot(job, source, plan.guest_offline))?;
    let paths = vm.paths();
    execute_probes(job, vm, &paths, plan, windows)?;
    check_cancelled()?;
    job.state("running")?;
    let setup = if source.is_some() || git.is_some() {
        "source-transfer"
    } else {
        "prepare-work"
    };
    job.phase(setup, |job| vm.upload(job, source, git))?;
    job.uploaded = true;
    job.phase("operation", |job| {
        for step in &plan.steps {
            check_cancelled()?;
            let command = paths.expanded(step, windows)?;
            vm.execute(job, &command, false)?;
        }
        Ok(())
    })?;
    job.receipt["exitCode"] = json!(0);
    Ok(())
}

pub(crate) fn run(
    config_path: &Path,
    profile_name: &str,
    results: &Path,
    candidate: Option<&Path>,
    input: impl Read,
    output: impl Write,
) -> Check<ExitCode> {
    let mut bytes = Vec::new();
    input.take(MAXIMUM_PLAN_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAXIMUM_PLAN_BYTES {
        return Err("Local job plan exceeds size limit".into());
    }
    let plan: Plan = serde_json::from_slice(&bytes)
        .map_err(|error| format!("Invalid local job plan: {error}"))?;
    let destination = candidate
        .map(|path| {
            if plan.publish_base.is_none() {
                return Err("--candidate-config requires publishBase in the local plan".into());
            }
            candidate_config::new_destination(path)
        })
        .transpose()?;
    let config = cli_policy::load_file(config_path, "run-local-plan")?["config"].clone();
    let result = run_plan(
        config,
        profile_name,
        results,
        plan,
        Some(hex_digest(&Sha256::digest(&bytes))),
    )?;
    let status = result.report(output)?;
    if result.exit_code == 0
        && let Some(destination) = destination
    {
        candidate_config::write_new(
            config_path,
            profile_name,
            &result.directory.join("lease.json"),
            &destination,
        )?;
    }
    Ok(status)
}

pub(super) fn run_direct(
    config: Value,
    profile_name: &str,
    results: &Path,
    plan: Plan,
    output: impl Write,
) -> Check<ExitCode> {
    run_plan(config, profile_name, results, plan, None)?.report(output)
}

struct LocalJobResult {
    directory: PathBuf,
    exit_code: u8,
}

impl LocalJobResult {
    fn report(&self, mut output: impl Write) -> Check<ExitCode> {
        writeln!(output, "{}", self.directory.display())?;
        output.flush()?;
        Ok(ExitCode::from(self.exit_code))
    }
}

fn run_plan(
    mut config: Value,
    profile_name: &str,
    results: &Path,
    plan: Plan,
    plan_sha256: Option<String>,
) -> Check<LocalJobResult> {
    if config["profiles"].get(profile_name).is_none() {
        return Err("Select a configured local VM profile".into());
    }
    let configured_profile = config["profiles"][profile_name].clone();
    if let Some(overrides) = &plan.profile_overrides {
        if let Some(environment) = &overrides.environment {
            config["profiles"][profile_name]["environment"] = json!(environment);
        }
        if let Some(path) = &overrides.path {
            config["profiles"][profile_name]["path"] = json!(path);
        }
        let normalized = config::validate(&config)?;
        if let Some(updates) = normalized["profiles"][profile_name].as_object() {
            config["profiles"][profile_name]
                .as_object_mut()
                .unwrap()
                .extend(updates.clone());
        }
    }
    let host = config["host"].clone();
    let profile = config["profiles"][profile_name].clone();
    let windows = match profile["provider"].as_str() {
        Some("parallels") => true,
        Some("tart") => false,
        _ => return Err("Invalid local VM provider".into()),
    };
    plan.validate(windows)?;
    if let Some(publication) = &plan.publish_base {
        publication.validate(&config, &profile, windows)?;
        if plan_sha256.is_none() {
            return Err("Missing provisioning plan digest".into());
        }
    }
    install_signals()?;
    let exe = std::env::current_exe()?.canonicalize()?;
    let executable_sha256 = digest_file(&File::open(&exe)?)?;
    let source = plan
        .source
        .as_ref()
        .map(|source| {
            VerifiedInput::seal(
                &source.path,
                source.bytes,
                &source.sha256,
                &source.kind,
                source.read_only,
                None,
            )
        })
        .transpose()?;
    let git = plan
        .git_sources
        .as_ref()
        .map(|git| {
            VerifiedInput::seal(
                &git.path,
                git.bytes,
                &git.sha256,
                "zip",
                false,
                Some(git.manifest_sha256.clone()),
            )
        })
        .transpose()?;
    let windows_helper = if windows {
        Some(windows::capture_helper(&host, &profile)?)
    } else {
        None
    };
    let tart_helper = if !windows && git.is_some() {
        Some(tart::capture_helper(&profile, &exe, &executable_sha256)?)
    } else {
        None
    };
    let command_input = plan
        .command_input
        .as_ref()
        .map(|input| {
            VerifiedInput::seal(&input.path, input.bytes, &input.sha256, "file", false, None)
        })
        .transpose()?;
    check_cancelled()?;
    let state = PathBuf::from(host["state"].as_str().ok_or("Missing local host state")?);
    let _lease = state_journal::acquire(&state, OsStr::new("controller.lock"))?;
    recover_local(&host, &executable_sha256)?;
    let actions = state_inventory::unfinished_actions(&state)?;
    if let Some((path, _)) = actions.first() {
        return Err(format!(
            "Unfinished Actions receipt requires CI service recovery: {}",
            path.display()
        )
        .into());
    }
    check_cancelled()?;
    let owner = match process_identity::observe(
        &std::process::id().to_string(),
        true,
        Some(Duration::from_secs(5)),
    )? {
        process_identity::Observation::Identity(value) => value,
        _ => return Err("Local job owner identity could not be recorded".into()),
    };
    let owner_identity = if plan.digest_owner_identity || command_input.is_some() {
        json!({"sha256":hex_digest(&Sha256::digest(owner.as_bytes()))})
    } else {
        json!(owner)
    };
    let lease = new_lease()?;
    let name = format!("{}{}", plan.prefix, lease);
    let state = state.canonicalize()?;
    let output_root = output_path(results, &state)?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&output_root)?;
    let staging = tempfile::Builder::new()
        .prefix(".vm-runner-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&output_root)?;
    let result = staging.path().join(&name);
    DirBuilder::new().mode(0o700).create(&result)?;
    let directory = state.join("jobs").join(&name);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory.parent().unwrap())?;
    DirBuilder::new().mode(0o700).create(&directory)?;
    let receipt = json!({"schema":1,"name":name,"lease":lease,"vmName":if windows{profile["vm_name"].as_str().ok_or("Missing Windows VM name")?}else{name.as_str()},"backend":profile["provider"],"host":local_host(&host,windows),"vmProfile":profile,"owner":{"pid":std::process::id(),"identity":owner_identity},"state":"preparing","started":now(),"exitCode":1,"context":plan.context});
    let mut job = Job {
        host,
        profile,
        receipt,
        directory: result,
        state_directory: directory.clone(),
        log: private_log(&directory, false)?,
        executable_sha256: executable_sha256.clone(),
        uploaded: false,
        command_input,
    };
    if let Some(workspace) = &plan.workspace {
        job.receipt["workspace"] = workspace.clone();
        if let Some(input) = &git {
            let helper_digest = if let Some(helper) = &tart_helper {
                helper.sha256.as_str()
            } else {
                job.host["windows_source_helper_sha256"]
                    .as_str()
                    .ok_or("Missing Windows source helper digest")?
            };
            job.receipt["workspace"]["sourceHelperSHA256"] = json!(helper_digest);
            job.receipt["gitSources"] = workspace["sources"]["manifest"].clone();
            job.receipt["sourceArchiveSHA256"] = json!(input.sha256);
            job.receipt["sourceHelperSHA256"] = json!(helper_digest);
        }
    }
    if let Some(publication) = &plan.publish_base {
        job.receipt["basePublication"] = json!(publication);
        job.receipt["profileName"] = json!(profile_name);
        job.receipt["configuredProfile"] = configured_profile;
        job.receipt["provisioningInputs"] = json!({
            "planSha256": plan_sha256,
            "source": source.as_ref().map(|input| json!({"bytes": input.bytes, "sha256": input.sha256})),
            "gitSources": git.as_ref().map(|input| json!({"bytes": input.bytes, "sha256": input.sha256, "manifestSha256": input.manifest_sha256})),
            "commandInput": job.command_input.as_ref().map(|input| json!({"bytes": input.bytes, "sha256": input.sha256})),
        });
    }
    job.save()?;
    state_journal::sync_parents(&directory)?;
    if plan.announce_job_directory {
        eprintln!("Job directory: {}", directory.display());
    }
    let mut vm = provider(&job, windows_helper, tart_helper, plan.guest_offline);
    let operation = match vm.as_mut() {
        Ok(vm) => execute(
            &mut job,
            vm.as_mut(),
            source.as_ref(),
            git.as_ref(),
            &plan,
            windows,
        ),
        Err(error) => Err(error.to_string().into()),
    };
    if let Err(error) = operation {
        job.receipt["error"] = json!(error.to_string());
        job.receipt["exitCode"] = json!(1);
    }
    let guard = CleanupGuard::begin();
    if let Ok(vm) = vm.as_mut() {
        if job.uploaded
            && let Some(collection) = &plan.collect
        {
            let collected = job
                .state("collecting")
                .and_then(|()| job.phase("artifacts", |job| vm.collect(job, collection)))
                .and_then(|()| {
                    if let Some(post) = &plan.postprocess {
                        run_postprocess(&mut job, &vm.paths(), post)?;
                    }
                    Ok(())
                });
            if let Err(error) = collected {
                job.receipt["artifactError"] = json!(error.to_string());
                job.receipt["exitCode"] = json!(1);
            }
        } else if job.uploaded
            && let Some(post) = &plan.postprocess
            && let Err(error) = run_postprocess(&mut job, &vm.paths(), post)
        {
            job.receipt["artifactError"] = json!(error.to_string());
            job.receipt["exitCode"] = json!(1);
        }
    }
    drop(guard);
    if !INTERRUPTED.load(Ordering::Relaxed)
        && job.receipt["exitCode"] == 0
        && let Some(publication) = &plan.publish_base
        && let Ok(vm) = vm.as_mut()
        && let Err(error) = job
            .state("publishing-base")
            .and_then(|()| job.phase("publish-base", |job| vm.publish_base(job, publication)))
    {
        job.receipt["error"] = json!(error.to_string());
        job.receipt["exitCode"] = json!(1);
    }
    if INTERRUPTED.load(Ordering::Relaxed) {
        job.receipt["exitCode"] = json!(1);
        job.receipt
            .as_object_mut()
            .unwrap()
            .entry("error")
            .or_insert(json!("VM execution interrupted"));
    }
    let _guard = CleanupGuard::begin();
    let cleanup = match vm.as_mut() {
        Ok(vm) => job.phase("cleanup-vm", |job| vm.cleanup(job)),
        Err(_) => Ok(()),
    };
    finalize(&mut job, cleanup)?;
    let destination = if job.receipt["state"] == "finished" {
        if digest_file(&File::open(exe)?)? != executable_sha256 {
            return Err("VM Runner executable changed before result publication".into());
        }
        archive::local_result::publish(&directory, staging.path())?;
        output_root.join(name)
    } else {
        directory
    };
    Ok(LocalJobResult {
        directory: destination,
        exit_code: job.receipt["exitCode"].as_u64().unwrap_or(1) as u8,
    })
}
