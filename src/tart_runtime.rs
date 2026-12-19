//! Admit Tart clones and execute owned Tart commands without an intermediate supervisor.

use crate::{Check, host_command, process_identity, receipt, tart_host};
use rustix::io::{FdFlags, fcntl_setfd};
use serde::Deserialize;
use serde_json::{Value, json};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::FromRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Context {
    tart: PathBuf,
    home: PathBuf,
    volume_uuid: Option<String>,
    name: String,
    image: Option<String>,
    prepared_base: Option<PreparedBase>,
    vm_identity: Option<Value>,
    vm_process: Option<OwnedProcess>,
    source_share: Option<PathBuf>,
}

#[derive(Deserialize)]
struct PreparedBase {
    name: String,
    identity: Value,
}

#[derive(Deserialize)]
struct OwnedProcess {
    pid: u32,
    identity: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct InventoryEntry {
    pub(crate) name: String,
    pub(crate) running: bool,
}

fn vm_name(name: &str) -> Check<&str> {
    if receipt::valid_vm_name(name) {
        Ok(name)
    } else {
        Err("VM names must be single path components".into())
    }
}

fn text(argument: &OsStr) -> Check<&str> {
    argument
        .to_str()
        .ok_or_else(|| "Expected UTF-8 Tart control argument".into())
}

fn exists(path: &Path) -> Check<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

impl Context {
    pub(crate) fn directory(&self, name: &str) -> Check<PathBuf> {
        Ok(self.home.join("vms").join(vm_name(name)?))
    }

    pub(crate) fn volume(&self) -> Check<Option<u64>> {
        self.volume_uuid
            .as_deref()
            .map(|uuid| tart_host::storage(&self.home, Some(uuid), true))
            .transpose()
    }

    pub(crate) fn tart(&self) -> Check<Command> {
        tart_host::require_native_tart(&self.tart)?;
        let mut command = Command::new(&self.tart);
        command.env_clear();
        for key in ["PATH", "HOME", "TMPDIR"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command
            .env("TART_HOME", &self.home)
            .env("TART_NO_AUTO_PRUNE", "1");
        Ok(command)
    }

    pub(crate) fn verify(&self) -> Check<()> {
        if self.vm_identity.as_ref() != Some(&tart_host::fingerprint(&self.directory(&self.name)?)?)
        {
            return Err("VM identity changed; refusing to operate on it".into());
        }
        Ok(())
    }

    fn verify_process(&self, operation: &str) -> Check<()> {
        use process_identity::Observation;
        let changed = || format!("VM process ownership changed; refusing to {operation}");
        let process = self.vm_process.as_ref().ok_or_else(changed)?;
        let expected = process
            .identity
            .as_ref()
            .filter(|value| !value.is_empty())
            .ok_or_else(changed)?;
        if process.pid == 0
            || process_identity::observe(
                &process.pid.to_string(),
                true,
                Some(Duration::from_secs(5)),
            )? != Observation::Identity(expected.clone())
        {
            return Err(changed().into());
        }
        Ok(())
    }

    pub(crate) fn inventory(&self) -> Check<Vec<InventoryEntry>> {
        self.inventory_with(|command, arguments, operation| {
            host_command::run(command, arguments, None, operation, 120)
        })
    }

    fn inventory_with(
        &self,
        capture: impl FnOnce(Command, &[&str], &str) -> Check<Vec<u8>>,
    ) -> Check<Vec<InventoryEntry>> {
        self.volume()?;
        let bytes = capture(
            self.tart()?,
            &["list", "--source", "local", "--format", "json"],
            "Tart inventory",
        )?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn clone_source(&self, device: Option<u64>) -> Check<&str> {
        if let Some(base) = &self.prepared_base {
            let actual = tart_host::fingerprint(&self.directory(&base.name)?)?;
            let mut expected = base.identity.clone();
            // Device numbers may change when the UUID-verified volume is remounted.
            if let Some(device) = device {
                if actual["device"].as_u64() != Some(device) {
                    return Err("Prepared VM identity changed".into());
                }
                expected
                    .as_object_mut()
                    .ok_or("Invalid prepared VM identity")?
                    .insert("device".into(), json!(device));
            }
            if actual != expected {
                return Err("Prepared VM identity changed".into());
            }
            Ok(&base.name)
        } else {
            self.image
                .as_deref()
                .ok_or_else(|| "Missing Tart clone source".into())
        }
    }

    pub(crate) fn prepare_clone(&self) -> Check<Value> {
        self.prepare_clone_with(|command, arguments, operation| {
            host_command::run(command, arguments, None, operation, 120)
        })
    }

    pub(crate) fn prepare_clone_with(
        &self,
        mut capture: impl FnMut(Command, &[&str], &str) -> Check<Vec<u8>>,
    ) -> Check<Value> {
        let tart = self.tart()?;
        let device = self.volume()?;
        if exists(&self.directory(&self.name)?)? {
            return Err("Clone destination already exists".into());
        }
        let source = self.clone_source(device)?;
        if self
            .inventory_with(&mut capture)?
            .iter()
            .any(|entry| entry.running)
        {
            return Err("An existing VM is running in this storage; leave it to its owner".into());
        }
        let version = capture(tart, &["--version"], "Tart version")?;
        Ok(json!({"image": source, "version": String::from_utf8(version)?.trim()}))
    }

    pub(crate) fn require_fresh_destination(&self, destination: &str) -> Check<()> {
        self.volume()?;
        if destination.eq_ignore_ascii_case(&self.name)
            || exists(&self.directory(destination)?)?
            || self.inventory()?.iter().any(|entry| {
                entry.name.eq_ignore_ascii_case(destination)
                    || (entry.name == self.name && entry.running)
            })
        {
            return Err("Prepared VM destination already exists or source is still running; leave it untouched".into());
        }
        Ok(())
    }

    pub(crate) fn prepare_start(&self) -> Check<Value> {
        self.tart()?;
        self.verify()?;
        let mut arguments = vec![
            "run".to_owned(),
            self.name.clone(),
            "--no-graphics".into(),
            "--no-audio".into(),
            "--no-clipboard".into(),
            "--no-usb-accessories".into(),
        ];
        if let Some(share) = &self.source_share {
            tart_host::empty_share(share)?;
            arguments.push(format!(
                "--dir=vm-runner-input:{}:ro",
                share.to_str().ok_or("Invalid Tart source share path")?
            ));
        }
        Ok(json!(arguments))
    }

    fn guard_start(&self, extra: &[OsString]) -> Check<()> {
        self.verify()?;
        let mut share = false;
        let mut network = false;
        for argument in extra {
            let argument = text(argument)?;
            if let Some(path) = argument
                .strip_prefix("--dir=vm-runner-input:")
                .and_then(|value| value.strip_suffix(":ro"))
            {
                if share || network {
                    return Err("Invalid Tart source share argument".into());
                }
                tart_host::empty_share(Path::new(path))?;
                share = true;
            } else if let Some(fd) = argument.strip_prefix("--net-fd=") {
                let descriptor = fd.parse::<i32>()?;
                if network || descriptor < 3 {
                    return Err("Invalid Tart offline network argument".into());
                }
                let mut socket_type: libc::c_int = 0;
                let mut size = std::mem::size_of_val(&socket_type) as libc::socklen_t;
                let status = unsafe {
                    libc::getsockopt(
                        descriptor,
                        libc::SOL_SOCKET,
                        libc::SO_TYPE,
                        (&mut socket_type as *mut libc::c_int).cast(),
                        &mut size,
                    )
                };
                if status != 0 || socket_type != libc::SOCK_DGRAM {
                    return Err("Tart offline Ethernet must inherit a datagram socket".into());
                }
                let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut size = std::mem::size_of_val(&address) as libc::socklen_t;
                let status = unsafe {
                    libc::getsockname(
                        descriptor,
                        (&mut address as *mut libc::sockaddr_storage).cast(),
                        &mut size,
                    )
                };
                if status != 0 || i32::from(address.ss_family) != libc::AF_UNIX {
                    return Err("Tart offline Ethernet must inherit a Unix datagram socket".into());
                }
                network = true;
            } else {
                return Err("Invalid Tart start argument".into());
            }
        }
        Ok(())
    }

    pub(crate) fn guard(&self, arguments: &[OsString]) -> Check<()> {
        let name = OsStr::new(vm_name(&self.name)?);
        match arguments {
            [verb] if verb == "--version" => (),
            [verb, help] if verb == "run" && help == "--help" => (),
            [verb, target, graphics, audio, clipboard, usb, extra @ ..]
                if verb == "run"
                    && target == name
                    && graphics == "--no-graphics"
                    && audio == "--no-audio"
                    && clipboard == "--no-clipboard"
                    && usb == "--no-usb-accessories" =>
            {
                self.guard_start(extra)?
            }
            [verb, source, local, format, json]
                if verb == "list"
                    && source == "--source"
                    && local == "local"
                    && format == "--format"
                    && json == "json" =>
            {
                self.volume()?;
            }
            [verb, source, destination] if verb == "clone" => {
                let device = self.volume()?;
                let destination_name = text(destination)?;
                if destination == name {
                    if exists(&self.directory(destination_name)?)? {
                        return Err("Clone destination already exists".into());
                    }
                    if source != OsStr::new(self.clone_source(device)?) {
                        return Err("Tart clone source changed".into());
                    }
                } else {
                    self.verify()?;
                    if source != name {
                        return Err("Tart publication source changed".into());
                    }
                    self.require_fresh_destination(destination_name)?;
                    self.verify()?;
                }
            }
            [verb, target, cpu, _, memory, _]
                if verb == "set" && target == name && cpu == "--cpu" && memory == "--memory" =>
            {
                self.verify()?
            }
            [verb, target, flag, timeout]
                if verb == "stop" && target == name && flag == "--timeout" && timeout == "30" =>
            {
                self.verify()?;
                self.verify_process("stop it")?;
                self.verify()?;
            }
            [verb, target] if verb == "delete" && target == name => {
                self.volume()?;
                self.verify()?;
                if self
                    .inventory()?
                    .iter()
                    .any(|entry| entry.name == self.name && entry.running)
                {
                    return Err("VM is still running; refusing to delete it".into());
                }
                self.verify()?;
            }
            [verb, target, guest @ ..] if verb == "exec" && target == name && !guest.is_empty() => {
                self.verify()?;
                self.verify_process("execute")?;
            }
            [verb, input, target, guest @ ..]
                if verb == "exec" && input == "-i" && target == name && !guest.is_empty() =>
            {
                self.verify()?;
                self.verify_process("execute")?;
            }
            _ => return Err("Invalid owned Tart operation".into()),
        }
        Ok(())
    }
}

fn launch(context: Context, arguments: Vec<OsString>) -> Check<()> {
    let mut command = context.tart()?;
    context.guard(&arguments)?;
    // Preserve the caller's actual child PID, signals, status, and binary stdio.
    // The command replaces this admission process rather than leaving a supervisor behind.
    Err(command.args(arguments).exec().into())
}

pub(crate) fn command(mut arguments: impl Iterator<Item = OsString>) -> Check<()> {
    let action = arguments.next().ok_or("Expected Tart runtime operation")?;
    match action.to_str() {
        Some("prepare-clone" | "prepare-start") => {
            if arguments.next().is_some() {
                return Err("Tart preparation takes JSON on stdin".into());
            }
            let context: Context = serde_json::from_reader(io::stdin().lock())?;
            let result = if action == "prepare-clone" {
                context.prepare_clone()?
            } else {
                context.prepare_start()?
            };
            serde_json::to_writer(io::stdout().lock(), &result)?;
            Ok(())
        }
        Some("launch") => {
            let descriptor = arguments
                .next()
                .ok_or("Missing Tart admission error descriptor")?;
            let descriptor = descriptor
                .to_str()
                .ok_or("Invalid Tart admission error descriptor")?
                .parse::<i32>()?;
            if descriptor < 3 || unsafe { libc::fcntl(descriptor, libc::F_GETFD) } < 0 {
                return Err("Invalid Tart admission error descriptor".into());
            }
            // The caller supplies a unique inherited pipe writer. Set CLOEXEC so successful
            // direct Tart execution closes the pipe and cannot pass it to the guest.
            let mut errors = unsafe { File::from_raw_fd(descriptor) };
            fcntl_setfd(&errors, FdFlags::CLOEXEC)?;
            let result = (|| -> Check<()> {
                let metadata = arguments.next().ok_or("Missing Tart operation context")?;
                let context = serde_json::from_str(
                    metadata.to_str().ok_or("Invalid Tart operation context")?,
                )?;
                launch(context, arguments.collect())
            })();
            if let Err(error) = &result {
                let message = error.to_string();
                let end = (0..=message.len().min(2048))
                    .rev()
                    .find(|&index| message.is_char_boundary(index))
                    .unwrap();
                errors.write_all(&message.as_bytes()[..end])?;
            }
            result
        }
        _ => Err("Invalid Tart runtime operation".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn fixture() -> Check<(tempfile::TempDir, Context)> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        let tart = home.join("fixture-tart");
        fs::write(&tart, b"\xca\xfe\xba\xbe")?;
        fs::set_permissions(&tart, fs::Permissions::from_mode(0o700))?;
        let context = Context {
            tart,
            home,
            volume_uuid: None,
            name: "job-test".into(),
            image: Some(format!("ghcr.io/example/test@sha256:{}", "a".repeat(64))),
            prepared_base: None,
            vm_identity: None,
            vm_process: None,
            source_share: None,
        };
        Ok((temp, context))
    }

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    fn own_disk(context: &mut Context) -> Check<()> {
        let directory = context.directory(&context.name)?;
        fs::create_dir_all(&directory)?;
        fs::write(
            directory.join("config.json"),
            br#"{"ecid":1,"macAddress":"00:00"}"#,
        )?;
        context.vm_identity = Some(tart_host::fingerprint(&directory)?);
        Ok(())
    }

    #[test]
    fn clone_guard_rejects_an_existing_directory_or_different_source() -> Check<()> {
        let (_temp, mut context) = fixture()?;
        let source = context.image.clone().unwrap();
        let name = context.name.clone();
        context.guard(&args(&["clone", &source, &name]))?;
        assert!(
            context
                .guard(&args(&["clone", "different", &name]))
                .is_err()
        );
        own_disk(&mut context)?;
        assert!(context.guard(&args(&["clone", &source, &name])).is_err());
        Ok(())
    }

    #[test]
    fn local_seed_requires_the_fingerprinted_stopped_disk() -> Check<()> {
        let (_temp, mut context) = fixture()?;
        let seed = context.directory("seed")?;
        fs::create_dir_all(&seed)?;
        fs::write(
            seed.join("config.json"),
            br#"{"ecid":"seed","macAddress":"00:00"}"#,
        )?;
        context.prepared_base = Some(PreparedBase {
            name: "seed".into(),
            identity: tart_host::fingerprint(&seed)?,
        });
        let plan = |context: &Context, running: bool| {
            context.prepare_clone_with(|_, arguments, _| {
                if arguments == ["--version"] {
                    Ok(b"fixture version\n".to_vec())
                } else {
                    Ok(serde_json::to_vec(
                        &json!([{"Name":"seed","Running":running}]),
                    )?)
                }
            })
        };
        assert_eq!(plan(&context, false)?["image"], "seed");
        assert!(plan(&context, true).is_err());
        context.prepared_base.as_mut().unwrap().identity["ecid"] = json!("replacement");
        assert!(plan(&context, false).is_err());
        Ok(())
    }

    #[test]
    fn candidate_collisions_are_rejected_without_touching_the_disk() -> Check<()> {
        let (_temp, mut context) = fixture()?;
        own_disk(&mut context)?;
        let candidate = context.directory("candidate")?;
        fs::create_dir(&candidate)?;
        fs::write(candidate.join("retained"), b"original")?;
        assert!(context.require_fresh_destination("candidate").is_err());
        assert!(
            context
                .guard(&args(&["clone", &context.name, "candidate"]))
                .is_err()
        );
        assert_eq!(fs::read(candidate.join("retained"))?, b"original");
        fs::remove_dir_all(&candidate)?;
        std::os::unix::fs::symlink(context.home.join("missing"), &candidate)?;
        assert!(context.require_fresh_destination("candidate").is_err());
        assert!(candidate.symlink_metadata()?.file_type().is_symlink());
        Ok(())
    }

    #[test]
    fn execution_and_cleanup_require_the_recorded_disk_and_process() -> Check<()> {
        let (_temp, mut context) = fixture()?;
        own_disk(&mut context)?;
        let pid = std::process::id();
        let observation =
            process_identity::observe(&pid.to_string(), true, Some(Duration::from_secs(5)))?;
        let process_identity::Observation::Identity(identity) = observation else {
            return Err("Test process identity was unavailable".into());
        };
        context.vm_process = Some(OwnedProcess {
            pid,
            identity: Some(identity),
        });
        let name = context.name.clone();
        let exec = args(&["exec", "-i", &name, "/usr/bin/true"]);
        let stop = args(&["stop", &name, "--timeout", "30"]);
        context.guard(&exec)?;
        context.guard(&stop)?;
        context.vm_process.as_mut().unwrap().identity = Some("reused PID".into());
        for command in [&exec, &stop] {
            assert!(
                context
                    .guard(command)
                    .unwrap_err()
                    .to_string()
                    .contains("ownership changed")
            );
        }
        context.vm_identity.as_mut().unwrap()["ecid"] = json!(999);
        let delete = args(&["delete", &name]);
        for command in [&exec, &stop, &delete] {
            assert!(
                context
                    .guard(command)
                    .unwrap_err()
                    .to_string()
                    .contains("identity changed")
            );
        }
        Ok(())
    }

    #[test]
    fn native_start_plan_admits_only_a_verified_disk_and_private_empty_share() -> Check<()> {
        let (_temp, mut context) = fixture()?;
        own_disk(&mut context)?;
        let share = context.home.join("share path");
        fs::create_dir(&share)?;
        fs::set_permissions(&share, fs::Permissions::from_mode(0o700))?;
        context.source_share = Some(share.clone());
        let arguments = context.prepare_start()?;
        assert_eq!(arguments[0], "run");
        assert_eq!(
            arguments[6],
            format!("--dir=vm-runner-input:{}:ro", share.display())
        );
        fs::write(share.join("existing"), b"data")?;
        assert!(context.prepare_start().is_err());
        Ok(())
    }
}
