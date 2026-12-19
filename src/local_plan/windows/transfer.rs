//! Transport acknowledged source and artifact bytes within a single Windows lease.

use super::*;
use crate::local_plan::new_lease;
use base64::{Engine, engine::general_purpose::STANDARD};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::thread;

const MAXIMUM_SOURCE_FRAME: u64 = CHUNK_BYTES.div_ceil(3) * 4 + 512 * 1024;

fn transfer_receipt(job: &mut Job, git_transfer: bool) -> &mut Value {
    if git_transfer {
        &mut job.receipt["sourceTransfer"]
    } else {
        &mut job.receipt
    }
}

fn socket_deadline(stream: &UnixStream, until: Instant) -> Check<()> {
    let time = Some(transport::remaining(until)?);
    stream.set_read_timeout(time)?;
    stream.set_write_timeout(time)?;
    Ok(())
}

// The producer may already have closed its end after sending the final frame.
// Polling preserves the deadline and allows reading buffered bytes or EOF on
// Darwin, where updating Unix socket timeouts after peer closure fails.
struct SourceReader {
    stream: UnixStream,
    deadline: Instant,
}

impl Read for SourceReader {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        loop {
            let remaining = transport::remaining(self.deadline)
                .map_err(|error| io::Error::other(error.to_string()))?;
            let interval = Timespec::try_from(remaining.min(Duration::from_millis(100)))
                .map_err(io::Error::other)?;
            match poll(
                &mut [PollFd::new(&self.stream, PollFlags::IN)],
                Some(&interval),
            ) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
                Ok(_) => return self.stream.read(bytes),
            }
        }
    }
}

fn receipt_digest(receipt: &Value) -> Check<&str> {
    receipt["sha256"]
        .as_str()
        .filter(|digest| crate::receipt::lower_hex(digest, &[64]))
        .ok_or_else(|| "Unexpected Windows artifact collection checksum".into())
}

impl Windows {
    pub(super) fn initialize_paths(
        &self,
        job: &mut Job,
        paths: &GuestPaths,
        git_transfer: bool,
        until: Instant,
    ) -> Check<()> {
        transfer_receipt(job, git_transfer)["workspaceAttempted"] =
            json!({"work": paths.work, "workspace": paths.workspace});
        job.save()?;
        let script =
            |action| guest::initialize(&paths.work, &paths.workspace, &paths.lease, action);
        let initialize = script(guest::Initialization::Create);
        let inspect = script(guest::Initialization::Inspect);
        let owned = script(guest::Initialization::Owned);
        for creation in 0..3 {
            match self.powershell(job, &initialize, b"", until, false, true) {
                Ok(_) => break,
                Err(error) if exit_code(&*error) == Some(255) => {
                    let mut complete = false;
                    for probe in 0..3 {
                        match self.powershell(job, &inspect, b"", until, false, true) {
                            Ok(_) => {
                                complete = true;
                                break;
                            }
                            Err(error) if exit_code(&*error) == Some(75) => break,
                            Err(error) if exit_code(&*error) == Some(255) && probe < 2 => {
                                transport::pause(Duration::from_secs(1), until)?;
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    if complete {
                        transfer_receipt(job, git_transfer)["initializationAcknowledgmentRecovered"] =
                            true.into();
                        job.save()?;
                        break;
                    }
                    if creation == 2 {
                        return Err(error);
                    }
                    let retries = transfer_receipt(job, git_transfer)
                        .as_object_mut()
                        .ok_or("Invalid Windows transfer receipt")?
                        .entry("initializationNotStartedRetries")
                        .or_insert_with(|| json!([]));
                    retries
                        .as_array_mut()
                        .ok_or("Invalid Windows transfer retries")?
                        .push(json!(creation + 1));
                    job.save()?;
                    transport::pause(Duration::from_secs(1), until)?;
                }
                Err(error) => return Err(error),
            }
        }
        let acl = guest::private_acl(&[&paths.work, &paths.workspace]);
        let mut ownership_retried = false;
        for attempt in 0..3 {
            if let Err(error) = self.powershell(job, &owned, b"", until, false, true) {
                if exit_code(&*error) != Some(255) || ownership_retried {
                    return Err(error);
                }
                ownership_retried = true;
                transfer_receipt(job, git_transfer)["ownershipTransportRetried"] = true.into();
                job.save()?;
                transport::pause(Duration::from_secs(1), until)?;
                self.powershell(job, &owned, b"", until, false, true)?;
            }
            match self.powershell(job, &acl, b"", until, false, true) {
                Ok(_) => break,
                Err(error) if exit_code(&*error) == Some(255) && attempt < 2 => {
                    transport::pause(Duration::from_secs(1), until)?;
                }
                Err(error) => return Err(error),
            }
        }
        transport::remaining(until)?;
        Ok(())
    }

    fn helper_pin<'a>(&self, job: &'a Job) -> Check<&'a str> {
        let digest = job.host["windows_source_helper_sha256"]
            .as_str()
            .filter(|digest| crate::receipt::lower_hex(digest, &[64]))
            .ok_or("Missing reviewed Windows source helper SHA-256")?;
        if job.receipt["windowsHelper"]
            != json!({"lease": self.paths.lease, "sha256": digest, "protocol": HELPER_PROTOCOL})
        {
            return Err(
                "Windows helper receipt is incomplete or differs from its job or host pin".into(),
            );
        }
        Ok(digest)
    }

    pub(super) fn helper_script(&self, job: &Job, command: &str) -> Check<String> {
        Ok(guest::helper_script(
            &self.paths.work,
            &self.paths.lease,
            self.helper_pin(job)?,
            command,
            guest::HelperSetup::Use,
        ))
    }

    fn retry_read(&self, job: &mut Job, script: &str, until: Instant) -> Check<Output> {
        for attempt in 0..3 {
            match self.powershell(
                job,
                script,
                b"",
                (Instant::now() + DEFAULT_TIMEOUT).min(until),
                true,
                true,
            ) {
                Ok(output) => return Ok(output),
                Err(error) => {
                    if let Some(error) = failure(&*error) {
                        job.log.write_all(error.stderr())?;
                    }
                    if exit_code(&*error) != Some(255) || attempt == 2 {
                        return Err(error);
                    }
                    transport::pause(Duration::from_secs(3), until)?;
                }
            }
        }
        unreachable!("bounded Windows inspection attempts")
    }

    pub(super) fn install_helper(&self, job: &mut Job, until: Instant) -> Check<()> {
        let helper = self
            .helper
            .as_ref()
            .ok_or("Missing captured Windows source helper")?;
        if job.receipt.get("windowsHelper").is_some() || job.receipt.get("guestRunner").is_some() {
            return Err("Windows helper installation requires an unused job lease".into());
        }
        if job.host["windows_source_helper_sha256"] != helper.sha256 {
            return Err("Captured Windows helper differs from its host pin".into());
        }
        job.receipt["windowsHelper"] = json!({"lease": self.paths.lease, "sha256": helper.sha256});
        job.save()?;
        let command = guest::helper_command(&["--source-pack-protocol"], false);
        let script = |action| {
            guest::helper_script(
                &self.paths.work,
                &self.paths.lease,
                &helper.sha256,
                &command,
                action,
            )
        };
        let install = script(guest::HelperSetup::Initialize);
        let inspect = script(guest::HelperSetup::Inspect);
        let payload = STANDARD.encode(&helper.program);
        for attempt in 0..2 {
            let (output, recovered) = match self.powershell(
                job,
                &install,
                payload.as_bytes(),
                (Instant::now() + DEFAULT_TIMEOUT).min(until),
                true,
                true,
            ) {
                Ok(output) => (output, false),
                Err(error) if transport_lost(&*error) => {
                    let output = self.retry_read(job, &inspect, until)?;
                    if String::from_utf8_lossy(&output.stdout).trim() == "absent" {
                        if attempt == 0 {
                            continue;
                        }
                        return Err(error);
                    }
                    (output, true)
                }
                Err(error) => return Err(error),
            };
            if String::from_utf8_lossy(&output.stdout).trim() != HELPER_PROTOCOL.to_string() {
                return Err(format!(
                    "Windows source helper must support protocol {HELPER_PROTOCOL}"
                )
                .into());
            }
            if recovered {
                job.receipt["windowsHelperAcknowledgmentRecovered"] = true.into();
            }
            job.receipt["windowsHelper"]["protocol"] = json!(HELPER_PROTOCOL);
            job.save()?;
            return Ok(());
        }
        unreachable!("bounded Windows helper installation")
    }

    pub(super) fn ensure_initialized(&mut self, job: &mut Job, until: Instant) -> Check<()> {
        if !self.initialized {
            self.initialize_paths(job, &self.paths, false, until)?;
            self.install_helper(job, until)?;
            self.initialized = true;
            // Once the private artifacts directory and pinned helper are ready,
            // collection may retain evidence even if the source or command fails.
            job.uploaded = true;
        }
        Ok(())
    }

    pub(super) fn upload_source(
        &self,
        job: &mut Job,
        source: &VerifiedInput,
        paths: &GuestPaths,
        git_transfer: bool,
        until: Instant,
    ) -> Check<()> {
        source.verify()?;
        transfer_receipt(job, git_transfer)["sourceArchive"] =
            json!({"bytes": source.bytes, "sha256": source.sha256, "complete": false});
        job.save()?;
        let script = self.helper_script(
            job,
            &guest::helper_command(&["--windows-source-upload-v2"], true),
        )?;
        let (stream, writer) = UnixStream::pair()?;
        let mut reader = SourceReader {
            stream,
            deadline: until,
        };
        let file = source.open()?;
        thread::scope(|scope| -> Check<()> {
            let writer = scope.spawn(move || {
                archive::windows_source::upload_chunks(
                    &file,
                    &paths.work,
                    &paths.lease,
                    source.bytes,
                    writer,
                )
                .map_err(|error| error.to_string())
            });
            let result = (|| -> Check<()> {
                for offset in (0..source.bytes).step_by(CHUNK_BYTES as usize) {
                    let mut length = [0; 4];
                    reader.read_exact(&mut length)?;
                    let length = u32::from_be_bytes(length) as u64;
                    if length == 0 || length > MAXIMUM_SOURCE_FRAME {
                        return Err("Invalid Windows source upload frame stream".into());
                    }
                    let mut frame = vec![0; length as usize];
                    reader.read_exact(&mut frame)?;
                    source.verify()?;
                    for attempt in 0..3 {
                        match self.powershell(
                            job,
                            &script,
                            &frame,
                            (Instant::now() + Duration::from_secs(60)).min(until),
                            false,
                            true,
                        ) {
                            Ok(_) => break,
                            Err(error)
                                if (transport_lost(&*error) || exit_code(&*error) == Some(75))
                                    && attempt < 2 =>
                            {
                                let retries = transfer_receipt(job, git_transfer)["sourceArchive"]
                                    .as_object_mut()
                                    .ok_or("Invalid source archive receipt")?
                                    .entry("transportRetries")
                                    .or_insert_with(|| json!([]));
                                retries
                                    .as_array_mut()
                                    .ok_or("Invalid source archive retries")?
                                    .push(json!({"offset": offset, "attempt": attempt + 1}));
                                job.save()?;
                                transport::pause(Duration::from_secs(1), until)?;
                            }
                            Err(error) => return Err(error),
                        }
                    }
                }
                if reader.read(&mut [0])? != 0 {
                    return Err("Invalid Windows source upload frame stream".into());
                }
                Ok(())
            })();
            // Dropping the reader also releases a blocked producer on transport failure.
            drop(reader);
            let produced = writer.join().map_err(|_| "Windows source framing failed")?;
            result?;
            produced.map_err(Into::into)
        })?;
        source.verify()?;
        let request = |action| {
            serde_json::to_vec(
                &json!({"action": action, "work": paths.work, "workspace": paths.workspace, "lease": paths.lease, "bytes": source.bytes, "sha256": source.sha256}),
            )
        };
        for attempt in 0..2 {
            match self.powershell(job, &script, &request("extract")?, until, false, true) {
                Ok(_) => break,
                Err(error)
                    if transport_lost(&*error) || attempt > 0 && exit_code(&*error) == Some(76) =>
                {
                    match self.powershell(job, &script, &request("extracted")?, until, false, true)
                    {
                        Ok(_) => {
                            transfer_receipt(job, git_transfer)["sourceArchive"]["extractionRecovery"] =
                                "completed".into();
                            job.save()?;
                            break;
                        }
                        Err(error) if exit_code(&*error) == Some(75) && attempt == 0 => {
                            transfer_receipt(job, git_transfer)["sourceArchive"]["extractionRecovery"] =
                                "retried".into();
                            job.save()?;
                        }
                        Err(_) => return Err(
                            "Source extraction could not be verified; restore the owned baseline"
                                .into(),
                        ),
                    }
                }
                Err(error) => return Err(error),
            }
        }
        source.verify()?;
        transport::remaining(until)?;
        transfer_receipt(job, git_transfer)["sourceArchive"]["complete"] = true.into();
        job.save()
    }

    pub(super) fn install_git_sources(&self, job: &mut Job, source: &VerifiedInput) -> Check<()> {
        let git = self
            .git
            .as_deref()
            .ok_or("Windows profile git is required to install offline Git sources")?;
        source.verify()?;
        let manifest_sha256 = source
            .manifest_sha256
            .as_deref()
            .ok_or("Missing verified Git source manifest")?;
        self.helper_pin(job)?;
        if job.receipt.get("sourceTransfer").is_some() || job.receipt.get("guestRunner").is_some() {
            return Err("Source setup requires its exact unused runner directory".into());
        }
        let lease = new_lease()?;
        let name = format!("vm-runner-{}", new_lease()?);
        let work = guest::join(&self.work_root, &name);
        let paths = GuestPaths {
            workspace: guest::join(&self.workspace_root, &name),
            artifacts: guest::join(&work, "artifacts"),
            work,
            tools_root: self.paths.tools_root.clone(),
            lease,
        };
        job.receipt["sourceTransfer"] = json!({"name": name, "lease": paths.lease, "sourceArchive": {"bytes": source.bytes, "sha256": source.sha256, "complete": false}});
        job.save()?;
        let until = Instant::now() + SOURCE_TIMEOUT;
        self.initialize_paths(job, &paths, true, until)?;
        self.upload_source(job, source, &paths, true, until)?;
        let value = json!({"directory": self.paths.work, "work": paths.work, "workspace": paths.workspace, "lease": paths.lease, "sha256": source.sha256, "bytes": source.bytes, "manifestSHA256": manifest_sha256, "git": git, "helperLease": self.paths.lease, "sourceHelperSHA256": self.helper_pin(job)?});
        let script = self.helper_script(
            job,
            &guest::helper_command(&["--setup-source-git-packs-windows-v1"], true),
        )?;
        let until = Instant::now() + DEFAULT_TIMEOUT;
        let mut failures = 0;
        while Instant::now() < until {
            match self.powershell(
                job,
                &script,
                &serde_json::to_vec(&value)?,
                (Instant::now() + Duration::from_secs(100)).min(until),
                true,
                true,
            ) {
                Ok(output) => {
                    let state: Value = serde_json::from_slice(&output.stdout)?;
                    if state == json!({"complete": true}) {
                        job.receipt["sourceTransfer"]["setupComplete"] = true.into();
                        job.save()?;
                        return Ok(());
                    }
                    if state != json!({"pending": true}) {
                        return Err("Unexpected Windows source setup result".into());
                    }
                }
                Err(error) => {
                    failures += 1;
                    if !transport_lost(&*error) || failures >= 3 {
                        return Err(
                            "Windows source setup transport or ownership inspection failed".into(),
                        );
                    }
                    job.receipt["sourceTransfer"]["setupTransportRetries"] = json!(failures);
                    job.save()?;
                }
            }
            transport::pause(Duration::from_secs(1), until)?;
        }
        Err("Windows source setup remains incomplete; restore the baseline".into())
    }

    pub(super) fn collect_archive(
        &self,
        job: &mut Job,
        destination: &Path,
        limit: u64,
        until: Instant,
    ) -> Check<Option<Value>> {
        if limit == 0 || limit > archive::MAXIMUM_BYTES {
            return Err("Invalid Windows artifact collection limit".into());
        }
        if destination.symlink_metadata().is_ok() {
            return Err("Refusing to replace retained artifacts".into());
        }
        let archive = guest::join(&self.paths.work, "artifacts.zip");
        let command = guest::helper_command(
            &[
                "--archive-artifacts-windows-v1",
                &self.paths.artifacts,
                &archive,
                &limit.to_string(),
            ],
            false,
        );
        let script = self.helper_script(job, &command)?;
        let result: Value = serde_json::from_slice(&self.retry_read(job, &script, until)?.stdout)?;
        if result.is_null() {
            return Ok(None);
        }
        if result.as_object().is_none_or(|record| record.len() != 2) {
            return Err("Unexpected Windows artifact collection result".into());
        }
        let size = result["bytes"]
            .as_u64()
            .filter(|size| *size > 0 && *size <= limit)
            .ok_or("Guest artifact exceeds size limit")?;
        let digest = receipt_digest(&result)?;
        let staging = tempfile::Builder::new()
            .prefix(".guest-artifacts-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(
                destination
                    .parent()
                    .ok_or("Missing artifact result parent")?,
            )?;
        let name = destination.file_name().ok_or("Missing artifact filename")?;
        let (mut sender, receiver) = UnixStream::pair()?;
        thread::scope(|scope| -> Check<()> {
            let staging_path = staging.path();
            let receiver = scope.spawn(move || {
                archive::publish_windows_artifacts(
                    &receiver,
                    &receiver,
                    staging_path,
                    name,
                    size,
                    digest,
                )
                .map_err(|error| error.to_string())
            });
            let received = (|| -> Check<()> {
                for offset in (0..size).step_by((ARTIFACT_CHUNK * ARTIFACT_BATCH) as usize) {
                    let count = (size - offset).div_ceil(ARTIFACT_CHUNK).min(ARTIFACT_BATCH);
                    let command = guest::helper_command(
                        &[
                            "--read-artifact-chunks-windows-v1",
                            &self.paths.work,
                            &size.to_string(),
                            &offset.to_string(),
                            &count.to_string(),
                        ],
                        false,
                    );
                    let command = format!(
                        "$chunks=@({command});foreach($chunk in $chunks){{[Console]::Out.Write($chunk);[Console]::Out.Write([char]10)}}"
                    );
                    let script = self.helper_script(job, &command)?;
                    let batch = self.retry_read(job, &script, until)?.stdout;
                    socket_deadline(&sender, until)?;
                    sender.write_all(&(batch.len() as u64).to_le_bytes())?;
                    sender.write_all(&batch)?;
                    let mut ack = [0];
                    sender.read_exact(&mut ack)?;
                    if ack != *b"+" {
                        return Err("Invalid Windows artifact collection acknowledgement".into());
                    }
                }
                socket_deadline(&sender, until)?;
                sender.write_all(&[0; 8])?;
                let mut approval = [0];
                sender.read_exact(&mut approval)?;
                if approval != *b"\n" {
                    return Err("Invalid Windows artifact publication request".into());
                }
                transport::remaining(until)?;
                sender.write_all(b"\n")?;
                sender.shutdown(Shutdown::Write)?;
                Ok(())
            })();
            // Close both directions to unblock the pinned native publisher on failure.
            let _ = sender.shutdown(Shutdown::Both);
            drop(sender);
            let published = receiver
                .join()
                .map_err(|_| "Windows artifact publication failed")?;
            match (received, published) {
                (Err(error), Err(publication))
                    if error.downcast_ref::<std::io::Error>().is_some() =>
                {
                    Err(publication.into())
                }
                (Err(error), _) => Err(error),
                (Ok(()), published) => published.map_err(Into::into),
            }
        })?;
        Ok(Some(result))
    }
}
