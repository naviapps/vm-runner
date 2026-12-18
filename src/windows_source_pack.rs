#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("The source pack executable requires Windows");
    std::process::ExitCode::FAILURE
}

#[cfg(windows)]
mod archive_policy;
#[cfg(windows)]
mod archive_writer;
#[cfg(windows)]
mod digest;
#[cfg(windows)]
mod source_git_pack;
#[cfg(windows)]
mod source_manifest;
#[cfg(windows)]
mod windows_artifacts;
#[cfg(windows)]
mod windows_source_upload;
#[cfg(windows)]
mod windows_source_zip;

#[cfg(windows)]
type Check<T> = Result<T, Box<dyn std::error::Error>>;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match windows::run() {
        Ok(code) => std::process::ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::{
        Check, source_git_pack, source_manifest, windows_artifacts, windows_source_upload,
        windows_source_zip,
    };
    use crate::archive_writer::MAXIMUM_BYTES;
    use crate::digest::hex_digest;
    use sha2::{Digest, Sha256};
    use std::env;
    use std::ffi::OsStr;
    use std::fs::{self, File};
    use std::io::{self, Read, Seek, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_TYPE_DISK, GetFileInformationByHandle,
        GetFileType, MoveFileExW,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, WaitForSingleObject};

    const GIT_OUTPUT_LIMIT: u64 = 64 * 1024;
    const SETUP_LIMIT_MS: u64 = 90_000;

    pub(super) fn run() -> Check<u8> {
        let arguments: Vec<_> = env::args_os().skip(1).collect();
        if arguments == [OsStr::new("--source-pack-protocol")] {
            println!("6");
            return Ok(0);
        }
        if let [command, action, work, lease, digest, number, remaining @ ..] = arguments.as_slice()
            && command == "--windows-source-upload-v1"
        {
            let work = Path::new(work);
            let lease = lease.to_str().ok_or("Expected a source lease")?;
            let digest = digest.to_str().ok_or("Expected a source checksum")?;
            let number = number
                .to_str()
                .ok_or("Expected a source byte count or offset")?
                .parse()?;
            return match (action.to_str(), remaining) {
                (Some("chunk"), []) => windows_source_upload::store_chunk(
                    work,
                    lease,
                    number,
                    digest,
                    io::stdin().lock(),
                ),
                (Some(action @ ("extract" | "extracted")), [workspace]) => {
                    let upload = windows_source_upload::Upload::open(
                        work,
                        Path::new(workspace),
                        lease,
                        number,
                        digest,
                    )?;
                    if action == "extracted" {
                        return upload.state();
                    }
                    let reserved = windows_source_upload::RESERVED_ROOTS.map(str::to_owned);
                    upload.extract(|archive, workspace| {
                        windows_source_zip::extract_members(archive, workspace, &reserved)
                    })
                }
                _ => Err("Unknown source upload action".into()),
            };
        }
        if let [command, archive, workspace, digest, size, reserved @ ..] = arguments.as_slice()
            && command == "--extract-source-zip-windows-v1"
        {
            let size = size.to_str().ok_or("Invalid source ZIP size")?.parse()?;
            let digest = digest.to_str().ok_or("Invalid source ZIP checksum")?;
            let reserved = reserved
                .iter()
                .map(|root| {
                    root.to_str()
                        .map(str::to_owned)
                        .ok_or("Invalid reserved ZIP root")
                })
                .collect::<Result<Vec<_>, _>>()?;
            windows_source_zip::extract(
                Path::new(archive),
                Path::new(workspace),
                digest,
                size,
                &reserved,
            )?;
            return Ok(0);
        }
        if let [command, root, output, limit] = arguments.as_slice()
            && command == "--archive-artifacts-windows-v1"
        {
            let limit = limit
                .to_str()
                .ok_or("Invalid guest artifact size limit")?
                .parse()?;
            let result = windows_artifacts::archive(Path::new(root), Path::new(output), limit)?;
            writeln!(io::stdout().lock(), "{}", serde_json::to_string(&result)?)?;
            return Ok(0);
        }
        let [command, git, source, digest, timeout] = arguments.as_slice() else {
            return Err("Expected --{prepare,verify}-source-git-packs-windows-v1 GIT SOURCES MANIFEST_SHA256 TIMEOUT_MS".into());
        };
        let prepare = match command.to_str() {
            Some("--prepare-source-git-packs-windows-v1") => true,
            Some("--verify-source-git-packs-windows-v1") => false,
            _ => return Err("Unknown source pack command".into()),
        };
        let digest = digest
            .to_str()
            .ok_or("Expected a source manifest checksum")?;
        let timeout: u64 = timeout.to_str().ok_or("Expected a timeout")?.parse()?;
        if !(1..=SETUP_LIMIT_MS).contains(&timeout) {
            return Err("Invalid source pack timeout".into());
        }
        let deadline = Instant::now() + Duration::from_millis(timeout);
        protect_git_processes()?;
        let urls = process_manifest(Path::new(git), Path::new(source), digest, deadline, prepare)?;
        serde_json::to_writer(io::stdout().lock(), &urls)?;
        Ok(0)
    }

    fn process_manifest(
        git: &Path,
        source: &Path,
        digest: &str,
        deadline: Instant,
        prepare: bool,
    ) -> Check<Vec<String>> {
        if !git.is_absolute() || !plain_metadata(git)?.is_file() {
            return Err("Expected an absolute Git executable".into());
        }
        let pinned = windows_artifacts::verbatim(source)?;
        let _directories = windows_artifacts::pin_directories(&pinned, &pinned)?;
        let (manifest, _) = windows_artifacts::open_plain(&pinned.join(source_manifest::MANIFEST))?;
        require_ordinary_file(&manifest)?;
        let mut bytes = Vec::new();
        (&manifest)
            .take(source_manifest::MAXIMUM_MANIFEST_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > source_manifest::MAXIMUM_MANIFEST_BYTES {
            return Err("Source manifest exceeds size limit".into());
        }
        if hex_digest(&Sha256::digest(&bytes)) != digest {
            return Err("Source manifest checksum changed".into());
        }
        let packs = source_manifest::parse(&bytes)?;
        let mut total = bytes.len() as u64;
        let mut urls = Vec::with_capacity(packs.len());
        for item in packs {
            remaining(deadline)?;
            let (mut input, _) = windows_artifacts::open_plain(&pinned.join(&item.pack))?;
            let size = input.metadata()?.len();
            total = total
                .checked_add(size)
                .filter(|total| *total <= MAXIMUM_BYTES)
                .ok_or("Expanded source archive exceeds size limit")?;
            require_ordinary_file(&input)?;
            source_git_pack::check_input(&mut input, size, &item.revision, &item.sha256)?;
            source_git_pack::verify_digest(&input, size, &item.sha256)?;
            let mirror = source.join(Path::new(&item.pack).with_extension("git"));
            remaining(deadline)?;
            if prepare {
                input.rewind()?;
                install_mirror(input, git, &mirror, &item.revision, size, deadline)?;
            } else {
                verify_mirror(git, &mirror, &item.revision, deadline)?;
            }
            urls.push(item.url);
        }
        remaining(deadline)?;
        Ok(urls)
    }

    fn install_mirror(
        input: File,
        git: &Path,
        mirror: &Path,
        revision: &str,
        size: u64,
        deadline: Instant,
    ) -> Check<()> {
        let parent = mirror.parent().ok_or("Expected a source mirror parent")?;
        // This sibling inherits the lease's ACL and keeps publication on one volume.
        let stage = tempfile::Builder::new()
            .prefix(".git-pack-")
            .tempdir_in(parent)?;
        let directory = stage.path();
        // Git indexes the same handle that denied writes and deletion during SHA-256 verification.
        source_git_pack::install(
            input,
            size,
            revision,
            None,
            |arguments, input| git_query(git, directory, deadline, arguments, input),
            || {
                File::options()
                    .write(true)
                    .create_new(true)
                    .open(directory.join("shallow"))
            },
            |path| File::open(directory.join(path)),
        )?;
        verify_mirror(git, directory, revision, deadline)?;
        remaining(deadline)?;
        publish(directory, mirror)?;
        let _ = stage.keep();
        Ok(())
    }

    fn verify_mirror(git: &Path, mirror: &Path, revision: &str, deadline: Instant) -> Check<()> {
        if !plain_metadata(mirror)?.is_dir() {
            return Err("Expected an ordinary source mirror directory".into());
        }
        let shallow = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(mirror.join("shallow"))?;
        require_ordinary_file(&shallow)?;
        let mut boundary = Vec::new();
        (&shallow)
            .take(revision.len() as u64 + 2)
            .read_to_end(&mut boundary)?;
        if boundary.strip_suffix(b"\n") != Some(revision.as_bytes()) {
            return Err("Source mirror shallow boundary differs".into());
        }
        let head = git_query(
            git,
            mirror,
            deadline,
            &["--git-dir=.", "rev-parse", "--verify", "HEAD^{commit}"],
            None,
        )?;
        if head
            .strip_suffix(b"\r\n")
            .or_else(|| head.strip_suffix(b"\n"))
            != Some(revision.as_bytes())
        {
            return Err("Source mirror revision differs".into());
        }
        Ok(())
    }

    fn plain_metadata(path: &Path) -> io::Result<fs::Metadata> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Unexpected source pack reparse point",
            ));
        }
        Ok(metadata)
    }

    pub(super) fn require_ordinary_file(file: &File) -> io::Result<()> {
        let handle = file.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: The file owns the handle and the information buffer is writable.
        if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
            return Err(io::Error::other("Expected an ordinary source pack file"));
        }
        // SAFETY: The file owns the handle and the information buffer is writable.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
            || info.nNumberOfLinks != 1
        {
            return Err(io::Error::other("Expected an ordinary source pack file"));
        }
        Ok(())
    }

    fn protect_git_processes() -> io::Result<()> {
        // SAFETY: A null security descriptor creates a non-inheritable unnamed job.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The call returned a new job handle owned by this process.
        let job = unsafe { OwnedHandle::from_raw_handle(handle) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: The extended limit structure is initialized and the handles remain live.
        let assigned = unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast(),
                std::mem::size_of_val(&limits) as u32,
            ) != 0
                && AssignProcessToJobObject(job.as_raw_handle(), GetCurrentProcess()) != 0
        };
        if !assigned {
            return Err(io::Error::last_os_error());
        }
        // This process holds the job until exit, including if the guest kills it on timeout.
        let _ = job.into_raw_handle();
        Ok(())
    }

    fn remaining(deadline: Instant) -> io::Result<Duration> {
        let time = deadline.saturating_duration_since(Instant::now());
        if time.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Source pack setup exceeded its deadline",
            ));
        }
        Ok(time)
    }

    fn git_query(
        git: &Path,
        directory: &Path,
        deadline: Instant,
        arguments: &[&str],
        input: Option<File>,
    ) -> Check<Vec<u8>> {
        let mut command = Command::new(git);
        for (key, _) in env::vars_os() {
            let name = key.to_string_lossy().to_ascii_uppercase();
            if name.starts_with("GIT_")
                || matches!(
                    name.as_str(),
                    "ACTIONS_RUNNER_INPUT_JITCONFIG" | "GH_TOKEN" | "GITHUB_TOKEN"
                )
            {
                command.env_remove(key);
            }
        }
        source_git_pack::configure_offline_git(&mut command, "NUL");
        command.args(["-c", "credential.helper="]);
        let timeout = remaining(deadline)?;
        let mut child = command
            .current_dir(directory)
            .args(arguments)
            .stdin(input.map_or_else(Stdio::null, Stdio::from))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdout = child.stdout.take().expect("Git stdout pipe");
        let (send, receive) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut output = Vec::new();
            let result = stdout.take(GIT_OUTPUT_LIMIT + 1).read_to_end(&mut output);
            let _ = send.send(result.map(|_| output));
        });
        let milliseconds = timeout.as_millis().max(1) as u32;
        // SAFETY: The owned child process handle is valid for the duration of the wait.
        match unsafe { WaitForSingleObject(child.as_raw_handle(), milliseconds) } {
            WAIT_OBJECT_0 => {}
            result => {
                let error = if result == WAIT_TIMEOUT {
                    io::Error::new(io::ErrorKind::TimedOut, "Source pack Git command timed out")
                } else {
                    io::Error::last_os_error()
                };
                let _ = child.kill();
                let _ = child.wait();
                return Err(error.into());
            }
        }
        if !child.wait()?.success() {
            return Err(format!("Source pack Git {} failed", arguments[0]).into());
        }
        let output = receive.recv_timeout(remaining(deadline)?)??;
        if output.len() as u64 > GIT_OUTPUT_LIMIT {
            return Err("Source pack Git output exceeded its limit".into());
        }
        Ok(output)
    }

    pub(super) fn publish(from: &Path, to: &Path) -> io::Result<()> {
        let wide =
            |path: &Path| -> Vec<u16> { path.as_os_str().encode_wide().chain([0]).collect() };
        let (from, to) = (wide(from), wide(to));
        // SAFETY: Both names are null-terminated and identify same-volume paths.
        // No flags means the destination cannot be replaced.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const FIXTURE_IDENTITY: [&str; 4] = [
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
        ];

        fn fixture_pack(
            git: &Path,
            root: &Path,
            index: usize,
            deadline: Instant,
        ) -> (source_manifest::Pack, Vec<u8>) {
            let origin = root.join(format!("origin-{index}"));
            fs::create_dir(&origin).unwrap();
            let git_in_origin =
                |args: &[&str], input| git_query(git, &origin, deadline, args, input).unwrap();
            git_in_origin(&["init", "--template=", "--object-format=sha1"], None);
            fs::write(
                origin.join("source.txt"),
                format!("source fixture {index}\n"),
            )
            .unwrap();
            git_in_origin(&["add", "source.txt"], None);
            let mut commit = FIXTURE_IDENTITY.to_vec();
            commit.extend(["commit", "-m", "fixture"]);
            git_in_origin(&commit, None);
            let revision = String::from_utf8(git_in_origin(&["rev-parse", "HEAD"], None))
                .unwrap()
                .trim_end()
                .to_owned();
            let objects = origin.join("objects.txt");
            fs::write(&objects, format!("{revision}\n")).unwrap();
            let pack = git_in_origin(
                &["pack-objects", "--stdout", "--revs"],
                Some(File::open(objects).unwrap()),
            );
            let repository = format!("example/fixture-{index}");
            let item = source_manifest::Pack {
                url: format!("https://github.com/{repository}.git"),
                repository,
                pack: format!("{index}.pack"),
                sha256: hex_digest(&Sha256::digest(&pack)),
                revision,
            };
            (item, pack)
        }

        #[test]
        fn verifies_retained_pack_batch_and_mirrors() {
            let path = env::var_os("PATH").expect("Git executable on PATH");
            let git = env::split_paths(&path)
                .map(|directory| directory.join("git.exe"))
                .find(|path| path.is_absolute() && path.is_file())
                .expect("Git executable on PATH");
            let root = tempfile::tempdir().unwrap();
            let deadline = Instant::now() + Duration::from_millis(SETUP_LIMIT_MS);
            let (first, first_pack) = fixture_pack(&git, root.path(), 0, deadline);
            let (second, second_pack) = fixture_pack(&git, root.path(), 1, deadline);
            assert_ne!(first.revision, second.revision);
            let manifest = [first, second];
            let urls: Vec<_> = manifest.iter().map(|entry| entry.url.as_str()).collect();
            let encoded = serde_json::to_vec(&manifest).unwrap();
            let digest = hex_digest(&Sha256::digest(&encoded));
            let source = root.path().join("sources");
            fs::create_dir(&source).unwrap();
            fs::write(source.join(source_manifest::MANIFEST), &encoded).unwrap();
            fs::write(source.join("0.pack"), &first_pack).unwrap();
            let mut damaged = second_pack.clone();
            damaged[0] ^= 1;
            fs::write(source.join("1.pack"), &damaged).unwrap();
            let run =
                |sha256: &str, prepare| process_manifest(&git, &source, sha256, deadline, prepare);

            assert_eq!(
                run(&"0".repeat(64), true).unwrap_err().to_string(),
                "Source manifest checksum changed"
            );
            assert!(!source.join("0.git").exists());
            assert_eq!(
                run(&digest, true).unwrap_err().to_string(),
                "Source pack checksum changed"
            );
            assert!(source.join("0.git").is_dir());
            assert!(!source.join("1.git").exists());

            fs::remove_dir_all(source.join("0.git")).unwrap();
            fs::write(source.join("1.pack"), &second_pack).unwrap();
            assert_eq!(run(&digest, true).unwrap(), urls);
            let mirror = source.join("1.git");
            let installed = fs::read_dir(mirror.join("objects/pack"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.extension() == Some(OsStr::new("pack")))
                .unwrap();
            assert_eq!(fs::read(installed).unwrap(), second_pack);
            let head = fs::read(mirror.join("HEAD")).unwrap();
            let shallow = fs::read(mirror.join("shallow")).unwrap();
            assert_eq!(run(&digest, false).unwrap(), urls);
            assert_eq!(fs::read(mirror.join("HEAD")).unwrap(), head);
            assert_eq!(fs::read(mirror.join("shallow")).unwrap(), shallow);

            let boundary_link = root.path().join("boundary-link");
            fs::hard_link(mirror.join("shallow"), &boundary_link).unwrap();
            assert!(run(&digest, false).is_err());
            fs::remove_file(boundary_link).unwrap();

            fs::write(source.join("1.pack"), damaged).unwrap();
            assert_eq!(
                run(&digest, false).unwrap_err().to_string(),
                "Source pack checksum changed"
            );
            fs::write(source.join("1.pack"), second_pack).unwrap();
            fs::write(mirror.join("shallow"), b"another boundary\n").unwrap();
            assert_eq!(
                run(&digest, false).unwrap_err().to_string(),
                "Source mirror shallow boundary differs"
            );
            fs::write(mirror.join("shallow"), shallow).unwrap();

            let mut commit = FIXTURE_IDENTITY.to_vec();
            commit.extend(["commit-tree", "-m", "changed head", "HEAD^{tree}"]);
            let changed = git_query(&git, &mirror, deadline, &commit, None).unwrap();
            fs::write(mirror.join("HEAD"), changed).unwrap();
            assert_eq!(
                run(&digest, false).unwrap_err().to_string(),
                "Source mirror revision differs"
            );
        }
    }
}
