#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("The source pack executable requires Windows");
    std::process::ExitCode::FAILURE
}

#[cfg(windows)]
mod archive_writer;
#[cfg(windows)]
mod digest;
#[cfg(windows)]
mod source_git_pack;
#[cfg(windows)]
mod windows_artifacts;

#[cfg(windows)]
type Check<T> = Result<T, Box<dyn std::error::Error>>;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match windows::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::{Check, source_git_pack, windows_artifacts};
    use std::env;
    use std::ffi::OsStr;
    use std::fs::{self, File};
    use std::io::{self, Read, Seek, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, MoveFileExW};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, WaitForSingleObject};

    const GIT_OUTPUT_LIMIT: u64 = 64 * 1024;
    const SETUP_LIMIT_MS: u64 = 90_000;

    pub(super) fn run() -> Check<()> {
        let arguments: Vec<_> = env::args_os().skip(1).collect();
        if arguments == [OsStr::new("--source-pack-protocol")] {
            println!("2");
            return Ok(());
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
            return Ok(());
        }
        let [command, git, mirror, revision, digest, size, timeout] = arguments.as_slice() else {
            return Err("Expected --prepare-source-git-pack-windows-v1 GIT MIRROR REVISION SHA256 SIZE TIMEOUT_MS".into());
        };
        if command != "--prepare-source-git-pack-windows-v1" {
            return Err("Unknown source pack command".into());
        }
        let git = Path::new(git);
        let mirror = Path::new(mirror);
        let parent = mirror.parent().ok_or("Expected a source mirror parent")?;
        if !git.is_absolute()
            || !mirror.is_absolute()
            || !plain_metadata(git)?.is_file()
            || !plain_metadata(parent)?.is_dir()
        {
            return Err("Expected an absolute Git executable and source mirror directory".into());
        }
        let revision = revision.to_str().ok_or("Expected a Git revision")?;
        let digest = digest.to_str().ok_or("Expected a source pack checksum")?;
        let size = size
            .to_str()
            .ok_or("Expected a source pack size")?
            .parse()?;
        let timeout: u64 = timeout.to_str().ok_or("Expected a timeout")?.parse()?;
        if !(1..=SETUP_LIMIT_MS).contains(&timeout) {
            return Err("Invalid source pack timeout".into());
        }
        let deadline = Instant::now() + Duration::from_millis(timeout);
        let mut input = File::from(io::stdin().as_handle().try_clone_to_owned()?);
        source_git_pack::check_input(&mut input, size, revision, digest)?;
        source_git_pack::verify_digest(&input, size, digest)?;
        input.rewind()?;
        remaining(deadline)?;
        protect_git_processes()?;

        // This sibling inherits the lease's ACL and keeps publication on one volume.
        let stage = tempfile::Builder::new()
            .prefix(".git-pack-")
            .tempdir_in(parent)?;
        let directory = stage.path();
        source_git_pack::install(
            input,
            size,
            revision,
            Some(digest),
            |arguments, input| git_query(git, directory, deadline, arguments, input),
            || {
                File::options()
                    .write(true)
                    .create_new(true)
                    .open(directory.join("shallow"))
            },
            |path| File::open(directory.join(path)),
        )?;
        remaining(deadline)?;
        publish(directory, mirror)?;
        let _ = stage.keep();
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
            if key
                .to_string_lossy()
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("GIT_"))
            {
                command.env_remove(key);
            }
        }
        source_git_pack::configure_offline_git(&mut command, "NUL");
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

    fn publish(from: &Path, to: &Path) -> io::Result<()> {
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
}
