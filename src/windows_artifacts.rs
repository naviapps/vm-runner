//! Capture a job's Windows artifacts as one bounded, replayable ZIP and serve its bytes.

use crate::Check;
use crate::archive_writer::{
    MAXIMUM_BYTES, WINDOWS_ARTIFACT_CHUNK_BYTES, WINDOWS_ARTIFACT_CHUNKS_PER_REQUEST, ZipWriter,
};
use crate::digest::{DigestReader, hex_digest};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FileBasicInfo,
    GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType,
};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTimeEx};

#[derive(Serialize)]
pub(super) struct Archive {
    bytes: u64,
    sha256: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Identity {
    volume: u32,
    index: u64,
    attributes: u32,
    links: u32,
    size: u64,
    created: i64,
    modified: i64,
    changed: i64,
}

impl Identity {
    fn read(file: &File) -> io::Result<Self> {
        let handle = file.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        let mut times = FILE_BASIC_INFO::default();
        // SAFETY: The file owns a live handle and both buffers have the required layout and size.
        let read = unsafe {
            GetFileInformationByHandle(handle, &mut info) != 0
                && GetFileInformationByHandleEx(
                    handle,
                    FileBasicInfo,
                    std::ptr::from_mut(&mut times).cast(),
                    std::mem::size_of_val(&times) as u32,
                ) != 0
        };
        if !read {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::other(
                "Artifact links and reparse points are not supported",
            ));
        }
        let join = |high, low| u64::from(high) << 32 | u64::from(low);
        Ok(Self {
            volume: info.dwVolumeSerialNumber,
            index: join(info.nFileIndexHigh, info.nFileIndexLow),
            attributes: info.dwFileAttributes,
            links: info.nNumberOfLinks,
            size: join(info.nFileSizeHigh, info.nFileSizeLow),
            created: times.CreationTime,
            modified: times.LastWriteTime,
            changed: times.ChangeTime,
        })
    }

    pub(super) fn is_directory(self) -> bool {
        self.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
    }

    pub(super) fn same_file(self, other: Self) -> bool {
        (self.volume, self.index) == (other.volume, other.index)
    }

    fn zip_time(self) -> Check<zip::DateTime> {
        let modified = self.modified as u64;
        let time = FILETIME {
            dwLowDateTime: modified as u32,
            dwHighDateTime: (modified >> 32) as u32,
        };
        let mut utc = SYSTEMTIME::default();
        let mut local = SYSTEMTIME::default();
        // SAFETY: The time structures are valid and a null zone selects the system's zone.
        let converted = unsafe {
            FileTimeToSystemTime(&time, &mut utc) != 0
                && SystemTimeToTzSpecificLocalTimeEx(std::ptr::null(), &utc, &mut local) != 0
        };
        if !converted {
            return Err(io::Error::last_os_error().into());
        }
        let time = match local.wYear {
            ..1980 => (1980, 1, 1, 0, 0, 0),
            2108.. => (2107, 12, 31, 23, 59, 58),
            year => (
                year,
                local.wMonth as u8,
                local.wDay as u8,
                local.wHour as u8,
                local.wMinute as u8,
                local.wSecond as u8,
            ),
        };
        let (year, month, day, hour, minute, second) = time;
        Ok(zip::DateTime::from_date_and_time(
            year, month, day, hour, minute, second,
        )?)
    }

    fn permissions(self, path: &Path) -> u32 {
        let mode = if self.attributes & FILE_ATTRIBUTE_READONLY != 0 {
            0o444
        } else {
            0o666
        };
        if path.extension().is_some_and(|extension| {
            ["exe", "com", "bat", "cmd"]
                .iter()
                .any(|kind| extension.eq_ignore_ascii_case(kind))
        }) {
            mode | 0o111
        } else {
            mode
        }
    }
}

pub(super) fn verbatim(path: &Path) -> Check<PathBuf> {
    let invalid = "Windows jobs require absolute local-drive paths";
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(invalid.into());
    };
    let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else {
        return Err(invalid.into());
    };
    if parts.next() != Some(Component::RootDir) {
        return Err(invalid.into());
    }
    let mut path = PathBuf::from(format!(r"\\?\{}:\", char::from(drive)));
    for part in parts {
        let Component::Normal(name) = part else {
            return Err(invalid.into());
        };
        if name
            .to_str()
            .is_none_or(|name| name.contains([':', '/', '\\', '\0']))
        {
            return Err(invalid.into());
        }
        path.push(name);
    }
    if path.file_name().is_none() {
        return Err(invalid.into());
    }
    Ok(path)
}

pub(super) fn open_plain(path: &Path) -> io::Result<(File, Identity)> {
    open_with_share(path, FILE_SHARE_READ)
}

pub(super) fn open_with_share(path: &Path, share: u32) -> io::Result<(File, Identity)> {
    let file = File::options()
        .read(true)
        .share_mode(share)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    // SAFETY: The file owns a live handle.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(io::Error::other("Artifact is not an ordinary disk file"));
    }
    let identity = Identity::read(&file)?;
    Ok((file, identity))
}

pub(super) fn pin_directories(path: &Path, writable_parent: &Path) -> io::Result<Vec<File>> {
    let ancestors: Vec<_> = path.ancestors().filter(|path| path.is_absolute()).collect();
    ancestors
        .into_iter()
        .rev()
        .map(|path| {
            // Hard-link publication opens the destination parent with FILE_ADD_FILE.
            let share = if path == writable_parent {
                FILE_SHARE_READ | FILE_SHARE_WRITE
            } else {
                FILE_SHARE_READ
            };
            let (file, identity) = open_with_share(path, share)?;
            if !identity.is_directory() {
                return Err(io::Error::other(
                    "Artifact root or ancestor is not a directory",
                ));
            }
            Ok(file)
        })
        .collect()
}

struct Entry {
    name: String,
    path: PathBuf,
    identity: Identity,
}

impl Entry {
    fn changed(&self) -> String {
        format!(
            "Guest artifact content changed during collection: {:?}",
            self.name
        )
    }

    fn open(&self) -> Check<File> {
        let (file, observed) = open_plain(&self.path).map_err(|_| self.changed())?;
        if observed != self.identity {
            return Err(self.changed().into());
        }
        Ok(file)
    }

    fn copy_to(&self, archive: &mut ZipWriter<impl Write>) -> Check<()> {
        let mut file = self.open()?;
        let size = self.identity.size;
        let copied = archive.file_with_time(
            &self.name,
            self.identity.permissions(&self.path),
            self.identity.zip_time()?,
            (&mut file).take(size),
        )?;
        if copied != size || file.read(&mut [0])? != 0 {
            return Err(format!(
                "Guest artifact size changed during collection: {:?}",
                self.name
            )
            .into());
        }
        if Identity::read(&file)? != self.identity {
            return Err(self.changed().into());
        }
        self.open()?;
        Ok(())
    }
}

fn inventory(root: &Path, limit: u64, directories: &mut Vec<File>) -> Check<Vec<Entry>> {
    let mut pending = vec![(root.to_path_buf(), String::new())];
    let mut files = Vec::new();
    let mut total = 0;
    while let Some((directory, prefix)) = pending.pop() {
        for item in fs::read_dir(directory)? {
            let item = item?;
            let name = item.file_name();
            let name = name.to_str().ok_or("Artifact name is not UTF-8")?;
            if name.contains([':', '/', '\\', '\0']) {
                return Err("Artifacts require exact relative POSIX paths".into());
            }
            let name = format!("{prefix}{name}");
            let path = item.path();
            let (file, identity) = open_plain(&path)?;
            if identity.is_directory() {
                // Hold each ancestor open before enumerating it and while reopening its files.
                directories.push(file);
                pending.push((path, format!("{name}/")));
                continue;
            }
            total += identity.size;
            if total > limit {
                return Err(format!(
                    "Guest artifact inputs: {total} bytes exceed the {limit}-byte limit while counting {name:?}; retain deliverables and diagnostics only"
                )
                .into());
            }
            files.push(Entry {
                name,
                path,
                identity,
            });
        }
    }
    files.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(files)
}

fn write_archive(files: &[Entry], output: impl Write, limit: u64, scope: &str) -> Check<Archive> {
    let mut zip = ZipWriter::new(output, limit, "Guest artifact exceeds size limit");
    zip.comment(format!("vm-runner-artifacts-v2:{scope}"))?;
    for entry in files {
        entry.copy_to(&mut zip)?;
    }
    let (bytes, sha256) = zip.finish()?;
    for entry in files {
        entry.open()?;
    }
    Ok(Archive { bytes, sha256 })
}

fn accept_cached_archive(output: &Path, cached: (File, Identity), archive: &Archive) -> Check<()> {
    let mismatch = "Artifact cache bytes or ownership changed";
    let (file, before) = cached;
    if before.is_directory()
        || before.size != archive.bytes
        || DigestReader::new(&file, archive.bytes)
            .finish()
            .map_err(|_| mismatch)?
            != archive.sha256
        || Identity::read(&file)? != before
        || open_plain(output)?.1 != before
    {
        return Err(mismatch.into());
    }
    Ok(())
}

pub(super) fn archive(root: &Path, output: &Path, limit: u64) -> Check<Option<Archive>> {
    if !(1..=MAXIMUM_BYTES).contains(&limit) {
        return Err("Invalid guest artifact size limit".into());
    }
    let root = verbatim(root)?;
    let output = verbatim(output)?;
    let parent = root.parent().ok_or("Expected an artifact root parent")?;
    if output.parent() != Some(parent) || root.as_os_str().eq_ignore_ascii_case(output.as_os_str())
    {
        return Err("Artifact root and archive must be distinct siblings".into());
    }
    let mut directories = match pin_directories(&root, parent) {
        Ok(directories) => directories,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let files = inventory(&root, limit, &mut directories)?;
    if files.is_empty() {
        return Ok(None);
    }

    let root_name = root.to_str().ok_or("Invalid artifact root")?;
    let output_name = output.to_str().ok_or("Invalid artifact path")?;
    let scope = hex_digest(&Sha256::digest(
        format!("{root_name}\0{output_name}").as_bytes(),
    ));
    // Pin an existing archive against writes and deletion while reproducing its digest.
    if let Ok(cached) = open_plain(&output)
        && !cached.1.is_directory()
    {
        let result = write_archive(&files, io::sink(), limit, &scope)?;
        accept_cached_archive(&output, cached, &result)?;
        return Ok(Some(result));
    }

    let stage = tempfile::Builder::new()
        .prefix(".artifact-")
        .tempdir_in(parent)?;
    let staged = stage.path().join("pending");
    let stream = File::options().write(true).create_new(true).open(&staged)?;
    let result = write_archive(&files, &stream, limit, &scope)?;
    if stream.metadata()?.len() != result.bytes {
        return Err("Guest artifact archive size changed during collection".into());
    }
    drop(stream);

    match fs::hard_link(&staged, &output) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            accept_cached_archive(&output, open_plain(&output)?, &result)?;
        }
        Err(error) => return Err(format!("Cannot publish guest artifact ZIP: {error}").into()),
    }
    Ok(Some(result))
}

pub(super) fn read_chunks(
    job: &Path,
    size: u64,
    mut offset: u64,
    count: u64,
    mut output: impl Write,
) -> Check<()> {
    if !(1..=MAXIMUM_BYTES).contains(&size)
        || offset >= size
        || !offset.is_multiple_of(WINDOWS_ARTIFACT_CHUNK_BYTES)
        || !(1..=WINDOWS_ARTIFACT_CHUNKS_PER_REQUEST).contains(&count)
        || count > (size - offset).div_ceil(WINDOWS_ARTIFACT_CHUNK_BYTES)
    {
        return Err("Invalid guest artifact chunk range".into());
    }
    let job = verbatim(job)?;
    let _directories = pin_directories(&job, &job)?;
    let (mut archive, before) = open_plain(&job.join("artifacts.zip"))?;
    if before.is_directory() || before.links != 1 {
        return Err("Expected an ordinary guest artifact archive without links".into());
    }
    if before.size != size {
        return Err("Guest artifact archive size changed".into());
    }
    archive.seek(SeekFrom::Start(offset))?;
    let chunk_bytes = usize::try_from((size - offset).min(WINDOWS_ARTIFACT_CHUNK_BYTES))?;
    let mut buffer = vec![0; chunk_bytes + chunk_bytes.div_ceil(3) * 4 + 1];
    let (data, encoded) = buffer.split_at_mut(chunk_bytes);
    for _ in 0..count {
        let bytes = (size - offset).min(WINDOWS_ARTIFACT_CHUNK_BYTES);
        let data = &mut data[..usize::try_from(bytes)?];
        archive.read_exact(data)?;
        let length = STANDARD.encode_slice(data, encoded)?;
        encoded[length] = b'\n';
        output.write_all(&encoded[..=length])?;
        offset += bytes;
    }
    if Identity::read(&archive)? != before {
        return Err("Guest artifact archive changed during chunk read".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_bounded_batches_with_exact_base64_framing() {
        let job = tempfile::tempdir().unwrap();
        let archive = job.path().join("artifacts.zip");
        let chunk_bytes = WINDOWS_ARTIFACT_CHUNK_BYTES as usize;
        let mut data: Vec<_> = (0..4)
            .flat_map(|byte| std::iter::repeat_n(byte, chunk_bytes))
            .collect();
        let tail = [0x00, 0xff, b'\n', 0x17];
        data.extend_from_slice(&tail);
        fs::write(&archive, &data).unwrap();

        for (offset, count) in [(0, 4), (3 * chunk_bytes, 2), (4 * chunk_bytes, 1)] {
            let mut reply = Vec::new();
            read_chunks(
                job.path(),
                data.len() as u64,
                offset as u64,
                count as u64,
                &mut reply,
            )
            .unwrap();
            let mut expected = Vec::new();
            for chunk in
                data[offset..(offset + count * chunk_bytes).min(data.len())].chunks(chunk_bytes)
            {
                writeln!(expected, "{}", STANDARD.encode(chunk)).unwrap();
            }
            assert_eq!(reply, expected);
        }

        let size = data.len() as u64;
        for (size, offset, count) in [
            (0, 0, 1),
            (MAXIMUM_BYTES + 1, 0, 1),
            (size, 0, 0),
            (size, 0, 5),
            (size, 0, u64::MAX),
            (size, 1, 1),
            (size, 4 * WINDOWS_ARTIFACT_CHUNK_BYTES, 2),
            (size, 5 * WINDOWS_ARTIFACT_CHUNK_BYTES, 1),
            (size, u64::MAX, 1),
        ] {
            let mut reply = Vec::new();
            let error = read_chunks(job.path(), size, offset, count, &mut reply).unwrap_err();
            assert_eq!(error.to_string(), "Invalid guest artifact chunk range");
            assert!(reply.is_empty());
        }

        fs::write(archive, &data[..chunk_bytes]).unwrap();
        let mut reply = Vec::new();
        let error = read_chunks(job.path(), size, 0, 1, &mut reply).unwrap_err();
        assert_eq!(error.to_string(), "Guest artifact archive size changed");
        assert!(reply.is_empty());
    }

    #[test]
    fn refuses_a_hard_linked_archive_and_pins_its_ancestors_during_readback() {
        struct RenameDuringWrite<'a> {
            directory: &'a Path,
            replacement: &'a Path,
        }

        impl Write for RenameDuringWrite<'_> {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                assert!(fs::rename(self.directory, self.replacement).is_err());
                Ok(data.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("work");
        let job = directory.join("job");
        let archive = job.join("artifacts.zip");
        fs::create_dir_all(&job).unwrap();
        fs::write(&archive, b"a").unwrap();
        let alias = root.path().join("alias.zip");
        fs::hard_link(&archive, &alias).unwrap();
        let mut reply = Vec::new();
        let error = read_chunks(&job, 1, 0, 1, &mut reply).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Expected an ordinary guest artifact archive without links"
        );
        assert!(reply.is_empty());
        fs::remove_file(alias).unwrap();

        let replacement = root.path().join("replacement");
        let data = vec![b'a'; WINDOWS_ARTIFACT_CHUNK_BYTES as usize + 1];
        fs::write(&archive, &data).unwrap();
        read_chunks(
            &job,
            data.len() as u64,
            0,
            2,
            RenameDuringWrite {
                directory: &directory,
                replacement: &replacement,
            },
        )
        .unwrap();
        fs::rename(directory, &replacement).unwrap();
        assert_eq!(
            fs::read(replacement.join("job/artifacts.zip")).unwrap(),
            data
        );
    }

    #[test]
    fn publishes_and_reuses_only_identical_archive_bytes() {
        let job = tempfile::tempdir().unwrap();
        let root = job.path().join("artifacts");
        let output = job.path().join("artifacts.zip");
        fs::create_dir(&root).unwrap();
        assert!(archive(&root, &output, MAXIMUM_BYTES).unwrap().is_none());
        assert!(!output.exists());
        let member = root.join("result.txt");
        fs::write(&member, b"first").unwrap();

        let first = archive(&root, &output, MAXIMUM_BYTES).unwrap().unwrap();
        let bytes = fs::read(&output).unwrap();
        assert_eq!(first.bytes, bytes.len() as u64);
        assert_eq!(first.sha256, hex_digest(&Sha256::digest(&bytes)));
        let mut reply = Vec::new();
        read_chunks(job.path(), first.bytes, 0, 1, &mut reply).unwrap();
        assert_eq!(reply, format!("{}\n", STANDARD.encode(&bytes)).as_bytes());
        let mut zip = zip::ZipArchive::new(io::Cursor::new(&bytes)).unwrap();
        let mut contents = Vec::new();
        zip.by_name("result.txt")
            .unwrap()
            .read_to_end(&mut contents)
            .unwrap();
        assert_eq!(contents, b"first");

        let retry = archive(&root, &output, MAXIMUM_BYTES).unwrap().unwrap();
        assert_eq!(retry.bytes, first.bytes);
        assert_eq!(retry.sha256, first.sha256);
        let too_small = archive(&root, &output, first.bytes - 1).err().unwrap();
        assert!(
            too_small
                .to_string()
                .contains("Guest artifact exceeds size limit")
        );
        assert_eq!(fs::read(&output).unwrap(), bytes);

        fs::remove_file(&output).unwrap();
        let recreated = archive(&root, &output, MAXIMUM_BYTES).unwrap().unwrap();
        assert_eq!(recreated.bytes, first.bytes);
        assert_eq!(recreated.sha256, first.sha256);
        assert_eq!(fs::read(&output).unwrap(), bytes);

        let foreign = job.path().join("foreign.zip");
        fs::write(&foreign, &bytes).unwrap();
        assert!(archive(&root, &foreign, MAXIMUM_BYTES).is_err());
        assert_eq!(fs::read(foreign).unwrap(), bytes);

        fs::write(member, b"other").unwrap();
        let mismatch = archive(&root, &output, MAXIMUM_BYTES).err().unwrap();
        assert_eq!(
            mismatch.to_string(),
            "Artifact cache bytes or ownership changed"
        );
        assert_eq!(fs::read(output).unwrap(), bytes);
    }

    #[test]
    fn rejects_an_archive_from_a_different_job_with_identical_artifacts() {
        let jobs = tempfile::tempdir().unwrap();
        let first = jobs.path().join("first");
        let second = jobs.path().join("second");
        let first_root = first.join("artifacts");
        let second_root = second.join("artifacts");
        fs::create_dir_all(&first_root).unwrap();
        fs::create_dir_all(&second_root).unwrap();
        fs::write(first_root.join("result.txt"), b"same bytes").unwrap();
        fs::hard_link(
            first_root.join("result.txt"),
            second_root.join("result.txt"),
        )
        .unwrap();

        let first_output = first.join("artifacts.zip");
        let second_output = second.join("artifacts.zip");
        archive(&first_root, &first_output, MAXIMUM_BYTES).unwrap();
        let bytes = fs::read(&first_output).unwrap();
        fs::write(&second_output, &bytes).unwrap();

        let mismatch = archive(&second_root, &second_output, MAXIMUM_BYTES)
            .err()
            .unwrap();
        assert_eq!(
            mismatch.to_string(),
            "Artifact cache bytes or ownership changed"
        );
        assert_eq!(fs::read(second_output).unwrap(), bytes);
    }

    #[test]
    fn enforces_input_and_serialized_size_limits_before_publication() {
        let job = tempfile::tempdir().unwrap();
        let root = job.path().join("artifacts");
        let output = job.path().join("artifacts.zip");
        fs::create_dir(&root).unwrap();
        let member = root.join("result.txt");

        fs::write(&member, [0; 4096]).unwrap();
        let input = archive(&root, &output, 4095).err().unwrap();
        assert!(input.to_string().contains("Guest artifact inputs:"));
        assert!(!output.exists());

        fs::write(member, []).unwrap();
        let serialized = archive(&root, &output, 1).err().unwrap();
        assert!(
            serialized
                .to_string()
                .contains("Guest artifact exceeds size limit")
        );
        assert!(!output.exists());
    }

    #[test]
    fn clamps_unrepresentable_windows_timestamps() {
        use std::time::{Duration, UNIX_EPOCH};

        let job = tempfile::tempdir().unwrap();
        let root = job.path().join("artifacts");
        let output = job.path().join("artifacts.zip");
        fs::create_dir(&root).unwrap();
        for (name, time) in [
            ("early.txt", UNIX_EPOCH),
            ("late.txt", UNIX_EPOCH + Duration::from_secs(8_000_000_000)),
        ] {
            File::create(root.join(name))
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(time))
                .unwrap();
        }

        archive(&root, &output, MAXIMUM_BYTES).unwrap().unwrap();
        let mut zip = zip::ZipArchive::new(File::open(output).unwrap()).unwrap();
        for (name, year) in [("early.txt", 1980), ("late.txt", 2107)] {
            assert_eq!(
                zip.by_name(name).unwrap().last_modified().unwrap().year(),
                year
            );
        }
    }
}
