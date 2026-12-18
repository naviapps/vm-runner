//! Capture and restore gzip files inside owned workspaces.

use super::{
    CHANGED_INPUT, FileIdentity, INVALID_INPUT, Result, file_identity, new_private_file,
    open_file_at, open_root, with_capture_file,
};
use crate::archive_writer::ArchiveStream;
use crate::digest::DigestReader;
use flate2::bufread::GzDecoder;
use flate2::{Compression, GzBuilder};
use rustix::fs::{AtFlags, Mode, RenameFlags, fchmod, fstat, renameat_with, unlinkat};
use rustix::process::geteuid;
use serde_json::{Value, json};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;

const BUFFER_BYTES: usize = 128 * 1024;
const SIZE_MISMATCH: &str = "Expanded gzip size differs from the expected size";

fn file_path(path: &Path) -> Result<(&Path, &OsStr)> {
    let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
        return Err("Gzip paths must name absolute files".into());
    };
    if !directory.is_absolute() {
        return Err("Gzip paths must name absolute files".into());
    }
    Ok((directory, name))
}

fn next_member(input: &mut impl BufRead) -> io::Result<bool> {
    // Allow zero padding between members and after the last trailer.
    loop {
        let bytes = input.fill_buf()?;
        if bytes.is_empty() {
            return Ok(false);
        }
        let padding = bytes.iter().position(|&byte| byte != 0);
        let length = padding.unwrap_or(bytes.len());
        input.consume(length);
        if padding.is_some() {
            return Ok(true);
        }
    }
}

fn expand(mut input: impl BufRead, output: &mut File, size: u64, sha256: &str) -> Result<()> {
    let mut output = BufWriter::with_capacity(
        BUFFER_BYTES,
        ArchiveStream::new(output, size, SIZE_MISMATCH),
    );
    loop {
        let mut member = GzDecoder::new(&mut input);
        let remaining = size - output.get_ref().position();
        io::copy(&mut member.by_ref().take(remaining), &mut output)?;
        // Reading after the declared size checks the trailer and detects any extra byte.
        if member.read(&mut [0])? != 0 {
            return Err(SIZE_MISMATCH.into());
        }
        output.flush()?;
        if !next_member(&mut input)? {
            break;
        }
    }
    let (actual_size, actual_sha256) = output
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .finish()?;
    if size != actual_size {
        return Err(SIZE_MISMATCH.into());
    }
    if sha256 != actual_sha256 {
        return Err("Expanded gzip SHA-256 differs from the expected digest".into());
    }
    Ok(())
}

pub(crate) fn restore(input: &Path, output: &Path, size: u64, sha256: &str) -> Result<()> {
    let (input_parent, input_name) = file_path(input)?;
    let input = open_file_at(&open_root(input_parent)?, input_name)?;
    if !input.metadata()?.is_file() {
        return Err("Expected an ordinary gzip input file".into());
    }

    publish(output, Mode::RWXU, |staged| {
        expand(
            BufReader::with_capacity(BUFFER_BYTES, input),
            staged,
            size,
            sha256,
        )
    })
}

pub(crate) fn capture(
    input: &Path,
    output: &Path,
    limit: u64,
    expected: FileIdentity,
) -> Result<Value> {
    file_path(input)?;
    let expected_size = expected.2;
    if expected_size == 0 || expected_size > limit {
        return Err("Expected a positive gzip input size within the requested limit".into());
    }
    // Allow expansion for incompressible data, plus the gzip header and trailer.
    let compressed_limit = expected_size
        .checked_add(expected_size.div_ceil(8))
        .and_then(|size| size.checked_add(128))
        .ok_or("Gzip input size limit is too large")?;
    publish(output, Mode::RUSR | Mode::WUSR, |staged| {
        with_capture_file(input, |member| {
            member.require_capture_size(limit, INVALID_INPUT, CHANGED_INPUT)?;
            member.read_checked(CHANGED_INPUT, |size, source| {
                if file_identity(&source.metadata()?) != expected {
                    return Err(CHANGED_INPUT.into());
                }
                let mut reader = DigestReader::new(source, size);
                let stage = ArchiveStream::new(
                    BufWriter::with_capacity(BUFFER_BYTES, staged),
                    compressed_limit,
                    "Gzip output exceeds the compressed size limit",
                );
                let mut encoder = GzBuilder::new()
                    .mtime(0)
                    .operating_system(255)
                    .write(stage, Compression::new(2));
                let mut buffered = BufReader::with_capacity(BUFFER_BYTES, &mut reader);
                io::copy(&mut buffered, &mut encoder)?;
                let sha256 = reader.finish_consumed().map_err(|_| CHANGED_INPUT)?;
                let (_, gzip_sha256) = encoder.finish()?.finish()?;
                Ok(json!({ "bytes": size, "sha256": sha256, "gzipSha256": gzip_sha256 }))
            })
        })
    })
}

fn publish<T>(output: &Path, mode: Mode, write: impl FnOnce(&mut File) -> Result<T>) -> Result<T> {
    let (output_parent, output_name) = file_path(output)?;
    let directory = open_root(output_parent)?;
    let original = fstat(&directory)?;
    if original.st_uid != geteuid().as_raw() || original.st_mode & 0o077 != 0 {
        return Err("Expected a private gzip output directory owned by the current user".into());
    }
    // Keep staging creation, publication and cleanup anchored to the directory descriptor.
    let mut staged = tempfile::Builder::new()
        .prefix(".vm-runner-gzip-")
        .disable_cleanup(true)
        .make_in(output_parent, |path| {
            let name = path.file_name().expect("temporary filename");
            if name == output_name {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            new_private_file(&directory, name)
        })?;
    let staged_name = staged
        .path()
        .file_name()
        .expect("temporary filename")
        .to_owned();
    let result = (|| {
        let receipt = write(staged.as_file_mut())?;
        fchmod(staged.as_file(), mode)?;
        let current = fstat(open_root(output_parent)?)?;
        if (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino) {
            return Err("Gzip output directory changed before publication".into());
        }
        renameat_with(
            &directory,
            &staged_name,
            &directory,
            output_name,
            RenameFlags::NOREPLACE,
        )?;
        Ok(receipt)
    })();
    if result.is_err() {
        unlinkat(&directory, &staged_name, AtFlags::empty())?;
    }
    result
}
