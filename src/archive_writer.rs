//! Stream bounded archives and hash the exact bytes written.

use crate::{Check, digest::hex_digest};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use zip::write::{SimpleFileOptions, StreamWriter};

pub(crate) const MAXIMUM_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const WINDOWS_ARTIFACT_CHUNK_BYTES: u64 = 1024 * 1024;
pub(crate) const WINDOWS_ARTIFACT_CHUNKS_PER_REQUEST: u64 = 4;

pub(crate) struct ArchiveStream<W> {
    output: W,
    limit: u64,
    limit_error: &'static str,
    bytes: u64,
    digest: Sha256,
}

impl<W: Write> ArchiveStream<W> {
    pub(crate) fn new(output: W, limit: u64, limit_error: &'static str) -> Self {
        Self {
            output,
            limit,
            limit_error,
            bytes: 0,
            digest: Sha256::new(),
        }
    }

    #[cfg(not(windows))]
    pub(crate) fn position(&self) -> u64 {
        self.bytes
    }

    pub(crate) fn finish(mut self) -> Check<(u64, String)> {
        self.flush()?;
        Ok((self.bytes, hex_digest(&self.digest.finalize())))
    }
}

impl<W: Write> Write for ArchiveStream<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() as u64 > self.limit - self.bytes {
            return Err(io::Error::other(self.limit_error));
        }
        let count = self.output.write(data)?;
        self.bytes += count as u64;
        self.digest.update(&data[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

pub(crate) struct ZipWriter<W: Write>(zip::ZipWriter<StreamWriter<ArchiveStream<W>>>);

impl<W: Write> ZipWriter<W> {
    pub(crate) fn new(output: W, limit: u64, limit_error: &'static str) -> Self {
        Self(zip::ZipWriter::new_stream(ArchiveStream::new(
            output,
            limit,
            limit_error,
        )))
    }

    #[cfg(not(windows))]
    fn source_time() -> Check<zip::DateTime> {
        Ok(zip::DateTime::from_date_and_time(2000, 1, 1, 0, 0, 0)?)
    }

    fn options(mode: u32, modified: zip::DateTime) -> SimpleFileOptions {
        SimpleFileOptions::default()
            .last_modified_time(modified)
            .unix_permissions(mode)
    }

    #[cfg(not(windows))]
    pub(crate) fn directory(&mut self, path: &str, mode: u32) -> Check<()> {
        self.0
            .add_directory(path, Self::options(mode, Self::source_time()?))?;
        Ok(())
    }

    #[cfg(not(windows))]
    pub(crate) fn file(&mut self, path: &str, mode: u32, source: impl Read) -> Check<u64> {
        self.file_with_time(path, mode, Self::source_time()?, source)
    }

    pub(crate) fn file_with_time(
        &mut self,
        path: &str,
        mode: u32,
        modified: zip::DateTime,
        mut source: impl Read,
    ) -> Check<u64> {
        let options =
            Self::options(mode, modified).compression_method(zip::CompressionMethod::Deflated);
        self.0.start_file(path, options)?;
        Ok(io::copy(&mut source, &mut self.0)?)
    }

    #[cfg(not(windows))]
    pub(crate) fn stored_file(
        &mut self,
        path: &str,
        size: u64,
        mut source: impl Read,
    ) -> Check<u64> {
        let options = Self::options(0o600, Self::source_time()?)
            .compression_method(zip::CompressionMethod::Stored)
            .large_file(size >= u32::MAX.into());
        self.0.start_file(path, options)?;
        Ok(io::copy(&mut source, &mut self.0)?)
    }

    #[cfg(windows)]
    pub(crate) fn comment(&mut self, comment: String) -> Check<()> {
        Ok(self.0.set_comment(comment)?)
    }

    pub(crate) fn finish(self) -> Check<(u64, String)> {
        self.0.finish()?.into_inner().finish()
    }
}
