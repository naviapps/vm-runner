//! Stream bounded, deterministic archives and hash the bytes written.

use super::{Result, hex_digest};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use tar::{Builder, EntryType, Header};
use zip::write::{SimpleFileOptions, StreamWriter};

const SOURCE_MTIME: u64 = 946_684_800; // 2000-01-01 UTC, representable in ZIP.

pub(super) struct ArchiveStream<W> {
    output: W,
    limit: u64,
    limit_error: &'static str,
    bytes: u64,
    digest: Sha256,
}

impl<W: Write> ArchiveStream<W> {
    pub(super) fn new(output: W, limit: u64, limit_error: &'static str) -> Self {
        Self {
            output,
            limit,
            limit_error,
            bytes: 0,
            digest: Sha256::new(),
        }
    }

    pub(super) fn finish(mut self) -> Result<(u64, String)> {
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

fn header(kind: EntryType, mode: u32, size: u64) -> Header {
    let mut header = Header::new_ustar();
    header.set_entry_type(kind);
    header.set_mode(mode);
    header.set_size(size);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(SOURCE_MTIME);
    header
}

pub(super) struct TarWriter<W: Write>(Builder<ArchiveStream<W>>);

impl<W: Write> TarWriter<W> {
    pub(super) fn new(output: W, limit: u64) -> Self {
        Self(Builder::new(ArchiveStream::new(
            output,
            limit,
            "Source archive exceeds size limit",
        )))
    }

    pub(super) fn directory(&mut self, path: &str, mode: u32) -> io::Result<()> {
        self.0.append_data(
            &mut header(EntryType::Directory, mode, 0),
            path,
            io::empty(),
        )
    }

    pub(super) fn file(
        &mut self,
        path: &str,
        mode: u32,
        size: u64,
        source: impl Read,
    ) -> io::Result<()> {
        self.0
            .append_data(&mut header(EntryType::Regular, mode, size), path, source)
    }

    pub(super) fn position(&self) -> u64 {
        self.0.get_ref().bytes
    }

    pub(super) fn link(&mut self, path: &str, target: &[u8]) -> io::Result<()> {
        let mut link = header(EntryType::Symlink, 0o777, 0);
        if target.len() <= 100 {
            link.set_link_name_literal(target)?;
            self.0.append_data(&mut link, path, io::empty())
        } else {
            // Keep both names in one PAX header for native TAR readers.
            self.0
                .append_pax_extensions([("path", path.as_bytes()), ("linkpath", target)])?;
            link.set_path("source/pax-link")?;
            // BSD tar needs a nonempty legacy field before applying linkpath.
            link.set_link_name_literal(b".")?;
            link.set_cksum();
            self.0.append(&link, io::empty())
        }
    }

    pub(super) fn finish(self) -> Result<(u64, String)> {
        self.0.into_inner()?.finish()
    }
}

pub(super) struct ZipWriter<W: Write>(zip::ZipWriter<StreamWriter<ArchiveStream<W>>>);

impl<W: Write> ZipWriter<W> {
    pub(super) fn new(output: W, limit: u64, limit_error: &'static str) -> Self {
        Self(zip::ZipWriter::new_stream(ArchiveStream::new(
            output,
            limit,
            limit_error,
        )))
    }

    fn options(mode: u32) -> Result<SimpleFileOptions> {
        Ok(SimpleFileOptions::default()
            .last_modified_time(zip::DateTime::from_date_and_time(2000, 1, 1, 0, 0, 0)?)
            .unix_permissions(mode))
    }

    pub(super) fn directory(&mut self, path: &str, mode: u32) -> Result<()> {
        self.0.add_directory(path, Self::options(mode)?)?;
        Ok(())
    }

    pub(super) fn file(&mut self, path: &str, mode: u32, mut source: impl Read) -> Result<u64> {
        let options = Self::options(mode)?.compression_method(zip::CompressionMethod::Deflated);
        self.0.start_file(path, options)?;
        Ok(io::copy(&mut source, &mut self.0)?)
    }

    pub(super) fn stored_file(
        &mut self,
        path: &str,
        size: u64,
        mut source: impl Read,
    ) -> Result<u64> {
        let options = Self::options(0o600)?
            .compression_method(zip::CompressionMethod::Stored)
            .large_file(size >= u32::MAX.into());
        self.0.start_file(path, options)?;
        Ok(io::copy(&mut source, &mut self.0)?)
    }

    pub(super) fn finish(self) -> Result<(u64, String)> {
        self.0.finish()?.into_inner().finish()
    }
}
