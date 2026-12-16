//! Stream bounded, deterministic source TAR archives.

use super::Result;
pub(super) use crate::archive_writer::{ArchiveStream, ZipWriter};
use std::io::{self, Read, Write};
use tar::{Builder, EntryType, Header};

const SOURCE_MTIME: u64 = 946_684_800; // 2000-01-01 UTC.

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
        self.0.get_ref().position()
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
