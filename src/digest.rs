//! Compute SHA-256 over the exact declared length of a stream.

use sha2::{Digest, Sha256};
use std::io::{self, Read, Take};

pub(crate) struct DigestReader<R> {
    reader: Take<R>,
    digest: Sha256,
}

impl<R: Read> DigestReader<R> {
    pub(crate) fn new(reader: R, size: u64) -> Self {
        Self {
            reader: reader.take(size),
            digest: Sha256::new(),
        }
    }

    pub(crate) fn finish(mut self) -> io::Result<String> {
        io::copy(&mut self, &mut io::sink())?;
        self.finish_consumed()
    }

    /// Verify EOF after a caller has already copied the declared bytes.
    pub(crate) fn finish_consumed(self) -> io::Result<String> {
        require_exact_end(self.reader)?;
        Ok(hex_digest(&self.digest.finalize()))
    }
}

pub(crate) fn require_exact_end(mut reader: Take<impl Read>) -> io::Result<()> {
    if reader.limit() != 0 || reader.get_mut().read(&mut [0])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file size changed while reading",
        ));
    }
    Ok(())
}

impl<R: Read> Read for DigestReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let size = self.reader.read(bytes)?;
        self.digest.update(&bytes[..size]);
        Ok(size)
    }
}

pub(crate) fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("write to String");
    }
    hex
}
