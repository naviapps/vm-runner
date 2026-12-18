//! Stage and inspect the raw TAR used for a sealed Tart source upload.

use super::trees::{Member, Members, resolve_links, validate_link_target};
use super::{
    Kind, MAXIMUM_BYTES, Paths, Result, capture_file, file_identity, private_file, staged_identity,
};
use rustix::fs::{Mode, fstat};
use serde_json::Value;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, Read, Seek};
use std::path::Path;
use std::str;
use tar::Header;

const BLOCK: u64 = 512;

pub(crate) fn stage(source: &Path, destination: &Path, expected: Option<&str>) -> Result<Value> {
    let path_error = "Expected an absolute Tart source staging file";
    let parent = destination
        .parent()
        .filter(|path| path.is_absolute())
        .ok_or(path_error)?;
    let name = destination.file_name().ok_or(path_error)?;
    let (mut receipt, file) =
        private_file::publish(parent, name, Mode::RUSR, "Tart source", |file| {
            let receipt = capture_file(source, u64::MAX, file).map_err(|error| {
                let diagnostic = error.to_string();
                format!(
                    "Tart source archive: {}",
                    diagnostic
                        .strip_prefix("Input capture ")
                        .unwrap_or(&diagnostic)
                )
            })?;
            if receipt["bytes"].as_u64() == Some(0) {
                return Err("Tart source archive must be a nonempty regular file".into());
            }
            let digest = receipt["sha256"]
                .as_str()
                .ok_or("Missing captured SHA-256")?;
            if let Some(expected) = expected
                && expected != digest
            {
                return Err(format!(
                    "Tart source SHA-256 differs: expected {expected}, staged {digest}"
                )
                .into());
            }
            Ok(receipt)
        })?;
    receipt["stagedIdentity"] = staged_identity(&fstat(&file)?)?;
    Ok(receipt)
}

fn octal(field: &[u8]) -> Result<u64> {
    let invalid = "Invalid Tart source TAR number";
    let start = field.iter().position(|byte| *byte != b' ').ok_or(invalid)?;
    let field = &field[start..];
    let end = field
        .iter()
        .position(|byte| matches!(byte, b' ' | 0))
        .unwrap_or(field.len());
    if end == 0
        || !field[..end].iter().all(|byte| matches!(byte, b'0'..=b'7'))
        || field[end..].iter().any(|byte| !matches!(byte, b' ' | 0))
    {
        return Err(invalid.into());
    }
    Ok(u64::from_str_radix(str::from_utf8(&field[..end])?, 8).map_err(|_| invalid)?)
}

fn entry_size(header: &Header) -> Result<u64> {
    let size = &header.as_old().size;
    match size {
        [0x80, 0, 0, 0, rest @ ..] => Ok(u64::from_be_bytes(*rest)),
        [first, ..] if first & 0x80 != 0 => Err("Invalid Tart source TAR size".into()),
        _ => octal(size),
    }
}

fn validate_header(header: &Header) -> Result<()> {
    if header.as_ustar().is_none() && header.as_gnu().is_none() {
        return Err("Tart sources require an uncompressed USTAR or GNU TAR".into());
    }
    let bytes = header.as_bytes();
    let expected = octal(&bytes[148..156])?;
    let sum = bytes[..148]
        .iter()
        .chain(&bytes[156..])
        .map(|byte| u64::from(*byte))
        .sum::<u64>()
        + 8 * u64::from(b' ');
    if sum != expected {
        return Err("Tart source TAR header checksum mismatch".into());
    }
    Ok(())
}

fn require_zeros(mut input: impl Read, mut bytes: u64, message: &'static str) -> Result<()> {
    let mut buffer = [0; 8192];
    while bytes > 0 {
        let chunk = bytes.min(buffer.len() as u64) as usize;
        input
            .read_exact(&mut buffer[..chunk])
            .map_err(|_| message)?;
        if buffer[..chunk].iter().any(|byte| *byte != 0) {
            return Err(message.into());
        }
        bytes -= chunk as u64;
    }
    Ok(())
}

#[derive(Default)]
struct Extensions {
    path: Option<String>,
    target: Option<String>,
    size: Option<u64>,
    format: Option<u8>,
}

fn decimal(bytes: &[u8]) -> Result<u64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err("Invalid Tart source PAX number".into());
    }
    Ok(str::from_utf8(bytes)?.parse()?)
}

impl Extensions {
    fn pax(&mut self, mut data: &[u8]) -> Result<()> {
        let invalid = "Malformed Tart source PAX metadata";
        let mut keys = HashSet::new();
        while !data.is_empty() {
            let split = data.iter().position(|byte| *byte == b' ').ok_or(invalid)?;
            let length = usize::try_from(decimal(&data[..split])?)?;
            let record = data
                .get(split + 1..length)
                .and_then(|record| record.strip_suffix(b"\n"))
                .ok_or(invalid)?;
            let equals = record
                .iter()
                .position(|byte| *byte == b'=')
                .ok_or(invalid)?;
            let (key, value) = (&record[..equals], &record[equals + 1..]);
            if !keys.insert(key) {
                return Err("Duplicate Tart source PAX metadata".into());
            }
            match key {
                b"path" => self.path = Some(str::from_utf8(value)?.to_owned()),
                b"linkpath" => self.target = Some(str::from_utf8(value)?.to_owned()),
                b"size" => self.size = Some(decimal(value)?),
                b"atime" | b"ctime" | b"mtime" | b"uid" | b"gid" | b"uname" | b"gname"
                | b"comment" => (),
                _ => return Err("Unsupported Tart source PAX metadata".into()),
            }
            data = &data[length..];
        }
        Ok(())
    }

    fn read(&mut self, kind: u8, size: u64, mut input: impl Read) -> Result<()> {
        let format = if kind == b'x' { b'x' } else { b'L' };
        if self
            .format
            .is_some_and(|previous| previous != format || previous == b'x')
        {
            return Err("Conflicting Tart source TAR extension headers".into());
        }
        self.format = Some(format);
        if size == 0 || size > MAXIMUM_BYTES {
            return Err("Invalid Tart source TAR extension size".into());
        }
        let mut data = vec![0; size as usize];
        input.read_exact(&mut data)?;
        if kind == b'x' {
            return self.pax(&data);
        }

        let value = data
            .strip_suffix(b"\0")
            .filter(|value| !value.is_empty() && !value.contains(&0))
            .ok_or("Malformed Tart source GNU long name")?;
        let field = if kind == b'L' {
            &mut self.path
        } else {
            &mut self.target
        };
        if field.replace(str::from_utf8(value)?.to_owned()).is_some() {
            return Err("Duplicate Tart source GNU long name".into());
        }
        Ok(())
    }

    fn member(self, header: &Header, kind: u8, size: u64, offset: u64) -> Result<(String, Member)> {
        if !matches!(kind, b'0' | b'2' | b'5') {
            return Err(
                "Tart sources require ordinary files, directories, or symbolic links".into(),
            );
        }
        if self.size.is_some_and(|pax_size| pax_size != size) {
            return Err("Tart source PAX size differs from its TAR header".into());
        }
        let raw_target = header.link_name_bytes();
        if kind != b'2' && (self.target.is_some() || raw_target.is_some()) {
            return Err("Unexpected link target on a Tart source TAR member".into());
        }
        let path = match self.path {
            Some(path) => path,
            None => String::from_utf8(header.path_bytes().into_owned())?,
        };
        match (kind, size) {
            (b'0', _) => {
                let mode = u32::try_from(octal(&header.as_old().mode)?)?;
                Ok((path, Member::File { size, offset, mode }))
            }
            (b'5', 0) => Ok((
                path.strip_suffix('/').unwrap_or(&path).to_owned(),
                Member::Directory,
            )),
            (b'2', 0) => {
                let raw = raw_target.ok_or("Missing Tart source TAR link target")?;
                let target = match self.target {
                    Some(target) => target,
                    None => String::from_utf8(raw.into_owned())?,
                };
                validate_link_target(&target)?;
                Ok((
                    path,
                    Member::Symlink {
                        target,
                        destination: String::new(),
                    },
                ))
            }
            _ => Err("Tart source TAR directory or symbolic link cannot carry data".into()),
        }
    }
}

fn scan(mut input: BufReader<&File>, bytes: u64) -> Result<Members> {
    if !bytes.is_multiple_of(BLOCK) || bytes < BLOCK * 2 {
        return Err("Tart sources require a complete uncompressed TAR".into());
    }
    let mut paths = Paths::default();
    let mut members = Members::new();
    let mut extensions = Extensions::default();
    let mut offset = 0;
    let mut inventory_bytes = 0;
    loop {
        if bytes - offset < BLOCK {
            return Err("Missing Tart source TAR end marker".into());
        }
        let mut block = [0; BLOCK as usize];
        input
            .read_exact(&mut block)
            .map_err(|_| "Missing Tart source TAR end marker")?;
        offset += BLOCK;
        if block.iter().all(|byte| *byte == 0) {
            if extensions.format.is_some() {
                return Err("Tart source TAR extension has no member".into());
            }
            if bytes - offset < BLOCK {
                return Err("Missing Tart source TAR end marker".into());
            }
            require_zeros(
                &mut input,
                bytes - offset,
                "Invalid Tart source TAR end marker or trailing bytes",
            )?;
            break;
        }

        let header = Header::from_byte_slice(&block);
        validate_header(header)?;
        let size = entry_size(header)?;
        let kind = header.as_old().linkflag[0];
        let padding = (BLOCK - size % BLOCK) % BLOCK;
        let end = offset
            .checked_add(size)
            .filter(|end| end.checked_add(padding).is_some_and(|next| next <= bytes))
            .ok_or("Tart source TAR member or padding extends beyond the archive")?;
        if matches!(kind, b'x' | b'L' | b'K') {
            extensions.read(kind, size, &mut input)?;
        } else {
            let (path, member) =
                std::mem::take(&mut extensions).member(header, kind, size, offset)?;
            // Include per-entry overhead so many tiny paths also count against the limit.
            inventory_bytes += path.len() as u64 + 12;
            if let Member::Symlink { target, .. } = &member {
                inventory_bytes += target.len() as u64;
            }
            if inventory_bytes > MAXIMUM_BYTES {
                return Err("Tart source TAR member inventory exceeds size limit".into());
            }
            paths.add(&path, matches!(member, Member::Directory), Kind::Tar)?;
            members.insert(path, member);
            if size != 0 {
                // Keep the buffered bytes when the next header is nearby.
                input.seek_relative(i64::try_from(size)?)?;
            }
        }
        require_zeros(
            &mut input,
            padding,
            "Invalid Tart source TAR member padding",
        )?;
        offset = end + padding;
    }
    resolve_links(&mut members)?;
    Ok(members)
}

pub(crate) fn read(mut input: File) -> Result<impl serde::Serialize> {
    let before = input.metadata()?;
    if !before.is_file() {
        return Err("Tart source TAR must be an ordinary file".into());
    }
    input.rewind()?;
    let members = scan(BufReader::new(&input), before.len())?;
    if file_identity(&input.metadata()?) != file_identity(&before) {
        return Err("Tart source TAR changed during validation".into());
    }
    Ok(members)
}
