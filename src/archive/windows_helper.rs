//! Admit the reviewed ARM64 console executable before Parallels receives it.

use super::Result;

pub(super) const MAXIMUM_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MINIMUM_BYTES: u64 = 64;

pub(super) fn validate(program: &[u8]) -> Result<()> {
    const INVALID: &str = "Expected a native Windows ARM64 PE32+ console source helper";
    let Some(dos) = program.first_chunk::<64>() else {
        return Err(INVALID.into());
    };
    let offset = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as usize;
    if !dos.starts_with(b"MZ") || offset < dos.len() {
        return Err(INVALID.into());
    }
    let Some((pe, optional_and_sections)) = program
        .get(offset..)
        .and_then(|body| body.split_first_chunk::<24>())
    else {
        return Err(INVALID.into());
    };
    let machine = u16::from_le_bytes([pe[4], pe[5]]);
    let sections = usize::from(u16::from_le_bytes([pe[6], pe[7]]));
    let optional_size = usize::from(u16::from_le_bytes([pe[20], pe[21]]));
    let flags = u16::from_le_bytes([pe[22], pe[23]]);
    if !pe.starts_with(b"PE\0\0")
        || machine != 0xaa64
        || sections == 0
        || flags & 0x2002 != 0x0002 // Executable image, without the DLL flag.
        || optional_size < 112
        || optional_size + 40 * sections > optional_and_sections.len()
    {
        return Err(INVALID.into());
    }
    let optional = &optional_and_sections[..optional_size];
    let magic = u16::from_le_bytes([optional[0], optional[1]]);
    let subsystem = u16::from_le_bytes([optional[68], optional[69]]);
    if magic != 0x20b || subsystem != 3 {
        return Err(INVALID.into());
    }
    Ok(())
}
