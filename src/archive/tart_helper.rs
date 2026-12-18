use super::Result;
use std::fs::File;
use std::io::{BufReader, Read};

const INVALID: &str = "expected an ARM64 macOS vm-runner-receipt executable";

fn words<const N: usize>(input: &mut impl Read) -> Result<[u32; N]> {
    let mut words = [0; N];
    for word in &mut words {
        let mut bytes = [0; 4];
        input.read_exact(&mut bytes).map_err(|_| INVALID)?;
        *word = u32::from_le_bytes(bytes);
    }
    Ok(words)
}

pub(super) fn validate(file: File, os_major: u64) -> Result<()> {
    let size = file.metadata()?.len();
    let mut input = BufReader::new(file);
    let [magic, cpu, _, kind, count, mut remaining, _, _] = words(&mut input)?;
    // MH_MAGIC_64, CPU_TYPE_ARM64 and MH_EXECUTE.
    if (magic, cpu, kind) != (0xfeedfacf, 0x0100000c, 2)
        || 32 + u64::from(remaining) > size
        || count > remaining / 8
    {
        return Err(INVALID.into());
    }

    let mut minimum = None;
    for _ in 0..count {
        if remaining < 8 {
            return Err(INVALID.into());
        }
        let [command, length] = words(&mut input)?;
        if length < 8 || length % 8 != 0 || length > remaining {
            return Err(INVALID.into());
        }
        let read = match command {
            0x32 if length >= 24 && minimum.is_none() => {
                // LC_BUILD_VERSION must name PLATFORM_MACOS.
                let [platform, version] = words(&mut input)?;
                if platform != 1 {
                    return Err(INVALID.into());
                }
                minimum = Some(version);
                16
            }
            0x24 if length == 16 && minimum.is_none() => {
                // LC_VERSION_MIN_MACOSX also appears in older executables.
                let [version] = words(&mut input)?;
                minimum = Some(version);
                12
            }
            0x32 | 0x24 => return Err(INVALID.into()),
            _ => 8,
        };
        input.seek_relative(i64::from(length - read))?;
        remaining -= length;
    }

    let minimum = minimum
        .filter(|&version| version != 0 && remaining == 0)
        .ok_or(INVALID)?;
    if u64::from(minimum) > os_major.saturating_mul(1 << 16) {
        let (major, minor, patch) = (minimum >> 16, (minimum >> 8) & 0xff, minimum & 0xff);
        return Err(
            format!("requires macOS {major}.{minor}.{patch}, beyond profile {os_major}").into(),
        );
    }
    Ok(())
}
