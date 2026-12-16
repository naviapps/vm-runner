//! Read a pin document before exporting Git objects.

use super::{Pin, Result, github_repository};
use crate::receipt::lower_hex;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde_json::Value;
use std::{borrow::Cow, collections::HashSet, fmt, str};

const INVALID: &str = "Source manifest must map HTTPS Git URLs to immutable revisions";
const DUPLICATE: &str = "Duplicate URL in source manifest";
const UNENROLLED: &str = "Source manifest must match the enrolled GitHub repositories";

pub(super) fn read(bytes: &[u8], enrolled: Option<&HashSet<String>>) -> Result<Vec<Pin>> {
    struct PinMap;

    impl<'de> Visitor<'de> for PinMap {
        type Value = Vec<(String, Value)>;

        fn expecting(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
            output.write_str(INVALID)
        }

        fn visit_map<A: MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut pins = Vec::new();
            let mut seen = HashSet::new();
            while let Some(url) = map.next_key::<String>()? {
                if !seen.insert(url.clone()) {
                    return Err(de::Error::custom(DUPLICATE));
                }
                pins.push((url, map.next_value()?));
            }
            Ok(pins)
        }
    }

    let text = decode(bytes).map_err(|_| INVALID)?;
    let mut json = serde_json::Deserializer::from_str(&text);
    let pins = json.deserialize_map(PinMap).map_err(|error| {
        if error.to_string().starts_with(DUPLICATE) {
            DUPLICATE
        } else {
            INVALID
        }
    })?;
    json.end().map_err(|_| INVALID)?;
    if pins.is_empty() {
        return Err(INVALID.into());
    }
    if let Some(enrolled) = enrolled
        && (pins.len() != enrolled.len()
            || pins
                .iter()
                .any(|(url, _)| github_repository(url).is_none_or(|name| !enrolled.contains(name))))
    {
        return Err(UNENROLLED.into());
    }
    pins.into_iter()
        .map(|(url, revision)| {
            let Value::String(revision) = revision else {
                return Err(INVALID.into());
            };
            if !valid_url(&url) || !lower_hex(&revision, &[40]) {
                return Err(INVALID.into());
            }
            Ok(Pin {
                repository: github_repository(&url).unwrap_or(&url).to_owned(),
                revision,
                url,
            })
        })
        .collect()
}

pub(super) fn valid_url(url: &str) -> bool {
    let Some((authority, path)) = url
        .strip_prefix("https://")
        .and_then(|value| value.split_once('/'))
    else {
        return false;
    };
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(host, port)| (host, Some(port)));
    let host_character = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    host.len() <= 253
        && host.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().is_some_and(host_character)
                && bytes.last().is_some_and(host_character)
                && bytes
                    .iter()
                    .all(|byte| *byte == b'-' || host_character(byte))
        })
        && port.is_none_or(|port| {
            !port.starts_with('0')
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 443)
        })
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && !part.eq_ignore_ascii_case(".git")
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte))
        })
}

fn decode(bytes: &[u8]) -> Result<Cow<'_, str>> {
    // Match the UTF encodings accepted by the host's previous JSON byte reader.
    let (width, big_endian, content) = match bytes {
        [0, 0, 0xfe, 0xff, content @ ..] => (4, true, content),
        [0xff, 0xfe, 0, 0, content @ ..] => (4, false, content),
        [0xfe, 0xff, content @ ..] => (2, true, content),
        [0xff, 0xfe, content @ ..] => (2, false, content),
        [0xef, 0xbb, 0xbf, content @ ..] => return Ok(str::from_utf8(content)?.into()),
        [0, 0, _, _, ..] => (4, true, bytes),
        [_, 0, 0, 0, ..] => (4, false, bytes),
        [0, _, ..] => (2, true, bytes),
        [_, 0, ..] => (2, false, bytes),
        _ => return Ok(str::from_utf8(bytes)?.into()),
    };
    if !content.len().is_multiple_of(width) {
        return Err(INVALID.into());
    }
    let mut decoded = String::new();
    if width == 2 {
        let units = content.as_chunks().0.iter().copied().map(if big_endian {
            u16::from_be_bytes
        } else {
            u16::from_le_bytes
        });
        for scalar in char::decode_utf16(units) {
            decoded.push(scalar?);
        }
    } else {
        let codepoints = content.as_chunks().0.iter().copied().map(if big_endian {
            u32::from_be_bytes
        } else {
            u32::from_le_bytes
        });
        for codepoint in codepoints {
            decoded.push(char::from_u32(codepoint).ok_or(INVALID)?);
        }
    }
    Ok(decoded.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_only_canonical_https_origins() {
        for url in [
            "https://example.org/team/source.git",
            "https://git-1.example.org:8443/team/_Source~1",
            "https://example.org:65535/r",
        ] {
            assert!(valid_url(url), "{url:?}");
        }
        for url in [
            "http://example.org/r",
            "https://Example.org/r",
            "https://example.org./r",
            "https://-example.org/r",
            "https://operator@example.org/r",
            "https://example.org:0/r",
            "https://example.org:0443/r",
            "https://example.org:443/r",
            "https://example.org:65536/r",
            "https://example.org//r",
            "https://example.org/r/",
            "https://example.org/a/../r",
            "https://example.org/.GiT/r",
            "https://example.org/r?main",
            "https://example.org/r#branch",
            "https://example.org/r%2fs",
            "https://example.org/r;comment",
            "https://example.org/r\"x",
            "https://example.org/r\\x",
            "https://example.org/r\nkey=value",
        ] {
            assert!(!valid_url(url), "{url:?}");
        }
    }
}
