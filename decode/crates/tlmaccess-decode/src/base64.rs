//! Standard-alphabet base64 (RFC 4648 section 4), for the 2 jobs of key lines: reading the 1 spelling of a key's text,
//! and writing a fingerprint, and the URL-safe alphabet of its section 5 for the grammar of a console challenge
//! (signin.md). There is no crate for it, because a decoder that runs on what a person signs takes as few dependencies
//! as it can (decode/deny.toml).

/// The base64 of `bytes`, with `=` padding.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .fold(0_u32, |group, byte| (group << 8) | u32::from(*byte))
            << (8 * (3 - chunk.len()));
        // A chunk of n bytes writes n + 1 characters and pads the rest.
        for position in 0..=chunk.len() {
            out.push(symbol(group >> (18 - 6 * position)));
        }
        for _ in chunk.len()..3 {
            out.push('=');
        }
    }
    out
}

/// The base64 of `bytes`, with no padding, which is how `ssh-keygen -l` writes a digest.
pub(crate) fn encode_unpadded(bytes: &[u8]) -> String {
    let mut text = encode(bytes);
    text.truncate(text.trim_end_matches('=').len());
    text
}

/// The bytes that `text` is the base64 of, if `text` is the 1 text that encoding those bytes writes. It refuses a
/// character outside the alphabet, padding in the wrong place or of the wrong length, and a last character whose unused
/// trailing bits are not zero, because each of them re-encodes to other text.
pub(crate) fn decode_canonical(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut pending, mut count) = (0_u32, 0_u32);
    for character in text.trim_end_matches('=').bytes() {
        pending = (pending << 6) | value(character)?;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from(pending >> count).ok()?);
            pending &= (1 << count) - 1;
        }
    }
    (encode(&out) == text).then_some(out)
}

/// Whether `text` is the 1 unpadded spelling of `len` bytes in the URL-safe alphabet of RFC 4648 section 5, which has
/// `-` and `_` where the standard alphabet has `+` and `/`: exactly as many characters as the bytes need, and a last
/// character whose unused trailing bits are zero, because each other text re-encodes to another.
pub(crate) fn is_url_safe_unpadded(text: &str, len: usize) -> bool {
    let bits = len * 8;
    let chars = bits.div_ceil(6);
    let unused = chars * 6 - bits;
    text.len() == chars
        && text
            .bytes()
            .all(|character| url_safe_value(character).is_some())
        && text
            .bytes()
            .last()
            .and_then(url_safe_value)
            .is_none_or(|last| last & ((1 << unused) - 1) == 0)
}

fn url_safe_value(character: u8) -> Option<u32> {
    match character {
        b'-' => Some(62),
        b'_' => Some(63),
        b'+' | b'/' => None,
        _ => value(character),
    }
}

/// The character of the low 6 bits of `sextet`.
fn symbol(sextet: u32) -> char {
    let sextet = u8::try_from(sextet & 0x3f).unwrap_or_default();
    char::from(match sextet {
        0..=25 => b'A' + sextet,
        26..=51 => b'a' + (sextet - 26),
        52..=61 => b'0' + (sextet - 52),
        62 => b'+',
        _ => b'/',
    })
}

fn value(character: u8) -> Option<u32> {
    match character {
        b'A'..=b'Z' => Some(u32::from(character - b'A')),
        b'a'..=b'z' => Some(u32::from(character - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(character - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
