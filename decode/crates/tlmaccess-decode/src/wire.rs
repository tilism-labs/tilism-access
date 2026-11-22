//! The SSH wire format's integers and string (RFC 4251 section 5), which the SSHSIG preimage, the public key blobs,
//! certificates and the header of an OpenSSH private key file are made of. Each reader takes the front of `rest`,
//! moves `rest` past it, and returns `None`, leaving `rest` alone, when the bytes are cut short.

/// Reads a 4-byte big-endian integer.
pub(crate) fn read_u32(rest: &mut &[u8]) -> Option<u32> {
    let (number, tail) = rest.split_first_chunk::<4>()?;
    *rest = tail;
    Some(u32::from_be_bytes(*number))
}

/// Reads an 8-byte big-endian integer.
pub(crate) fn read_u64(rest: &mut &[u8]) -> Option<u64> {
    let (number, tail) = rest.split_first_chunk::<8>()?;
    *rest = tail;
    Some(u64::from_be_bytes(*number))
}

/// Reads 1 string: a 4-byte big-endian length, then that many bytes. It also returns `None` when the length points
/// past the end.
pub(crate) fn read_string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let mut tail = *rest;
    let length = usize::try_from(read_u32(&mut tail)?).ok()?;
    let (field, tail) = tail.split_at_checked(length)?;
    *rest = tail;
    Some(field)
}
