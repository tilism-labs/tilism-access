//! IP addresses and the from lists of agents (policydoc.md, "Grammars"). Every address is read and written back with
//! `std::net`, and a text is accepted only when the printer writes exactly that text, so each address has 1 spelling.

use std::net::IpAddr;

use super::{NameFault, ok_if};

/// The longest text that the printer writes for an address that is not IPv4-mapped: 8 groups of 4 digits and 7 colons.
const MAX_ADDRESS: usize = 39;
/// The longest from list, in bytes.
const MAX_FROM: usize = 200;

/// Reads `text` as an address that is spelled the 1 way: no zone, no leading zeros, lower-case hexadecimal, compressed
/// IPv6, and no IPv4-mapped IPv6 form. `std::net` does not read a zone, and it refuses a leading zero in IPv4.
pub(super) fn parse_address(text: &str) -> Option<IpAddr> {
    if text.len() > MAX_ADDRESS {
        return None;
    }
    let address: IpAddr = text.parse().ok()?;
    let mapped = matches!(address, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
    (!mapped && address.to_string() == text).then_some(address)
}

/// Checks an address in the 1 spelling that `std::net` prints.
///
/// # Errors
///
/// [`NameFault::Address`].
pub fn check_address(text: &str) -> Result<(), NameFault> {
    ok_if(parse_address(text).is_some(), NameFault::Address)
}

/// Whether `item` is a prefix `address/length` in its 1 spelling, with its host bits clear and a length short of the
/// whole address. A single host is a bare address, never a prefix of 32 or 128 bits.
fn is_prefix(item: &str) -> bool {
    let Some((address_text, length_text)) = item.split_once('/') else {
        return false;
    };
    let Some(address) = parse_address(address_text) else {
        return false;
    };
    // The length is written back to refuse a sign or a leading zero.
    let Some(length) = length_text
        .parse::<u8>()
        .ok()
        .filter(|length| length.to_string() == length_text)
    else {
        return false;
    };
    let (bits, width): (u128, u32) = match address {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    };
    // A length past the address, or the whole address, leaves no host bits.
    let Some(host_bits) = width
        .checked_sub(u32::from(length))
        .filter(|host_bits| *host_bits > 0)
    else {
        return false;
    };
    let host_mask = u128::MAX >> (128 - host_bits);
    bits & host_mask == 0
}

/// Checks the addresses that a bounded line of a grants document accepts a login from (bundle.md, "The bounded line
/// object"): 1 to 200 characters of hexadecimal digits and `.`, `:`, `/` and `,`, because sshd reads the text inside
/// quotes. It checks the characters and not the addresses, which is the grammar of the format and not
/// [`check_from_list`]'s, so a host's sshd decides what the text means.
///
/// # Errors
///
/// [`NameFault::LineFrom`].
pub fn check_line_from(from: &str) -> Result<(), NameFault> {
    ok_if(
        (1..=MAX_FROM).contains(&from.len())
            && from
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b'.' | b':' | b'/' | b',')),
        NameFault::LineFrom,
    )
}

/// Checks the addresses that an agent's certificates are limited to: 1 to 200 bytes, a comma-separated list in which
/// each item is an address or a prefix, each in its 1 spelling.
///
/// # Errors
///
/// [`NameFault::FromList`].
pub fn check_from_list(list: &str) -> Result<(), NameFault> {
    let valid = (1..=MAX_FROM).contains(&list.len())
        && list.split(',').all(|item| {
            if item.contains('/') {
                is_prefix(item)
            } else {
                parse_address(item).is_some()
            }
        });
    ok_if(valid, NameFault::FromList)
}
