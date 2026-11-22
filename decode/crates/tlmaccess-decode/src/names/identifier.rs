//! The random identifiers that documents name things by: a 16-byte ID as hexadecimal, and a tenant as a UUID.

use super::{NameFault, ok_if};

/// The digits of a 16-byte ID.
const ID_DIGITS: usize = 32;
/// The length of a UUID as text, and the offsets of its 4 hyphens (readauth.md, "The audience").
const UUID_LEN: usize = 36;
const UUID_HYPHENS: [usize; 4] = [8, 13, 18, 23];

fn is_lower_hex_digit(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// Whether `digits` holds only the lower-case hexadecimal digits `0` to `9` and `a` to `f`.
pub(super) fn is_lower_hex(digits: &str) -> bool {
    digits.bytes().all(is_lower_hex_digit)
}

/// Checks a 16-byte ID as the owner's tool writes it, exactly 32 lower-case hexadecimal digits, such as the
/// `invite_id` of an invite.
///
/// # Errors
///
/// [`NameFault::Hex16`].
pub fn check_hex16(id: &str) -> Result<(), NameFault> {
    ok_if(id.len() == ID_DIGITS && is_lower_hex(id), NameFault::Hex16)
}

/// Checks a tenant as a UUID of 36 bytes, in the spelling of readauth.md's audience: lower-case hexadecimal digits
/// with a hyphen at the offsets 8, 13, 18 and 23. No byte of the version or the variant is checked.
///
/// # Errors
///
/// [`NameFault::TenantUuid`].
pub fn check_tenant_uuid(tenant: &str) -> Result<(), NameFault> {
    let spelled = tenant.len() == UUID_LEN
        && tenant.bytes().enumerate().all(|(offset, byte)| {
            if UUID_HYPHENS.contains(&offset) {
                byte == b'-'
            } else {
                is_lower_hex_digit(byte)
            }
        });
    ok_if(spelled, NameFault::TenantUuid)
}
