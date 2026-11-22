//! Host names and ssh targets (policydoc.md, "Grammars").

use super::{NameFault, ok_if};

/// The longest host name, in bytes.
const MAX_HOST: usize = 64;
/// The longest label of a host name or of a DNS name, in bytes (RFC 1035).
const MAX_LABEL: usize = 63;
/// The longest target, in bytes.
const MAX_TARGET: usize = 253;
/// The bytes a target may have after its first, besides letters and digits.
const TARGET_PUNCTUATION: &[u8] = b"_.@:%[]-";

/// Whether `label` is 1 to 63 letters, digits and hyphens that neither starts nor ends with a hyphen. Upper case is a
/// letter only when `upper` says so.
pub(super) fn is_label(label: &str, upper: bool) -> bool {
    let bytes = label.as_bytes();
    (1..=MAX_LABEL).contains(&bytes.len())
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-')
        && bytes.iter().all(|&byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || byte == b'-'
                || (upper && byte.is_ascii_uppercase())
        })
}

/// Checks a host name: at most 64 bytes of dot-separated labels, so `.`, `..` and `-o` are not host names. Upper case
/// is allowed, as a tenant has it everywhere, so a reader shows a tenant as written and compares it with the policy's.
/// The last label is not all digits and does not start with `0x` or `0X`, so an IP address is never a host name and a
/// resolver never reads one as another host's address. A field that names a server, and policydoc.md's lower-case
/// host name fields, take [`check_server_name`] instead.
///
/// # Errors
///
/// [`NameFault::HostName`].
pub fn check_host_name(name: &str) -> Result<(), NameFault> {
    ok_if(is_host_name(name, true), NameFault::HostName)
}

/// Checks a server name (bundle.md's grammars): a host name with no upper-case letter, because every server of a
/// policy is named in lower case and principals, scopes and host reports name a server byte for byte. A principal's
/// host, a revocation's `server:` scope, a grants document's and an anchor's `server`, a sync proof's `host` and a
/// host report's `host` are server names. policydoc.md calls the same grammar a lower-case host name and holds a host's
/// key, its `names` and its `tags` to it. It has the last-label rule of [`check_host_name`].
///
/// # Errors
///
/// [`NameFault::ServerName`].
pub fn check_server_name(name: &str) -> Result<(), NameFault> {
    ok_if(is_host_name(name, false), NameFault::ServerName)
}

/// Whether `name` is at most 64 bytes of dot-separated labels, and its last label is not numeric (see
/// [`has_numeric_last_label`]). Upper case is a letter only when `upper` says so.
pub(super) fn is_host_name(name: &str, upper: bool) -> bool {
    name.len() <= MAX_HOST
        && name.split('.').all(|label| is_label(label, upper))
        && !has_numeric_last_label(name)
}

/// Whether the last label of `name` lets a resolver read the name as an IPv4 address in another notation: it is all
/// digits (`10.0.0.01`, `167772161`) or starts with `0x` or `0X` (`0x7f000001`). The test ignores case because a host
/// name may have upper case. A name with an empty last label counts as numeric, so a caller that has not checked its
/// labels first still refuses.
pub(super) fn has_numeric_last_label(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or_default().as_bytes();
    last.get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"0x"))
        || last.iter().all(u8::is_ascii_digit)
}

/// Checks the destination of an ssh login: 1 to 253 bytes that start with a letter, a digit or `_` and go on with
/// letters, digits and `_.@:%[]-`. The first byte is never a hyphen, so a target is never read as an option.
///
/// # Errors
///
/// [`NameFault::Target`].
pub fn check_target(target: &str) -> Result<(), NameFault> {
    let bytes = target.as_bytes();
    let valid = match bytes.split_first() {
        Some((first, rest)) if bytes.len() <= MAX_TARGET => {
            (first.is_ascii_alphanumeric() || *first == b'_')
                && rest
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || TARGET_PUNCTUATION.contains(byte))
        }
        _ => false,
    };
    ok_if(valid, NameFault::Target)
}
