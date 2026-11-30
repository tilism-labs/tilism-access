//! Host names and ssh targets (policydoc.md, "Grammars").

use super::{NameFault, check_account_name, check_address, ok_if};

/// The longest host name, in bytes.
const MAX_HOST: usize = 64;
/// The longest label of a host name or of a DNS name, in bytes (RFC 1035).
const MAX_LABEL: usize = 63;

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

/// Checks the destination of an ssh login: `user@host`, where the user is an account name and the host is a server name
/// or an address in its 1 spelling. Neither part can hold an `@`, a `:` after a host name, a bracket or a zone, so every
/// reader splits a target at its `@` alike, and an account name never starts with a hyphen, so a target is never read as
/// an option. The port is the host's `port` and never part of the target.
///
/// # Errors
///
/// [`NameFault::Target`].
pub fn check_target(target: &str) -> Result<(), NameFault> {
    ok_if(split_target(target).is_some(), NameFault::Target)
}

/// The user and the host of a target that [`check_target`] takes, and `None` for any other text. It is the 1 place that
/// cuts a target, so every reader that needs the user or the host takes it from here.
pub(crate) fn split_target(target: &str) -> Option<(&str, &str)> {
    let (user, host) = target.split_once('@')?;
    (check_account_name(user).is_ok()
        && (check_server_name(host).is_ok() || check_address(host).is_ok()))
    .then_some((user, host))
}
