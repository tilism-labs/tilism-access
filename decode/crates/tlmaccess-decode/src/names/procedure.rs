//! The procedure of a read or call token (readauth.md, "The procedure"): the name of 1 Connect method.

use super::{NameFault, ok_if};

/// The longest procedure, in bytes, both slashes counted.
const MAX_PROCEDURE: usize = 128;

/// Checks a procedure: a slash, a service name that holds a dot, a slash and a method name, at most 128 bytes in all.
/// Each name is 1 or more ASCII letters, digits, dots and underscores, so a method name never holds a slash.
///
/// # Errors
///
/// [`NameFault::Procedure`].
pub fn check_procedure(procedure: &str) -> Result<(), NameFault> {
    ok_if(is_procedure(procedure), NameFault::Procedure)
}

fn is_procedure(procedure: &str) -> bool {
    let Some((service, method)) = procedure
        .strip_prefix('/')
        .and_then(|rest| rest.split_once('/'))
    else {
        return false;
    };
    procedure.len() <= MAX_PROCEDURE && service.contains('.') && is_name(service) && is_name(method)
}

fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_'))
}
