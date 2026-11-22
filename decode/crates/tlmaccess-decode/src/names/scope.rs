//! The scope of a revocation record (revocation.md, "The revocation record object"): the whole tenant, or 1 server.

use super::NameFault;
use super::host::is_host_name;

/// The scope that applies on every server of the tenant.
const TENANT: &str = "tenant";
/// What starts the scope of 1 server, before the server's name.
const SERVER_PREFIX: &str = "server:";

/// Where a revocation record applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationScope {
    /// Every server of the tenant, including the servers enrolled later.
    Tenant,
    /// The server with this name, which has no upper-case letter.
    Server(String),
}

/// Checks the scope of a revocation record: `tenant`, or `server:` and a server name. The name has no upper-case
/// letter, because a host matches it byte for byte, so `server:Web1` would apply on no server.
///
/// # Errors
///
/// [`NameFault::RevocationScope`].
pub fn check_revocation_scope(scope: &str) -> Result<RevocationScope, NameFault> {
    if scope == TENANT {
        return Ok(RevocationScope::Tenant);
    }
    scope
        .strip_prefix(SERVER_PREFIX)
        .filter(|name| is_host_name(name, false))
        .map(|name| RevocationScope::Server(name.to_owned()))
        .ok_or(NameFault::RevocationScope)
}
