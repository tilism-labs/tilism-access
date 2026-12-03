//! The grammars of the names, addresses, hashes and commands that signed documents carry (policydoc.md, "Grammars",
//! and bundle.md, "Grammars").
//!
//! Each grammar has 1 owner here, so a field of any document is held to the same rule as the Go core holds it to
//! (`internal/names`, `pkg/policydoc`, `pkg/bundle` and `pkg/svc`). A grammar that this module accepts and Go refuses,
//! or the reverse, is a document that 1 side signs and the other never applies, so every check has the rows of Go's
//! tests in `tests/names.rs`.
//!
//! The checks read bytes, as the spec does, and each refuses a control character, because the text ends up in files
//! that sshd or sudo reads line by line. A grammar that has a length limit checks it before it scans the input. The
//! printable text, the command of a bounded line and the sudo command have none, so a caller bounds them with the cap
//! of the field in the canonical reader. A refusal is a [`NameFault`] that names the grammar and holds nothing from
//! the input.
//!
//! These grammars are the whole of what makes a text a name. The rules that need more than 1 value, such as 2 hosts
//! that answer to 1 name or a reserved name in a role, belong to the reader of the document.

mod account;
mod address;
mod audience;
mod command;
mod digest;
mod host;
mod identifier;
mod procedure;
mod scope;
mod service;
mod signin;

use std::fmt;

pub use account::{
    BSD_ROOT_ACCOUNT, ROOT_ACCOUNT, ROUTINE, check_account_name, check_agent_name,
    check_delegation_id, check_not_reserved, check_principal, check_unreserved_account_name,
    check_unreserved_delegation_id,
};
pub(crate) use account::{OWNER, check_delegated_role_id};
pub use address::{check_address, check_from_list, check_line_from};
pub use audience::{Audience, SignupAudience, check_audience, check_signup_audience};
pub use command::{
    check_cert_id, check_command, check_line_command, check_printable_text, check_sudo_command,
};
pub use digest::{PinKind, check_hash, check_pin};
pub(crate) use digest::{digest_bytes, hash_digest, hash_text, is_digest};
pub(crate) use host::split_target;
pub use host::{check_host_name, check_server_name, check_target};
pub use identifier::{check_hex16, check_tenant_uuid};
pub use procedure::check_procedure;
pub use scope::{RevocationScope, check_revocation_scope};
pub use service::check_service_url;
pub use signin::{check_credential_id, check_email, check_github_login, check_subject};

/// The grammar that a value is outside of. The Go core reports all of these as `Name`, except a key line, which is
/// [`crate::KeyFault`], and a `previous` that is not a hash, which is `Invalid`; a reader that needs those verdicts
/// maps from the field and not from this fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameFault {
    /// Not a host name.
    HostName,
    /// Not a server name.
    ServerName,
    /// Not an account name.
    AccountName,
    /// An account name that no agent may have, `owner` or `owner-login`.
    AgentName,
    /// Not a delegation ID.
    DelegationId,
    /// Not printable text.
    PrintableText,
    /// Not a command.
    Command,
    /// Not a hash.
    Hash,
    /// Not a 16-byte ID as 32 lower-case hexadecimal digits.
    Hex16,
    /// Not a tenant UUID in its 1 spelling.
    TenantUuid,
    /// Not an address in its 1 spelling.
    Address,
    /// Not an ssh target.
    Target,
    /// Not a from list.
    FromList,
    /// Not the from text of a bounded line.
    LineFrom,
    /// A reserved name.
    ReservedName,
    /// Not a service URL in its 1 spelling.
    ServiceUrl,
    /// Not a pin.
    Pin,
    /// Not a principal.
    Principal,
    /// Not the command of a bounded line.
    LineCommand,
    /// Not the key ID of a certificate.
    CertId,
    /// Not the scope of a revocation record.
    RevocationScope,
    /// Not a sudo command.
    SudoCommand,
    /// Not the audience of a token.
    Audience,
    /// Not the procedure of a token.
    Procedure,
    /// Not the audience of a sign-up.
    SignupAudience,
    /// Not the subject of its sign-in provider.
    Subject,
    /// Not an email that a sign-in method change holds.
    Email,
    /// Not a GitHub login.
    GithubLogin,
    /// Not a passkey's credential ID.
    CredentialId,
}

impl fmt::Display for NameFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::HostName => "not a host name",
            Self::ServerName => "not a server name",
            Self::AccountName => "not an account name",
            Self::AgentName => "owner or owner-login, which no agent may be called",
            Self::DelegationId => "not a delegation ID",
            Self::PrintableText => "not printable text",
            Self::Command => "not a command of 1 to 200 bytes of printable text",
            Self::Hash => "not sha256: and 64 lower-case hexadecimal digits",
            Self::Hex16 => "not 32 lower-case hexadecimal digits",
            Self::TenantUuid => "not a UUID of 36 bytes in lower case",
            Self::Address => "not an IP address in its 1 spelling",
            Self::Target => "not an ssh target",
            Self::FromList => "not a list of addresses and prefixes in their 1 spelling",
            Self::LineFrom => "not 1 to 200 characters of hexadecimal digits and . : / and ,",
            Self::ReservedName => "a name that the host service reserves",
            Self::ServiceUrl => "not a service URL in its 1 spelling",
            Self::Pin => "not a pin",
            Self::Principal => "not a principal",
            Self::LineCommand => "not the command of a bounded line",
            Self::CertId => {
                "not 1 to 128 printable ASCII characters with no space and no hash sign"
            }
            Self::RevocationScope => "not tenant, or server: and a server name",
            Self::SudoCommand => "not a sudo command",
            Self::Audience => "not a tenant, a service URL and a pin",
            Self::Procedure => "not the name of a Connect procedure",
            Self::SignupAudience => "not a service URL and a pin",
            Self::Subject => "not the stable subject of its sign-in provider",
            Self::Email => "not 3 to 254 printable ASCII bytes with exactly 1 @ inside",
            Self::GithubLogin => "not 1 to 39 ASCII letters, digits and hyphens",
            Self::CredentialId => {
                "not 1 to 1,023 bytes in unpadded URL-safe base64, in its 1 spelling"
            }
        })
    }
}

impl std::error::Error for NameFault {}

/// `Ok` when `holds`, and `fault` when it does not, so that each check reads as the rule it applies.
fn ok_if(holds: bool, fault: NameFault) -> Result<(), NameFault> {
    if holds { Ok(()) } else { Err(fault) }
}
