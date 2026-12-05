//! The host key document (hostreport.md, "The host key document"): the owner's statement of which key a server signs
//! its reports with.

use crate::canonical::{Field, Limits, Schema};
use crate::decoded::Decoded;
use crate::description::{Description, Detail};
use crate::document::{Document, decoded};
use crate::headline::{Class, Headline, Line, Name, order};
use crate::key_line::KeyLine;
use crate::names::{check_server_name, check_tenant_uuid};
use crate::refusal::Refusal;
use crate::request::Context;
use crate::show::account_name;
use crate::sshsig::Request;
use crate::text::{Text, escape};
use crate::utc::moment;

pub(crate) const NAMESPACE: &str = "tlmaccess-host-key";

/// The fields in UTF-16 order, as hostreport.md lists them.
pub(super) static FIELDS: [Field; 4] = [
    Field::required("host", Schema::Str),
    Field::required("key", Schema::Str),
    Field::required("tenant", Schema::Str),
    Field::required("ts", Schema::Uint),
];

/// 2,048 bytes, and strings of 1,600 bytes as written, which is what a report allows (hostreport.md, "The documents").
/// The memory bound is a few times what the largest legal document costs, and `tests/enrolment.rs` decodes that document.
pub(super) const LIMITS: Limits = Limits {
    max_bytes: 2 << 10,
    max_depth: 1,
    max_key: 32,
    max_string: 1600,
    max_entries: 4,
    max_values: 5,
    max_held: 16 << 10,
};

/// A host key document that [`read`] accepted.
pub(crate) struct HostKey {
    pub(crate) tenant: String,
    /// The server whose report key this is.
    pub(crate) host: String,
    pub(crate) key: KeyLine,
    pub(crate) signed_at: u64,
}

impl HostKey {
    /// When the owner signed the document, which every approval of it shows because the coordinator accepts a document
    /// whose `ts` is ahead of what it holds, and a `ts` far ahead would otherwise wait unseen to replace the report key.
    pub(crate) fn signed_at_text(&self) -> Text {
        moment(self.signed_at)
    }
}

/// Reads `message` as a host key document, which holds each field to its grammar.
///
/// # Errors
///
/// [`Refusal::Malformed`] for a message that is not 1 document of the schema or has a field outside its grammar.
pub(crate) fn read(message: &[u8]) -> Result<HostKey, Refusal> {
    let document = Document::read(NAMESPACE, message, &LIMITS, &FIELDS)?;
    let tenant = document.name(
        "tenant",
        check_tenant_uuid,
        "the tenant is not a UUID in its 1 spelling",
    )?;
    let host = document.name("host", check_server_name, "the host is not a server name")?;
    let key = document.key_line(
        "key",
        "the key is not exactly 1 public key in its 1 spelling",
    )?;
    Ok(HostKey {
        tenant: tenant.to_owned(),
        host: host.to_owned(),
        key,
        signed_at: document.uint("ts")?,
    })
}

/// The 1 headline of a host key document, alone or in a publish, which is what it widens: the coordinator trusts the
/// server's reports signed by this key, whose fingerprint is open beside it so that the owner compares it with what
/// `enroll` printed (signer.md, "Approval headlines", item 2 of the open values).
///
/// # Errors
///
/// [`Refusal::Description`] for a server that is not a server name, which [`read`] refused already.
pub(crate) fn headline(document: &HostKey) -> Result<Headline, Refusal> {
    let server = Name::server(&document.host)?;
    let line = Line::join([
        Line::fixed("Trust reports from "),
        Line::name(&server),
        Line::fixed(" signed by its host key ("),
        Line::fingerprint(&document.key),
        Line::fixed(")"),
    ]);
    Ok(Headline::new(
        "key",
        Line::name(&server),
        0,
        Some(Class::Widens),
        line,
    ))
}

/// Describes a host key document by its [`headline`].
///
/// # Errors
///
/// [`Refusal::Malformed`] for a message that is not 1 document of the schema or has a field outside its grammar.
pub(crate) fn describe(_context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let document = read(request.message)?;
    let headlines = order(Vec::new(), vec![vec![headline(&document)?]], Vec::new());
    let description = Description::new(
        headlines.reason(),
        Text::fixed("Host key"),
        headlines.into_lines(),
        None,
        vec![
            Detail::labelled("server", escape(&document.host)),
            Detail::labelled("key fingerprint", escape(&document.key.fingerprint())),
            Detail::labelled("key type", Text::fixed(document.key.key_type().name())),
            Detail::labelled("tenant", account_name(&document.tenant)),
            Detail::labelled("signed at", document.signed_at_text()),
        ],
    )?;
    Ok(decoded(NAMESPACE, request, description))
}
