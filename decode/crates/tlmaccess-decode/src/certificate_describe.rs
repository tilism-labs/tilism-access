//! What the owner reads before a plain `sign` of certificate bytes: the 3 kinds of certificate that the helper signs
//! (the owner's login certificate, a host certificate and the certificate of an agent's request),
//! with the whole reach of each in its headline (signer.md, "Approval headlines") and every field in the details.

use crate::certificate::{CertType, Certificate, CriticalOption};
use crate::certificate_rules::{
    LOGIN_KEY_ID, check_host_profile, check_owner_login, check_user_principals,
};
use crate::decoded::{Decoded, ToSign};
use crate::description::{Description, Detail};
use crate::headline::{Class, Headline, KeyName, Line, Name, order, reason_from};
use crate::names::check_address;
use crate::policy::{Doc, Stored};
use crate::refusal::{CertFault, Refusal};
use crate::request::{Context, KeyRole};
use crate::text::{Text, escape};
use crate::utc;

/// The extensions that PROTOCOL.certkeys defines for a user certificate, which a headline names as themselves. Any
/// other is "an unknown extension", because its name is the certificate's text to write.
const NAMED_EXTENSIONS: [&str; 6] = [
    "no-touch-required",
    "permit-X11-forwarding",
    "permit-agent-forwarding",
    "permit-port-forwarding",
    "permit-pty",
    "permit-user-rc",
];

/// The 3 kinds of certificate that this decoder describes, which differ in what they say to the owner and share every
/// field of the details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    OwnerLogin,
    Host,
    AgentRequest,
}

impl Kind {
    /// The kind by the type and the key ID. An agent may not be named `owner-login` (policydoc.md, rule 11), so a user
    /// certificate with that key ID is the owner's login certificate, and [`Kind::check`] refuses it unless it is one.
    fn of(certificate: &Certificate) -> Self {
        match certificate.cert_type {
            CertType::Host => Self::Host,
            CertType::User if certificate.key_id == LOGIN_KEY_ID => Self::OwnerLogin,
            CertType::User => Self::AgentRequest,
        }
    }

    /// Refuses a certificate that breaks the rules of its kind that the bytes, the signing key and the clock settle. A
    /// host certificate is held to the whole host certificate profile that `sign-host-certs` holds it to, apart from
    /// the ties to a server, which need the policy of a request. Whether an agent's request is wanted is the policy's
    /// to say, so an agent's certificate is held only to the grammars that its headline names it by.
    fn check(self, certificate: &Certificate, context: &Context) -> Result<(), CertFault> {
        match self {
            Self::Host => check_host_profile(certificate, &context.key, context.now),
            Self::OwnerLogin => check_owner_login(certificate, context.key.identity()),
            Self::AgentRequest => check_user_principals(certificate),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::OwnerLogin => "Login certificate",
            Self::Host => "Host certificate",
            Self::AgentRequest => "Agent certificate",
        }
    }
}

/// Describes the certificate bytes of a plain `sign`, and signs exactly those bytes. Its 1 headline is the
/// certificate's whole reach ([`headline`]), and the key ID, the serial and the forced command are in the details only,
/// because a requester writes them.
pub(crate) fn describe(context: &Context, tbs: &[u8]) -> Result<Decoded, Refusal> {
    let refuse = Refusal::Certificate;
    if context.role == KeyRole::Read {
        return Err(refuse(CertFault::ReadKey));
    }
    let certificate = Certificate::parse(tbs).map_err(refuse)?;
    // The wire form, not the identity: the signature is made in the helper's own key's format, so a certificate that
    // names the same secret in another form (a FIDO twin) is a certificate that nothing verifies.
    if certificate.signature_key.wire() != context.key.wire() {
        return Err(refuse(CertFault::ForeignSigner));
    }
    let kind = Kind::of(&certificate);
    kind.check(&certificate, context).map_err(refuse)?;
    let stored = context.policy.as_ref().map(Stored::open).transpose()?;
    let headlines = order(
        Vec::new(),
        vec![vec![headline(
            &certificate,
            stored.as_ref().map(Stored::doc),
        )?]],
        Vec::new(),
    );
    let description = Description::new(
        reason_from(&headlines),
        Text::fixed(kind.label()),
        headlines,
        None,
        details(&certificate),
    )?;
    Ok(Decoded::single(
        description,
        ToSign::new(None, tbs.to_vec()),
    ))
}

/// The headline of a certificate that passed the checks of its kind, which is [`reach`] as a widening, because a
/// certificate has no earlier version to be judged against (signer.md, "Approval headlines").
///
/// # Errors
///
/// As [`reach`].
pub(crate) fn headline(certificate: &Certificate, head: Option<&Doc>) -> Result<Headline, Refusal> {
    Ok(Headline::new(
        "certificate",
        Line::fingerprint(&certificate.key),
        0,
        Some(Class::Widens),
        reach(certificate, head)?,
    ))
}

/// The whole reach of a certificate that passed the checks of its kind (signer.md, "Approval headlines"): the key
/// that it certifies, named by `head`, the verified policy head, every principal, its lifetime, and for a user
/// certificate every critical option and extension. It ends with the certified key's fingerprint, which the owner
/// compares (item 2 of the open values), unless the key's name already holds it.
///
/// # Errors
///
/// [`Refusal::Description`] for a principal or a `source-address` outside its grammar, which the checks of its kind
/// refused already, so it is a bug of the caller.
pub(crate) fn reach(certificate: &Certificate, head: Option<&Doc>) -> Result<Line, Refusal> {
    let kind = Kind::of(certificate);
    let key = KeyName::of(&certificate.key, head)?;
    let line = match kind {
        Kind::Host => Line::join([
            Line::fixed("Vouch for "),
            Line::key(&key),
            Line::fixed(" as "),
            host_names(certificate)?,
            Line::fixed(", until "),
            Line::time(certificate.valid_before),
        ]),
        Kind::OwnerLogin => Line::join([Line::fixed("Log you in as "), user_reach(certificate)?]),
        Kind::AgentRequest => Line::join([
            Line::fixed("Let "),
            Line::key(&key),
            Line::fixed(" log in as "),
            user_reach(certificate)?,
        ]),
    };
    let named_by_fingerprint =
        kind != Kind::OwnerLogin && matches!(key, KeyName::Other(_) | KeyName::Delegation(..));
    Ok(if named_by_fingerprint {
        line
    } else {
        Line::join([
            line,
            Line::fixed(" ("),
            Line::fingerprint(&certificate.key),
            Line::fixed(")"),
        ])
    })
}

/// Every name and address under which a host certificate vouches for its server, in the certificate's order.
fn host_names(certificate: &Certificate) -> Result<Line, Refusal> {
    let names = certificate
        .principals
        .iter()
        .map(|principal| {
            let name = if check_address(principal).is_ok() {
                Name::address(principal)?
            } else {
                Name::server(principal)?
            };
            Ok(Line::name(&name))
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    Ok(Line::sentence_list(names))
}

/// What a user certificate lets its key do, after "log in as": every principal, the lifetime, the command, the
/// addresses and the extensions, with an absent option named as what its absence means.
fn user_reach(certificate: &Certificate) -> Result<Line, Refusal> {
    let principals = certificate
        .principals
        .iter()
        .map(|principal| Name::principal(principal).map(|name| Line::name(&name)))
        .collect::<Result<Vec<_>, Refusal>>()?;
    // The parser refuses an option that PROTOCOL.certkeys does not define for tilism, so every option has a name here,
    // and the match makes a new option name itself.
    let mut command = Line::fixed("with any command");
    let mut from = None;
    for (option, value) in &certificate.critical_options {
        match option {
            CriticalOption::ForceCommand => command = Line::fixed("with a forced command"),
            CriticalOption::SourceAddress => from = Some(value.as_str()),
        }
    }
    let from = Line::from_addresses(from)?;
    let extensions: Vec<Line> = certificate
        .extensions
        .iter()
        .map(|extension| {
            NAMED_EXTENSIONS
                .into_iter()
                .find(|name| name == extension)
                .map_or(Line::fixed("an unknown extension"), Line::fixed)
        })
        .collect();
    let extensions = if extensions.is_empty() {
        Line::fixed("with no extensions")
    } else {
        Line::join([Line::fixed("with "), Line::sentence_list(extensions)])
    };
    Ok(Line::join([
        Line::sentence_list(principals),
        Line::fixed(" for "),
        Line::duration(certificate.lifetime()),
        Line::fixed(", "),
        Line::joined(", ", [command, from, extensions]),
    ]))
}

/// Every field of the certificate, with what it names first: the key ID, the principals and the certified key.
/// Critical options and extensions say `none` when there are none, so that their absence is shown.
pub(crate) fn details(certificate: &Certificate) -> Vec<Detail> {
    let mut details = vec![Detail::labelled("key ID", escape(&certificate.key_id))];
    details.extend(
        certificate
            .principals
            .iter()
            .map(|principal| Detail::labelled("principal", escape(principal))),
    );
    details.push(Detail::labelled(
        "certified key",
        Text::join([
            Text::fixed(certificate.key.key_type().name()),
            Text::fixed(" "),
            escape(&certificate.key.fingerprint()),
        ]),
    ));
    details.extend([
        Detail::labelled("valid after", escape(&utc::format(certificate.valid_after))),
        Detail::labelled(
            "valid before",
            escape(&utc::format(certificate.valid_before)),
        ),
        Detail::labelled("lifetime", escape(&utc::duration(certificate.lifetime()))),
    ]);
    if certificate.critical_options.is_empty() {
        details.push(Detail::labelled("critical options", Text::fixed("none")));
    }
    details.extend(
        certificate
            .critical_options
            .iter()
            .map(|(option, value)| Detail::labelled(option.name(), escape(value))),
    );
    if certificate.extensions.is_empty() {
        details.push(Detail::labelled("extensions", Text::fixed("none")));
    }
    details.extend(
        certificate
            .extensions
            .iter()
            .map(|name| Detail::labelled("extension", escape(name))),
    );
    details.extend([
        Detail::labelled(
            "type",
            Text::fixed(match certificate.cert_type {
                CertType::User => "user",
                CertType::Host => "host",
            }),
        ),
        Detail::labelled("serial", escape(&certificate.serial.to_string())),
        Detail::labelled(
            "signed by",
            escape(&certificate.signature_key.fingerprint()),
        ),
        Detail::labelled("nonce", Text::hex(&certificate.nonce)),
    ]);
    details
}
