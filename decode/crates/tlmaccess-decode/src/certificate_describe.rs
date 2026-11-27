//! What the owner reads before a plain `sign` of certificate bytes: the 3 kinds of certificate that the helper signs
//! (the owner's login certificate, a host certificate and the certificate of an agent's request),
//! field by field.

use crate::certificate::{CertType, Certificate, CriticalOption};
use crate::certificate_rules::{LOGIN_KEY_ID, check_host, check_owner_login};
use crate::decoded::{Decoded, ToSign};
use crate::description::{Description, Detail};
use crate::refusal::{CertFault, Refusal};
use crate::request::{Context, KeyRole};
use crate::text::{Text, escape};
use crate::utc;

/// The extensions that PROTOCOL.certkeys defines for a user certificate. The headline names these by phrases of the
/// crate's own, and counts any other, because the text of an extension is the certificate's to write.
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

    /// Refuses a certificate that breaks the rules of its kind that the bytes and the signing key settle. Whether an
    /// agent's request is wanted is the policy's to say, so it has no rule here.
    fn check(self, certificate: &Certificate, context: &Context) -> Result<(), CertFault> {
        match self {
            Self::Host => check_host(certificate),
            Self::OwnerLogin => check_owner_login(certificate, context.key.identity()),
            Self::AgentRequest => Ok(()),
        }
    }

    /// The reason up to the length of time.
    const fn reason(self) -> &'static str {
        match self {
            Self::OwnerLogin => "sign your login certificate valid for ",
            Self::Host => "sign a host certificate valid for ",
            Self::AgentRequest => "sign an agent's login certificate valid for ",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::OwnerLogin => "Login certificate",
            Self::Host => "Host certificate",
            Self::AgentRequest => "Agent certificate",
        }
    }

    /// The headline up to the fingerprint of the certified key.
    const fn headline_start(self) -> &'static str {
        match self {
            Self::OwnerLogin | Self::AgentRequest => "This signs a certificate that lets the key ",
            Self::Host => "This signs a certificate that vouches that the key ",
        }
    }

    /// The headline from the fingerprint to the principals.
    const fn headline_middle(self) -> &'static str {
        match self {
            Self::OwnerLogin | Self::AgentRequest => " log in as ",
            Self::Host => " is the host under ",
        }
    }
}

/// Describes the certificate bytes of a plain `sign`, and signs exactly those bytes. The headline and the reason hold
/// no text of the certificate, because a key ID or a principal could be written to read as part of the sentence. They
/// name the certified key by its fingerprint and say how many principals the details list.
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
    let description = Description::new(
        Text::join([
            Text::fixed(kind.reason()),
            escape(&utc::duration(certificate.lifetime())),
        ]),
        Text::fixed(kind.label()),
        vec![headline(kind, &certificate)],
        None,
        details(&certificate),
    )?;
    Ok(Decoded::single(
        description,
        ToSign::new(None, tbs.to_vec()),
    ))
}

fn headline(kind: Kind, certificate: &Certificate) -> Text {
    let count = certificate.principals.len();
    let principals = if count == 1 {
        "the 1 principal listed below".to_owned()
    } else {
        format!("any of the {count} principals listed below")
    };
    let sentence = Text::join([
        Text::fixed(kind.headline_start()),
        escape(&certificate.key.fingerprint()),
        Text::fixed(kind.headline_middle()),
        escape(&principals),
        Text::fixed(" until "),
        escape(&utc::format(certificate.valid_before)),
        Text::fixed("."),
    ]);
    match certificate.cert_type {
        CertType::User => Text::join([sentence, Text::fixed(" "), user_powers(certificate)]),
        // A host certificate that has an option or an extension is refused, so it has nothing more to say.
        CertType::Host => sentence,
    }
}

/// What a user certificate allows besides logging in, which the details list in full but far below the principals: the
/// extensions that it has, and that nothing forces a command when there is no `force-command`.
fn user_powers(certificate: &Certificate) -> Text {
    let named: Vec<&'static str> = NAMED_EXTENSIONS
        .into_iter()
        .filter(|name| {
            certificate
                .extensions
                .iter()
                .any(|extension| extension == *name)
        })
        .collect();
    let unnamed = certificate.extensions.len().saturating_sub(named.len());
    let mut items: Vec<Text> = named.into_iter().map(Text::fixed).collect();
    if unnamed > 0 {
        items.push(escape(&format!("{unnamed} more listed below")));
    }
    let extensions = if items.is_empty() {
        Text::fixed("It has no extensions.")
    } else {
        Text::join([
            Text::fixed("It has the extensions "),
            listed(items),
            Text::fixed("."),
        ])
    };
    let command = if certificate
        .critical_options
        .iter()
        .any(|(option, _)| *option == CriticalOption::ForceCommand)
    {
        None
    } else {
        Some(Text::fixed(" It does not force a command."))
    };
    Text::join(std::iter::once(extensions).chain(command))
}

/// The items as English: `a`, `a and b`, `a, b and c`.
fn listed(items: Vec<Text>) -> Text {
    let last = items.len().saturating_sub(1);
    Text::join(items.into_iter().enumerate().flat_map(|(at, item)| {
        let separator = match at {
            0 => None,
            at if at == last => Some(" and "),
            _ => Some(", "),
        };
        separator.map(Text::fixed).into_iter().chain([item])
    }))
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
