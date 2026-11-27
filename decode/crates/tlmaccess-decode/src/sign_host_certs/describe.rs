//! The 1 description of a `sign-host-certs` request (signer.md, "`sign-host-certs`", step 6): what `sign-publish`'s would
//! say of the pair, the bundles and the host keys, and every certificate with every name it carries.
//!
//! The pair and the host keys are worded by `sign_publish::describe`, and each certificate's rows by
//! `certificate_describe`, so this module only puts them side by side and words what no document says.

use super::certificates::Checked;
use crate::certificate::Certificate;
use crate::certificate_describe;
use crate::description::{Description, Detail};
use crate::refusal::Refusal;
use crate::show::{counted, joined, number};
use crate::sign_publish::describe::{self as publish, Parts, naming};
use crate::text::{Text, escape};

/// Builds the description of the request, where `stored` is the version of the policy that this machine holds. The
/// reason holds the counts and a version, which are numbers and fixed phrases, so that it stays inside
/// [`crate::REASON_LIMIT`] whatever the documents say.
///
/// # Errors
///
/// [`Refusal::Description`] when a text breaks the rules of a description, which is a bug of this describer.
pub(super) fn describe(
    parts: &Parts<'_>,
    stored: u64,
    certificates: &Checked,
) -> Result<Description, Refusal> {
    Description::new(
        reason(parts, certificates),
        Text::fixed("Host certificates"),
        vec![headline(parts, stored, certificates)],
        Some(publish::change(parts)),
        details(parts, certificates),
    )
}

fn reason(parts: &Parts<'_>, certificates: &Checked) -> Text {
    Text::join([
        Text::fixed("sign "),
        counted(
            certificates.certificates.len(),
            "host certificate",
            "host certificates",
        ),
        Text::fixed(" and approve policy version "),
        number(parts.policy().version),
    ])
}

fn key_ids(certificates: &[Certificate]) -> Vec<&str> {
    certificates
        .iter()
        .map(|certificate| certificate.key_id.as_str())
        .collect()
}

/// What the approval lets happen: the certificates, the publish that follows it and signs with no second prompt, the
/// grants that publish carries, and the host keys that it registers.
fn headline(parts: &Parts<'_>, stored: u64, certificates: &Checked) -> Text {
    let doc = parts.policy();
    let mut sentences = vec![
        naming(
            "It signs the host certificates of ",
            &key_ids(&certificates.certificates),
        ),
        Text::join([
            Text::fixed("It also approves applying version "),
            number(doc.version),
            Text::fixed(" of the policy for "),
            escape(&doc.tenant),
            Text::fixed(" that follows the stored version "),
            number(stored),
            Text::fixed(", which is then signed with no second prompt."),
        ]),
    ];
    sentences.extend(publish::grants(parts));
    sentences.extend(publish::registers(parts));
    joined(" ", sentences)
}

/// The rows of the pair, the bundles and the host keys, then every certificate's rows with its key ID before the label, so
/// that each name that a certificate carries is shown with the certificate that carries it.
fn details(parts: &Parts<'_>, certificates: &Checked) -> Vec<Detail> {
    let mut details = publish::details(parts);
    for certificate in &certificates.certificates {
        let owner = Text::join([escape(&certificate.key_id), Text::fixed(" certificate")]);
        details.extend(
            certificate_describe::details(certificate)
                .iter()
                .map(|detail| detail.prefixed(&owner)),
        );
    }
    details
}
