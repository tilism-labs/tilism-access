//! The 1 description of a `sign-host-certs` request (signer.md, "`sign-host-certs`", step 6): what `sign-publish`'s would
//! say of the pair, the bundles and the host keys, and every certificate with every name it carries.
//!
//! The pair and the host keys are worded by `sign_publish::describe`, and each certificate's headline and rows by
//! `certificate_describe`, so this module only puts them side by side and words what no document says.

use super::certificates::Checked;
use crate::certificate_describe;
use crate::description::{Description, Detail};
use crate::headline::{Line, order};
use crate::policy::Doc;
use crate::refusal::Refusal;
use crate::show::{counted, number};
use crate::sign_publish::describe::{self as publish, Parts};
use crate::text::{Text, escape};

/// Builds the description of the request, where `baseline` is the policy that this machine holds. The reason holds
/// the counts and a version, which are numbers and fixed phrases, so that it stays inside [`crate::REASON_LIMIT`]
/// whatever the documents say.
///
/// # Errors
///
/// [`Refusal::Description`] when a text breaks the rules of a description, which is a bug of this describer.
pub(super) fn describe(
    parts: &Parts<'_>,
    baseline: &Doc,
    certificates: &Checked,
) -> Result<Description, Refusal> {
    Description::new(
        reason(parts, certificates),
        Text::fixed("Host certificates"),
        headlines(parts, baseline, certificates)?,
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

/// What the approval lets happen, in the order of the request's chunks: the publish that follows it and signs with no
/// second prompt, the grants that publish carries and the host keys that it registers, and then 1 headline for each
/// certificate with every name and address that it vouches under (signer.md, "`sign-host-certs`", step 6), so that
/// none is only counted.
fn headlines(
    parts: &Parts<'_>,
    baseline: &Doc,
    certificates: &Checked,
) -> Result<Vec<Line>, Refusal> {
    let mut sentences = vec![Line::join([
        Line::fixed("It approves applying version "),
        Line::number(parts.policy().version),
        Line::fixed(" of the policy, which follows the stored version "),
        Line::number(baseline.version),
        Line::fixed(" and is then signed with no second prompt."),
    ])];
    sentences.extend(publish::grants(parts)?);
    sentences.extend(publish::registers(parts)?);
    let documents = certificates
        .certificates
        .iter()
        .map(|certificate| {
            certificate_describe::headline(certificate, Some(baseline)).map(|one| vec![one])
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    let mut lines = vec![Line::joined(" ", sentences)];
    lines.extend(order(Vec::new(), documents, Vec::new()).into_lines());
    Ok(lines)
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
