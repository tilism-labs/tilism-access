//! The 1 description of a `sign-publish` or `sign-first-publish` request (signer.md, "The checks", step 4): the policy
//! change against the baseline, whether the keys that the key list confirms are unchanged or which were added and
//! removed, every server with its bundle and whether the bundle is shown in full, each host key that is registered, and
//! the login line. A first publish has no baseline, so its policy is shown in full and its key list names every key. A
//! recovery publish has none either, and names its recovery keys apart, each with whether it signed. A move publish is
//! described as its change from the head that it follows, with its recovery keys apart.
//!
//! The texts of the documents are the ones that their describers wrote, so a bundle is described by the code that
//! describes a bundle alone, and this module only puts them side by side. It words only what no document says: the
//! order of the parts, and which documents the request holds.

use std::collections::BTreeSet;

use super::login::Login;
use super::move_publish::Moved;
use super::pair::{Checked, own_seal_key};
use crate::description::{Description, Detail};
use crate::enrolment::host_key::HostKey;
use crate::grants::Described as Bundle;
use crate::key_line::KeyLine;
use crate::keylist::KeyList;
use crate::policy::describe::{
    changed, confirmed_keys, listed_keys, listed_keys_where, listed_recovery_keys,
};
use crate::policy::{AdminKey, Doc};
use crate::refusal::Refusal;
use crate::request::{Context, SealRule};
use crate::show::{counted, joined, key, list, number, sentence_list};
use crate::text::{Text, escape};
use crate::utc;

/// What a request holds, once every document has passed.
pub(crate) struct Parts<'a> {
    /// The policy that this machine holds, which the request follows, or `None` for a first publish.
    pub(super) baseline: Option<&'a Doc>,
    pub(super) pair: &'a Checked,
    pub(super) bundles: &'a [Bundle],
    pub(super) host_keys: &'a [HostKey],
    pub(super) login: Option<&'a Login>,
}

impl<'a> Parts<'a> {
    /// The parts of a request that holds no login certificate, which is what `sign-host-certs` describes of the publish
    /// that follows it.
    pub(crate) fn without_login(
        baseline: &'a Doc,
        pair: &'a Checked,
        bundles: &'a [Bundle],
        host_keys: &'a [HostKey],
    ) -> Self {
        Self {
            baseline: Some(baseline),
            pair,
            bundles,
            host_keys,
            login: None,
        }
    }

    pub(crate) fn policy(&self) -> &Doc {
        self.pair.policy.doc()
    }

    fn servers(&self) -> Vec<&str> {
        self.bundles
            .iter()
            .map(|bundle| bundle.grants.doc().server.as_str())
            .collect()
    }
}

/// Builds the description of the request. The reason holds the version and the counts, which are numbers and fixed
/// phrases, so that it stays inside [`crate::REASON_LIMIT`] whatever the documents say.
///
/// # Errors
///
/// [`Refusal::Description`] when a text breaks the rules of a description, which is a bug of this describer.
pub(super) fn describe(parts: &Parts<'_>) -> Result<Description, Refusal> {
    Description::new(
        reason(parts),
        Text::fixed("Apply"),
        headline(parts),
        Some(change(parts)),
        details(parts),
    )
}

fn reason(parts: &Parts<'_>) -> Text {
    let mut clauses = Vec::new();
    if !parts.bundles.is_empty() {
        clauses.push(counted(parts.bundles.len(), "bundle", "bundles"));
    }
    if !parts.host_keys.is_empty() {
        clauses.push(counted(parts.host_keys.len(), "host key", "host keys"));
    }
    if parts.login.is_some() {
        clauses.push(Text::fixed("a login certificate"));
    }
    let with =
        (!clauses.is_empty()).then(|| Text::join([Text::fixed(" with "), sentence_list(clauses)]));
    let start = match parts.baseline {
        Some(_) => Text::fixed("apply policy version "),
        None => Text::fixed("apply the first policy, version "),
    };
    Text::join(
        [start, number(parts.policy().version)]
            .into_iter()
            .chain(with),
    )
}

/// `start`, the count of `names` and the names, such as `It signs the grants of 2 servers: s1, s2.`
pub(crate) fn naming(start: &'static str, names: &[&str]) -> Text {
    Text::join([
        Text::fixed(start),
        counted(names.len(), "server", "servers"),
        Text::fixed(": "),
        list(names.iter().copied()),
        Text::fixed("."),
    ])
}

/// What the request does, 1 sentence for each kind of document that it holds.
fn headline(parts: &Parts<'_>) -> Text {
    let doc = parts.policy();
    let position = match parts.baseline {
        Some(baseline) => Text::join([
            Text::fixed("which follows the stored version "),
            number(baseline.version),
        ]),
        None => Text::fixed("which is the first, with no policy stored here before it"),
    };
    let mut sentences = vec![Text::join([
        Text::fixed("This applies version "),
        number(doc.version),
        Text::fixed(" of the policy for "),
        escape(&doc.tenant),
        Text::fixed(", "),
        position,
        Text::fixed("."),
    ])];
    sentences.extend(grants(parts));
    sentences.extend(registers(parts));
    if let Some(login) = parts.login {
        let servers: BTreeSet<&str> = doc
            .owner_logins()
            .into_iter()
            .map(|(_, server)| server)
            .collect();
        sentences.push(Text::join([
            Text::fixed("It signs your login to "),
            list(servers),
            Text::fixed(" for "),
            escape(&utc::duration(login.lifetime)),
            Text::fixed("."),
        ]));
    }
    joined(" ", sentences)
}

/// What the request says of its bundles, if it carries any: the servers that it signs grants for, and the grants that it
/// shows in full.
pub(crate) fn grants(parts: &Parts<'_>) -> Vec<Text> {
    if parts.bundles.is_empty() {
        return Vec::new();
    }
    let mut sentences = vec![naming("It signs the grants of ", &parts.servers())];
    let in_full: Vec<&str> = parts
        .bundles
        .iter()
        .filter(|bundle| bundle.in_full)
        .map(|bundle| bundle.grants.doc().server.as_str())
        .collect();
    if !in_full.is_empty() {
        sentences.push(Text::join([
            Text::fixed("It shows the grants of "),
            list(in_full),
            Text::fixed(" in full, because nothing stored here is what they follow or replace."),
        ]));
    }
    sentences
}

/// What the request registers, if it carries a host-key pair.
pub(crate) fn registers(parts: &Parts<'_>) -> Option<Text> {
    if parts.host_keys.is_empty() {
        return None;
    }
    let hosts: Vec<&str> = parts
        .host_keys
        .iter()
        .map(|registered| registered.host.as_str())
        .collect();
    Some(naming("It registers the host key of ", &hosts))
}

/// The change of the policy against the baseline, what the key list confirms, and what each bundle changes against its
/// base, which the owner reads and the details view does not repeat.
pub(crate) fn change(parts: &Parts<'_>) -> Text {
    let keys = parts.baseline.map_or_else(
        || listed_keys(parts.policy()),
        |baseline| confirmed_keys(baseline, parts.policy()),
    );
    change_with(parts, [keys])
}

/// The policy's change, then `keys`, the sentences that name its keys, then what each bundle changes against its base.
fn change_with(parts: &Parts<'_>, keys: impl IntoIterator<Item = Text>) -> Text {
    let policy = parts.pair.described.description.change_text().cloned();
    let bundles = parts.bundles.iter().filter_map(|bundle| {
        bundle.description.change_text().map(|change| {
            Text::join([
                Text::fixed("Grants for server "),
                escape(&bundle.grants.doc().server),
                Text::fixed(": "),
                change.clone(),
            ])
        })
    });
    joined(" ", policy.into_iter().chain(keys).chain(bundles))
}

/// Builds the description of the pair of a recovery publish (signer.md, "`sign-recovery-publish`", step 4), in the order
/// of that step: the recovery onto this device under `helper`, the policy's admin key of this device, then every key by
/// its label and fingerprint, the recovery keys apart with each marked by whether `signers` holds it, the policy's tenant
/// to check against the account that the owner recovers, and that the owner checks the recovery keys against their own
/// record. `signers` are the recovery keys whose signatures both checks accepted.
///
/// # Errors
///
/// [`Refusal::Description`] when a text breaks the rules of a description, which is a bug of this describer.
pub(super) fn describe_recovery(
    pair: &Checked,
    helper: &AdminKey,
    signers: &[&KeyLine],
) -> Result<Description, Refusal> {
    let parts = Parts {
        baseline: None,
        pair,
        bundles: &[],
        host_keys: &[],
        login: None,
    };
    let doc = parts.policy();
    let first = Text::join([
        Text::fixed("This recovers the account "),
        escape(&doc.tenant),
        Text::fixed(" onto this device under the label "),
        escape(&helper.label),
        Text::fixed(" of this device's key, with version "),
        number(doc.version),
        Text::fixed(" of the policy."),
    ]);
    let signed = |admin: &AdminKey| signers.iter().any(|key| key.wire() == admin.key.wire());
    let keys = [
        listed_keys_where(doc, |admin| !admin.is_recovery()),
        listed_recovery_keys(doc, |admin| {
            Some(if signed(admin) {
                "signed this policy"
            } else {
                "did not sign it"
            })
        }),
        Text::join([
            Text::fixed("Check that "),
            escape(&doc.tenant),
            Text::fixed(
                " is the account that you are recovering, because a recovery policy of another account can name your labels.",
            ),
        ]),
        Text::fixed(
            "This device can't tell whether this policy changes the account's recovery keys, so check them against your own record of them, such as each recovery key file's .pub.",
        ),
    ];
    Description::new(
        Text::join([
            Text::fixed("recover the account onto this device with policy version "),
            number(doc.version),
        ]),
        Text::fixed("Recovery"),
        first,
        Some(change_with(&parts, keys)),
        details(&parts),
    )
}

/// Builds the description of the pair of a move publish (signer.md, "`sign-move-publish`", step 4), in the order of that
/// step: that the move adds this device's key under `added`'s label and this device then signs with it, and that OLD,
/// by its label and fingerprint, stays an admin key until the owner removes it; then the policy's tenant and version,
/// its change from `head`, the added key and the read key that moves to it, that the change takes effect only on top
/// of the version of `head` (a promise about this document, since the helper does not verify that nothing came after
/// that version), every key by its label and fingerprint with the recovery keys
/// apart, and, when the policy's seal key of this device is not the `seal-pub` answer, that this device makes and
/// approves no invite until a later policy records it.
/// The details are the rows of the change from `head` and of the key list.
///
/// # Errors
///
/// [`Refusal::Description`] when a text breaks the rules of a description, which is a bug of this describer.
pub(super) fn describe_move(
    context: &Context,
    pair: &Checked,
    head: &Doc,
    added: &AdminKey,
    moved: &Moved<'_>,
) -> Result<Description, Refusal> {
    let doc = pair.policy.doc();
    let old = moved.old;
    let first = Text::join([
        Text::fixed("This moves this device's signing onto its own key, which the move adds as "),
        escape(&added.label),
        Text::fixed(" in version "),
        number(doc.version),
        Text::fixed(" of the policy for "),
        escape(&doc.tenant),
        Text::fixed(". The old key "),
        escape(&old.label),
        Text::fixed(" ("),
        escape(&old.key.fingerprint()),
        Text::fixed(") stays an admin key of the account until you remove it."),
    ]);
    let change = changed(head, doc);
    let recovery = doc
        .recovery_keys()
        .next()
        .map(|_| listed_recovery_keys(doc, |_| None));
    let unsealed = !context.holds_own_seal_key(own_seal_key(doc, &context.key), SealRule::Answer);
    let what_moves = Text::join([
        Text::fixed("The move adds this device's key as "),
        escape(&added.label),
        Text::fixed(" ("),
        escape(&added.key.fingerprint()),
        Text::fixed(") and moves the read key "),
        escape(&moved.read.key.fingerprint()),
        Text::fixed(" from "),
        escape(&old.label),
        Text::fixed(" to it."),
    ]);
    let sentences = [
        change.sentence,
        what_moves,
        Text::join([
            Text::fixed("This change takes effect only on top of version "),
            number(head.version),
            Text::fixed("."),
        ]),
        listed_keys_where(doc, |admin| !admin.is_recovery()),
    ]
    .into_iter()
    .chain(recovery)
    .chain(unsealed.then(|| {
        Text::fixed(
            "This device makes and approves no invite until a later policy records its seal key.",
        )
    }));
    Description::new(
        Text::join([
            Text::fixed("move this device's signing to this key in policy version "),
            number(doc.version),
        ]),
        Text::fixed("Move"),
        first,
        Some(joined(" ", sentences)),
        change
            .details
            .into_iter()
            .chain(key_list_rows(&pair.key_list))
            .collect(),
    )
}

/// The rows that count the keys of the key list.
fn key_list_rows(key_list: &KeyList) -> [Detail; 2] {
    [
        Detail::labelled(
            "admin keys in the key list",
            number(key_list.admin_keys.len()),
        ),
        Detail::labelled(
            "read keys in the key list",
            number(key_list.read_keys.len()),
        ),
    ]
}

/// The rows of the policy, then the key list, then each bundle's rows with its server before the label, the host keys,
/// and the login certificate.
pub(crate) fn details(parts: &Parts<'_>) -> Vec<Detail> {
    let mut details = parts.pair.described.description.details().to_vec();
    details.extend(key_list_rows(&parts.pair.key_list));
    for bundle in parts.bundles {
        let owner = Text::join([escape(&bundle.grants.doc().server), Text::fixed(" grants")]);
        details.extend(
            bundle
                .description
                .details()
                .iter()
                .map(|detail| detail.prefixed(&owner)),
        );
    }
    for registered in parts.host_keys {
        let host = || escape(&registered.host);
        details.extend([
            Detail::new(
                Text::join([Text::fixed("host key of "), host()]),
                key(&registered.key),
            ),
            Detail::new(
                Text::join([
                    Text::fixed("host key of "),
                    host(),
                    Text::fixed(" signed at"),
                ]),
                registered.signed_at_text(),
            ),
        ]);
    }
    if let Some(login) = parts.login {
        details.extend([
            Detail::labelled(
                "login certificate valid for",
                escape(&utc::duration(login.lifetime)),
            ),
            Detail::labelled(
                "login principals",
                list(
                    parts
                        .policy()
                        .owner_login_principals()
                        .iter()
                        .map(String::as_str),
                ),
            ),
        ]);
    }
    details
}
