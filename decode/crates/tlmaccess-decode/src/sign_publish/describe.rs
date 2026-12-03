//! The 1 description of a `sign-publish` or `sign-first-publish` request (signer.md, "The checks", step 4): the policy
//! change against the baseline, whether the keys that the key list confirms are unchanged or which were added and
//! removed, every server with its bundle and whether the bundle is shown in full, each host key that is registered, and
//! the login line. A first publish has no baseline, so it says that it starts a new account, its policy is shown in
//! full and its key list names every key, with the recovery keys apart. A recovery publish has none either, and names
//! its recovery keys apart, each with whether it signed. A move publish is described as the move from the head that it
//! follows, with its recovery keys apart.
//!
//! The texts of the documents are the ones that their describers wrote, so a bundle is described by the code that
//! describes a bundle alone, and this module only puts them side by side. It words only what no document says: the
//! order of the parts, and which documents the request holds.

use super::carried::{Carried, NO_RECORDS};
use super::login::Login;
use super::move_publish::Moved;
use super::pair::{Checked, own_seal_key};
use crate::carry::dropped_signing_keys;
use crate::description::{Description, Detail};
use crate::enrolment::host_key::HostKey;
use crate::grants::Described as Bundle;
use crate::headline::{Line, Name};
use crate::key_line::KeyLine;
use crate::keylist::KeyList;
use crate::policy::describe::{changed, confirmed_keys, listed_apart};
use crate::policy::{AdminKey, Doc};
use crate::refusal::Refusal;
use crate::request::{Context, SealRule};
use crate::show::{
    account_name, by_count, counted, joined, key, list, number, sentence_list, tenant_sentence,
};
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
    /// What the dropped keys' records add, when the request carries them.
    pub(super) carried: Option<&'a Carried>,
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
            carried: None,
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
    let carried = parts.carried.map(|carried| &carried.headlines[..]);
    let mut headlines = carried.unwrap_or_default().to_vec();
    headlines.push(headline(parts)?);
    let mut details = details(parts);
    details.extend(
        parts
            .carried
            .iter()
            .flat_map(|carried| carried.details.iter().cloned()),
    );
    Description::new(
        reason(parts),
        Text::fixed("Apply"),
        headlines,
        Some(change(parts)),
        details,
    )
}

fn reason(parts: &Parts<'_>) -> Text {
    let mut clauses = Vec::new();
    if !parts.bundles.is_empty() {
        clauses.push(counted(parts.bundles.len(), "bundle", "bundles"));
    }
    if !parts.host_keys.is_empty() {
        clauses.push(host_keys_of_servers(parts.host_keys.len()));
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

/// What the reason says of the host-key pairs, `the host key of 1 server` or `the host keys of 12 servers`. A publish
/// carries 1 pair for each server, so the owner who approves it reads the count of servers that it registers keys for,
/// not a count of keys that could be read as more than 1 for a server.
fn host_keys_of_servers(servers: usize) -> Text {
    Text::join([
        Text::fixed(by_count(&servers, "the host key of ", "the host keys of ")),
        counted(servers, "server", "servers"),
    ])
}

/// `start`, the count of `servers` and their names, such as `It signs the grants of 2 servers: s1, s2.`
///
/// # Errors
///
/// [`Refusal::Description`] for a name that is not a server name, which its document's reader refused already.
fn naming(start: &'static str, servers: &[&str]) -> Result<Line, Refusal> {
    Ok(Line::join([
        Line::fixed(start),
        Line::counted(servers.len(), "server", "servers"),
        Line::fixed(": "),
        Line::server_list(servers.iter().copied())?,
        Line::fixed("."),
    ]))
}

/// What the request does, 1 sentence for each kind of document that it holds. With no baseline it is a first publish,
/// whose first sentence says that it starts a new account, and whose tenant is open in the change (signer.md, "Approval
/// headlines", item 5 of the open values).
fn headline(parts: &Parts<'_>) -> Result<Line, Refusal> {
    let doc = parts.policy();
    let opening = match parts.baseline {
        Some(baseline) => Line::join([
            Line::fixed("This applies version "),
            Line::number(doc.version),
            Line::fixed(" of the policy, which follows the stored version "),
            Line::number(baseline.version),
            Line::fixed("."),
        ]),
        None => Line::join([
            Line::fixed("This starts a new account with version "),
            Line::number(doc.version),
            Line::fixed(" of its policy, and no policy is stored here before it."),
        ]),
    };
    let mut sentences = vec![opening];
    sentences.extend(grants(parts)?);
    sentences.extend(registers(parts)?);
    if let Some(login) = parts.login {
        sentences.push(Line::join([login.reach.clone(), Line::fixed(".")]));
    }
    Ok(Line::joined(" ", sentences))
}

/// What the request says of its bundles, if it carries any: the servers that it signs grants for, and the grants that it
/// shows in full.
///
/// # Errors
///
/// [`Refusal::Description`] for a server that is not a server name, which the grants reader refused already.
pub(crate) fn grants(parts: &Parts<'_>) -> Result<Vec<Line>, Refusal> {
    if parts.bundles.is_empty() {
        return Ok(Vec::new());
    }
    let mut sentences = vec![naming("It signs the grants of ", &parts.servers())?];
    let in_full: Vec<&str> = parts
        .bundles
        .iter()
        .filter(|bundle| bundle.in_full)
        .map(|bundle| bundle.grants.doc().server.as_str())
        .collect();
    if !in_full.is_empty() {
        sentences.push(Line::join([
            Line::fixed("It shows the grants of "),
            Line::server_list(in_full)?,
            Line::fixed(" in full, because nothing stored here is what they follow or replace."),
        ]));
    }
    Ok(sentences)
}

/// What the request registers, if it carries a host-key pair.
///
/// # Errors
///
/// [`Refusal::Description`] for a host that is not a server name, which the host key reader refused already.
pub(crate) fn registers(parts: &Parts<'_>) -> Result<Option<Line>, Refusal> {
    if parts.host_keys.is_empty() {
        return Ok(None);
    }
    let hosts: Vec<&str> = parts
        .host_keys
        .iter()
        .map(|registered| registered.host.as_str())
        .collect();
    naming("It registers the host key of ", &hosts).map(Some)
}

/// The change of the policy against the baseline, what the key list confirms, and what each bundle changes against its
/// base, which the owner reads and the details view does not repeat. A first publish has no baseline, so its key list
/// names every key, with the recovery keys apart.
pub(crate) fn change(parts: &Parts<'_>) -> Text {
    match parts.baseline {
        Some(baseline) => change_with(parts, [confirmed_keys(baseline, parts.policy())]),
        None => change_with(
            parts,
            [tenant_sentence(&parts.policy().tenant)]
                .into_iter()
                .chain(listed_apart(parts.policy(), |_| None)),
        ),
    }
}

/// What the change says of the dropped keys' records: the records' listing when the request carries them, and when
/// it carries none and the policy drops a key that signs records, what that does to the key's revocations
/// (revocation.md, the describer paragraph's last sentence).
fn records(parts: &Parts<'_>) -> Vec<Text> {
    if let Some(carried) = parts.carried {
        return carried.change.clone();
    }
    let drops = parts
        .baseline
        .is_some_and(|baseline| !dropped_signing_keys(baseline, parts.policy()).is_empty());
    drops
        .then_some(Text::fixed(NO_RECORDS))
        .into_iter()
        .collect()
}

/// The policy's change, then `keys`, the sentences that name its keys, then what each bundle changes against its base.
fn change_with(parts: &Parts<'_>, keys: impl IntoIterator<Item = Text>) -> Text {
    let policy = parts.pair.described.sentence.clone();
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
    joined(
        " ",
        policy
            .into_iter()
            .chain(keys)
            .chain(bundles)
            .chain(records(parts)),
    )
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
        carried: None,
    };
    let doc = parts.policy();
    let first = Line::join([
        Line::fixed("This recovers your account onto this device under the label "),
        Line::name(&Name::account(&helper.label)?),
        Line::fixed(" of this device's key, with version "),
        Line::number(doc.version),
        Line::fixed(" of the policy."),
    ]);
    let signed = |admin: &AdminKey| signers.iter().any(|key| key.wire() == admin.key.wire());
    let listed = listed_apart(doc, |admin| {
        Some(if signed(admin) {
            "signed this policy"
        } else {
            "did not sign it"
        })
    });
    let checks = [
        Text::join([
            Text::fixed("Check that "),
            account_name(&doc.tenant),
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
        vec![first],
        Some(change_with(&parts, listed.into_iter().chain(checks))),
        details(&parts),
    )
}

/// Builds the description of the pair of a move publish (signer.md, "`sign-move-publish`", step 4), in the order of that
/// step. The headline says that the move adds this device's key under `added`'s label in the policy's version for its
/// tenant and this device then signs with it, and that OLD, by its label and fingerprint, stays an admin key until the
/// owner removes it. The change names every key by its label and fingerprint with the recovery keys apart, then the
/// added key and the read key that moves to it as the only change from `head`, then that the change takes effect only
/// on top of the version of `head` (a promise about this document, since the helper does not verify that nothing came
/// after that version), and, when the policy's seal key of this device is not the `seal-pub` answer, that this device
/// makes and approves no invite until a later policy records it. The move is the whole change, because [`Moved`] holds
/// the policy to its head with only the move, so no other sentence of the change from `head` is shown. The details are
/// the rows of the change from `head` and of the key list.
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
    let first = Line::join([
        Line::fixed("This moves this device's signing onto its own key, which the move adds as "),
        Line::name(&Name::account(&added.label)?),
        Line::fixed(" in version "),
        Line::number(doc.version),
        Line::fixed(" of the policy. The old key "),
        Line::name(&Name::account(&old.label)?),
        Line::fixed(" ("),
        Line::fingerprint(&old.key),
        Line::fixed(") stays an admin key of the account until you remove it."),
    ]);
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
    let follows = Text::join([
        Text::fixed("This change takes effect only on top of version "),
        number(head.version),
        Text::fixed("."),
    ]);
    let sentences = [tenant_sentence(&doc.tenant)]
        .into_iter()
        .chain(listed_apart(doc, |_| None))
        .chain([what_moves, follows])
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
        vec![first],
        Some(joined(" ", sentences)),
        changed(head, doc)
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
    let mut details = parts.pair.described.rows.clone();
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
