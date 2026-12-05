//! The 1 description of a `sign-publish`, `sign-first-publish`, `sign-recovery-publish` or `sign-move-publish`
//! request (signer.md, "The checks", step 4, and "Approval headlines"). Each opens with the dropped keys' headlines and
//! then every document's, in the order of the request's chunks, so that the owner reads what each document changes in
//! the words of its own describer. The values that the owner compares stay open: the values that the policy's own
//! approval keeps open, which hold the tenant whenever [`TenantHold`](crate::show::TenantHold) opens it, except in
//! a recovery publish, whose own check names it ([`describe_recovery`]); the key list of a first, recovery or move
//! publish, with the recovery keys apart and a recovery publish's marked by whether they signed; and what the dropped
//! keys' records do. What the request applies and the sentences that compare each
//! document with what it follows are in the details.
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
use crate::enrolment::host_key::{self, HostKey};
use crate::grants::Described as Bundle;
use crate::headline::{Headline, Line, Name, order};
use crate::key_line::KeyLine;
use crate::keylist::KeyList;
use crate::policy::describe::{changed, confirmed_keys, headlines, listed_apart};
use crate::policy::{AdminKey, Doc};
use crate::refusal::Refusal;
use crate::request::{Context, SealRule};
use crate::show::{account_name, joined, key, list, number};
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

/// Builds the description of the request (signer.md, "Approval headlines"). It opens with the carry's headlines, which
/// are item 1, and then each document's headlines in the order of the request's chunks ([`documents`]), which
/// [`order`] sorts and folds, and the reason names the first of them that widens power
/// ([`Ordered::reason`](crate::headline::Ordered::reason)). The open values are the policy's own, which hold the tenant
/// of a first publish, and its key list ([`open`]). The details start with what the request changes
/// ([`what_changed`]) and what it applies ([`applies`]), and then hold every document's rows and the carry's.
///
/// # Errors
///
/// [`Refusal::Description`] when a text breaks the rules of a description, which is a bug of this describer.
pub(super) fn describe(parts: &Parts<'_>) -> Result<Description, Refusal> {
    let item1 = parts
        .carried
        .map_or_default(|carried| carried.headlines.clone());
    let headlines = order(item1, documents(parts)?, Vec::new());
    let mut rows = vec![
        Detail::labelled("what changed", what_changed(parts)),
        Detail::labelled("what this applies", applies(parts)?.text()),
    ];
    rows.extend(details(parts));
    rows.extend(
        parts
            .carried
            .iter()
            .flat_map(|carried| carried.details.iter().cloned()),
    );
    Description::new(
        headlines.reason(),
        Text::fixed("Apply"),
        headlines.into_lines(),
        open(parts),
        rows,
    )
}

/// The headlines of every document of the request after the carry's records, in the order of its chunks: the policy's,
/// each bundle's, each host-key pair's and the login certificate's. `sign-host-certs` says the same of the publish that
/// follows it, because it calls this for the same documents.
///
/// # Errors
///
/// [`Refusal::Description`] for a host that is not a server name, which the host key reader refused already.
pub(crate) fn documents(parts: &Parts<'_>) -> Result<Vec<Vec<Headline>>, Refusal> {
    let mut documents = vec![parts.pair.described.headlines.clone()];
    documents.extend(parts.bundles.iter().map(|bundle| bundle.headlines.clone()));
    for registered in parts.host_keys {
        documents.push(vec![host_key::headline(registered)?]);
    }
    documents.extend(parts.login.map(|login| vec![login.headline.clone()]));
    Ok(documents)
}

/// The values of the request that the owner compares, open under the headlines (signer.md, "Approval headlines", items
/// 1, 5 and 6): the policy's own, which are the tenant of a first publish
/// ([`TenantHold::Baseline`](crate::show::TenantHold::Baseline), so the batch names it no second time) and a moved
/// console's 2 origins, and for a first publish the key list, with the recovery keys apart. A later publish confirms the keys of the stored
/// policy, which the owner approved already, so its key list is in the details. Then come what the dropped keys'
/// records do ([`records`]), which revocation.md's floor measures with the headlines, so they stay where it counts them.
pub(crate) fn open(parts: &Parts<'_>) -> Option<Text> {
    let policy = parts.pair.described.open.clone();
    let first = parts
        .baseline
        .is_none()
        .then(|| listed_apart(parts.policy(), |_| None));
    let sentences: Vec<Text> = policy
        .into_iter()
        .chain(first.into_iter().flatten())
        .chain(records(parts))
        .collect();
    (!sentences.is_empty()).then(|| joined(" ", sentences))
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

/// What the request applies, 1 sentence for each kind of document that it holds. With no baseline it is a first
/// publish, whose first sentence says that it starts a new account.
fn applies(parts: &Parts<'_>) -> Result<Line, Refusal> {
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

/// The change of the policy against the baseline, what the key list confirms of the stored policy's keys, and what each
/// bundle changes against its base. A first publish has no baseline, and its key list is open ([`open`]).
pub(crate) fn what_changed(parts: &Parts<'_>) -> Text {
    let confirmed = parts
        .baseline
        .map(|baseline| confirmed_keys(baseline, parts.policy()));
    change_with(parts, confirmed)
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
    let policy = parts.pair.described.sentence.clone().into_iter();
    let bundles = parts.bundles.iter().map(|bundle| {
        Text::join([
            Text::fixed("Grants for server "),
            escape(&bundle.grants.doc().server),
            Text::fixed(": "),
            bundle.sentence.clone(),
        ])
    });
    joined(" ", policy.chain(keys).chain(bundles))
}

/// Builds the description of the pair of a recovery publish (signer.md, "`sign-recovery-publish`", step 4). It opens with
/// the policy's headlines, judged against nothing, because the policy follows nothing that this device holds. The open
/// values are those of that step, in its order: every key by its label and fingerprint, the recovery keys apart with each
/// marked by whether `signers` holds it, the policy's tenant to check against the account that the owner recovers, and
/// that the owner checks the recovery keys against their own record. `signers` are the recovery keys whose signatures
/// both checks accepted. The details start with the recovery onto this device under `helper`.
///
/// The check sentence (`Check that <account> is the account that you are recovering`) is this approval's 1 naming of
/// the tenant. signer.md's step 4 of "`sign-recovery-publish`" shows the policy's `tenant` beside the recovery keys and
/// asks the owner to check it, and "Approval headlines", item 5, names that step as where the tenant is open, whether
/// or not the enrolled tenant held it. So the policy's own open values, which with nothing stored hold only
/// [`TenantHold`](crate::show::TenantHold)'s tenant line, are not shown here, and no other tenant line belongs beside
/// the check: a second one names the tenant twice.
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
    let mut rows = vec![
        Detail::labelled("what changed", change_with(&parts, [])),
        Detail::labelled("what this applies", first.text()),
    ];
    rows.extend(details(&parts));
    Description::new(
        Text::join([
            Text::fixed("recover the account onto this device with policy version "),
            number(doc.version),
        ]),
        Text::fixed("Recovery"),
        order(Vec::new(), documents(&parts)?, Vec::new()).into_lines(),
        Some(joined(" ", listed.into_iter().chain(checks))),
        rows,
    )
}

/// Builds the description of the pair of a move publish (signer.md, "`sign-move-publish`", step 4). It opens with the
/// policy's headlines against `head`, which are the move alone, because [`Moved`] holds the policy to its head with only
/// the move. The open values are the policy's own, which hold its tenant whatever held it
/// ([`TenantHold::Baseline`](crate::show::TenantHold::Baseline)), and every key by its label and fingerprint, with the
/// recovery keys apart. When the policy's seal key of this device is not the `seal-pub` answer, the open values also say that this device
/// makes and approves no invite until a later policy records it. The details start with the added key and the read key
/// that moves to it and that the change takes effect only on top of the version of `head` (a promise about this
/// document, since the helper does not verify that nothing came after that version). Then come that the move adds this device's key under `added`'s
/// label and that OLD stays an admin key until the owner removes it, and the rows of the change from `head` and of the
/// key list.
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
    // What this device will not do after the move stays open beside the values that the owner compares, because no
    // headline says it.
    let open = pair
        .described
        .open
        .clone()
        .into_iter()
        .chain(listed_apart(doc, |_| None))
        .chain(unsealed.then(|| {
            Text::fixed(
                "This device makes and approves no invite until a later policy records its seal key.",
            )
        }));
    let rows = [
        Detail::labelled("what changed", joined(" ", [what_moves, follows])),
        Detail::labelled("what this applies", first.text()),
    ];
    Description::new(
        Text::join([
            Text::fixed("move this device's signing to this key in policy version "),
            number(doc.version),
        ]),
        Text::fixed("Move"),
        order(Vec::new(), vec![headlines(Some(head), doc)?], Vec::new()).into_lines(),
        Some(joined(" ", open)),
        rows.into_iter()
            .chain(changed(head, doc).details)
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
        details.extend(bundle.rows.iter().map(|detail| detail.prefixed(&owner)));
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
