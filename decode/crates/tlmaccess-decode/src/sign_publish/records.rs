//! The dropped keys' records of a `sign-publish` (signer.md, "The dropped keys' records"; revocation.md, "Removing a key
//! that signs records"): each entry read as a record of its signatures' namespace, who signed it by both checks of
//! sshsig.md, and checks 1, 3, 4 and 5, which are the carry's (`crate::carry`).
//!
//! The namespace fixes the role of a record's signers, and the reader refuses a record whose `role` is another's, so the
//! keys that an entry is verified against are those that its namespace admits (revocation.md:11), which for the
//! delegated namespace are every delegation's that signs certificates, whatever delegation a record's role names.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use super::PublishFault;
use super::carried::{self, Bytes, Carried};
use crate::KeyLine;
use crate::batch::{Entry, FramingFault, Pair, Publish, SIGN_PUBLISH};
use crate::carry::{self, CarryChange, CarryFault, CarryInput, CarryServer, Held};
use crate::document::CERT_KIND;
use crate::follow::SignatureFault;
use crate::grants::{self, Described, Doc as GrantsDoc, Grants};
use crate::policy::Doc as PolicyDoc;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::revocation::{self, HeldRole, Record};
use crate::signed_entry::Signed;
use crate::sshsig;

/// Why `sign-publish` refuses the dropped keys' records, which it answers with `refusing to sign this publish as a pair`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordsFault {
    /// An entry comes after a record pair, or a bundle pair or a host-key pair after an entry or a record pair (check 2).
    Order,
    /// A signature of an entry by a key of its record's role is not accepted by both checks, or the app gave no second
    /// check. It refuses the whole request and never drops the record, because a record left out could lapse unseen
    /// (check 3).
    Signature(SignatureFault),
    /// A record pair's message is no owner record that the reader accepts (check 4).
    Pair(revocation::Fault),
    /// Checks 1, 3, 4 and 5, as the carry refuses them.
    Check(CarryFault),
}

impl fmt::Display for RecordsFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Order => f.write_str(
                "a dropped key's record comes after a record pair, or a bundle or a host key document after a dropped key's record or a record pair",
            ),
            Self::Signature(fault) => write!(
                f,
                "a signature of a dropped key's record by a key of its role is not accepted: {fault}"
            ),
            Self::Pair(fault) => write!(f, "a record pair is refused as {fault}"),
            Self::Check(fault) => write!(f, "the dropped keys' records are refused: {fault}"),
        }
    }
}

/// Reads each entry as a record of the role that its signatures' namespace names, with no signer yet. The entries are
/// framed only when each is a record's bytes (signer.md, "The batches"), so a fault of the reader is a framing fault.
///
/// # Errors
///
/// [`Refusal::Framing`] with [`FramingFault::EntryRecord`] and the reader's reason.
pub(super) fn read(entries: &[Entry<'_>]) -> Result<Vec<Held>, Refusal> {
    entries
        .iter()
        .map(|entry| {
            Held::read(entry.namespace, entry.record, Vec::new()).map_err(|fault| {
                Refusal::Framing {
                    batch: SIGN_PUBLISH.name,
                    fault: FramingFault::EntryRecord(fault.reason()),
                }
            })
        })
        .collect()
}

/// Gives each of `held`, read from `entries` in the same order, the trusted keys of its namespace whose signatures pass
/// both checks (signer.md, "The dropped keys' records", check 3, and [`Trusted`]). A signature by any other key is
/// ignored, so an entry that no such key signed has no signer.
///
/// The work runs in the order of what it needs. First each entry takes as its signers the trusted keys that its
/// signatures' blobs claim, read and not checked, and `carry::bound` refuses on those claims what check 3 refuses
/// whatever the plan says. Then the entries that claim a dropped key of their role are checked, and only then the rest,
/// which a retire of theirs keeps. A signature by a trusted key passes both checks or refuses the request, so a checked
/// entry keeps every key it claimed, and `carry::check` holds the checked signers to the bound again.
///
/// So each signature by a trusted key costs 1 check of sshsig.md, and 1 second check once its list passed the first,
/// and any other signature costs neither (`sshsig::accepted_quorum`). A request that the bound refuses costs no check of
/// either kind. A request with no signature that a dropped key made refuses at its first entry that claims one, so it
/// costs at most 16 first checks and no second check. Only real signatures of a dropped key buy more: a request of at
/// most [`crate::BATCH_LIMIT`] bytes, 21,045,737, holds at most 339,447 signatures, at 62 bytes for each signature's
/// length prefix and the shortest armor, and costs at most that many of each check.
///
/// Then the carry plans on the checked signers. Its cost grows with the classes of each listed record's entries times
/// the servers that judge it, and with the retires that name a listed record times the servers (`carry::plan`). It was
/// measured in a release build on 1 thread in the build container, at 8,192 servers of head and next, on records that
/// only the dropped admin key signed, so that every one is listed, each shape about 16 MiB of records:
///
/// | Records | Retires | Plan | Check |
/// |---|---|---|---|
/// | 266 of 530 serial entries each, under the routine CA | 0 | 1.11 s | 1.19 s |
/// | 235 of 599 entries each, of keys that no document holds | 0 | 1.22 s | 1.28 s |
/// | 10,000 targets of 1 entry, and 12 retirers that name each once | 10,000 | 2.55 s | 2.67 s |
/// | 1 target of 606 entries, and 255 retirers that name it 883 or 884 times | 225,209 | | 0.51 s |
///
/// The first 3 peaked under 340 MiB. The last holds the target beside the retirers, 1 record past what 16 MiB holds,
/// and its check with 8,192 retire pairs of the target, 1 for each server, took 0.57 s.
///
/// # Errors
///
/// [`RecordsFault::Signature`] for the first signature by a trusted key that a check refuses, with
/// [`SignatureFault::CannotVerify`] when the context holds no second check and there is an entry, and
/// [`RecordsFault::Check`] for what the bound refuses.
fn sign(
    context: &Context,
    change: &CarryChange<'_>,
    held: &mut [Held],
    entries: &[Entry<'_>],
) -> Result<(), RecordsFault> {
    if entries.is_empty() {
        return Ok(());
    }
    let verifier = context
        .second_verifier()
        .ok_or(RecordsFault::Signature(SignatureFault::CannotVerify))?;
    let trusted = Trusted::of([change.head, change.next]);
    for (held, entry) in held.iter_mut().zip(entries) {
        let claimed =
            sshsig::claimed_signers(&entry.signatures, trusted.of_role(&held.record.role));
        held.signers = claimed.into_iter().cloned().collect();
    }
    carry::bound(change, held).map_err(RecordsFault::Check)?;
    let (claims_dropped, rest): (Vec<_>, Vec<_>) = held
        .iter_mut()
        .zip(entries)
        .partition(|(held, _)| change.signed_by_dropped(held));
    for (held, entry) in claims_dropped.into_iter().chain(rest) {
        let signed = Signed {
            verifier,
            namespace: entry.namespace,
            message: entry.record,
            signatures: &entry.signatures,
        };
        let signers = signed
            .signers(trusted.of_role(&held.record.role))
            .map_err(RecordsFault::Signature)?;
        held.signers = signers.into_iter().cloned().collect();
    }
    Ok(())
}

/// The trusted keys of an entry, by the namespace of its signatures: the keys in the baseline or in the policy that the
/// namespace admits (revocation.md:11, "Roles, namespaces and signers"), each wire form once. They are the union of the
/// 2, because a host verifies a record by the keys of the grants document that it applied, which is compiled from 1 of
/// them. The delegated namespace admits the keys of every delegation that signs certificates, as Go's `NamespaceKeys`
/// gives them, and never only those of the delegation that a record's role names, because the namespace fixes the keys
/// before the record is read.
struct Trusted {
    owner: Vec<KeyLine>,
    narrowing: Vec<KeyLine>,
    agent: Vec<KeyLine>,
    delegated: Vec<KeyLine>,
}

impl Trusted {
    fn of(docs: [&PolicyDoc; 2]) -> Self {
        let union = |keys: fn(&PolicyDoc) -> Vec<&KeyLine>| {
            let mut seen = HashSet::new();
            docs.into_iter()
                .flat_map(keys)
                .filter(|key| seen.insert(key.wire()))
                .cloned()
                .collect::<Vec<KeyLine>>()
        };
        Self {
            owner: union(|doc| doc.admin_keys.iter().map(|admin| &admin.key).collect()),
            narrowing: union(|doc| doc.narrowing_key.iter().collect()),
            agent: union(|doc| doc.read_keys.iter().map(|read| &read.key).collect()),
            delegated: union(|doc| {
                let delegations = doc.delegations.members().map(|(_, delegation)| delegation);
                delegations
                    .filter(|delegation| {
                        delegation.scope.kinds.iter().any(|kind| kind == CERT_KIND)
                    })
                    .flat_map(|delegation| &delegation.keys)
                    .collect()
            }),
        }
    }

    /// The keys of the namespace that a record of `role` is signed in.
    fn of_role(&self, role: &HeldRole) -> &[KeyLine] {
        match role {
            HeldRole::Owner => &self.owner,
            HeldRole::Narrowing => &self.narrowing,
            HeldRole::Agent => &self.agent,
            HeldRole::Delegated(_) => &self.delegated,
        }
    }
}

impl From<RecordsFault> for Refusal {
    fn from(fault: RecordsFault) -> Self {
        Self::Publish(PublishFault::Carry(fault))
    }
}

/// Holds the dropped keys' records of `request` to checks 1, 3, 4 and 5 of signer.md's "The dropped keys' records" by the
/// carry (`carry::checked`), with the baseline as head and the policy of the request as next, once [`sign`] has given
/// `held`, read from the request's entries in the same order, its signers, and describes them by the plan that the
/// pairs passed. A server of the baseline is judged under head by the base that the app holds for it, and a server of
/// the policy under next by the request's bundle for it, or by its base when it is a server of both that the request
/// carries no bundle for, and otherwise by none (check 4). The store is asked only for the servers of the baseline, and
/// only once every signature has passed.
///
/// # Errors
///
/// [`RecordsFault::Pair`] for a pair whose message is no owner record, what [`sign`] refuses,
/// [`RecordsFault::Check`] for what the carry refuses, and the refusals of the store and of a base that is not what
/// its head says.
pub(super) fn check(
    context: &Context,
    baseline: &PolicyDoc,
    policy: &PolicyDoc,
    bundles: &[Described],
    held: &mut [Held],
    request: &Publish<'_>,
) -> Result<Carried, Refusal> {
    let pairs = request
        .record_pairs
        .iter()
        .map(|pair| Record::parse(pair.namespace, pair.message))
        .collect::<Result<Vec<_>, _>>()
        .map_err(RecordsFault::Pair)?;
    let change = CarryChange::of(baseline, policy);
    sign(context, &change, held, &request.entries)?;
    let bases = bases(context, baseline)?;
    let input = CarryInput {
        servers: servers(baseline, policy, &bases, bundles),
        change,
        records: held,
    };
    let checked = carry::checked(&input, &pairs).map_err(RecordsFault::Check)?;
    // The pair of the agents' removed keys keeps none of the dropped keys' records, so the description counts it
    // among the bytes after the pair, and not among the pairs that keep an entry, and names its agents.
    let kept = pairs.len() - usize::from(checked.agents.is_some());
    Ok(carried::describe(&carried::Request {
        input: &input,
        plan: &checked.plan,
        pairs: &pairs[..kept],
        agents: checked.agents.as_deref().unwrap_or_default(),
        now: context.now,
        bytes: bytes(request, kept),
    }))
}

/// The bytes of `request`'s chunks after the pair, each with its length prefix, as the floor of signer.md, "The
/// batches", counts them. The record pairs from the `kept`th on are counted with the documents.
fn bytes(request: &Publish<'_>, kept: usize) -> Bytes {
    let framed = |chunks: &[&[u8]]| chunks.iter().map(|chunk| 4 + chunk.len()).sum::<usize>();
    let pair = |pair: &Pair<'_>| framed(&[pair.preimage, pair.message]);
    let entry = |entry: &Entry<'_>| 4 + entry.record.len() + 4 + framed(&entry.signatures);
    let documents = request.bundles.iter().chain(&request.host_keys).map(pair);
    let pairs: Vec<usize> = request.record_pairs.iter().map(pair).collect();
    let (kept, others) = pairs.split_at(kept);
    Bytes {
        rest: documents.sum::<usize>()
            + request.login.map_or(0, |login| framed(&[login]))
            + others.iter().sum::<usize>(),
        entries: request.entries.iter().map(entry).collect(),
        pairs: kept.to_vec(),
    }
}

/// The base that the app holds for each server of the baseline, by name, each held to its head and to that server of
/// the baseline's tenant. They are all open at once, so the memory they take is bounded by the app's store, up to
/// 4,096 documents of at most 4 MiB, and not by stdin. That store holds only the bases that `follow` made (signer.md,
/// "`follow`", step 6), so no request can grow it.
fn bases<'b>(
    context: &Context,
    baseline: &'b PolicyDoc,
) -> Result<HashMap<&'b str, Grants>, Refusal> {
    let mut bases = HashMap::new();
    for (server, _) in baseline.hosts.members() {
        if let Some(head) = context.stored_bundle(server)? {
            bases.insert(server, grants::open_base(&head, &baseline.tenant, server)?);
        }
    }
    Ok(bases)
}

/// Every server of the baseline or the policy once, with the documents that judge it under each.
fn servers<'a>(
    baseline: &'a PolicyDoc,
    policy: &'a PolicyDoc,
    bases: &'a HashMap<&'a str, Grants>,
    bundles: &'a [Described],
) -> Vec<CarryServer<'a>> {
    let bundles: HashMap<&str, &GrantsDoc> = bundles
        .iter()
        .map(|bundle| (bundle.grants.doc().server.as_str(), bundle.grants.doc()))
        .collect();
    let names: BTreeSet<&str> = baseline
        .hosts
        .members()
        .chain(policy.hosts.members())
        .map(|(name, _)| name)
        .collect();
    names
        .into_iter()
        .map(|name| {
            let head = bases.get(name).map(Grants::doc);
            let in_next = policy.hosts.get(name).is_some();
            let bundle = bundles.get(name).copied();
            CarryServer {
                name,
                in_head: baseline.hosts.get(name).is_some(),
                in_next,
                head,
                next: bundle.or(head).filter(|_| in_next),
                bundled: bundle.is_some() && in_next,
            }
        })
        .collect()
}
