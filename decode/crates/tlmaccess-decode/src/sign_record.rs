//! `sign-record` (signer.md, "`sign-record`"): an owner revocation record, shown with every entry that a retire in it
//! ends, and then signed. A retire names other records only by ID, so the request carries them, and the helper trusts
//! none of them beyond their hash.
//!
//! The steps of the decoder, which run before any prompt and in this order, are:
//!
//! 1. `batch::read_record` splits the chunks, binds the preimage to the record (it names `sha512` and holds the hash of
//!    the record) and checks its namespace. A request that breaks any of these answers `bad sign-record framing`.
//! 2. The gate of an unmatched recovery or move baseline answers `refusing to sign: unconfirmed baseline`. It comes
//!    after the framing, because signer.md orders the steps so, and `decode` leaves it out of its own call for this
//!    subcommand.
//! 3. `check` holds the key to the stored policy, the record to what an owner device signs, and the named chunks to the
//!    record's retire: 1 for each distinct ID, in the order of the retire's first naming, each hashing to its ID and
//!    each a record that has no retire and is of the record's tenant. Every refusal after the gate answers
//!    `refusing to sign this record`.
//! 4. The record is described once, with every entry that a retire in it ends, and the preimage is what is signed.

use std::collections::HashSet;
use std::fmt;

use crate::batch::{RecordRequest, SIGN_RECORD, read_record};
use crate::carry::Held;
use crate::decoded::Decoded;
use crate::refusal::Refusal;
use crate::request::{Context, Subcommand};
use crate::revocation::{self, Fault, Record, Unsigned};
use crate::{hold_unmatched_recovery, namespaces, own_admin_key};

/// Why a record is refused: what it holds, or what the request holds beside it. Each is a refusal of step 4 of
/// `sign-record`, and the first 3 are also those of `sign --message-stdin` and of an agent record, which refuse the
/// same shapes of a record before they show it.
///
/// The position `at` of a named record is its place among the chunks after the record, counting from 0, and a message
/// writes it from 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordFault {
    /// The record has a `clear`, which has no effect from v0.2, so no owner device signs one (revocation.md,
    /// "Describing a record").
    Clear,
    /// An entry of the record has an `of`, which has no effect from v0.2 either.
    Of,
    /// The record has an `add` entry beside a `retire`. A record that holds a retire can't be retired ("Retires"), so
    /// no later record could end its entries.
    AddWithRetire,
    /// The request has fewer named records than the retire names IDs, and `id` is the first that has none. An ID of a
    /// retire is a record ID, which its reader has held to the grammar of 7 and 64 printable characters.
    Missing { id: String },
    /// The request has more named records than the retire names distinct IDs.
    Extra,
    /// The named record at `at` is the record of another ID that the retire names, so the request is out of order.
    Order { at: usize },
    /// The named record at `at` is the record of no ID that the retire names.
    Hash { at: usize },
    /// The named record at `at` hashes to its ID and is no revocation record that the reader accepts.
    Named { at: usize, fault: Fault },
    /// The named record at `at` is of another tenant than the record, so a retire of it never acts ("Retires").
    OtherTenant { at: usize },
    /// The named record at `at` holds a retire, so a retire of it never acts ("Retires").
    HoldsRetire { at: usize },
}

impl From<Unsigned> for RecordFault {
    fn from(unsigned: Unsigned) -> Self {
        match unsigned {
            Unsigned::Clear => Self::Clear,
            Unsigned::Of => Self::Of,
            Unsigned::AddWithRetire => Self::AddWithRetire,
        }
    }
}

impl fmt::Display for RecordFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clear => f.write_str(
                "the record has a clear, which has no effect from v0.2, so no owner device signs one",
            ),
            Self::Of => f.write_str(
                "an entry of the record has an of, which has no effect from v0.2, so no owner device signs one",
            ),
            Self::AddWithRetire => f.write_str(
                "the record adds an entry beside a retire, and a record that holds a retire can't be retired",
            ),
            Self::Missing { id } => write!(
                f,
                "the request holds no record for the ID {id} that the retire names, so the owner would approve an end of revocation they can't see"
            ),
            Self::Extra => f.write_str(
                "the request holds more records than the retire names, each ID once",
            ),
            Self::Order { at } => write!(
                f,
                "named record {} is out of order: the request lists the records in the order that the retire first names their IDs",
                at + 1
            ),
            Self::Hash { at } => write!(
                f,
                "named record {} is no record that the retire names: its SHA-256 is no ID of the retire",
                at + 1
            ),
            Self::Named { at, fault } => {
                write!(f, "named record {} is refused as {fault}", at + 1)
            }
            Self::OtherTenant { at } => write!(
                f,
                "named record {} is of another tenant than the record, so a retire of it never acts",
                at + 1
            ),
            Self::HoldsRetire { at } => write!(
                f,
                "named record {} holds a retire, so a retire of it never acts",
                at + 1
            ),
        }
    }
}

/// Decodes the request `stdin` of `sign-record` under the context's baseline.
///
/// # Errors
///
/// [`Refusal::Framing`] for a request that is not framed, [`Refusal::Batch`] with the words of the gate for an
/// unmatched recovery or move baseline, and [`Refusal::Batch`] with `refusing to sign this record` for every other
/// refusal.
pub(crate) fn decode(context: &Context, stdin: &[u8]) -> Result<Decoded, Refusal> {
    let request = read_record(stdin).map_err(|fault| Refusal::Framing {
        batch: SIGN_RECORD.name,
        fault,
    })?;
    hold_unmatched_recovery(&Subcommand::SignRecord, context)?;
    check(context, &request).map_err(|cause| Refusal::Batch {
        answer: SIGN_RECORD.refusal,
        cause: Box::new(cause),
    })
}

/// Holds the key, the record and the named records to steps 3 and 4, and describes what passes.
fn check(context: &Context, request: &RecordRequest<'_>) -> Result<Decoded, Refusal> {
    let pair = &request.pair;
    namespaces::require_signer(context, pair.namespace)?;
    own_admin_key::hold_to_stored(context, Some(pair.namespace))?;
    let record = revocation::read_owner(pair)?;
    let targets = hold_named(&record, &request.named).map_err(Refusal::Record)?;
    revocation::describe_owner_ending(context, pair, &record, &targets)
}

/// The records that `named` holds for the retire of `record`, as held records with no signers, when the request holds
/// exactly 1 for each distinct ID of the retire, in the order of first naming, each the one that hashes to its ID and
/// each a record that a retire acts on: of the record's tenant, and holding no retire of its own.
///
/// The count is held before any chunk is hashed, so a request that names more IDs than it can carry costs no hash, and
/// the hashes are all taken before any chunk is read, so a chunk that no ID names costs no read.
fn hold_named(record: &Record, named: &[&[u8]]) -> Result<Vec<Held>, RecordFault> {
    let ids = distinct(&record.retire);
    if let Some(id) = ids.get(named.len()) {
        return Err(RecordFault::Missing {
            id: (*id).to_owned(),
        });
    }
    if named.len() > ids.len() {
        return Err(RecordFault::Extra);
    }
    let named_ids: HashSet<&str> = ids.iter().copied().collect();
    let hashes: Vec<String> = named.iter().copied().map(Held::id_of).collect();
    for (at, (hash, id)) in hashes.iter().zip(&ids).enumerate() {
        if hash != id {
            return Err(if named_ids.contains(hash.as_str()) {
                RecordFault::Order { at }
            } else {
                RecordFault::Hash { at }
            });
        }
    }
    named
        .iter()
        .zip(hashes)
        .enumerate()
        .map(|(at, (chunk, id))| read(at, chunk, id, &record.tenant))
        .collect()
}

/// The IDs of `retire`, each once, in the order of their first naming.
fn distinct(retire: &[String]) -> Vec<&str> {
    let mut seen = HashSet::new();
    retire
        .iter()
        .map(String::as_str)
        .filter(|id| seen.insert(*id))
        .collect()
}

/// Reads the named record at `at`, whose bytes hash to `id`, and holds it to what a retire of it needs.
fn read(at: usize, chunk: &[u8], id: String, tenant: &str) -> Result<Held, RecordFault> {
    let held = Held::named(id, chunk).map_err(|fault| RecordFault::Named { at, fault })?;
    if held.record.tenant != tenant {
        return Err(RecordFault::OtherTenant { at });
    }
    if !held.record.retire.is_empty() {
        return Err(RecordFault::HoldsRetire { at });
    }
    Ok(held)
}
