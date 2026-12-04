//! The framing that the batch subcommands share (signer.md, "Notation" and "The batches"): stdin as chunks, and the
//! request of a publish as the pair of a policy and its key list, then the pairs of the other documents, then perhaps a
//! login certificate. It reads lengths and the namespace of each preimage and decodes no document, so a request that
//! breaks it costs no more than the bytes read up to the break.
//!
//! `sign-publish` and `sign-first-publish` read their request here, `sign-recovery-publish` reads the pair and a chunk
//! of signatures after it, `sign-move-publish` the pair, the chunk of its head and a chunk of signatures, and
//! `sign-host-certs` takes the same chunks and the same digest. Only `sign-publish` takes
//! the dropped keys' records (signer.md, "The dropped keys' records"), whose entries are told apart from pairs by their
//! first chunk and whose signatures are read for their namespace alone. `sign-record` reads a pair of the owner's
//! preimage and record, and then the chunks of the records that the record's retire names, which it leaves to its own
//! decoder to hash and read.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::canonical::Limits;
use crate::enrolment::host_key;
use crate::revocation::{self, Reason, Role};
use crate::show::grouped;
use crate::signed_entry::{self, ChunkFault};
use crate::{grants, sshsig, wire};

/// The pair of the largest legal policy and key list, with the 4 length prefixes (signer.md, "The batches").
const PAIR_BYTES: usize = 4_268_265;
/// The largest chunk of the policy's signatures: a length prefix of 4 bytes around 15 signatures of 16,384 bytes with a
/// length prefix of 4 bytes each (signer.md, "The batches").
const SIGNATURES_BYTES: usize = 245_824;
/// The most that the chunks after the pair may total in a request that a helper must accept, the same floor for every
/// batch that has a pair (signer.md, "The batches" and "`sign-host-certs`").
const AFTER_PAIR_BYTES: usize = 16 << 20;
/// What the request line of `sign-host-certs` and its length prefix take before the pair: at most 115 bytes of line with
/// the counts that a policy allows, and room to spare.
const LINE_BYTES: usize = 256;

/// The most stdin that a batch request is read from: the largest pair, then at most 16,777,216 bytes of chunks after it
/// (signer.md, "The batches"), and the request line of `sign-host-certs` in front. A larger request is refused as
/// framing, which signer.md allows. A caller that reads stdin stops at this many bytes plus 1.
pub const BATCH_LIMIT: usize = PAIR_BYTES + AFTER_PAIR_BYTES + LINE_BYTES;

/// The most stdin that a `sign-recovery-publish` request is read from: the largest pair and chunk of signatures, which
/// is the largest request that the call takes (signer.md, "The batches"). A larger request is refused as framing. A
/// caller that reads stdin stops at this many bytes plus 1.
pub const RECOVERY_LIMIT: usize = PAIR_BYTES + SIGNATURES_BYTES;

/// The largest chunk of the head that a move publish follows: a length prefix of 4 bytes around the largest policy of
/// 4,194,304 bytes (signer.md, "The batches").
const HEAD_BYTES: usize = 4_194_308;

/// The most stdin that a `sign-move-publish` request is read from: the largest pair, chunk of the head and chunk of
/// signatures, 8,708,397 bytes, which is the largest request that the call takes (signer.md, "The batches"). A larger
/// request is refused as framing. A caller that reads stdin stops at this many bytes plus 1.
pub const MOVE_LIMIT: usize = PAIR_BYTES + HEAD_BYTES + SIGNATURES_BYTES;

/// The bytes of N and of E in a sign-in join (pairing.md, "The new device's steps").
pub(crate) const NONCE_BYTES: usize = 32;

/// The most stdin that a `read-join-confirm` request is read from, 4,212,824 bytes: the largest join request of 2,048
/// bytes, a chunk of signatures around 1 signature of 16,384 bytes, N, E and the largest policy, each chunk with its
/// length prefix of 4 bytes (signer.md, "`read-join-confirm`"). A larger request is refused as framing. A caller that
/// reads stdin stops at this many bytes plus 1.
pub const JOIN_CONFIRM_LIMIT: usize =
    (4 + 2_048) + (4 + 4 + 16_384) + 2 * (4 + NONCE_BYTES) + HEAD_BYTES;

/// The fewest bytes that an entry that frames takes: the length prefixes of its record and of its chunk of signatures, an
/// empty record, and 1 signature with its length prefix and nothing but its armor's header and footer. Every pair takes
/// more, since a preimage alone is longer.
const SMALLEST_ENTRY: usize = 3 * 4 + sshsig::SHORTEST_ARMOR;

/// The most chunks of a request of a batch that takes no records: the 4 of the pair, a bundle pair and a host-key pair
/// for each of the most servers that a policy may have, and a login certificate, which is 16,389. The cap keeps a
/// request of empty chunks from costing 4 bytes of input for each 16 of memory.
const CHUNK_LIMIT: usize = 4 + 2 * 2 * Limits::GRANTS.max_entries + 1;

/// The most chunks of a request of a batch that takes the dropped keys' records: the 4 of the pair, as many entries of
/// [`SMALLEST_ENTRY`] as [`AFTER_PAIR_BYTES`] holds, at 2 chunks each, and a login certificate, which is 479,353. A
/// request that a helper must accept never holds more.
const RECORDS_CHUNK_LIMIT: usize = 4 + 2 * (AFTER_PAIR_BYTES / SMALLEST_ENTRY) + 1;

/// The most records that a `sign-record` request names after the record that it signs (signer.md, "`sign-record`").
const NAMED_RECORDS: usize = 256;

/// The most chunks of a `sign-record` request: the preimage, the record, and [`NAMED_RECORDS`] named records, which is
/// 258.
const RECORD_CHUNK_LIMIT: usize = 2 + NAMED_RECORDS;

/// The length of the preimage that a record of the owner is signed under, which is the 114 bytes of `SSHSIG`, the
/// namespace `tlmaccess-revoke-owner`, the reserved field, `sha512` and a hash of 64 bytes, each field behind a
/// length of 4 bytes (sshsig.md, "What a signature commits to").
const OWNER_PREIMAGE_BYTES: usize = 114;

/// The most stdin that a `sign-record` request is read from, 16,843,898 bytes: the chunk of the preimage, which is 4
/// and [`OWNER_PREIMAGE_BYTES`], then the chunk of the record and the chunks of [`NAMED_RECORDS`] named records, each
/// of 4 bytes and the 64 KiB of a record (revocation.md, "The record"). A request that fits is never refused as too
/// large, and 256 named records at the cap are exactly the 16,777,216 bytes that signer.md says a helper must accept,
/// however the caller counts the length prefixes. A larger request is refused as framing. A caller that reads stdin
/// stops at this many bytes plus 1.
pub const RECORD_LIMIT: usize =
    4 + OWNER_PREIMAGE_BYTES + (1 + NAMED_RECORDS) * (4 + Limits::REVOCATION.max_bytes);

/// How a batch speaks in its answers (signer.md, "Answers").
#[derive(Debug, Clone, Copy)]
pub(crate) struct Batch {
    /// The subcommand, which `bad <name> framing` names.
    pub(crate) name: &'static str,
    /// The words that start the refusal of a document of the request, before any prompt.
    pub(crate) refusal: &'static str,
    /// Whether the batch takes the dropped keys' records. In a batch that does not, an entry is a pair that does not start
    /// with a preimage, and a record pair is a pair of a kind that the batch does not carry.
    pub(crate) records: bool,
    /// The most chunks of a request of the batch that a helper must accept, which [`split`] holds the request to.
    pub(crate) chunks: usize,
}

pub(crate) const SIGN_PUBLISH: Batch = Batch {
    name: "sign-publish",
    refusal: "refusing to sign this publish as a pair",
    records: true,
    chunks: RECORDS_CHUNK_LIMIT,
};

pub(crate) const SIGN_FIRST_PUBLISH: Batch = Batch {
    name: "sign-first-publish",
    refusal: "refusing to sign the first publish",
    records: false,
    chunks: CHUNK_LIMIT,
};

pub(crate) const SIGN_RECOVERY_PUBLISH: Batch = Batch {
    name: "sign-recovery-publish",
    refusal: "refusing to sign the recovery publish",
    records: false,
    chunks: CHUNK_LIMIT,
};

pub(crate) const SIGN_MOVE_PUBLISH: Batch = Batch {
    name: "sign-move-publish",
    refusal: "refusing to sign the move publish",
    records: false,
    chunks: CHUNK_LIMIT,
};

/// `sign-host-certs` gives no words for its refusals (signer.md, "`sign-host-certs`", steps 3 to 5), only a reason that
/// `tilism` reads as a failure.
pub(crate) const SIGN_HOST_CERTS: Batch = Batch {
    name: "sign-host-certs",
    refusal: "refusing to sign these host certificates",
    records: false,
    chunks: CHUNK_LIMIT,
};

/// `sign-record` takes a pair and the records that the pair's retire names, which are no dropped keys' records, so it
/// takes none of the entries of [`SIGN_PUBLISH`].
pub(crate) const SIGN_RECORD: Batch = Batch {
    name: "sign-record",
    refusal: "refusing to sign this record",
    records: false,
    chunks: RECORD_CHUNK_LIMIT,
};

/// `read-join-confirm` takes the 5 chunks of a join request's entry, N, E and the head, and signs nothing, but it
/// answers its framing and its refusals in a batch's form (signer.md, "Answers").
pub(crate) const READ_JOIN_CONFIRM: Batch = Batch {
    name: "read-join-confirm",
    refusal: "refusing to read a confirmation",
    records: false,
    chunks: 5,
};

/// What is wrong with the framing of a batch request, which a helper answers as `bad <batch> framing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramingFault {
    /// The request is longer than `limit`, the limit of its call: [`BATCH_LIMIT`], [`RECOVERY_LIMIT`], [`MOVE_LIMIT`]
    /// or [`RECORD_LIMIT`].
    TooLarge { limit: usize },
    /// A chunk length is cut short or runs past the end of stdin.
    CutShort,
    /// There are fewer than the 4 chunks of the policy pair and the key list pair.
    TooFewChunks,
    /// There are more chunks than a request of the batch that a helper must accept holds.
    TooManyChunks,
    /// The preimage of a pair is not an SSHSIG preimage that names `sha512` and holds the SHA-512 of the message beside it
    /// (signer.md, "The batches"), so the helper would sign something that it does not show or record.
    Preimage,
    /// The preimage of a pair after the first 4 chunks names a namespace that is neither `tlmaccess-grants` nor
    /// `tlmaccess-host-key`, nor in `sign-publish` `tlmaccess-revoke-owner`, which are the only kinds of pair that a
    /// publish carries there.
    Kind,
    /// The chunk of signatures of an entry does not hold 1 to 16 signatures of 1 to 16,384 bytes each.
    EntrySignatures,
    /// The signatures of an entry name more than 1 namespace, or one that signs no revocation record.
    EntryNamespace,
    /// The bytes of an entry are no revocation record of the role of its signatures' namespace, for the reader's reason.
    EntryRecord(Reason),
    /// The request line of `sign-host-certs` is not `tlmaccess-host-certs 3 <nonce> <expiry> <n> <k>` in its exact form.
    RequestLine,
    /// The chunks of a `sign-host-certs` request leave no certificate.
    NoCertificate,
    /// A `sign-host-certs` request says that it carries more bundles than the policy has servers.
    BundleCount,
    /// A `sign-host-certs` request says that it carries more host-key pairs than the policy has servers.
    HostKeyCount,
    /// The chunk of the policy's signatures is missing, or does not hold 1 to 15 signatures of 1 to 16,384 bytes each,
    /// which leaves room in a list of 16 for the helper's own signature (signer.md, "The batches").
    PolicySignatures,
    /// A chunk comes after the chunk of the policy's signatures, which is the last chunk that the call takes, so the
    /// helper would sign or show nothing of it.
    AfterSignatures,
    /// A `sign-record` request has fewer than the 2 chunks of the preimage and the record.
    RecordChunks,
    /// The preimage of a `sign-record` request is of another namespace than `tlmaccess-revoke-owner`.
    RecordNamespace,
    /// A `read-join-confirm` request is not the 5 chunks of the join request, its signatures, N, E and the head.
    JoinChunks,
    /// The chunk of the join request's signatures does not hold exactly 1 signature of 1 to 16,384 bytes.
    JoinSignatures,
    /// N or E is not 32 bytes.
    Nonce,
}

impl fmt::Display for FramingFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge { limit } => {
                return write!(f, "the request is longer than {} bytes", grouped(*limit));
            }
            Self::CutShort => "a chunk length is cut short or runs past the end of stdin",
            Self::TooFewChunks => "there are fewer than the 4 chunks of the policy and its key list",
            Self::TooManyChunks => {
                "there are more chunks than a request of the batch that a helper must accept holds"
            }
            Self::Preimage => {
                "a pair does not start with an SSHSIG preimage of sha512 that holds the SHA-512 of its message"
            }
            Self::Kind => {
                "a pair after the first 2 is neither a tlmaccess-grants pair nor a tlmaccess-host-key pair, nor in sign-publish a tlmaccess-revoke-owner pair"
            }
            Self::EntrySignatures => {
                "an entry's chunk of signatures does not hold 1 to 16 signatures of 1 to 16,384 bytes each"
            }
            Self::EntryNamespace => {
                "the signatures of an entry do not all name 1 namespace of a revocation record"
            }
            Self::EntryRecord(reason) => {
                return write!(
                    f,
                    "an entry is no revocation record of its signatures' namespace ({})",
                    reason.name()
                );
            }
            Self::RequestLine => {
                "the request line is not tlmaccess-host-certs 3, a nonce of 64 hexadecimal digits, an expiry and 2 counts"
            }
            Self::NoCertificate => "no chunk is left for a certificate",
            Self::BundleCount => "the count of bundles is above the policy's servers",
            Self::HostKeyCount => "the count of host-key pairs is above the policy's servers",
            Self::PolicySignatures => {
                "the chunk of the policy's signatures does not hold 1 to 15 signatures of 1 to 16,384 bytes each"
            }
            Self::AfterSignatures => {
                "a chunk comes after the chunk of the policy's signatures, which is the last chunk that the call takes"
            }
            Self::RecordChunks => "there are fewer than the 2 chunks of the preimage and the record",
            Self::RecordNamespace => "the preimage is not of the namespace tlmaccess-revoke-owner",
            Self::JoinChunks => {
                "there are not the 5 chunks of the join request, its signatures, N, E and the head"
            }
            Self::JoinSignatures => {
                "the join request's chunk of signatures does not hold exactly 1 signature of 1 to 16,384 bytes"
            }
            Self::Nonce => "N or E is not 32 bytes",
        })
    }
}

/// A preimage and the message that it commits to, which [`publish_of`] has checked against each other
/// ([`sshsig::bind`]), so that everything after the framing can trust that the preimage is the one for the message.
pub(crate) type Pair<'a> = sshsig::Request<'a>;

/// The request of `sign-publish` and `sign-first-publish`: the 4 chunks, then the pairs of the bundles, then the pairs of
/// the host keys, then in `sign-publish` the entries and the record pairs of the dropped keys' records, then perhaps the
/// bytes to sign of a login certificate.
#[derive(Debug)]
pub(crate) struct Publish<'a> {
    pub(crate) policy: Pair<'a>,
    pub(crate) key_list: Pair<'a>,
    /// The `tlmaccess-grants` pairs, in the order they came.
    pub(crate) bundles: Vec<Pair<'a>>,
    /// The `tlmaccess-host-key` pairs, in the order they came.
    pub(crate) host_keys: Vec<Pair<'a>>,
    /// Whether no bundle pair came after a host-key pair. A request that breaks the order is framed, because the rule is
    /// one of the documents ("Host-key pairs"), and the decoder of the documents refuses it.
    pub(crate) ordered: bool,
    /// The entries of the dropped keys' records, in the order they came.
    pub(crate) entries: Vec<Entry<'a>>,
    /// The `tlmaccess-revoke-owner` pairs, in the order they came.
    pub(crate) record_pairs: Vec<Pair<'a>>,
    /// Whether no entry came after a record pair, and no bundle pair or host-key pair after an entry or a record pair
    /// (check 2 of "The dropped keys' records"). It is a rule of the documents, as `ordered` is.
    pub(crate) records_ordered: bool,
    pub(crate) login: Option<&'a [u8]>,
}

/// An entry of the dropped keys' records (signer.md, "Notation"): a record's bytes as they were signed, and its
/// signatures, which all name `namespace`. Nothing of it is read or trusted yet.
#[derive(Debug)]
pub(crate) struct Entry<'a> {
    pub(crate) record: &'a [u8],
    /// 1 of the 4 namespaces that sign a record.
    pub(crate) namespace: &'static str,
    pub(crate) signatures: Vec<&'a [u8]>,
}

/// Splits `stdin` into the chunks of a publish of `batch`.
///
/// # Errors
///
/// A [`FramingFault`] for the first rule of "The batches" that the request breaks.
pub(crate) fn read_publish<'a>(
    batch: &Batch,
    stdin: &'a [u8],
) -> Result<Publish<'a>, FramingFault> {
    publish_of(batch, &chunks(batch, stdin)?)
}

/// The request of `sign-record`: the owner's preimage and record as a bound pair, then each record that the record's
/// retire names, which nothing has read or hashed yet.
#[derive(Debug)]
pub(crate) struct RecordRequest<'a> {
    pub(crate) pair: Pair<'a>,
    /// The chunks after the record, in the order they came.
    pub(crate) named: Vec<&'a [u8]>,
}

/// Splits `stdin` into the chunks of a `sign-record` request and binds the first 2 (signer.md, "`sign-record`", steps 1
/// and 2). A preimage that is both of another namespace and no hash of its record is a [`FramingFault::Preimage`],
/// because the 1 reader of a preimage ([`bind`]) gives its namespace only for one that binds. Both answer
/// `bad sign-record framing`.
///
/// # Errors
///
/// [`FramingFault::TooLarge`] past [`RECORD_LIMIT`], [`FramingFault::CutShort`], [`FramingFault::TooManyChunks`] past
/// 258 chunks, [`FramingFault::RecordChunks`] for fewer than 2, [`FramingFault::Preimage`] and
/// [`FramingFault::RecordNamespace`].
pub(crate) fn read_record(stdin: &[u8]) -> Result<RecordRequest<'_>, FramingFault> {
    let chunks = split(&SIGN_RECORD, within_limit(stdin, RECORD_LIMIT)?)?;
    let [preimage, message, named @ ..] = chunks.as_slice() else {
        return Err(FramingFault::RecordChunks);
    };
    let pair = bind(preimage, message)?;
    if pair.namespace != Role::Owner.namespace() {
        return Err(FramingFault::RecordNamespace);
    }
    Ok(RecordRequest {
        pair,
        named: named.to_vec(),
    })
}

/// The request of `sign-recovery-publish`: the pair, and the policy's signatures read out of the chunk after it.
#[derive(Debug)]
pub(crate) struct Recovery<'a> {
    /// The pair, with no documents after it.
    pub(crate) publish: Publish<'a>,
    /// The armored signatures over the policy that `tilism` holds before the helper signs, which no check has trusted
    /// yet, in the order they came.
    pub(crate) signatures: Vec<&'a [u8]>,
}

/// Splits `stdin` into the 5 chunks of a recovery publish: the 4 of the pair and the chunk of signatures, which is read
/// as an entry's (signer.md, "Notation"), with room left in a list of 16 for the helper's signature. The call takes
/// nothing after it (signer.md, "The batches").
///
/// # Errors
///
/// The faults of [`signed_chunks`] and [`publish_of`].
pub(crate) fn read_recovery(stdin: &[u8]) -> Result<Recovery<'_>, FramingFault> {
    let [pair @ .., signatures] = signed_chunks::<5>(stdin, RECOVERY_LIMIT)?;
    Ok(Recovery {
        publish: publish_of(&SIGN_RECOVERY_PUBLISH, &pair)?,
        signatures: policy_signatures(signatures)?,
    })
}

/// The request of `sign-move-publish`: the pair, the bytes of the head that the policy follows, and the policy's
/// signatures read out of the last chunk.
#[derive(Debug)]
pub(crate) struct Move<'a> {
    /// The pair, with no documents after it.
    pub(crate) publish: Publish<'a>,
    /// The head as it was signed, which nothing has read yet.
    pub(crate) head: &'a [u8],
    /// The armored signatures over the policy that `tilism` holds before the helper signs, which no check has trusted
    /// yet, in the order they came.
    pub(crate) signatures: Vec<&'a [u8]>,
}

/// Splits `stdin` into the 6 chunks of a move publish: the 4 of the pair, the chunk of the head, and the chunk of
/// signatures, read as [`read_recovery`] reads it. The call takes nothing after it (signer.md, "The batches").
///
/// # Errors
///
/// The faults of [`signed_chunks`] and [`publish_of`].
pub(crate) fn read_move(stdin: &[u8]) -> Result<Move<'_>, FramingFault> {
    let [pair @ .., head, signatures] = signed_chunks::<6>(stdin, MOVE_LIMIT)?;
    Ok(Move {
        publish: publish_of(&SIGN_MOVE_PUBLISH, &pair)?,
        head,
        signatures: policy_signatures(signatures)?,
    })
}

/// The `N` chunks of a call whose request is the 4 chunks of the pair, then a fixed number of chunks with the chunk of
/// the policy's signatures last, and nothing after it, in at most `limit` bytes. It reads no chunk past the `N`th, so a
/// request that carries more costs no more than the bytes of the `N` that it holds.
///
/// # Errors
///
/// [`FramingFault::TooLarge`], [`FramingFault::CutShort`], [`FramingFault::TooFewChunks`] for fewer than the 4 chunks of
/// the pair, [`FramingFault::PolicySignatures`] for a request that ends before its last chunk, and
/// [`FramingFault::AfterSignatures`] for any byte after it.
fn signed_chunks<const N: usize>(stdin: &[u8], limit: usize) -> Result<[&[u8]; N], FramingFault> {
    let mut rest = within_limit(stdin, limit)?;
    let mut chunks: [&[u8]; N] = [&[]; N];
    for (at, chunk) in chunks.iter_mut().enumerate() {
        if rest.is_empty() {
            return Err(if at < 4 {
                FramingFault::TooFewChunks
            } else {
                FramingFault::PolicySignatures
            });
        }
        *chunk = wire::read_string(&mut rest).ok_or(FramingFault::CutShort)?;
    }
    if !rest.is_empty() {
        return Err(FramingFault::AfterSignatures);
    }
    Ok(chunks)
}

/// The signatures of the chunk of the policy's signatures, 1 to [`signed_entry::POLICY_SIGNATURES`] of them.
fn policy_signatures(chunk: &[u8]) -> Result<Vec<&[u8]>, FramingFault> {
    signed_entry::signatures(chunk, signed_entry::POLICY_SIGNATURES)
        .map_err(|_| FramingFault::PolicySignatures)
}

/// Reads `chunks`, which are already split, as the chunks of a publish of `batch`: the 4 of the pair, the pairs after
/// them by the namespace of their preimage, in a batch that takes records the entries by a first chunk that is no
/// preimage, and perhaps a last chunk that is the login certificate. Every pair is bound here, so that no pair of any
/// kind reaches a document check with a preimage that is not the one for its message.
///
/// # Errors
///
/// [`FramingFault::TooFewChunks`], [`FramingFault::Preimage`], [`FramingFault::Kind`],
/// [`FramingFault::EntrySignatures`] and [`FramingFault::EntryNamespace`].
pub(crate) fn publish_of<'a>(
    batch: &Batch,
    chunks: &[&'a [u8]],
) -> Result<Publish<'a>, FramingFault> {
    let (head, rest) = chunks
        .split_first_chunk::<4>()
        .ok_or(FramingFault::TooFewChunks)?;
    let [policy, policy_message, key_list, key_list_message] = *head;
    let (pairs, odd) = rest.as_chunks::<2>();
    let mut request = Publish {
        policy: bind(policy, policy_message)?,
        key_list: bind(key_list, key_list_message)?,
        bundles: Vec::new(),
        host_keys: Vec::new(),
        ordered: true,
        entries: Vec::new(),
        record_pairs: Vec::new(),
        records_ordered: true,
        login: odd.first().copied(),
    };
    for &[first, second] in pairs {
        let after_records = !(request.entries.is_empty() && request.record_pairs.is_empty());
        if batch.records && !first.starts_with(sshsig::MAGIC) {
            request.records_ordered &= request.record_pairs.is_empty();
            request.entries.push(entry(first, second)?);
            continue;
        }
        let pair = bind(first, second)?;
        match pair.namespace {
            grants::NAMESPACE => {
                request.ordered &= request.host_keys.is_empty();
                request.records_ordered &= !after_records;
                request.bundles.push(pair);
            }
            host_key::NAMESPACE => {
                request.records_ordered &= !after_records;
                request.host_keys.push(pair);
            }
            namespace if batch.records && namespace == Role::Owner.namespace() => {
                request.record_pairs.push(pair);
            }
            _ => return Err(FramingFault::Kind),
        }
    }
    Ok(request)
}

/// The entry of `record` and `signatures`, its chunk of signatures, all of which name 1 namespace of a record.
fn entry<'a>(record: &'a [u8], signatures: &'a [u8]) -> Result<Entry<'a>, FramingFault> {
    let framing = |fault| match fault {
        ChunkFault::CutShort | ChunkFault::Count | ChunkFault::Size => {
            FramingFault::EntrySignatures
        }
        ChunkFault::Namespace | ChunkFault::Mixed => FramingFault::EntryNamespace,
    };
    let signatures =
        signed_entry::signatures(signatures, signed_entry::SIGNATURES).map_err(framing)?;
    let namespace =
        signed_entry::kind(&signatures, revocation::record_namespace).map_err(framing)?;
    Ok(Entry {
        record,
        namespace,
        signatures,
    })
}

fn bind<'a>(preimage: &'a [u8], message: &'a [u8]) -> Result<Pair<'a>, FramingFault> {
    sshsig::bind(preimage, message).map_err(|_| FramingFault::Preimage)
}

/// The chunks of `stdin`, each a 4-byte big-endian length and that many bytes, to the end of the input.
fn chunks<'a>(batch: &Batch, stdin: &'a [u8]) -> Result<Vec<&'a [u8]>, FramingFault> {
    split(batch, within_limit(stdin, BATCH_LIMIT)?)
}

/// `stdin`, if it is no longer than `limit`, the limit of its call. A caller that reads the first chunks before it splits
/// the rest holds the whole of stdin to the limit here first.
pub(crate) fn within_limit(stdin: &[u8], limit: usize) -> Result<&[u8], FramingFault> {
    if stdin.len() > limit {
        return Err(FramingFault::TooLarge { limit });
    }
    Ok(stdin)
}

/// The chunks of `rest`, each a 4-byte big-endian length and that many bytes, to the end of the input, at most as many
/// as `batch` takes. It does not check the length of `rest` ([`within_limit`]).
pub(crate) fn split<'a>(batch: &Batch, mut rest: &'a [u8]) -> Result<Vec<&'a [u8]>, FramingFault> {
    let mut chunks = Vec::new();
    while !rest.is_empty() {
        if chunks.len() == batch.chunks {
            return Err(FramingFault::TooManyChunks);
        }
        chunks.push(wire::read_string(&mut rest).ok_or(FramingFault::CutShort)?);
    }
    Ok(chunks)
}

impl Publish<'_> {
    /// The record of an approved publish: the SHA-256 of the policy pair, then `bundles`, then the host-key pairs, as
    /// `sign-host-certs` framed them on stdin, each chunk with its 4-byte length in front. `bundles` are the canonical
    /// bytes of each bundle with its `host_cert` left out, in the order of the request, and a bundle has no preimage
    /// in the record. `sign-host-certs` records it for the publish that follows it, and `sign-publish` computes it for
    /// its own request, so both read it here (signer.md, "`sign-host-certs`" step 7 and "`sign-publish`" step 3). This
    /// publish's own `bundles` field is not read, because a `sign-host-certs` request holds the bundles as chunks and no
    /// pairs.
    pub(crate) fn approved_digest(&self, bundles: &[impl AsRef<[u8]>]) -> [u8; 32] {
        self.digest_with(bundles.iter().map(AsRef::as_ref))
    }

    /// The SHA-256 of this publish's chunks framed as a batch frames them on stdin, each with its 4-byte length in
    /// front: the policy pair, then `bundle_chunks` in the place of the bundles, then the host-key pairs. It is the 1
    /// framing of both the approved record and the follow-on of `sign-host-certs` (signer.md, "`sign-host-certs`",
    /// steps 7 and 8), which differ only in the chunks that stand for the bundles.
    pub(crate) fn digest_with<'c>(
        &self,
        bundle_chunks: impl IntoIterator<Item = &'c [u8]>,
    ) -> [u8; 32] {
        let mut hash = Sha256::new();
        let mut frame = |chunk: &[u8]| {
            // A chunk is no longer than a batch's limit or a grants document's, so its length fits 4 bytes.
            hash.update(u32::try_from(chunk.len()).unwrap_or(u32::MAX).to_be_bytes());
            hash.update(chunk);
        };
        for pair in [&self.policy, &self.key_list] {
            frame(pair.preimage);
            frame(pair.message);
        }
        for chunk in bundle_chunks {
            frame(chunk);
        }
        for pair in &self.host_keys {
            frame(pair.preimage);
            frame(pair.message);
        }
        hash.finalize().into()
    }
}
