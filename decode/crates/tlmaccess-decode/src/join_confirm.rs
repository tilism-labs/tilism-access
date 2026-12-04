//! The 2 calls through which a helper that is an app runs `read-join-confirm` (signer.md, "`read-join-confirm`", the
//! paragraph after the helper's steps): [`join_head`] verifies a sign-in join's request, its commitment and its head
//! (steps 1 to 3) and gives what step 4 shows, and [`check_join_confirmation`] verifies the same request again and
//! judges 1 input of the owner's against the run's confirmation code (steps 5 and 6).
//!
//! Neither call holds state, so nothing that the first verified crosses to the second, and a code is judged only against
//! a head that the second call verified itself. What signer.md has the helper hold (the open calls, its baseline, the
//! approval of step 7 and the anchor of step 8) is the app's. The request's checks, the formulas and the readers of a
//! code are pairing.md's owners' ([`crate::pairing`] and the join request's reader), and the key list's words are the
//! first publish's.

use sha2::{Digest, Sha256};

use crate::batch::{self, FramingFault, JOIN_CONFIRM_LIMIT, NONCE_BYTES, READ_JOIN_CONFIRM};
use crate::enrolment::join_request::{self, Verified};
use crate::head::HASH_LEN;
use crate::key_line::KeyLine;
use crate::pairing::{
    self, Code, Flow, Inputs, Kind, PayloadRefusal, PayloadWant, Typo, read_payload, read_typed,
};
use crate::policy::{self, Policy, describe::listed_apart};
use crate::refusal::{JoinConfirmFault, Refusal};
use crate::show::{number, tenant_sentence};
use crate::signed_entry;
use crate::text::Text;

/// The fixed form that the approval of step 4 opens with (signer.md, "Approval headlines").
pub const JOIN_HEAD_HEADLINE: &str = "Check the keys of the account that this device joins";

/// What step 4 of `read-join-confirm` shows the owner of the head that a sign-in join committed to, and what step 8
/// holds of it as the anchor once a code matches and the owner approves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinHead {
    tenant: String,
    version: u64,
    hash: [u8; HASH_LEN],
    lines: Vec<Text>,
}

impl JoinHead {
    /// The policy's `tenant`, a UUID of 36 bytes, which the anchor holds.
    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    /// The policy's `version`, which the anchor holds.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The SHA-256 of the head's bytes, which is the request's `head` and which the anchor holds.
    #[must_use]
    pub fn hash(&self) -> &[u8; HASH_LEN] {
        &self.hash
    }

    /// The sentences that the approval shows under [`JOIN_HEAD_HEADLINE`]: the tenant, the version, and every key of
    /// the policy by its label with its fingerprint, with the recovery keys apart, as a first publish names them.
    #[must_use]
    pub fn lines(&self) -> &[Text] {
        &self.lines
    }
}

/// 1 input of the owner's for the confirmation code (pairing.md, "How a code crosses"): the bytes of a typed line
/// without its line ending, or the bytes that the camera's QR decoder returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmInput<'a> {
    Typed(&'a [u8]),
    Scanned(&'a [u8]),
}

/// What 1 input did (signer.md, "`read-join-confirm`", steps 5 and 6). A typo, a refused payload and a code that differs
/// ask again at step 5, and only a match goes on to the approval of step 7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmVerdict {
    /// A typed line that is not a code, which counts for nothing.
    Typo(Typo),
    /// A scanned payload that "Reading a scanned payload" refuses, which counts for nothing.
    Payload(PayloadRefusal),
    /// A well-formed code that is not the run's `confirm`.
    Differs,
    /// The run's `confirm`, which step 9 answers as its 8 characters, upper case and with no hyphen.
    Matches(Code),
}

/// Steps 1 to 3 of `read-join-confirm` over `stdin`, its 5 chunks, under the helper's key `own_key`, and the head's
/// tenant, version, hash and keys that step 4 shows.
///
/// # Errors
///
/// [`Refusal::Framing`] with `read-join-confirm` for stdin that is not the 5 chunks, a chunk of signatures without
/// exactly 1 signature, and an N or E that is not 32 bytes. [`Refusal::Batch`] with `refusing to read a confirmation`
/// for a request that its reader refuses, a `key` that is not `own_key`, a signature that does not verify, an N that
/// misses the `commit`, and a head that does not hash to the request's `head` or is of another tenant or version.
pub fn join_head(own_key: &KeyLine, stdin: &[u8]) -> Result<JoinHead, Refusal> {
    let run = Run::verify(own_key, stdin)?;
    let doc = run.head.doc();
    let lines = [
        tenant_sentence(&doc.tenant),
        Text::join([
            Text::fixed("This device joins the account at version "),
            number(doc.version),
            Text::fixed(" of its policy."),
        ]),
    ]
    .into_iter()
    .chain(listed_apart(doc, |_| None))
    .collect();
    Ok(JoinHead {
        tenant: doc.tenant.clone(),
        version: doc.version,
        hash: run.request.head,
        lines,
    })
}

/// Steps 1 to 3 of `read-join-confirm` again, as [`join_head`] runs them, and then steps 5 and 6 for `input`: it reads
/// the input as the checker of a confirmation code in `device-signin` with the request's `request_id`, the empty device
/// and the kind `confirm`, and compares it with the `confirm` of the request, N, E and the head.
///
/// # Errors
///
/// The refusals of [`join_head`], which judge no input.
pub fn check_join_confirmation(
    own_key: &KeyLine,
    stdin: &[u8],
    input: ConfirmInput<'_>,
) -> Result<ConfirmVerdict, Refusal> {
    let run = Run::verify(own_key, stdin)?;
    let expected = pairing::confirmation(&run.inputs())
        .map_err(|_| refused(JoinConfirmFault::Commit))?
        .code();
    let read = match input {
        ConfirmInput::Typed(line) => read_typed(line).map_err(ConfirmVerdict::Typo),
        ConfirmInput::Scanned(bytes) => read_payload(bytes, &run.payload_want())
            .map(|scanned| scanned.code)
            .map_err(ConfirmVerdict::Payload),
    };
    Ok(match read {
        Err(verdict) => verdict,
        Ok(code) if code == expected => ConfirmVerdict::Matches(code),
        Ok(_) => ConfirmVerdict::Differs,
    })
}

/// A run whose request, commitment and head passed steps 1 to 3.
struct Run<'a> {
    request: Verified,
    /// N and E, each of [`NONCE_BYTES`], which [`Framed::read`] held them to.
    n: &'a [u8],
    e: &'a [u8],
    head: Policy,
}

impl<'a> Run<'a> {
    fn verify(own_key: &KeyLine, stdin: &'a [u8]) -> Result<Self, Refusal> {
        let framed = Framed::read(stdin).map_err(|fault| Refusal::Framing {
            batch: READ_JOIN_CONFIRM.name,
            fault,
        })?;
        let request =
            join_request::verify(own_key, framed.request, framed.signature).map_err(|cause| {
                Refusal::Batch {
                    answer: READ_JOIN_CONFIRM.refusal,
                    cause: Box::new(cause),
                }
            })?;
        let head = hold_head(&request, framed.head).map_err(refused)?;
        let run = Self {
            request,
            n: framed.n,
            e: framed.e,
            head,
        };
        run.hold_commit().map_err(refused)?;
        Ok(run)
    }

    /// The inputs of the run's commitment and confirmation code, with the empty device of `device-signin`.
    fn inputs(&self) -> Inputs<'_> {
        Inputs {
            flow: Flow::DeviceSignin,
            tenant: &self.request.tenant,
            run_id: &self.request.request_id,
            device: "",
            joiner_key: self.request.key.wire(),
            commit_nonce: self.n,
            answer_nonce: self.e,
            head: &self.request.head,
        }
    }

    /// Step 2's check of N against the request's `commit`, over the request's `key` and `head`.
    fn hold_commit(&self) -> Result<(), JoinConfirmFault> {
        let commit = pairing::commitment(&self.inputs()).map_err(|_| JoinConfirmFault::Commit)?;
        if *commit.hash() == self.request.commit {
            Ok(())
        } else {
            Err(JoinConfirmFault::Commit)
        }
    }

    /// What a payload of this run's confirmation code holds (pairing.md, "Reading a scanned payload").
    fn payload_want(&self) -> PayloadWant<'_> {
        PayloadWant {
            flow: Flow::DeviceSignin,
            run_id: &self.request.request_id,
            device: "",
            kind: Kind::Confirm,
            swap: false,
        }
    }
}

/// Step 3: the head's bytes hash to the request's `head`, are a policy that the reader accepts on its own, and are of
/// the request's `tenant` and `version`.
fn hold_head(request: &Verified, head: &[u8]) -> Result<Policy, JoinConfirmFault> {
    if Sha256::digest(head)[..] != request.head {
        return Err(JoinConfirmFault::HeadHash);
    }
    let policy = Policy::parse(policy::NAMESPACE, head).map_err(JoinConfirmFault::Head)?;
    let doc = policy.doc();
    if doc.tenant != request.tenant || doc.version != request.version {
        return Err(JoinConfirmFault::HeadScope);
    }
    Ok(policy)
}

/// `fault` as the refusal that signer.md gives step 2 and step 3.
fn refused(fault: JoinConfirmFault) -> Refusal {
    Refusal::Batch {
        answer: READ_JOIN_CONFIRM.refusal,
        cause: Box::new(Refusal::JoinConfirm(fault)),
    }
}

/// The 5 chunks of a request (signer.md, "`read-join-confirm`", step 1), which are trusted for nothing yet.
struct Framed<'a> {
    request: &'a [u8],
    signature: &'a [u8],
    /// N and E, each of [`NONCE_BYTES`].
    n: &'a [u8],
    e: &'a [u8],
    head: &'a [u8],
}

impl<'a> Framed<'a> {
    fn read(stdin: &'a [u8]) -> Result<Self, FramingFault> {
        let rest = batch::within_limit(stdin, JOIN_CONFIRM_LIMIT)?;
        let chunks = batch::split(&READ_JOIN_CONFIRM, rest)?;
        let [request, signatures, n, e, head] = chunks[..] else {
            return Err(FramingFault::JoinChunks);
        };
        let signatures =
            signed_entry::signatures(signatures, 1).map_err(|_| FramingFault::JoinSignatures)?;
        let [signature] = signatures[..] else {
            return Err(FramingFault::JoinSignatures);
        };
        if n.len() != NONCE_BYTES || e.len() != NONCE_BYTES {
            return Err(FramingFault::Nonce);
        }
        Ok(Self {
            request,
            signature,
            n,
            e,
            head,
        })
    }
}
