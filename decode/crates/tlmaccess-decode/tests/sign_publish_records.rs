//! `decode` of a `sign-publish` that carries the dropped keys' records (signer.md, "The dropped keys' records"), through
//! its public entry point: the framing of its entries and record pairs, who signed each entry by both checks, and that a
//! request that passes them is approved.
//!
//! Every request starts from the corpus's accepting carry case, whose baseline drops the admin key `tablet`. Its stdin is
//! the pair, the bundles of `db1` and `web1`, the entry of the record that `tablet` signed and the entry of the record
//! that its retire names, which the kept key `phone` signed, and then 2 record pairs. A row changes 1 thing of it. The
//! keys that sign are the corpus generator's, made from the same seeds (testvectors/gen/carryrows.go), and the builders
//! are written apart from the code under test on purpose.

mod common;
mod signing;
mod stdin;

use std::collections::HashMap;
use std::fs;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{corpus, corpus_key, fingerprint, hash_text, held_bases, hold_plain_words};
use sha2::{Digest, Sha256};
use signing::{Listed, Signer, edit, edits, unsigned};
use stdin::{preimage, string};
use tlmaccess_decode::carry::CarryFault;
use tlmaccess_decode::follow::{SecondVerifier, SignatureFault, Verdict};
use tlmaccess_decode::revocation::Reason;
use tlmaccess_decode::sshsig::Reason as SigReason;
use tlmaccess_decode::{
    BundleHead, BundleStore, Context, FramingFault, KeyLine, KeyRole, PolicyHead, PublishFault,
    RecordsFault, Refusal, StoredFault, Subcommand, decode,
};

const CASE: &str = "sign-publish-accept-carry-listed-record-entry-and-retire-pairs";
/// The other accept of the corpus, whose 1 pair is of 1 server's scope.
const SERVER_CASE: &str = "sign-publish-accept-carry-server-pair-for-listed-entry";
const NOW: i64 = 1_700_000_000;
const OWNER: &str = "tlmaccess-revoke-owner";
const AGENT: &str = "tlmaccess-revoke-agent";
const DELEGATED: &str = "tlmaccess-revoke-delegated";
const PAIR: &str = "refusing to sign this publish as a pair";

// The chunks of the case's stdin.
const POLICY_PAIR: Range<usize> = 0..4;
const DB1: Range<usize> = 4..6;
const WEB1: Range<usize> = 6..8;
const LISTED: Range<usize> = 8..10;
const TARGET: Range<usize> = 10..12;
const RECORD_PAIRS: Range<usize> = 12..16;

/// The key that the corpus generator names `name`.
fn carry_signer(name: &str) -> Signer {
    let seed: [u8; 32] =
        Sha256::digest(format!("tlmaccess testvectors signer carry key {name}")).into();
    Signer::of_secret(&seed)
}

fn case_file(id: &str, dir: &str, extension: &str) -> Vec<u8> {
    let path = corpus()
        .join("signer")
        .join(dir)
        .join(format!("{id}.{extension}"));
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// The chunks of `stdin`, each a 4-byte big-endian length and its bytes.
fn chunks(mut stdin: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some((length, rest)) = stdin.split_first_chunk::<4>() {
        let (chunk, rest) = rest.split_at(u32::from_be_bytes(*length) as usize);
        out.push(chunk.to_vec());
        stdin = rest;
    }
    out
}

/// `chunks` framed as stdin.
fn framed<C: AsRef<[u8]>>(chunks: &[C]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in chunks {
        string(&mut out, chunk.as_ref());
    }
    out
}

/// A chunk of signatures that holds `signatures`.
fn signatures(signatures: &[Vec<u8>]) -> Vec<u8> {
    framed(signatures)
}

/// A carry case of the corpus: its chunks, and the helper's baseline and bases.
struct Case {
    chunks: Vec<Vec<u8>>,
    baseline: Vec<u8>,
    bases: Arc<dyn BundleStore>,
}

impl Case {
    fn load() -> Self {
        Self::of(CASE)
    }

    fn of(id: &str) -> Self {
        let baseline = case_file(id, "baseline", "bin");
        let head =
            PolicyHead::new(1, &Sha256::digest(&baseline), baseline.clone()).expect("a hash");
        Self {
            chunks: chunks(&case_file(id, "stdin", "bin")),
            bases: held_bases(head, &case_file(id, "bases", "bin")),
            baseline,
        }
    }

    fn head(&self) -> PolicyHead {
        PolicyHead::new(1, &Sha256::digest(&self.baseline), self.baseline.clone()).expect("a hash")
    }

    /// The helper's call with no second check.
    fn unverified(&self) -> Context {
        self.stored(Arc::clone(&self.bases))
    }

    /// The helper's call with `store` as its bases and no second check.
    fn stored(&self, store: Arc<dyn BundleStore>) -> Context {
        let key = KeyLine::parse(&corpus_key("ecdsa-p256")).expect("the helper's key");
        Context::new(KeyRole::Admin, &key, NOW)
            .with_policy(self.head())
            .with_bundles(store)
    }

    /// The base that the helper holds for `server`.
    fn base(&self, server: &str) -> BundleHead {
        self.bases
            .stored(server)
            .expect("a store of the case")
            .expect("a base of the server")
    }

    /// The helper's call, with a second check that accepts every signature.
    fn context(&self) -> Context {
        self.with(Arc::new(signing::accepting))
    }

    fn with(&self, verifier: Arc<dyn SecondVerifier>) -> Context {
        self.unverified().with_second_verifier(verifier)
    }

    /// The chunks of `ranges`, in that order.
    fn take(&self, ranges: &[Range<usize>]) -> Vec<Vec<u8>> {
        ranges
            .iter()
            .flat_map(|range| self.chunks[range.clone()].iter().cloned())
            .collect()
    }

    /// The case with the listed record's chunk of signatures written as `chunk`, and no record pairs.
    fn listed_signed(&self, chunk: Vec<u8>) -> Vec<u8> {
        let mut chunks = self.take(&[POLICY_PAIR, DB1, WEB1, LISTED, TARGET]);
        chunks[LISTED.end - 1] = chunk;
        framed(&chunks)
    }

    /// The listed record's bytes.
    fn listed(&self) -> &[u8] {
        &self.chunks[LISTED.start]
    }
}

fn sign_publish(context: &Context, stdin: &[u8]) -> Result<(), Refusal> {
    decode(Subcommand::SignPublish, context, stdin).map(drop)
}

fn framing(batch: &'static str, fault: FramingFault) -> Refusal {
    Refusal::Framing { batch, fault }
}

fn refused(fault: RecordsFault) -> Refusal {
    Refusal::Batch {
        answer: PAIR,
        cause: Box::new(Refusal::Publish(PublishFault::Carry(fault))),
    }
}

/// Only `sign-publish` takes the dropped keys' records, and each of its entries is framed by its chunk of signatures and
/// by its bytes, which are a record of its signatures' namespace, before any document is checked.
#[test]
fn only_sign_publish_takes_the_records_chunk_and_each_entry_is_framed() {
    let case = Case::load();
    let tablet = carry_signer("tablet");
    let listed = tablet.sign(OWNER, case.listed());
    let host_certs = {
        let line = format!(
            "tlmaccess-host-certs 3 {} {} 0 1",
            "ab".repeat(32),
            NOW + 60
        );
        let mut chunks = vec![line.into_bytes()];
        chunks.extend(case.take(&[POLICY_PAIR, 12..14]));
        chunks.push(b"certificate".to_vec());
        framed(&chunks)
    };
    let sign_publish = |chunk| (Subcommand::SignPublish, case.listed_signed(chunk));
    let in_publish = |fault| framing("sign-publish", fault);
    let rows = [
        (
            "an entry in sign-first-publish",
            (Subcommand::SignFirstPublish, framed(&case.chunks)),
            framing("sign-first-publish", FramingFault::Preimage),
        ),
        (
            "a record pair in sign-host-certs",
            (Subcommand::SignHostCerts, host_certs),
            framing("sign-host-certs", FramingFault::Kind),
        ),
        (
            "an entry with no signature",
            sign_publish(Vec::new()),
            in_publish(FramingFault::EntrySignatures),
        ),
        (
            "an entry with 17 signatures",
            sign_publish(signatures(&vec![listed.clone(); 17])),
            in_publish(FramingFault::EntrySignatures),
        ),
        (
            "a signature of 16,385 bytes",
            sign_publish(signatures(&[vec![b'x'; 16_385]])),
            in_publish(FramingFault::EntrySignatures),
        ),
        (
            "signatures in 2 namespaces of a record",
            sign_publish(signatures(&[listed, unsigned(AGENT)])),
            in_publish(FramingFault::EntryNamespace),
        ),
        (
            "a signature in tlmaccess-grants",
            sign_publish(signatures(&[unsigned("tlmaccess-grants")])),
            in_publish(FramingFault::EntryNamespace),
        ),
        (
            "an owner record whose signatures are in the agent namespace",
            sign_publish(signatures(&[unsigned(AGENT)])),
            in_publish(FramingFault::EntryRecord(Reason::Invalid)),
        ),
    ];
    for (name, (subcommand, stdin), want) in rows {
        assert_eq!(
            decode(subcommand, &case.context(), &stdin).err(),
            Some(want),
            "{name}"
        );
    }
}

/// Check 2: no bundle pair or host-key pair comes after an entry, so a bundle after the entries is refused as a rule
/// of the request. The corpus case `sign-publish-refuse-carry-entry-after-record-pair` holds the other order.
#[test]
fn a_bundle_after_an_entry_is_refused_as_check_2() {
    let case = Case::load();
    let stdin = framed(&case.take(&[POLICY_PAIR, DB1, LISTED, TARGET, WEB1, RECORD_PAIRS]));
    assert_eq!(
        sign_publish(&case.context(), &stdin),
        Err(refused(RecordsFault::Order))
    );
}

/// A signature by a key of the record's role in the baseline or the policy holds the whole request to both checks, with
/// no record pair that could refuse it otherwise: a request that passes is approved, a signature by a key
/// of another role is ignored, and a signature that a check refuses, or that no second check could judge, refuses the
/// request and never leaves the record unsigned.
#[test]
fn a_trusted_signature_that_a_check_does_not_accept_refuses_the_whole_request() {
    let case = Case::load();
    let tablet = carry_signer("tablet");
    let good = tablet.sign(OWNER, case.listed());
    let corrupt = tablet.sign(OWNER, b"another record");
    let other_role = carry_signer("narrowing-old").sign(OWNER, b"another record");
    let stdin = case.listed_signed(signatures(std::slice::from_ref(&good)));
    let answering = |verdict| -> Arc<dyn SecondVerifier> {
        Arc::new(Listed {
            listed: vec![good.clone()],
            verdict,
        })
    };
    let signature = |fault| Err(refused(RecordsFault::Signature(fault)));
    let rows = [
        (
            "every signature passes",
            case.context(),
            stdin.clone(),
            Ok(()),
        ),
        (
            "a bad signature by the narrowing key, which signs no owner record",
            case.context(),
            case.listed_signed(signatures(&[good.clone(), other_role])),
            Ok(()),
        ),
        (
            "a signature of the dropped key over other bytes",
            case.context(),
            case.listed_signed(signatures(&[corrupt])),
            signature(SignatureFault::Sshsig(SigReason::BadSignature)),
        ),
        (
            "the second check refuses",
            case.with(answering(Verdict::Refused)),
            stdin.clone(),
            signature(SignatureFault::OpenSshRefused),
        ),
        (
            "the second check gives no verdict",
            case.with(answering(Verdict::NoVerdict)),
            stdin.clone(),
            signature(SignatureFault::CannotVerify),
        ),
        (
            "no second check",
            case.unverified(),
            stdin,
            signature(SignatureFault::CannotVerify),
        ),
    ];
    for (name, context, stdin, want) in rows {
        assert_eq!(sign_publish(&context, &stdin), want, "{name}");
    }
}

/// The case's baseline, policy and key list as text, which a row edits before [`Edited::pair`] chains them again.
struct Edited {
    baseline: String,
    policy: String,
    key_list: String,
}

impl Edited {
    fn of(case: &Case) -> Self {
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).expect("a document");
        Self {
            baseline: text(&case.baseline),
            policy: text(&case.chunks[1]),
            key_list: text(&case.chunks[3]),
        }
    }

    /// The 4 chunks of the pair, with the policy's `previous` the edited baseline's hash and the key list's the edited
    /// policy's.
    fn pair(&self, case: &Case) -> Vec<Vec<u8>> {
        let previous = |text: &str, of: &[u8], now: &str| {
            text.replacen(&hash_text(of), &hash_text(now.as_bytes()), 1)
        };
        let policy = previous(&self.policy, &case.baseline, &self.baseline);
        let key_list = previous(&self.key_list, &case.chunks[1], &policy);
        vec![
            preimage("tlmaccess-policy", policy.as_bytes()),
            policy.into_bytes(),
            preimage("tlmaccess-keylist", key_list.as_bytes()),
            key_list.into_bytes(),
        ]
    }

    /// The helper's call under the edited baseline, with `verifier` as its second check and no bases.
    fn context(&self, verifier: Arc<dyn SecondVerifier>) -> Context {
        let baseline = self.baseline.as_bytes().to_vec();
        let head = PolicyHead::new(1, &Sha256::digest(&baseline), baseline).expect("a hash");
        let key = KeyLine::parse(&corpus_key("ecdsa-p256")).expect("the helper's key");
        Context::new(KeyRole::Admin, &key, NOW)
            .with_policy(head)
            .with_second_verifier(verifier)
    }
}

/// A second check that accepts every signature, and the count of its calls.
fn counting() -> (Arc<AtomicUsize>, Arc<dyn SecondVerifier>) {
    let checked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&checked);
    let verifier = move |_: &str, _: &[u8], _: &[u8], _: &KeyLine| {
        counter.fetch_add(1, Ordering::Relaxed);
        Verdict::Good
    };
    (checked, Arc::new(verifier))
}

/// The bytes of entries that the widest test sends after its pair: 1/16 of the floor of 16,777,216, because a test build
/// checks Ed25519 signatures slowly enough that the floor would take minutes. The cost is linear in the bytes, at 16
/// checks of each kind for each entry, so the count below holds at the floor too.
const WIDEST_BYTES: usize = 1 << 20;

/// The widest scope of the signature checks that the bound leaves: a request of distinct records that the dropped key
/// signed, as its thief or a coordinator that holds them can send, each with 16 signatures by keys of the record's role,
/// which is the most that a list holds. The baseline and the policy each list 16 admin keys, the helper's among them,
/// and their union holds 16 that sign. Every signature passes but the last entry's last, which is by the key that only
/// the policy lists, so the request reaches its verdict after the second check of every other and only because the
/// policy's keys are trusted too.
#[test]
fn a_request_of_entries_with_16_trusted_signatures_costs_1_check_of_each_and_reaches_its_verdict() {
    let case = Case::load();
    let kept: Vec<Signer> = (1..=13)
        .map(|n| carry_signer(&format!("kept-{n}")))
        .collect();
    let added = carry_signer("added");
    let entries = |signers: &[&Signer]| -> String {
        signers
            .iter()
            .enumerate()
            .map(|(n, signer)| {
                format!(
                    r#",{{"key":"{}","kind":"software","label":"k{n}"}}"#,
                    signer.line()
                )
            })
            .collect::<Vec<_>>()
            .concat()
    };
    let kept_refs: Vec<&Signer> = kept.iter().collect();
    let with_added: Vec<&Signer> = kept.iter().chain([&added]).collect();
    let phone = r#""label":"phone"}"#;
    let insert = |text: &str, keys: &str| text.replacen(phone, &format!("{phone}{keys}"), 1);
    let mut edited = Edited::of(&case);
    edited.baseline = insert(&edited.baseline, &entries(&kept_refs));
    edited.policy = insert(&edited.policy, &entries(&with_added));
    edited.key_list = insert(&edited.key_list, &entries(&with_added));
    let mut chunks = edited.pair(&case);

    let target = String::from_utf8(case.chunks[TARGET.start].clone()).expect("a record");
    let record = |n: usize| {
        target.replacen(
            r#""ts":1690000000"#,
            &format!(r#""ts":{}"#, 1_600_000_000 + n),
            1,
        )
    };
    let (tablet, phone) = (carry_signer("tablet"), carry_signer("phone"));
    let signers: Vec<&Signer> = [&tablet, &phone]
        .into_iter()
        .chain(&kept)
        .chain([&added])
        .collect();
    let signed = |record: &str| -> Vec<Vec<u8>> {
        signers
            .iter()
            .map(|signer| signer.sign(OWNER, record.as_bytes()))
            .collect()
    };
    let entry_bytes = 4 + record(0).len() + 4 + signatures(&signed(&record(0))).len();
    let count = WIDEST_BYTES / entry_bytes;
    for n in 0..count {
        let mut all = signed(&record(n));
        if n + 1 == count {
            all[15] = added.sign(OWNER, b"another record");
        }
        chunks.push(record(n).into_bytes());
        chunks.push(signatures(&all));
    }

    let (checked, verifier) = counting();
    assert_eq!(
        sign_publish(&edited.context(verifier), &framed(&chunks)),
        Err(refused(RecordsFault::Signature(SignatureFault::Sshsig(
            SigReason::BadSignature
        ))))
    );
    assert_eq!(checked.load(Ordering::Relaxed), (count - 1) * 16);
}

/// The bound runs on the keys that the signatures claim, before any signature is checked, and the entries that claim a
/// dropped key are checked before the rest. So an entry that no dropped key claims to have signed and that no retire
/// names, here the target alone, is refused with no second check, and so is a request whose 1 claim of the dropped key
/// is false, although its target comes first and is well signed.
#[test]
fn a_request_that_the_bound_or_a_false_claim_refuses_costs_no_second_check() {
    let case = Case::load();
    let mut false_claim = case.take(&[POLICY_PAIR, DB1, WEB1, TARGET, LISTED]);
    let corrupt = carry_signer("tablet").sign(OWNER, b"another record");
    *false_claim
        .last_mut()
        .expect("the listed record's signatures") = signatures(&[corrupt]);
    let rows = [
        (
            "the target alone",
            framed(&case.take(&[POLICY_PAIR, DB1, WEB1, TARGET])),
            RecordsFault::Check(CarryFault::Invalid(
                "an entry that no dropped key of its role signed and that no retire of such a record names",
            )),
        ),
        (
            "a false claim of the dropped key after the target",
            framed(&false_claim),
            RecordsFault::Signature(SignatureFault::Sshsig(SigReason::BadSignature)),
        ),
    ];
    for (name, stdin, want) in rows {
        let (checked, verifier) = counting();
        assert_eq!(
            sign_publish(&case.with(verifier), &stdin),
            Err(refused(want)),
            "{name}"
        );
        assert_eq!(checked.load(Ordering::Relaxed), 0, "{name}");
    }
}

/// The delegated namespace admits the keys of every delegation that signs certificates, so a bad signature by
/// delegation `b`'s key on a record of `delegated:a`, which the listed record's retire names, refuses the request.
#[test]
fn a_bad_signature_by_another_delegations_key_refuses_a_delegated_entry() {
    let case = Case::load();
    let (a, b) = (carry_signer("delegate-a"), carry_signer("delegate-b"));
    let delegation = |signer: &Signer| {
        format!(
            r#"{{"expires":1750000000,"keys":["{}"],"quorum":1,"scope":{{"hosts":["db1"],"kinds":["cert"]}}}}"#,
            signer.line()
        )
    };
    let delegations = format!(
        r#""admin_threshold":1,"delegations":{{"a":{},"b":{}}},"expires""#,
        delegation(&a),
        delegation(&b)
    );
    let mut edited = Edited::of(&case);
    for text in [&mut edited.baseline, &mut edited.policy] {
        *text = text.replacen(r#""admin_threshold":1,"expires""#, &delegations, 1);
    }
    let target = String::from_utf8(case.chunks[TARGET.start].clone()).expect("a record");
    let delegated = target.replacen(r#""role":"owner""#, r#""role":"delegated:a""#, 1);
    let listed = String::from_utf8(case.listed().to_vec())
        .expect("a record")
        .replacen(
            &hash_text(target.as_bytes()),
            &hash_text(delegated.as_bytes()),
            1,
        );
    let mut chunks = edited.pair(&case);
    chunks.extend([
        listed.clone().into_bytes(),
        signatures(&[carry_signer("tablet").sign(OWNER, listed.as_bytes())]),
        delegated.into_bytes(),
        signatures(&[b.sign(DELEGATED, b"another record")]),
    ]);
    assert_eq!(
        sign_publish(
            &edited.context(Arc::new(signing::accepting)),
            &framed(&chunks)
        ),
        Err(refused(RecordsFault::Signature(SignatureFault::Sshsig(
            SigReason::BadSignature
        ))))
    );
}

/// 2 entries of 1 record are 1 record held twice, which the carry refuses.
#[test]
fn a_record_sent_twice_is_refused() {
    let case = Case::load();
    let stdin = framed(&case.take(&[POLICY_PAIR, DB1, WEB1, LISTED, LISTED, TARGET, RECORD_PAIRS]));
    assert_eq!(
        sign_publish(&case.context(), &stdin),
        Err(refused(RecordsFault::Check(CarryFault::DuplicateId(
            "a record held twice"
        ))))
    );
}

/// What a row's store gives for a server, from the case's bases.
type BaseOf = fn(&str, &[(&str, BundleHead)]) -> Result<Option<BundleHead>, Refusal>;

/// The base of `server` among `bases`.
fn base_of(server: &str, bases: &[(&str, BundleHead)]) -> BundleHead {
    bases
        .iter()
        .find(|(name, _)| *name == server)
        .map(|(_, head)| head.clone())
        .expect("a base of the server")
}

/// The base of `server` among `bases` with a hash that its bytes do not have.
fn stale_base(server: &str, bases: &[(&str, BundleHead)]) -> Result<Option<BundleHead>, Refusal> {
    let head = base_of(server, bases);
    BundleHead::new(head.version(), &[0; 32], head.document().to_vec()).map(Some)
}

/// A row of a store: its name, the store, and what `sign-publish` answers with it.
type StoreRow = (&'static str, Arc<dyn BundleStore>, Result<(), Refusal>);

/// The servers of the baseline are judged by the bases that the store holds, each held to its head, its tenant and its
/// server, and a store that fails refuses. The request carries no bundle, so only the carry asks the store, and each
/// server of both is judged by its base under next too. A base that the app took in as delegated, as an app before this
/// piece stores one, is judged as its server's document all the same.
#[test]
fn the_carry_judges_a_server_of_the_baseline_only_by_a_base_that_is_what_its_head_says() {
    let case = Case::load();
    let stdin = framed(&case.take(&[POLICY_PAIR, LISTED, TARGET, RECORD_PAIRS]));
    // A store of the case's bases, each as `edit` gives it for the server that is asked.
    let bases: Vec<(&str, BundleHead)> = ["db1", "web1"]
        .into_iter()
        .map(|server| (server, case.base(server)))
        .collect();
    let store = |edit: BaseOf| {
        let bases = bases.clone();
        let store: Arc<dyn BundleStore> = Arc::new(move |server: &str| edit(server, &bases));
        store
    };
    let stored = |fault| {
        Err(Refusal::Batch {
            answer: PAIR,
            cause: Box::new(Refusal::StoredBundle(fault)),
        })
    };
    let rows: [StoreRow; 5] = [
        ("the case's bases", Arc::clone(&case.bases), Ok(())),
        (
            "a base of another server",
            store(|_, bases| Ok(Some(base_of("web1", bases)))),
            stored(StoredFault::Subject),
        ),
        (
            "a base whose bytes are not its head's",
            store(stale_base),
            stored(StoredFault::HashMismatch),
        ),
        (
            "a store that fails",
            store(|_, _| Err(Refusal::BundleStore)),
            Err(Refusal::Batch {
                answer: PAIR,
                cause: Box::new(Refusal::BundleStore),
            }),
        ),
        (
            "a delegated base",
            store(|server, bases| Ok(Some(base_of(server, bases).with_delegated(true)))),
            Ok(()),
        ),
    ];
    for (name, store, want) in rows {
        let context = case
            .stored(store)
            .with_second_verifier(Arc::new(signing::accepting));
        assert_eq!(sign_publish(&context, &stdin), want, "{name}");
    }
}

// The description of the dropped keys' records (revocation.md, "What the owner's tool does", its describer paragraph).

/// The approval of `stdin` with the case's context, which every row of a description expects.
fn described(case: &Case, stdin: &[u8]) -> tlmaccess_decode::Decoded {
    decode(Subcommand::SignPublish, &case.context(), stdin).expect("an approval")
}

fn headlines(decoded: &tlmaccess_decode::Decoded) -> Vec<String> {
    let headlines = decoded.description().headlines();
    headlines.into_iter().map(str::to_owned).collect()
}

/// The row labelled "kept", which counts what the pairs keep, or `None` when there is none.
fn kept(decoded: &tlmaccess_decode::Decoded) -> Option<String> {
    let rows = decoded.description().details();
    let row = rows.iter().find(|row| row.label() == "kept")?;
    Some(row.value().to_owned())
}

/// The dropped admin key that signs the case's listed records, as a headline names it.
const TABLET: &str = "tablet's admin key";

fn change(decoded: &tlmaccess_decode::Decoded) -> String {
    decoded
        .description()
        .change()
        .unwrap_or_default()
        .to_owned()
}

/// The key that the case's listed record revokes, and the key that its retire's target revokes.
const LISTED_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9t9DOO5Ww8em/OC4ZS9q7E9ZughTx5uwVH0MozpCfR";
const TARGET_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICI+OYalsDd3TYHdxzNL/0fFGVr43RSulSl7xv1WDC+L";
/// The record pair that keeps the listed record's entry, and the one that keeps its retire.
const ENTRY_PAIR: Range<usize> = 12..14;
const RETIRE_PAIR: Range<usize> = 14..16;

impl Case {
    /// The case's tenant and the routine CA of its bundles.
    fn tenant_and_routine_ca(&self) -> (String, String) {
        let bundle =
            tlmaccess_decode::grants::Grants::parse("tlmaccess-grants", &self.chunks[DB1.end - 1])
                .expect("the case's bundle");
        let doc = bundle.doc();
        let routine = doc.routine_ca.as_ref().expect("a routine CA");
        (doc.tenant.clone(), routine.line())
    }

    /// The chunks of an entry of the owner record at `ts` with `add`, which only the dropped key `tablet` signed.
    fn dropped_entry(&self, ts: u64, add: &[String]) -> Vec<Vec<u8>> {
        let (tenant, _) = self.tenant_and_routine_ca();
        let record = format!(
            r#"{{"add":[{}],"role":"owner","scope":"tenant","tenant":"{tenant}","ts":{ts}}}"#,
            add.join(",")
        );
        Self::entry_of(record, "tablet")
    }

    /// The chunks of an entry of `record`, which only the key `signer` signed.
    fn entry_of(record: String, signer: &str) -> Vec<Vec<u8>> {
        let signature = carry_signer(signer).sign(OWNER, record.as_bytes());
        vec![record.into_bytes(), signatures(&[signature])]
    }

    /// The case's target record as text.
    fn target_text(&self) -> String {
        String::from_utf8(self.chunks[TARGET.start].clone()).expect("a record")
    }

    /// The case's target record with a second key beside `TARGET_KEY`, as a record of `role`, so that a retire of it
    /// gives back 2 entries.
    fn two_key_target(&self, role: &str) -> String {
        let first = format!(r#"{{"key":"{TARGET_KEY}"}}"#);
        let second = format!(
            r#"{first},{{"key":"{}"}}"#,
            Signer::new(SECOND_TARGET_SEED).line()
        );
        let owned = self.target_text();
        owned.replacen(&first, &second, 1).replacen(
            r#""role":"owner""#,
            &format!(r#""role":"{role}""#),
            1,
        )
    }

    /// The chunks of the 2-key target of `role`, signed by `phone` in `namespace`, and then 1 owner record for each of
    /// `scopes`, which only `tablet` signed and which retires the target.
    fn retires_of_target(&self, role: &str, namespace: &str, scopes: &[&str]) -> Vec<Vec<u8>> {
        let target = self.two_key_target(role);
        let signature = carry_signer("phone").sign(namespace, target.as_bytes());
        let mut chunks = vec![target.clone().into_bytes(), signatures(&[signature])];
        let retire = format!(r#""retire":["{}"]"#, hash_text(target.as_bytes()));
        for scope in scopes {
            chunks.extend(Self::entry_of(self.owner_record(scope, &retire), "tablet"));
        }
        chunks
    }

    /// The chunks of a request whose listed record holds the case's entry and its retire, at `admin_threshold` 1, with
    /// the owner record that the retire names rewritten as a record of `role` signed in `namespace`, and given a second
    /// entry, so that the retire stops acting and gives back 2 entries.
    fn room_retire(&self, namespace: &str, role: &str) -> Vec<Vec<u8>> {
        let owned = self.target_text();
        let target = self.two_key_target(role);
        let listed = String::from_utf8(self.listed().to_vec())
            .expect("a record")
            .replacen(
                &hash_text(owned.as_bytes()),
                &hash_text(target.as_bytes()),
                1,
            );
        let mut chunks = self.take(&[POLICY_PAIR, DB1, WEB1]);
        chunks.extend([
            listed.clone().into_bytes(),
            signatures(&[carry_signer("tablet").sign(OWNER, listed.as_bytes())]),
            target.clone().into_bytes(),
            signatures(&[carry_signer("phone").sign(namespace, target.as_bytes())]),
        ]);
        chunks
    }
}

/// The seed of the second key that the target of [`Case::room_retire`] revokes, beside the case's `TARGET_KEY`.
const SECOND_TARGET_SEED: u8 = 12;

/// An entry of a serial under `ca`.
fn serial_entry(ca: &str, serial: u64, not_after: Option<i64>) -> String {
    let until = not_after.map_or_else(String::new, |time| format!(r#""not_after":{time},"#));
    format!(r#"{{"ca":"{ca}",{until}"serial":"{serial}"}}"#)
}

/// An entry that acted under head and that no pair keeps leads every line of the approval.
#[test]
fn an_entry_that_acted_and_that_no_pair_keeps_leads_the_headlines() {
    let case = Case::load();
    let stdin = framed(&case.take(&[POLICY_PAIR, DB1, WEB1, LISTED, TARGET, RETIRE_PAIR]));
    let headlines = headlines(&described(&case, &stdin));
    let lead = format!(
        "the key {} regains every login it gives on every server of the tenant when this takes effect.",
        fingerprint(LISTED_KEY)
    );
    assert_eq!(headlines.first(), Some(&lead), "{headlines:?}");
}

/// A marker that an entry's `id` and `command` hold, which no headline may show.
const MARKER: &str = "marker-text-of-the-record";

/// A headline names an entry in signer.md's fixed words and never by the text that whoever wrote the record chose
/// ("Approval headlines"): an ID entry that names no agent of the head by its place, and 2 line entries of 1 principal
/// under 1 CA, which would read alike, each by its place, where 1 line entry alone is named by its principal. The
/// record of each row is the only one of the request, so its place is 1.
#[test]
fn a_headline_names_an_entry_by_its_place_where_its_own_text_would_name_it() {
    let case = Case::load();
    let (_, routine) = case.tenant_and_routine_ca();
    let line = |command: &str| {
        format!(r#"{{"ca":"{routine}","command":"{command}","principal":"deploy@db1"}}"#)
    };
    let on = "regains its logins on every server of the tenant when this takes effect";
    let rows = [
        (
            "an ID entry of no agent",
            vec![format!(r#"{{"ca":"{routine}","id":"{MARKER}"}}"#)],
            "ID entry 1 of record 1 under the routine CA regains their logins on every server of the tenant when this takes effect.".to_owned(),
        ),
        (
            "2 line entries of 1 principal",
            vec![line(MARKER), line("other-command")],
            format!(
                "line entry 1 of record 1 under the routine CA {on}; line entry 2 of record 1 under the routine CA {on}."
            ),
        ),
        (
            "1 line entry",
            vec![line(MARKER)],
            format!("deploy@db1's forced-command line under the routine CA {on}."),
        ),
    ];
    for (name, add, want) in rows {
        let mut chunks = case.take(&[POLICY_PAIR, DB1, WEB1]);
        chunks.extend(case.dropped_entry(1_690_000_005, &add));
        let decoded = described(&case, &framed(&chunks));
        let headlines = headlines(&decoded);
        assert_eq!(headlines.first(), Some(&want), "{name}");
        assert!(
            !headlines.iter().any(|line| line.contains(MARKER)),
            "{name}: {headlines:?}"
        );
        assert!(change(&decoded).contains(MARKER), "{name}");
    }
}

/// What gives no access back is listed and never headlined: an entry that never acted, a retire that stops acting, a
/// retire whose target the request does not hold, and an entry that a pair keeps.
#[test]
fn an_item_that_gives_no_access_back_is_never_headlined() {
    let case = Case::load();
    let nobody = Signer::new(9).line();
    let never_acted = case.dropped_entry(1_690_000_002, &[serial_entry(&nobody, 7, None)]);
    let mut never = case.take(&[POLICY_PAIR, DB1, WEB1]);
    never.extend(never_acted);
    let rows = [
        (
            "an entry that never acted",
            never,
            "it never acted under the stored policy",
        ),
        (
            "a retire that stops acting",
            case.take(&[POLICY_PAIR, DB1, WEB1, LISTED, TARGET, ENTRY_PAIR]),
            " loses every login it gives again on every server of the tenant.",
        ),
        (
            "a retire whose target is not held",
            case.take(&[POLICY_PAIR, DB1, WEB1, LISTED, ENTRY_PAIR]),
            "which the coordinator does not serve",
        ),
        (
            "an entry that a pair keeps",
            case.chunks.clone(),
            "It is kept at tenant scope",
        ),
    ];
    for (name, chunks, listed) in rows {
        let decoded = described(&case, &framed(&chunks));
        let headlined = headlines(&decoded)
            .into_iter()
            .filter(|line| {
                [" regains ", " may regain ", " loses "]
                    .iter()
                    .any(|words| line.contains(*words))
            })
            .collect::<Vec<_>>();
        assert_eq!(headlined, Vec::<String>::new(), "{name}");
        assert!(
            change(&decoded).contains(listed),
            "{name}: {}",
            change(&decoded)
        );
    }
}

/// A retire that acted under head and stops acting, and whose target is a record of the agent role or of a delegation,
/// is headlined after the headline of the entry that regains, with the line of each entry of the target that still
/// counts joined by `; ` in 1 line of its own, since the owner has to sign it again to free the dropped key's room
/// ([`Case::room_retire`], whose target has 2 entries, so that the join has 2 lines to join).
#[test]
fn a_retire_of_a_room_record_that_stops_acting_is_headlined_after_the_entries() {
    let case = Case::load();
    let second_key = Signer::new(SECOND_TARGET_SEED).line();
    let want = [
        format!(
            "the key {} regains every login it gives on every server of the tenant when this takes effect.",
            fingerprint(LISTED_KEY)
        ),
        format!(
            "the key {} loses every login it gives again on every server of the tenant; the key {} loses every login it gives again on every server of the tenant.",
            fingerprint(TARGET_KEY),
            fingerprint(&second_key)
        ),
    ];
    for (namespace, role) in [(AGENT, "agent"), (DELEGATED, "delegated:a")] {
        let chunks = case.room_retire(namespace, role);
        let headlines = headlines(&described(&case, &framed(&chunks)));
        assert_eq!(headlines.get(..2), Some(&want[..]), "{role}: {headlines:?}");
    }
}

/// The line that gives back the entry of `key` on `servers`.
fn loses_again(key: &str, servers: &str) -> String {
    format!(
        "the key {} loses every login it gives again on {servers}",
        fingerprint(key)
    )
}

/// The line that joins the lines of the 2 entries of [`Case::two_key_target`] on `servers`.
fn room_line(servers: &str) -> String {
    rooms_line(&[servers])
}

/// The line that joins the lines of the 2 entries of each of several targets, which are on `servers` in the order of
/// the targets' lines.
fn rooms_line(servers: &[&str]) -> String {
    let second_key = Signer::new(SECOND_TARGET_SEED).line();
    let lines: Vec<String> = servers
        .iter()
        .flat_map(|on| [loses_again(TARGET_KEY, on), loses_again(&second_key, on)])
        .collect();
    format!("{}.", lines.join("; "))
}

/// Retires that stop acting and name the same target give each of its entries 1 line, whose servers are those of all the
/// retires, and not 1 line for each retire ([`Case::retires_of_target`], whose retires are of 1 server each).
#[test]
fn retires_of_one_target_give_each_entry_1_line_that_names_the_servers_of_all() {
    let case = Case::load();
    let scopes = ["server:db1", "server:web1"];
    let mut chunks = case.take(&[POLICY_PAIR, DB1, WEB1]);
    chunks.extend(case.retires_of_target("agent", AGENT, &scopes));
    let decoded = described(&case, &framed(&chunks));
    assert_eq!(headlines(&decoded).first(), Some(&room_line("db1, web1")));
    let change = change(&decoded);
    let lines = change.matches(" loses every login it gives again on db1, web1.");
    assert_eq!(lines.count(), 2, "{change}");
}

/// A retire of the target that still acts under next takes its servers out of the lines of the others. The tenant pair
/// keeps the tenant retire, so the retire of 1 server, which no pair keeps, has no server left and gets no line, where
/// without the pair both stop and the lines name every server of the tenant. The lines of 2 targets come in the order
/// of their first retires, and not in the order of the targets in the request.
#[test]
fn the_lines_of_targets_follow_what_next_keeps_and_the_order_of_their_first_retires() {
    let case = Case::load();
    let scopes = ["tenant", "server:db1"];
    let records = case.retires_of_target("agent", AGENT, &scopes);
    let mut chunks = case.take(&[POLICY_PAIR, DB1, WEB1]);
    chunks.extend(records.clone());
    let mut paired = chunks.clone();
    paired.extend(case.retire_pair("tenant", &records[0]));
    let both_stop = Some(room_line("every server of the tenant"));
    // The target of db1 comes first in the request and the target of web1 second, and web1's retire comes before db1's.
    let first = case.retires_of_target("agent", AGENT, &["server:db1"]);
    let second = case.retires_of_target("delegated:a", DELEGATED, &["server:web1"]);
    let mut crossed = case.take(&[POLICY_PAIR, DB1, WEB1]);
    for part in [&first[..2], &second[..2], &second[2..], &first[2..]] {
        crossed.extend_from_slice(part);
    }
    let by_retire = Some(rooms_line(&["web1", "db1"]));
    let rows = [
        ("no pair", chunks, both_stop, 2),
        ("a tenant pair keeps the tenant retire", paired, None, 0),
        (
            "targets in the order of their first retires",
            crossed,
            by_retire,
            4,
        ),
    ];
    for (name, chunks, joined, count) in rows {
        let decoded = described(&case, &framed(&chunks));
        let loses = headlines(&decoded)
            .into_iter()
            .find(|line| line.contains(" loses "));
        assert_eq!(loses, joined, "{name}");
        let lines = change(&decoded).matches(" again on ").count();
        assert_eq!(lines, count, "{name}");
    }
}

/// A tenant record that the pairs narrow to the servers that the carry judges regains on every server enrolled later,
/// and may regain on the server that the carry does not judge, where nothing is offered as kept.
#[test]
fn a_narrowed_tenant_record_headlines_every_later_server_and_may_regain_where_unjudged() {
    let case = Case::of(SERVER_CASE);
    let decoded = described(&case, &framed(&case.chunks));
    let listed = String::from_utf8_lossy(case.listed()).into_owned();
    let line = listed
        .split(r#""key":""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next());
    let key = fingerprint(line.expect("the listed record's key entry"));
    assert_eq!(
        headlines(&decoded).first(),
        Some(&format!(
            "the key {key} regains every login it gives on every server enrolled later when this takes effect; the key {key} may regain every login it gives on web1."
        ))
    );
    assert!(
        change(&decoded).contains("It is kept on db1, and"),
        "{}",
        change(&decoded)
    );
}

/// An entry past its `not_after` and the 7 days of grace by the context's clock is not listed, and 1 at the end of the
/// grace still is. A pair may hold an entry past its grace, because the helper does not judge expiry, and the entry is
/// then listed as kept and past its expiry, so that no pair signs an entry that the description did not name.
#[test]
fn an_entry_past_its_grace_by_the_clock_of_the_call_is_listed_only_when_a_pair_keeps_it() {
    let case = Case::load();
    let (_, routine) = case.tenant_and_routine_ca();
    let grace = 604_800;
    let add = [
        serial_entry(&routine, 1, Some(NOW - grace - 1)),
        serial_entry(&routine, 2, Some(NOW - grace)),
    ];
    let mut unkept = case.take(&[POLICY_PAIR, DB1, WEB1]);
    unkept.extend(case.dropped_entry(1_690_000_003, &add));
    let mut kept = unkept.clone();
    kept.extend(case.record_pair("tenant", &add[..1]));
    let rows = [("no pair", unkept, false), ("a pair keeps it", kept, true)];
    for (name, chunks, listed) in rows {
        let change = change(&described(&case, &framed(&chunks)));
        assert!(
            change.contains("the certificate with serial 2 "),
            "{name}: {change}"
        );
        let past = "the certificate with serial 1 ";
        assert_eq!(change.contains(past), listed, "{name}: {change}");
        assert_eq!(
            change.contains(", and it is past its expiry"),
            listed,
            "{name}: {change}"
        );
    }
}

/// A retire is named by the role, the scope and the entries of its target when the request holds the target, and by the
/// target's ID otherwise.
#[test]
fn a_retire_is_named_by_what_it_ends_when_its_target_is_held() {
    let case = Case::load();
    let target = hash_text(&case.chunks[TARGET.start]);
    let rows = [
        (
            "a held target",
            case.chunks.clone(),
            format!(
                "A retire ends the record {target} of the role owner, which applies on every server of the tenant and holds the key {} (ssh-ed25519), wherever a host uses it.",
                fingerprint(TARGET_KEY)
            ),
        ),
        (
            "a target that is not held",
            case.take(&[POLICY_PAIR, DB1, WEB1, LISTED, ENTRY_PAIR]),
            format!("A retire ends the record {target}, which the coordinator does not serve."),
        ),
    ];
    for (name, chunks, named) in rows {
        let change = change(&described(&case, &framed(&chunks)));
        assert!(
            change.contains(&named),
            "{name}: {named} is not in {change}"
        );
    }
}

/// A retire that stops acting gives back each entry of its target in a line of its own, and an entry that is past its
/// grace by the clock of the call is not among them, because the listing does not name it either.
#[test]
fn a_retire_does_not_give_back_an_entry_of_its_target_that_is_past_its_grace() {
    let case = Case::load();
    let (tenant, routine) = case.tenant_and_routine_ca();
    let past = serial_entry(&routine, 5, Some(NOW - 604_800 - 1));
    let target = format!(
        r#"{{"add":[{past},{{"key":"{TARGET_KEY}"}}],"role":"owner","scope":"tenant","tenant":"{tenant}","ts":1690000007}}"#
    );
    let retirer = format!(
        r#"{{"retire":["{}"],"role":"owner","scope":"tenant","tenant":"{tenant}","ts":1690000008}}"#,
        hash_text(target.as_bytes())
    );
    let mut chunks = case.take(&[POLICY_PAIR, DB1, WEB1]);
    chunks.extend(Case::entry_of(retirer, "tablet"));
    chunks.extend(Case::entry_of(target, "phone"));
    let change = change(&described(&case, &framed(&chunks)));
    let current = format!(
        "the key {} loses every login it gives again",
        fingerprint(TARGET_KEY)
    );
    assert!(change.contains(&current), "{change}");
    assert!(!change.contains(" loses its logins again"), "{change}");
}

/// A publish that drops a key that signs records and carries none of its records says what that does to them.
#[test]
fn a_publish_that_drops_a_signing_key_and_carries_no_record_says_so() {
    let case = Case::load();
    let change = change(&described(
        &case,
        &framed(&case.take(&[POLICY_PAIR, DB1, WEB1])),
    ));
    assert!(change.ends_with(NO_RECORD), "{change}");
}

/// The last sentence of revocation.md's describer paragraph, as the decoder words it.
const NO_RECORD: &str = "This drops a key that signs records and carries none of its records, so its revocations, if it signed any, can stop reaching servers enrolled after this change and stop acting on admin access and in their retires.";

/// The corpus case whose last record pair is the pair of the agents' removed keys, after the pair of an entry. Its
/// chunks are the 4 of the policy's pair, 2 for each of the 2 bundles, the 2 of the listed record's entry, the 2 of its
/// entry pair and the 2 of the agents pair.
const AGENTS_CASE: &str = "sign-publish-accept-carry-agents-pair-after-entry-pair";
const AGENTS_PAIR: Range<usize> = 12..14;

/// The pair of the agents alone carries no record, so the approval names the agents and still says that the dropped key's
/// records are not carried, and no publish's record lets the request through.
#[test]
fn the_pair_of_the_agents_alone_names_them_and_says_that_no_record_is_carried() {
    let case = Case::of(AGENTS_CASE);
    let stdin = framed(&case.take(&[POLICY_PAIR, DB1, WEB1, AGENTS_PAIR]));
    let decoded = described(&case, &stdin);
    assert_eq!(
        kept(&decoded).as_deref(),
        Some("It ends the certificates of the removed keys of 2 agents (ci, deploy).")
    );
    let change = change(&decoded);
    assert!(change.ends_with(NO_RECORD), "{change}");
    assert_eq!(decoded.publish_digest(), None);
}

/// A request that carries the dropped keys' records is never let through by an approved publish's record.
#[test]
fn a_request_with_an_entry_has_no_publish_digest() {
    let case = Case::load();
    let decoded = described(
        &case,
        &framed(&case.take(&[POLICY_PAIR, DB1, WEB1, LISTED, TARGET])),
    );
    assert_eq!(decoded.publish_digest(), None);
}

/// More than 16 headlines of entries that regain lead with 1 count headline, before the line that joins them.
#[test]
fn more_than_16_regaining_entries_lead_with_a_count_headline() {
    let case = Case::load();
    let keys: Vec<String> = (40..57).map(|seed| Signer::new(seed).line()).collect();
    let add: Vec<String> = keys
        .iter()
        .map(|key| format!(r#"{{"key":"{key}"}}"#))
        .collect();
    let mut chunks = case.take(&[POLICY_PAIR, DB1, WEB1]);
    chunks.extend(case.dropped_entry(1_690_000_004, &add));
    let decoded = described(&case, &framed(&chunks));
    let headlines = headlines(&decoded);
    let tablet = TABLET;
    assert_eq!(
        headlines.first(),
        Some(&format!(
            "17 revocations that only {tablet} signed stop when this takes effect, giving back access that 17 revocation entries took away on every server of the tenant."
        ))
    );
    assert_eq!(
        decoded.description().reason(),
        format!(
            "let 17 revocations that only {tablet} signed stop when this takes effect, giving back access that 17 [...]"
        )
    );
    let joined = headlines.get(1).expect("the joined headlines");
    assert_eq!(joined.matches(" regains ").count(), 17, "{joined}");
}

/// The floor of 16,777,216 bytes, which the helper takes after the pair and which a description is shortened past.
const FLOOR: usize = 16 << 20;
/// The keys that each flooded record revokes.
const FLOODED_KEYS: usize = 650;
/// The serials that each record of a flood of reasons revokes.
const NEVER_ACTED: u64 = 500;

/// `chunks` and then the entries of owner records that only `tablet` signed, each holding `add`, until the chunks after
/// the pair pass `bytes`. It returns them with the number of records.
fn grown(
    case: &Case,
    mut chunks: Vec<Vec<u8>>,
    add: &[String],
    bytes: usize,
) -> (Vec<Vec<u8>>, usize) {
    let mut after_pair: usize = chunks[4..].iter().map(|chunk| 4 + chunk.len()).sum();
    let mut records = 0;
    while after_pair <= bytes {
        let entry = case.dropped_entry(1_690_000_100 + records, add);
        after_pair += entry.iter().map(|chunk| 4 + chunk.len()).sum::<usize>();
        chunks.extend(entry);
        records += 1;
    }
    (chunks, usize::try_from(records).expect("a count"))
}

/// `chunks` and then owner records of [`FLOODED_KEYS`] keys each, until the chunks after the pair pass the floor of
/// 16,777,216 bytes.
fn flooded(case: &Case, chunks: Vec<Vec<u8>>) -> (Vec<Vec<u8>>, usize) {
    let add = vec![format!(r#"{{"key":"{}"}}"#, Signer::new(9).line()); FLOODED_KEYS];
    grown(case, chunks, &add, FLOOR)
}

/// The line of the short form that counts the `records` that only `tablet` signed, and `retires` of their retires that
/// stop acting.
fn unlisted(records: usize, retires: usize) -> String {
    let tablet = TABLET;
    format!(
        "{records} records that {tablet} signed are not listed, and {retires} of their retires stop acting when this takes effect"
    )
}

/// The bytes of `lines` as the floor counts a description: UTF-8, with each line ended by 1 LF.
fn floor_bytes<'a>(lines: impl IntoIterator<Item = &'a str>) -> usize {
    lines.into_iter().map(|line| line.len() + 1).sum()
}

/// The bytes of a description's headlines and change, as the floor counts them. They include the policy's own
/// sentences, which a caller subtracts by measuring a description of the same case without the records.
fn description_bytes(decoded: &tlmaccess_decode::Decoded) -> usize {
    let description = decoded.description();
    floor_bytes(
        description
            .headlines()
            .into_iter()
            .chain(description.change()),
    )
}

/// A request past the floor after the pair, without the narrowing key's records, that carries nothing is described in
/// the short form of revocation.md: the floor's headline, which says that a dropped key may have flooded its records,
/// then the count headline, then the count of the records left out, then what each case does, and then the sentence
/// that the dropped narrowing key's rotation requires once for the change, after the cases. The row of what the pairs
/// keep stays, because signer.md requires it of the 1 approval at any size. The joined headlines would pass the floor
/// alone, so they are left out, and so are the listing and its other rows of details, and every word that the apps keep
/// off every screen. No corpus case reaches these lines, so the guard of the signer family runs on them here.
/// The flood follows the case's listed record and its retire of an agent's record, which gives back 2 entries and so
/// counts once among the retires that stop acting, and not among the headlines that the count headline counts
/// ([`Case::room_retire`]).
#[test]
fn a_flood_past_the_floor_that_carries_nothing_is_described_in_the_short_form() {
    let case = Case::load();
    let (chunks, records) = flooded(&case, case.room_retire(AGENT, "agent"));
    let decoded = described(&case, &framed(&chunks));
    let headlines = headlines(&decoded);
    let tablet = TABLET;
    let count = format!(
        "{} revocations that only {tablet} signed stop when this takes effect",
        records * FLOODED_KEYS + 1
    );
    // The 3 lines of the short form lead, and the policy's 2 headlines follow them.
    assert_eq!(headlines.len(), 5, "{headlines:?}");
    assert_eq!(headlines[3], "Remove tablet's admin key");
    assert!(
        headlines[0].starts_with("This change carries more than 16,777,216 bytes after the policy"),
        "{}",
        headlines[0]
    );
    assert!(headlines[1].starts_with(&count), "{}", headlines[1]);
    assert_eq!(headlines[2], unlisted(records + 1, 1));
    let kept_row = kept(&decoded);
    assert!(
        kept_row
            .as_deref()
            .is_some_and(|row| row.starts_with(KEEPS)),
        "{kept_row:?}"
    );
    let change = change(&decoded);
    let case_line = change.find(" has no signer left: ");
    let role_line = change.find("A carried entry of the narrowing key or a read key can act");
    assert!(case_line.is_some() && case_line < role_line, "{change}");
    assert!(!change.contains("An entry revokes"), "{change}");
    assert!(!change.contains(".."), "{change}");
    let rows = decoded.description().details();
    assert!(
        !rows
            .iter()
            .any(|row| row.label().starts_with("dropped key's record ")),
        "{} rows",
        rows.len()
    );
    assert_eq!(hold_plain_words(decoded.description()), Ok(()));
}

/// A request under the floor after the pair, whose entries never acted and so have no headline, still passes the floor
/// in the lines that give each entry's reason, which step 3 requires, so its description is shortened. The size counts
/// those lines though the short form leaves them out. The row measures that on the same request with a pair that keeps
/// the case's entry, which is described in full: the records add more than the floor to a description of the case alone,
/// and the headlines of the whole request do not reach it. The 1 headline of the listed record is then kept in its
/// joined line, because that line fits, and the short form counts it in a count headline, which the full form leaves out
/// at 16 headlines or fewer.
#[test]
fn a_description_that_passes_the_floor_by_its_reasons_alone_is_described_in_the_short_form() {
    let case = Case::load();
    let nobody = Signer::new(9).line();
    let add: Vec<String> = (1..=NEVER_ACTED)
        .map(|serial| serial_entry(&nobody, serial, None))
        .collect();
    let base = case.take(&[POLICY_PAIR, DB1, WEB1, LISTED]);
    let (mut chunks, records) = grown(&case, base, &add, 14 << 20);
    let short = described(&case, &framed(&chunks));
    chunks.extend(case.take(&[ENTRY_PAIR]));
    let full = described(&case, &framed(&chunks));
    let alone = case.take(&[POLICY_PAIR, DB1, WEB1, LISTED, ENTRY_PAIR]);
    let added = description_bytes(&full) - description_bytes(&described(&case, &framed(&alone)));
    assert!(added > FLOOR, "the records add {added} bytes");
    let headline_bytes = floor_bytes(headlines(&full).iter().map(String::as_str));
    assert!(
        headline_bytes <= FLOOR,
        "{headline_bytes} bytes of headlines"
    );
    let headlines = headlines(&short);
    assert!(
        headlines.contains(&unlisted(records + 1, 0)),
        "{headlines:?}"
    );
    let tablet = TABLET;
    let count = format!("1 revocations that only {tablet} signed stop when this takes effect");
    assert!(
        headlines.iter().any(|line| line.starts_with(&count)),
        "{headlines:?}"
    );
    let joined = format!(
        "the key {} regains every login it gives on every server of the tenant when this takes effect.",
        fingerprint(LISTED_KEY)
    );
    assert!(headlines.contains(&joined), "{headlines:?}");
    assert!(!change(&short).contains("An entry revokes"));
}

/// A change past the floor that carries 1 entry is described in full, because the owner approves what it carries: its
/// listing and the line that joins the headlines stay, though the request is as large as the flood above.
#[test]
fn a_flood_past_the_floor_that_carries_an_entry_is_described_in_full() {
    let case = Case::load();
    let (mut chunks, _) = flooded(&case, case.take(&[POLICY_PAIR, DB1, WEB1, LISTED]));
    chunks.extend(case.take(&[ENTRY_PAIR]));
    let decoded = described(&case, &framed(&chunks));
    let change = change(&decoded);
    assert!(change.contains("It is kept at tenant scope"), "{change}");
    let headlines = headlines(&decoded);
    assert!(
        !headlines.iter().any(|line| line.contains("are not listed")),
        "{} headlines",
        headlines.len()
    );
}

// The size of a description to the byte, which the rows below set against the floor.

/// What every listing starts with.
const LISTING: &str = "The dropped key's record ";
/// What the sentences of the dropped roles start with, which follow the listings and which the size leaves out.
const ROLES: &str = "The narrowing key is dropped";
/// What the short form says of the records that it leaves out.
const NOT_LISTED: &str = " are not listed, and ";
/// What the line of the count of what the pairs keep starts with.
const KEEPS: &str = "It keeps ";
/// The serials that each of the many records of a sized request holds, so that 1 record's listing is small beside the
/// floor and a record of ID entries can make up what is left of it.
const SIZED_ENTRIES: u64 = 100;
/// The narrowest and the widest ID of an entry: 3 digits tell 1,000 entries apart, and 128 characters is the most that
/// the grammar allows (revocation.md, "The revocation entry object").
const ID_MIN: usize = 3;
const ID_MAX: usize = 128;

/// The bytes that the listings in `change` add to the size of a description, as the floor counts them: the text from the
/// first listing to the sentences of the dropped roles, which the size leaves out, with the LF that ends it.
fn listings_size(change: &str) -> usize {
    let listings = &change[change.find(LISTING).expect("a listing")..];
    listings.find(ROLES).unwrap_or(listings.len() + 1)
}

/// [`listings_size`] of the description of `records`, which are described alone, in a request small enough to be
/// described in full.
fn listing_size(case: &Case, records: &[Vec<u8>]) -> usize {
    let mut chunks = case.take(&[POLICY_PAIR, DB1, WEB1]);
    chunks.extend_from_slice(records);
    listings_size(&change(&described(case, &framed(&chunks))))
}

/// A record of ID entries that only `tablet` signed and no grants document acts on, 1 entry of each width of `widths`.
fn id_record(case: &Case, widths: &[usize]) -> Vec<Vec<u8>> {
    let nobody = Signer::new(9).line();
    let mut add = Vec::new();
    for (at, width) in widths.iter().copied().enumerate() {
        add.push(format!(r#"{{"ca":"{nobody}","id":"{at:0>width$}"}}"#));
    }
    case.dropped_entry(1_690_000_099, &add)
}

/// The widths of the ID entries of a record whose listing is `size` bytes, when a listing is `fixed` bytes and each entry
/// is `entry` bytes at [`ID_MIN`] and 1 byte more for each character more, or `None` when no widths make that size.
fn id_widths(size: usize, fixed: usize, entry: usize) -> Option<Vec<usize>> {
    let room = size.checked_sub(fixed).filter(|room| *room > 0)?;
    let count = room.div_ceil(entry + ID_MAX - ID_MIN);
    let extra = room.checked_sub(count * entry)?;
    let spread = |at: usize| ID_MIN + extra / count + usize::from(at < extra % count);
    Some((0..count).map(spread).collect())
}

/// Owner records that only `tablet` signed, whose entries never acted, and whose listings add up to exactly `bytes` of
/// the size of a description: as many records of [`SIZED_ENTRIES`] serials as fit, and 1 record of ID entries that makes
/// up the rest to the byte. The sizes of the parts are read from small descriptions of the same texts.
fn never_acted_records(case: &Case, bytes: usize) -> Vec<Vec<u8>> {
    let nobody = Signer::new(9).line();
    let add: Vec<String> = (1..=SIZED_ENTRIES)
        .map(|serial| serial_entry(&nobody, serial, None))
        .collect();
    let whole = listing_size(case, &case.dropped_entry(1_690_000_100, &add));
    let one = listing_size(case, &id_record(case, &[ID_MIN]));
    let two = listing_size(case, &id_record(case, &[ID_MIN, ID_MIN]));
    let (entry, fixed) = (two - one, 2 * one - two);
    let mut records = bytes / whole;
    let widths = loop {
        if let Some(widths) = id_widths(bytes - records * whole, fixed, entry) {
            break widths;
        }
        records -= 1;
    };
    let mut chunks = id_record(case, &widths);
    for at in 0..u64::try_from(records).expect("a count") {
        chunks.extend(case.dropped_entry(1_690_000_100 + at, &add));
    }
    chunks
}

/// The count of what the pairs keep is no part of the size of a description (revocation.md, the paragraph that begins
/// "A description by the paragraph"), so listings 20 bytes short of the floor are described in full, though the line of
/// the count is longer than that.
#[test]
fn the_count_of_what_the_pairs_keep_stays_out_of_the_size_that_the_floor_judges() {
    let case = Case::load();
    let size = FLOOR - 20;
    let mut chunks = case.take(&[POLICY_PAIR, DB1, WEB1]);
    chunks.extend(never_acted_records(&case, size));
    let decoded = described(&case, &framed(&chunks));
    assert_eq!(listings_size(&change(&decoded)), size);
    let count = kept(&decoded);
    let counted = floor_bytes(count.as_deref());
    assert!(counted > 20, "{count:?}");
}

/// The line that joins the lines of room records counts in the size, because the full description says it beside the
/// listings, which say the same lines again. Listings half a line short of the floor are shortened for it.
#[test]
fn the_line_of_room_lines_counts_in_the_size_that_the_floor_judges() {
    let case = Case::load();
    let room = case.retires_of_target("agent", AGENT, &["tenant"]);
    let mut chunks = case.take(&[POLICY_PAIR, DB1, WEB1]);
    chunks.extend_from_slice(&room);
    let small = headlines(&described(&case, &framed(&chunks)));
    let line = small.iter().find(|line| line.contains(" loses "));
    let line = floor_bytes(line.map(String::as_str));
    let size = FLOOR - line / 2 - listing_size(&case, &room);
    chunks.extend(never_acted_records(&case, size));
    let decoded = described(&case, &framed(&chunks));
    let headlines = headlines(&decoded);
    let short = headlines.iter().any(|line| line.contains(NOT_LISTED));
    assert!(short, "{headlines:?}");
    assert!(!change(&decoded).contains("An entry revokes"));
}

/// The row of what the pairs keep holds what they keep and what they leave out of the listed records' entries and
/// retires, by the dropped key that signed them, and it counts an item with a headline as lapsing, so that it never says
/// less than the headlines: the server pair of the second case keeps its entry on 1 server, and the entry still regains
/// on every server enrolled later. A retire is counted the same way: a server pair that keeps it on 1 server leaves it
/// losing its target again on the other.
#[test]
fn the_count_holds_what_the_pairs_keep_and_what_lapses() {
    let case = Case::load();
    let server_pair = Case::of(SERVER_CASE);
    let mut retire_on_one = case.take(&[POLICY_PAIR, DB1, WEB1, LISTED, TARGET, ENTRY_PAIR]);
    retire_on_one.extend(case.retire_pair("server:db1", &case.chunks[TARGET.start]));
    let rows = [
        (
            "both pairs",
            &case,
            case.chunks.clone(),
            "It keeps 2 revocations of tablet's admin key, 0 lapse.",
        ),
        (
            "the entry's pair alone",
            &case,
            case.take(&[POLICY_PAIR, DB1, WEB1, LISTED, TARGET, ENTRY_PAIR]),
            "It keeps 1 revocation of tablet's admin key, 1 lapses.",
        ),
        (
            "no pair",
            &case,
            case.take(&[POLICY_PAIR, DB1, WEB1, LISTED, TARGET]),
            "It keeps 0 revocations of tablet's admin key, 2 lapse.",
        ),
        (
            "a server pair of an entry that regains elsewhere",
            &server_pair,
            server_pair.chunks.clone(),
            "It keeps 0 revocations of tablet's admin key, 1 lapses.",
        ),
        (
            "a server pair of a retire that stops on another server",
            &case,
            retire_on_one,
            "It keeps 1 revocation of tablet's admin key, 1 lapses.",
        ),
    ];
    for (name, case, chunks, count) in rows {
        let kept = kept(&described(case, &framed(&chunks)));
        assert_eq!(kept.as_deref(), Some(count), "{name}");
    }
}

// The cost of the description at the widest tenant that a policy holds.

/// The hosts of the case's policy and baseline, which the wide case replaces.
const HOSTS: &str = r#""hosts":{"db1":{},"web1":{}}"#;
const KEY_LIST: &str = "tlmaccess-keylist";
/// The most hosts that a policy holds, so the most servers that a record of tenant scope is judged on.
const WIDEST: usize = 4096;
/// The entries of the record that the wide rows list.
const WIDE_ENTRIES: usize = 500;
/// What a description at the widest tenant may take. The rows run in a debug build, and a cost that grows with the
/// servers takes about a third of this on the build container, where the square of the servers takes over twice it.
const WIDE_LIMIT: Duration = Duration::from_secs(12);

impl Case {
    /// The case with `baseline` applied to the stored baseline and `policy` to the request's policy, each as `from` and
    /// `to` pairs. The policy's `previous`, its pair's preimage and the key list that confirms it follow the new texts.
    fn reissued(&self, baseline: &[(&str, &str)], policy: &[(&str, &str)]) -> Self {
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).expect("a JSON document");
        let (old_baseline, old_policy) = (text(&self.baseline), text(&self.chunks[1]));
        let new_baseline = edits(&old_baseline, baseline);
        let linked = edit(
            &old_policy,
            &hash_text(old_baseline.as_bytes()),
            &hash_text(new_baseline.as_bytes()),
        );
        let new_policy = edits(&linked, policy);
        let key_list = edit(
            &text(&self.chunks[3]),
            &hash_text(old_policy.as_bytes()),
            &hash_text(new_policy.as_bytes()),
        );
        let mut chunks = self.chunks.clone();
        chunks[0] = preimage(signing::POLICY, new_policy.as_bytes());
        chunks[1] = new_policy.into_bytes();
        chunks[2] = preimage(KEY_LIST, key_list.as_bytes());
        chunks[3] = key_list.into_bytes();
        Self {
            chunks,
            baseline: new_baseline.into_bytes(),
            bases: Arc::clone(&self.bases),
        }
    }

    /// The case with [`WIDEST`] hosts in the baseline and the policy, and a base for each, so that every one is judged.
    fn wide(&self) -> Self {
        self.hosts(WIDEST, &[])
    }

    /// The case with `count` hosts in the baseline and the policy, and a base for each but the hosts `unstored`, which
    /// the carry cannot judge. The bases of `db1` and `web1` are the case's, and each other is `db1`'s with its own
    /// server name, which is `h` and 4 digits.
    fn hosts(&self, count: usize, unstored: &[&str]) -> Self {
        let mut names: Vec<String> = (0..count - 2).map(|at| format!("h{at:04}")).collect();
        names.extend(["db1".to_owned(), "web1".to_owned()]);
        names.sort();
        let members: Vec<String> = names
            .iter()
            .map(|name| format!(r#""{name}":{{}}"#))
            .collect();
        let hosts = format!(r#""hosts":{{{}}}"#, members.join(","));
        let wide = self.reissued(&[(HOSTS, &hosts)], &[(HOSTS, &hosts)]);
        let template = self.base("db1");
        let document = String::from_utf8(template.document().to_vec()).expect("a grants document");
        let mut made: HashMap<String, BundleHead> = names
            .iter()
            .filter(|name| !unstored.contains(&name.as_str()))
            .map(|name| {
                let doc = document
                    .replace(r#""server":"db1""#, &format!(r#""server":"{name}""#))
                    .replace("@db1", &format!("@{name}"))
                    .into_bytes();
                let base = BundleHead::new(template.version(), &Sha256::digest(&doc), doc)
                    .expect("a base of the template's version");
                (name.clone(), base)
            })
            .collect();
        made.insert("db1".to_owned(), template);
        made.insert("web1".to_owned(), self.base("web1"));
        Self {
            bases: Arc::new(move |server: &str| Ok(made.get(server).cloned())),
            ..wide
        }
    }

    /// The chunks of a record pair of `scope` that holds `add`.
    fn record_pair(&self, scope: &str, add: &[String]) -> Vec<Vec<u8>> {
        self.owner_pair(scope, &format!(r#""add":[{}]"#, add.join(",")))
    }

    /// The chunks of a record pair of `scope` that retires the record whose bytes are `target`.
    fn retire_pair(&self, scope: &str, target: &[u8]) -> Vec<Vec<u8>> {
        self.owner_pair(scope, &format!(r#""retire":["{}"]"#, hash_text(target)))
    }

    /// The chunks of a record pair of `scope` whose first field is `field`, in the order that the canonical form has.
    fn owner_pair(&self, scope: &str, field: &str) -> Vec<Vec<u8>> {
        let record = self.owner_record(scope, field);
        vec![preimage(OWNER, record.as_bytes()), record.into_bytes()]
    }

    /// The owner record of `scope` whose first field is `field`, in the order that the canonical form has.
    fn owner_record(&self, scope: &str, field: &str) -> String {
        let (tenant, _) = self.tenant_and_routine_ca();
        format!(r#"{{{field},"role":"owner","scope":"{scope}","tenant":"{tenant}","ts":{NOW}}}"#)
    }
}

/// `WIDE_ENTRIES` entries of distinct keys.
fn wide_entries() -> Vec<String> {
    (0..WIDE_ENTRIES)
        .map(|at| {
            let secret: [u8; 32] = Sha256::digest(format!("wide entry {at}")).into();
            format!(r#"{{"key":"{}"}}"#, Signer::of_secret(&secret).line())
        })
        .collect()
}

/// The request of the wide case that lists a record of `WIDE_ENTRIES` entries and carries a pair of `scope` that holds
/// them all, and what the description of it says and takes.
fn wide_description(scope: &str) -> Wide {
    let case = Case::load().wide();
    let add = wide_entries();
    let mut chunks = case.take(&[POLICY_PAIR, DB1, WEB1]);
    chunks.extend(case.dropped_entry(1_690_000_005, &add));
    chunks.extend(case.record_pair(scope, &add));
    timed(&case, &chunks)
}

/// The request of the wide case with 1 server that has no base, which lists a record of 1 entry and a retire of it, and
/// what the description of it says and takes. The retire ends the record on every other server.
fn skipped_description() -> Wide {
    let case = Case::load().hosts(WIDEST, &["h0001"]);
    let add = [format!(r#"{{"key":"{}"}}"#, Signer::new(9).line())];
    let listed = case.dropped_entry(1_690_000_005, &add);
    let (tenant, _) = case.tenant_and_routine_ca();
    let retire = format!(
        r#"{{"retire":["{}"],"role":"owner","scope":"tenant","tenant":"{tenant}","ts":1690000006}}"#,
        hash_text(&listed[0])
    );
    let mut chunks = case.take(&[POLICY_PAIR, DB1, WEB1]);
    chunks.extend(listed);
    chunks.extend(Case::entry_of(retire, "tablet"));
    timed(&case, &chunks)
}

/// The description of `chunks` under `case`, the time that it took, and the bytes of the request.
fn timed(case: &Case, chunks: &[Vec<u8>]) -> Wide {
    let stdin = framed(chunks);
    let started = Instant::now();
    let decoded = described(case, &stdin);
    Wide {
        decoded,
        took: started.elapsed(),
        stdin: stdin.len(),
    }
}

/// A description at the widest tenant, the time that it took, and the bytes of the request.
struct Wide {
    decoded: tlmaccess_decode::Decoded,
    took: Duration,
    stdin: usize,
}

/// A tenant pair that keeps every entry of a record at 4,096 judged servers costs the servers of each entry, and not
/// their square, which a lapse that is searched among the servers where the entry is kept costs.
#[test]
fn a_tenant_pair_that_keeps_entries_at_4096_servers_is_described_in_linear_time() {
    let Wide { decoded, took, .. } = wide_description("tenant");
    assert!(
        change(&decoded).contains("It is kept at tenant scope, and it acted under the stored policy on every judged server of its scope."),
        "{}",
        change(&decoded)
    );
    assert!(
        took < WIDE_LIMIT,
        "the description of {WIDE_ENTRIES} entries at {WIDEST} servers took {took:?}, past {WIDE_LIMIT:?}"
    );
}

/// A server pair that keeps every entry of a record on 1 of 4,096 judged servers leaves each entry regaining on all
/// the others and on every server enrolled later, and the text of each headline names them as the tenant but that 1,
/// so that all the headlines are no longer than the request that carries their entries. The count headline joins the
/// servers of many records, so it takes no form 3 and counts them.
#[test]
fn a_headline_at_4096_servers_stays_within_its_entry_s_size() {
    let Wide { decoded, stdin, .. } = wide_description("server:h0001");
    let headlines = headlines(&decoded);
    let counted = format!("on {} servers and every server enrolled later.", WIDEST - 1);
    assert!(
        headlines[0].ends_with(&counted),
        "the count headline: {}",
        headlines[0]
    );
    let but = "on every server of the tenant but h0001";
    assert_eq!(
        headlines[1].matches(but).count(),
        WIDE_ENTRIES,
        "the joined headlines"
    );
    let shown: usize = headlines.iter().map(String::len).sum();
    assert!(
        shown < stdin,
        "{shown} bytes of headlines for {stdin} bytes of request"
    );
}

/// A record that a retire ends on 4,095 of 4,096 servers, with the last server unjudged, is skipped on them in 1 line
/// that names them by form 3, and not in 1 line for each server, so that the listing stays within its entry's size.
#[test]
fn a_skip_at_4096_servers_is_1_line_within_its_entry_s_size() {
    let Wide { decoded, stdin, .. } = skipped_description();
    let change = change(&decoded);
    let lines = change.matches("It is skipped on").count();
    assert_eq!(lines, 1, "{lines} skip lines");
    let skip = "It is skipped on every judged server of its scope, where a retire that acted under the stored policy ended it.";
    assert!(
        change.contains(skip),
        "no skip line in {} bytes",
        change.len()
    );
    assert!(
        change.len() < stdin,
        "{} bytes of listing for {stdin} bytes of request",
        change.len()
    );
}

/// The sentence of the owner room names its servers by the 4 forms like every other line:
/// 1,200 carried entries at tenant scope fill the room of all 12 servers, which it says as 1 phrase and not
/// as 12 names.
#[test]
fn the_owner_room_sentence_names_the_servers_that_it_fills_by_the_forms() {
    const ENTRIES_OF_A_RECORD: usize = 600;
    let case = Case::load().hosts(12, &[]);
    let (_, routine) = case.tenant_and_routine_ca();
    let entries: Vec<String> = (1..=1_200)
        .map(|serial| serial_entry(&routine, serial, None))
        .collect();
    let mut chunks = case.take(&[POLICY_PAIR, DB1, WEB1]);
    let mut pairs = Vec::new();
    for (ts, add) in (1_690_000_100..).zip(entries.chunks(ENTRIES_OF_A_RECORD)) {
        chunks.extend(case.dropped_entry(ts, add));
        pairs.extend(case.record_pair("tenant", add));
    }
    chunks.extend(pairs);
    let change = change(&described(&case, &framed(&chunks)));
    let room = "The carried entries for every judged server of its scope reach 1,200, which fills the owner room there";
    assert!(
        change.contains(room),
        "no owner room sentence in {} bytes",
        change.len()
    );
}
