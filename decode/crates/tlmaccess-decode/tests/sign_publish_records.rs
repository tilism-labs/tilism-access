//! `decode` of a `sign-publish` that carries the dropped keys' records (signer.md, "The dropped keys' records"), through
//! its public entry point: the framing of its entries and record pairs, who signed each entry by both checks, and the
//! interim answer of a request that passes, which is `bad sign-publish framing` until the decoder describes the records.
//!
//! Every request starts from the corpus's accepting carry case, whose baseline drops the admin key `tablet`. Its stdin is
//! the pair, the bundles of `db1` and `web1`, the entry of the record that `tablet` signed and the entry of the record
//! that its retire names, which the kept key `phone` signed, and then 2 record pairs. A row changes 1 thing of it. The
//! keys that sign are the corpus generator's, made from the same seeds (testvectors/gen/carryrows.go), and the builders
//! are written apart from the code under test on purpose.

mod common;
mod signing;
mod stdin;

use std::fs;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{corpus, corpus_key, hash_text, held_bases};
use sha2::{Digest, Sha256};
use signing::{Listed, Signer, unsigned};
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
const SERVER_CASE: &str = "sign-publish-accept-carry-server-pair-for-listed-entry-with-of";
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
/// no record pair that could refuse it otherwise: a request that passes answers the interim framing, a signature by a key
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
            Err(framing("sign-publish", FramingFault::RecordsUndescribed)),
        ),
        (
            "a bad signature by the narrowing key, which signs no owner record",
            case.context(),
            case.listed_signed(signatures(&[good.clone(), other_role])),
            Err(framing("sign-publish", FramingFault::RecordsUndescribed)),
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

/// A request that passes every check of the dropped keys' records answers the interim framing, which is what both
/// accepts of the corpus answer until the decoder describes the records, and never an approval.
#[test]
fn the_corpus_accepts_pass_every_check_and_answer_the_interim_framing() {
    for id in [CASE, SERVER_CASE] {
        let case = Case::of(id);
        assert_eq!(
            sign_publish(&case.context(), &framed(&case.chunks)),
            Err(framing("sign-publish", FramingFault::RecordsUndescribed)),
            "{id}"
        );
    }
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
        (
            "the case's bases",
            Arc::clone(&case.bases),
            Err(framing("sign-publish", FramingFault::RecordsUndescribed)),
        ),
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
            Err(framing("sign-publish", FramingFault::RecordsUndescribed)),
        ),
    ];
    for (name, store, want) in rows {
        let context = case
            .stored(store)
            .with_second_verifier(Arc::new(signing::accepting));
        assert_eq!(sign_publish(&context, &stdin), want, "{name}");
    }
}
