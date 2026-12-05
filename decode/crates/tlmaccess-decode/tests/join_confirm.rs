//! The 2 calls of `read-join-confirm` for a helper that is an app (signer.md, "`read-join-confirm`"): `join_head`
//! verifies a sign-in join's request, its commitment and its head and gives the head's keys, and
//! `check_join_confirmation` verifies the same stdin again and judges 1 input of the owner's against the run's
//! confirmation code. Each refused row breaks 1 check of an honest run, so that it goes red for the guard it is about.
//!
//! The corpus holds no join request case (pairing.md, "Verifying a join request"), so the run is built here: a signed
//! join request of the helper's key over the corpus policy at version 2, with N, E and that head. The commitment and the
//! confirmation code are pairing.md's formulas, which the corpus's `pairing` family pins.
// A table of refused runs is 1 list of rows, which rustfmt spreads over several lines each.
#![allow(clippy::too_many_lines)]

mod common;
mod signing;
mod stdin;

use common::{fingerprint, hash_text};
use sha2::{Digest, Sha256};
use signing::{Signer, entry, policy};
use stdin::string;
use tlmaccess_decode::pairing::{Flow, Inputs, PayloadRefusal, Typo, commitment, confirmation};
use tlmaccess_decode::policy::{NAMESPACE, Policy};
use tlmaccess_decode::sshsig::Reason;
use tlmaccess_decode::{
    ConfirmInput, ConfirmVerdict, FramingFault, JoinConfirmFault, Refusal, check_join_confirmation,
    join_head,
};

const JOIN_REQUEST: &str = "tlmaccess-join-request";
/// The tenant of the corpus policy.
const TENANT: &str = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74";
/// A tenant of no policy of the corpus.
const OTHER_TENANT: &str = "123e4567-e89b-42d3-a456-426614174000";
/// Head bytes that hash to the request's `head` when it names them, and that are no policy.
const NO_POLICY: &str = "not a policy";
const REQUEST_ID: &str = "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f";
/// The read key and the seal key of pairing.md's worked join request.
const READ_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs";
const SEAL_KEY: &str =
    "BDrasV1mJWvxXNcWA1s/BBRE5RL+0d1k1Lp1WX0g42bxVG0skKg+uroBWVCZ5fP/u9M4THSU3mdZ/dXmXvrpzGc=";

/// A sign-in run as `tilism` hands it to the helper. Each field is what the honest run holds until a row changes it.
#[derive(Clone)]
struct Run {
    /// The seed of the key that the request names and that signs it.
    key: u8,
    /// The seed of the key that signs the request.
    signer: u8,
    /// N as the request commits to it, and N as stdin reveals it.
    committed: [u8; 32],
    revealed: Vec<u8>,
    e: Vec<u8>,
    /// The head that the request names, and the bytes that stdin carries as the head.
    named: String,
    carried: String,
    /// The `version` that the request writes.
    version: u64,
    /// The signatures of the request: `None` for the 1 signature of `signer` over the request.
    signatures: Option<Vec<Vec<u8>>>,
}

/// The seed of the helper's own key. It is not 7, whose key is `READ_KEY`, which a request may not also name as `key`.
const HELPER: u8 = 40;

/// The corpus policy at version 2 with its 3 admin keys, of which `backup-1` is a recovery key, at `version`.
fn head(version: u64) -> String {
    let admins = [1, 2, 3].map(Signer::new);
    let admins: Vec<&Signer> = admins.iter().collect();
    let first = policy(1, None, &admins, 2, &[]);
    let recovery = (
        r#""kind":"software","label":"backup-1""#,
        r#""kind":"recovery","label":"backup-1""#,
    );
    policy(version, Some(&first), &admins, 2, &[recovery])
}

impl Run {
    fn honest() -> Self {
        let head = head(2);
        Self {
            key: HELPER,
            signer: HELPER,
            committed: [0x11; 32],
            revealed: vec![0x11; 32],
            e: vec![0x22; 32],
            named: head.clone(),
            carried: head,
            version: 2,
            signatures: None,
        }
    }

    fn key_wire(&self) -> Vec<u8> {
        let key = Signer::new(self.key).key_line();
        key.wire().to_vec()
    }

    /// The inputs of the run's formulas over `nonce` as N, as the approver fills them.
    fn hashed<T>(&self, nonce: &[u8], formula: fn(&Inputs<'_>) -> T) -> T {
        let wire = self.key_wire();
        let head = Sha256::digest(self.named.as_bytes());
        formula(&Inputs {
            flow: Flow::DeviceSignin,
            tenant: TENANT,
            run_id: REQUEST_ID,
            device: "",
            joiner_key: &wire,
            commit_nonce: nonce,
            answer_nonce: &self.e,
            head: &head,
        })
    }

    fn request(&self) -> String {
        let commit = self.hashed(&self.committed, commitment).expect("a run id");
        format!(
            r#"{{"commit":"{}","head":"{}","key":"{}","kind":"software","label":"desktop","read_key":"{READ_KEY}","request_id":"{REQUEST_ID}","seal_key":"{SEAL_KEY}","tenant":"{TENANT}","ts":1700000000,"version":{}}}"#,
            common::hex(commit.hash()),
            hash_text(self.named.as_bytes()),
            Signer::new(self.key).line(),
            self.version,
        )
    }

    /// The 5 chunks of stdin.
    fn stdin(&self) -> Vec<u8> {
        let request = self.request();
        let signatures = self.signatures.clone().unwrap_or_else(|| {
            vec![Signer::new(self.signer).sign(JOIN_REQUEST, request.as_bytes())]
        });
        let mut out = entry(request.as_bytes(), &signatures);
        for chunk in [&self.revealed, &self.e, self.carried.as_bytes()] {
            string(&mut out, chunk);
        }
        out
    }

    /// The run's confirmation code, as the approver shows it.
    fn code(&self) -> String {
        self.hashed(&self.committed, confirmation)
            .expect("a run id")
            .code()
            .as_str()
            .to_owned()
    }
}

fn helper_key() -> tlmaccess_decode::KeyLine {
    Signer::new(HELPER).key_line()
}

fn framing(fault: FramingFault) -> Refusal {
    Refusal::Framing {
        batch: "read-join-confirm",
        fault,
    }
}

fn refused(cause: Refusal) -> Refusal {
    Refusal::Batch {
        answer: "refusing to read a confirmation",
        cause: Box::new(cause),
    }
}

#[test]
fn join_head_gives_the_heads_tenant_version_hash_and_every_key_with_the_recovery_keys_apart() {
    let run = Run::honest();
    let head = join_head(&helper_key(), &run.stdin()).expect("the honest run");
    assert_eq!(head.tenant(), TENANT);
    assert_eq!(head.version(), 2);
    assert_eq!(head.hash()[..], Sha256::digest(run.carried.as_bytes())[..]);
    let lines: Vec<&str> = head
        .lines()
        .iter()
        .map(tlmaccess_decode::Text::as_str)
        .collect();
    let [tenant, version, keys, recovery] = lines[..] else {
        panic!("4 lines: {lines:?}");
    };
    assert_eq!(tenant, "Your account's tenant is 0b1f4c9e.");
    assert_eq!(
        version,
        "This device joins the account at version 2 of its policy."
    );
    for (label, seed) in [("laptop", 1), ("phone", 2)] {
        let named = format!("{label} ({})", fingerprint(&Signer::new(seed).line()));
        assert!(keys.contains(&named), "{keys} names {named}");
    }
    assert!(
        !keys.contains("backup-1"),
        "{keys} lists the recovery key apart"
    );
    assert_eq!(
        recovery,
        format!(
            "It also names the recovery keys backup-1 ({}).",
            fingerprint(&Signer::new(3).line())
        )
    );
}

#[test]
fn join_head_refuses_a_run_that_breaks_a_check_of_steps_1_to_3() {
    let honest = Run::honest();
    let other_request = {
        let mut other = honest.clone();
        other.version = 3;
        other.request()
    };
    let other_tenant = head(2).replace(TENANT, OTHER_TENANT);
    let mut chunks_4 = honest.stdin();
    chunks_4.truncate(chunks_4.len() - 4 - honest.carried.len());
    let rows: Vec<(&str, Vec<u8>, Refusal)> = vec![
        ("4 chunks", chunks_4, framing(FramingFault::JoinChunks)),
        (
            "2 signatures",
            Run {
                signatures: Some(vec![
                    Signer::new(HELPER)
                        .sign(JOIN_REQUEST, honest.request().as_bytes());
                    2
                ]),
                ..honest.clone()
            }
            .stdin(),
            framing(FramingFault::JoinSignatures),
        ),
        (
            "an N of 31 bytes",
            Run {
                revealed: vec![0x11; 31],
                ..honest.clone()
            }
            .stdin(),
            framing(FramingFault::Nonce),
        ),
        (
            "a request of another key than the helper's",
            Run {
                key: 41,
                signer: 41,
                ..honest.clone()
            }
            .stdin(),
            refused(Refusal::Malformed {
                namespace: JOIN_REQUEST,
                why: "the key is not this device's admin key, which is the key that signs the join",
            }),
        ),
        (
            "a signature over other bytes",
            Run {
                signatures: Some(vec![
                    Signer::new(HELPER).sign(JOIN_REQUEST, other_request.as_bytes()),
                ]),
                ..honest.clone()
            }
            .stdin(),
            refused(Refusal::JoinConfirm(JoinConfirmFault::Signature(
                Reason::BadSignature,
            ))),
        ),
        (
            "an N that misses the commit",
            Run {
                revealed: vec![0x12; 32],
                ..honest.clone()
            }
            .stdin(),
            refused(Refusal::JoinConfirm(JoinConfirmFault::Commit)),
        ),
        (
            "head bytes that hash elsewhere",
            Run {
                carried: head(3),
                ..honest.clone()
            }
            .stdin(),
            refused(Refusal::JoinConfirm(JoinConfirmFault::HeadHash)),
        ),
        (
            "a request of another version than its head",
            Run {
                version: 3,
                ..honest.clone()
            }
            .stdin(),
            refused(Refusal::JoinConfirm(JoinConfirmFault::HeadScope)),
        ),
        (
            "a head of another tenant than the request",
            Run {
                named: other_tenant.clone(),
                carried: other_tenant,
                ..honest.clone()
            }
            .stdin(),
            refused(Refusal::JoinConfirm(JoinConfirmFault::HeadScope)),
        ),
        (
            "head bytes that are no policy",
            Run {
                named: NO_POLICY.to_owned(),
                carried: NO_POLICY.to_owned(),
                ..honest.clone()
            }
            .stdin(),
            refused(Refusal::JoinConfirm(JoinConfirmFault::Head(
                Policy::parse(NAMESPACE, NO_POLICY.as_bytes()).expect_err("no policy"),
            ))),
        ),
    ];
    for (name, stdin, want) in rows {
        assert_eq!(join_head(&helper_key(), &stdin).err(), Some(want), "{name}");
    }
}

#[test]
fn check_join_confirmation_answers_the_code_on_a_match_and_judges_every_other_input() {
    let run = Run::honest();
    let code = run.code();
    let typed = format!(" {}-{} ", &code[..4], &code[4..]).to_ascii_lowercase();
    let other = if code.starts_with('0') { "1" } else { "0" }.to_owned() + &code[1..];
    let code_payload =
        format!("tlmaccess-pair:1:device-signin:{REQUEST_ID}::code:{code}").into_bytes();
    let confirm_payload =
        format!("tlmaccess-pair:1:device-signin:{REQUEST_ID}::confirm:{code}").into_bytes();
    let rows = [
        (
            "the run's code, lower case with its hyphen",
            ConfirmInput::Typed(typed.as_bytes()),
        ),
        ("another code", ConfirmInput::Typed(other.as_bytes())),
        (
            "a code of 7 characters",
            ConfirmInput::Typed(&code.as_bytes()[..7]),
        ),
        (
            "a scanned pairing code",
            ConfirmInput::Scanned(&code_payload),
        ),
        (
            "the run's scanned confirmation",
            ConfirmInput::Scanned(&confirm_payload),
        ),
    ];
    let verdicts: Vec<(&str, ConfirmVerdict)> = rows
        .into_iter()
        .map(|(name, input)| {
            let verdict = check_join_confirmation(&helper_key(), &run.stdin(), input)
                .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
            (name, verdict)
        })
        .collect();
    let [matched, differs, typo, payload, scanned] = &verdicts[..] else {
        unreachable!("5 rows");
    };
    for (name, verdict) in [matched, scanned] {
        match verdict {
            ConfirmVerdict::Matches(answered) => assert_eq!(answered.as_str(), code),
            verdict => panic!("{name}: {verdict:?}"),
        }
    }
    assert_eq!(differs.1, ConfirmVerdict::Differs, "{}", differs.0);
    assert_eq!(typo.1, ConfirmVerdict::Typo(Typo), "{}", typo.0);
    assert_eq!(
        payload.1,
        ConfirmVerdict::Payload(PayloadRefusal::OtherRun),
        "{}",
        payload.0
    );
}

#[test]
fn check_join_confirmation_verifies_the_run_again_and_judges_no_input_of_a_run_that_fails() {
    let run = Run {
        revealed: vec![0x12; 32],
        ..Run::honest()
    };
    let code = Run::honest().code();
    assert_eq!(
        check_join_confirmation(
            &helper_key(),
            &run.stdin(),
            ConfirmInput::Typed(code.as_bytes())
        )
        .err(),
        Some(refused(Refusal::JoinConfirm(JoinConfirmFault::Commit)))
    );
}
