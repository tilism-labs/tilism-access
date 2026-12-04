//! The pairing code (pairing.md): the commitment that comes before a code, the code, the confirmation code of a sign-in
//! join, the anchor check of a device token, the reading of a code that the owner typed, the scan payload and its
//! reading, and the role swap's proof.
//!
//! Each hash is SHA-256 over its label and its inputs, each framed as `S(x)`, the 4-byte big-endian length of x and then
//! x ("Encoding"). The functions compute what the formulas give for the inputs that they are handed, and hold no state:
//! the order of commit and reveal, the pins and the count of tries are the flows' (pairing.md, "The invite flows",
//! "Device sign-in" and "The rules of every flow").

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::canonical::hex_digit;
use crate::head::HASH_LEN;
use crate::names::{check_account_name, check_hex16};
use crate::text::Text;
use crate::wire;

/// The 32 characters of Crockford's base32 in upper case, each at its index (pairing.md, "The code").
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The characters of a code, which hold 40 bits at 5 bits each.
const CODE_LENGTH: usize = 8;
/// The bytes of the hash that an anchor check keeps (pairing.md, "The device token").
const ANCHOR_CHECK_BYTES: usize = 16;
/// The digits of a `run_id`'s hexadecimal text, in both of its forms (pairing.md, "Encoding").
const RUN_ID_DIGITS: usize = 32;

/// The flow of a run (pairing.md, "Terms"), whose name is an input of the commitment and the code, so that a code of 1 flow
/// never matches in another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    AgentInvite,
    DeviceInvite,
    DeviceSignin,
}

impl Flow {
    /// The flow that `name` spells, or `None` for a name that pairing.md does not give.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "agent-invite" => Some(Self::AgentInvite),
            "device-invite" => Some(Self::DeviceInvite),
            "device-signin" => Some(Self::DeviceSignin),
            _ => None,
        }
    }

    /// The ASCII name that the hashes frame.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::AgentInvite => "agent-invite",
            Self::DeviceInvite => "device-invite",
            Self::DeviceSignin => "device-signin",
        }
    }
}

/// The inputs of 1 run, as pairing.md's "Encoding" names them. A field that a flow leaves empty is the empty string,
/// which the formulas frame as `S("")`.
#[derive(Debug, Clone, Copy)]
pub struct Inputs<'a> {
    pub flow: Flow,
    /// The tenant ID, whose ASCII bytes are framed.
    pub tenant: &'a str,
    /// The hexadecimal text of the `invite_id` in an invite flow, or of the `request_id` in `device-signin`.
    pub run_id: &'a str,
    /// The `device` of the approver that revealed, in an invite flow.
    pub device: &'a str,
    /// The SSH wire encoding of the key that the run approves (RFC 4253 section 6.6), with no comment.
    pub joiner_key: &'a [u8],
    /// The committer's nonce: the approver's E in an invite flow, and the joiner's N in `device-signin`.
    pub commit_nonce: &'a [u8],
    /// The approver's E in `device-signin`.
    pub answer_nonce: &'a [u8],
    /// The 32 bytes of the hash of a policy document, in the 2 device flows.
    pub head: &'a [u8],
}

/// A `run_id` that is not 32 lower-case hexadecimal digits, which neither of its forms in "Encoding" reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunIdFault;

impl fmt::Display for RunIdFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the run id is not 32 lower-case hexadecimal digits")
    }
}

impl std::error::Error for RunIdFault {}

/// The bytes that a hash is over, and the SHA-256 of them, or for [`swap_proof`] their HMAC-SHA-256 under the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashed {
    input: Vec<u8>,
    hash: [u8; 32],
}

impl Hashed {
    fn of(label: &str, fields: &[&[u8]]) -> Self {
        let input = framed(label, fields);
        let hash = Sha256::digest(&input).into();
        Self { input, hash }
    }

    /// The bytes that the hash is over, which pairing.md's worked examples print as the input of a code.
    #[must_use]
    pub fn input(&self) -> &[u8] {
        &self.input
    }

    /// The full SHA-256, which is the commitment itself for [`commitment`].
    #[must_use]
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// The code of the first 5 bytes of the hash, which a code and a confirmation code show.
    #[must_use]
    pub fn code(&self) -> Code {
        let bits = self.hash[..5]
            .iter()
            .fold(0_u64, |bits, byte| bits << 8 | u64::from(*byte));
        let code = (0..CODE_LENGTH)
            .rev()
            .map(|group| {
                // The low byte of a 5-bit group is the group, which is below 32 and so indexes the alphabet.
                let index = (bits >> (5 * group)).to_le_bytes()[0] & 31;
                char::from(ALPHABET[usize::from(index)])
            })
            .collect();
        Code(code)
    }

    /// The first 16 bytes of the hash as 32 lower-case hexadecimal digits, which is how an anchor check is written.
    #[must_use]
    pub fn check_digits(&self) -> String {
        Text::hex(&self.hash[..ANCHOR_CHECK_BYTES])
            .as_str()
            .to_owned()
    }
}

/// The bytes of `run_id` (pairing.md, "Encoding"): the 32 ASCII bytes of its text in an invite flow, and the 16 bytes that
/// its digits spell in `device-signin`.
fn run_id_bytes(flow: Flow, run_id: &str) -> Result<Vec<u8>, RunIdFault> {
    let bytes = id_bytes(run_id).ok_or(RunIdFault)?;
    if flow != Flow::DeviceSignin {
        return Ok(run_id.as_bytes().to_vec());
    }
    Ok(bytes.to_vec())
}

/// The 16 bytes that 32 lower-case hexadecimal digits spell, which is the form of a `run_id` and of the role swap's
/// SECRET, or `None` for any other text.
fn id_bytes(digits: &str) -> Option<[u8; RUN_ID_DIGITS / 2]> {
    let digits = digits.as_bytes();
    if digits.len() != RUN_ID_DIGITS {
        return None;
    }
    let mut bytes = [0; RUN_ID_DIGITS / 2];
    for (byte, pair) in bytes.iter_mut().zip(digits.chunks(2)) {
        *byte = hex_digit(pair[0])? << 4 | hex_digit(pair[1])?;
    }
    Some(bytes)
}

/// The commitment of pairing.md's "The commitment", over the committer's nonce. `extra` is empty in the invite flows, and
/// in `device-signin` it is `S(wire(joiner_key)) || S(head)`, which is framed once more as the last field.
///
/// # Errors
///
/// [`RunIdFault`] for a `run_id` that is not 32 lower-case hexadecimal digits.
pub fn commitment(inputs: &Inputs<'_>) -> Result<Hashed, RunIdFault> {
    let run_id = run_id_bytes(inputs.flow, inputs.run_id)?;
    let mut extra = Vec::new();
    if inputs.flow == Flow::DeviceSignin {
        wire::push_string(&mut extra, inputs.joiner_key);
        wire::push_string(&mut extra, inputs.head);
    }
    Ok(Hashed::of(
        "tlmaccess-sas-commit-v1",
        &[
            inputs.flow.name().as_bytes(),
            inputs.tenant.as_bytes(),
            &run_id,
            inputs.commit_nonce,
            &extra,
        ],
    ))
}

/// The hash of pairing.md's "The code", whose [`Hashed::code`] the joiner shows and the approver compares.
///
/// # Errors
///
/// [`RunIdFault`] for a `run_id` that is not 32 lower-case hexadecimal digits.
pub fn code(inputs: &Inputs<'_>) -> Result<Hashed, RunIdFault> {
    let run_id = run_id_bytes(inputs.flow, inputs.run_id)?;
    Ok(Hashed::of(
        "tlmaccess-sas-code-v1",
        &code_fields(inputs, &run_id),
    ))
}

/// The fields of pairing.md's "The code" after its label, which the role swap's proof covers too, so that both are over
/// 1 transcript of the run. `run_id` is the run's id as [`run_id_bytes`] gives it.
fn code_fields<'a>(inputs: &'a Inputs<'_>, run_id: &'a [u8]) -> [&'a [u8]; 8] {
    [
        inputs.flow.name().as_bytes(),
        inputs.tenant.as_bytes(),
        run_id,
        inputs.device.as_bytes(),
        inputs.joiner_key,
        inputs.commit_nonce,
        inputs.answer_nonce,
        inputs.head,
    ]
}

/// The bytes of `label` and then each of `fields`, each framed as `S(x)` ("Encoding").
fn framed(label: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut input = Vec::new();
    for field in std::iter::once(label.as_bytes()).chain(fields.iter().copied()) {
        wire::push_string(&mut input, field);
    }
    input
}

/// The bytes of the role swap's secret (pairing.md, "The proof of the role swap").
pub const SWAP_SECRET_LEN: usize = 16;

/// The role swap's proof of pairing.md's "The proof of the role swap": HMAC-SHA-256 keyed with `secret` over the input of
/// [`code`] with the label `tlmaccess-sas-swap-v1` in place of the code's. Its [`Hashed::hash`] is the proof.
///
/// # Errors
///
/// [`RunIdFault`] for a `run_id` that is not 32 lower-case hexadecimal digits.
pub fn swap_proof(
    secret: &[u8; SWAP_SECRET_LEN],
    inputs: &Inputs<'_>,
) -> Result<Hashed, RunIdFault> {
    let (input, mac) = swap_mac(secret, inputs)?;
    let hash = mac.finalize().into_bytes().into();
    Ok(Hashed { input, hash })
}

/// Whether `proof` is the role swap's proof of `secret` over `inputs` ([`swap_proof`]), compared in constant time, as
/// Go's `VerifySwapProof` compares with `hmac.Equal`. A caller checks a proof through this and never by comparing
/// [`Hashed::hash`] itself, whose time would tell an attacker how many leading bytes of a guess are right.
///
/// # Errors
///
/// [`RunIdFault`] for a `run_id` that is not 32 lower-case hexadecimal digits.
pub fn verify_swap_proof(
    proof: &[u8],
    secret: &[u8; SWAP_SECRET_LEN],
    inputs: &Inputs<'_>,
) -> Result<bool, RunIdFault> {
    let (_, mac) = swap_mac(secret, inputs)?;
    Ok(mac.verify_slice(proof).is_ok())
}

/// The input of the role swap's proof and the HMAC keyed with `secret` that has read it.
fn swap_mac(
    secret: &[u8; SWAP_SECRET_LEN],
    inputs: &Inputs<'_>,
) -> Result<(Vec<u8>, Hmac<Sha256>), RunIdFault> {
    let run_id = run_id_bytes(inputs.flow, inputs.run_id)?;
    let input = framed("tlmaccess-sas-swap-v1", &code_fields(inputs, &run_id));
    // RFC 2104 pads a key shorter than the hash's block with zero bytes, so the secret padded to SHA-256's block is the
    // same key, and it takes the constructor that has no length to refuse.
    let mut key = hmac::digest::Key::<Hmac<Sha256>>::default();
    key[..SWAP_SECRET_LEN].copy_from_slice(secret);
    let mut mac = <Hmac<Sha256> as KeyInit>::new(&key);
    mac.update(&input);
    Ok((input, mac))
}

/// The hash of pairing.md's "The confirmation code", over N, the `commit_nonce`, and E, the `answer_nonce`. The flow is
/// not hashed, and it gives the form of `run_id`.
///
/// # Errors
///
/// [`RunIdFault`] for a `run_id` that is not 32 lower-case hexadecimal digits.
pub fn confirmation(inputs: &Inputs<'_>) -> Result<Hashed, RunIdFault> {
    let run_id = run_id_bytes(inputs.flow, inputs.run_id)?;
    Ok(Hashed::of(
        "tlmaccess-sas-confirm-v1",
        &[
            inputs.tenant.as_bytes(),
            &run_id,
            inputs.joiner_key,
            inputs.commit_nonce,
            inputs.answer_nonce,
            inputs.head,
        ],
    ))
}

/// The hash of pairing.md's anchor check ("The device token"), whose [`Hashed::check_digits`] the inviting device and
/// the new device's signer both show. `invite_hash` is the 32 bytes that the token's `INVITE_HASH` spells, and `head`
/// the 32 bytes that its `HASH` spells after `sha256:`. A signer computes it from the token's own words and checks
/// neither against anything else.
#[must_use]
pub fn anchor_check(invite_hash: &[u8; HASH_LEN], head: &[u8; HASH_LEN]) -> Hashed {
    Hashed::of("tlmaccess-device-anchor-v1", &[invite_hash, head])
}

/// A code of 8 characters of the alphabet, without the hyphen that a joiner shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code(String);

impl Code {
    /// The 8 characters.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The code as a joiner shows it: the first 4 characters, a hyphen and the last 4.
    #[must_use]
    pub fn shown(&self) -> String {
        let (first, last) = self.as_str().split_at(CODE_LENGTH / 2);
        format!("{first}-{last}")
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A typed line that is not a code by "Reading a typed code" (pairing.md, "Refusals", `Typo`). It counts for nothing
/// toward a mismatch, and the reader asks again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Typo;

impl fmt::Display for Typo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the typed code is not 8 characters of the code's alphabet")
    }
}

impl std::error::Error for Typo {}

/// Reads `typed`, the UTF-8 bytes of the line that the owner typed without its line ending, by the steps of pairing.md's
/// "Reading a typed code". It only normalizes: comparing the code with the expected one is the flow's.
///
/// # Errors
///
/// [`Typo`] for a line with a byte above 0x7F (step 1), and for one that is not then 8 characters of the alphabet
/// (step 5).
pub fn read_typed(typed: &[u8]) -> Result<Code, Typo> {
    if !typed.is_ascii() {
        return Err(Typo);
    }
    let blank = |byte: &u8| matches!(byte, b' ' | b'\t');
    let start = typed
        .iter()
        .position(|byte| !blank(byte))
        .unwrap_or(typed.len());
    let end = typed
        .iter()
        .rposition(|byte| !blank(byte))
        .map_or(start, |last| last + 1);
    let mut line = typed[start..end].to_ascii_uppercase();
    if line.len() == CODE_LENGTH + 1 && line[CODE_LENGTH / 2] == b'-' {
        line.remove(CODE_LENGTH / 2);
    }
    if line.len() == CODE_LENGTH && line.iter().all(|character| ALPHABET.contains(character)) {
        Ok(Code(line.into_iter().map(char::from).collect()))
    } else {
        Err(Typo)
    }
}

/// The first 2 fields of every scan payload, its format and its version (pairing.md, "The scan payload").
const PAYLOAD_FORMAT: &str = "tlmaccess-pair";
const PAYLOAD_VERSION: &str = "1";
/// The byte between 2 fields of a payload.
const PAYLOAD_SEPARATOR: &str = ":";
/// The fields of a payload, which ends at CODE, and of the role swap's, which adds SECRET.
const PAYLOAD_FIELDS: usize = 7;
const SWAP_PAYLOAD_FIELDS: usize = 8;
/// The cap on a scan payload in bytes, which the role swap of a `device-invite` whose approver's `device` has 32 bytes
/// reaches.
pub const MAX_PAYLOAD: usize = 143;

/// The KIND of a scan payload: a pairing code, or the confirmation code that only `device-signin` has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Code,
    Confirm,
}

impl Kind {
    /// The kind that `name` spells, or `None` for a name that pairing.md does not give.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "code" => Some(Self::Code),
            "confirm" => Some(Self::Confirm),
            _ => None,
        }
    }

    /// The name that a payload writes.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Confirm => "confirm",
        }
    }
}

/// What a reader of a scanned payload expects (pairing.md, "Reading a scanned payload"): its flow, its run's id, the
/// device that it computes its code with (an approver's own, and on the new device the `device` of the reveal that it
/// took, empty in `device-signin`) and the kind. `swap` is set on the new device in the role swap, which reads the
/// approver's payload of 8 fields.
#[derive(Debug, Clone, Copy)]
pub struct PayloadWant<'a> {
    pub flow: Flow,
    pub run_id: &'a str,
    pub device: &'a str,
    pub kind: Kind,
    pub swap: bool,
}

/// What a scanned payload holds once [`read_payload`] took it: the code, which step 4 has the caller compare with the
/// code that it expects, and in the role swap the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scanned {
    pub code: Code,
    pub secret: Option<[u8; SWAP_SECRET_LEN]>,
}

/// A scanned payload that "Reading a scanned payload" refuses (pairing.md, "Refusals", `Payload`), with what the reader
/// tells the owner. It counts for nothing, as a typo does, and holds no byte of the payload except the DEVICE of step 3,
/// which step 2 has held to the account name grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadRefusal {
    /// Step 1: the bytes are over [`MAX_PAYLOAD`].
    Size,
    /// Step 2: the bytes are not a payload in the form that the reader takes. `for_other_reader` is set when they are a
    /// payload with the other count of fields, so that the code is for the other device to scan.
    Form { for_other_reader: bool },
    /// Step 3: the flow, the run or the kind is not the reader's, so the code is of another run or another step.
    OtherRun,
    /// Step 3: the DEVICE is not the reader's, and it is the device whose code this is.
    OtherDevice(String),
}

impl PayloadRefusal {
    /// The step of "Reading a scanned payload" that refused.
    #[must_use]
    pub fn step(&self) -> u64 {
        match self {
            Self::Size => 1,
            Self::Form { .. } => 2,
            Self::OtherRun | Self::OtherDevice(_) => 3,
        }
    }
}

impl fmt::Display for PayloadRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size => write!(f, "the scan is over {MAX_PAYLOAD} bytes"),
            Self::Form {
                for_other_reader: true,
            } => f.write_str("the scan is the code for the other device to scan"),
            Self::Form { .. } => f.write_str("the scan is not in the form of a scan payload"),
            Self::OtherRun => f.write_str("the scan is the code of another run or another step"),
            Self::OtherDevice(device) => write!(f, "the scan is the code of the device {device}"),
        }
    }
}

impl std::error::Error for PayloadRefusal {}

/// Writes the scan payload of a code (pairing.md, "The scan payload"): `flow`, `run_id`, `device` and `kind` as the
/// reader expects them, `code` as its 8 characters without the hyphen, and in the role swap the secret, which no
/// confirmation has. `device` is the approver's in `device-invite` and empty in `device-signin`.
///
/// # Errors
///
/// [`PayloadRefusal::Form`] when the fields are not in the form of a payload.
pub fn payload(
    flow: Flow,
    run_id: &str,
    device: &str,
    kind: Kind,
    code: &str,
    secret: Option<&[u8; SWAP_SECRET_LEN]>,
) -> Result<String, PayloadRefusal> {
    let secret = secret.map(|secret| Text::hex(secret).as_str().to_owned());
    let mut fields = vec![
        PAYLOAD_FORMAT,
        PAYLOAD_VERSION,
        flow.name(),
        run_id,
        device,
        kind.name(),
        code,
    ];
    fields.extend(secret.as_deref());
    if !in_form(&fields) {
        return Err(PayloadRefusal::Form {
            for_other_reader: false,
        });
    }
    Ok(fields.join(PAYLOAD_SEPARATOR))
}

/// Reads `bytes`, what a QR decoder returned, by steps 1 to 3 of pairing.md's "Reading a scanned payload". The steps
/// normalize nothing, because a program writes the payload and no person types it.
///
/// # Errors
///
/// The [`PayloadRefusal`] of the step that refuses.
pub fn read_payload(bytes: &[u8], want: &PayloadWant<'_>) -> Result<Scanned, PayloadRefusal> {
    if bytes.len() > MAX_PAYLOAD {
        return Err(PayloadRefusal::Size);
    }
    // A payload is ASCII, so bytes that are not UTF-8 read as the empty text, which is in no form.
    let text = std::str::from_utf8(bytes).unwrap_or_default();
    let fields: Vec<&str> = text.split(PAYLOAD_SEPARATOR).collect();
    let (count, other) = if want.swap {
        (SWAP_PAYLOAD_FIELDS, PAYLOAD_FIELDS)
    } else {
        (PAYLOAD_FIELDS, SWAP_PAYLOAD_FIELDS)
    };
    if fields.len() != count || !in_form(&fields) {
        return Err(PayloadRefusal::Form {
            for_other_reader: fields.len() == other && in_form(&fields),
        });
    }
    if fields[2] != want.flow.name() || fields[3] != want.run_id || fields[5] != want.kind.name() {
        return Err(PayloadRefusal::OtherRun);
    }
    if fields[4] != want.device {
        return Err(PayloadRefusal::OtherDevice(fields[4].to_owned()));
    }
    let secret = match fields.get(7) {
        Some(digits) => Some(id_bytes(digits).ok_or(PayloadRefusal::Form {
            for_other_reader: false,
        })?),
        None => None,
    };
    Ok(Scanned {
        code: Code(fields[6].to_owned()),
        secret,
    })
}

/// Whether `fields` are a scan payload of 7 or 8 fields, each in its form of "The scan payload": the format and the
/// version, FLOW a device flow, `RUN_ID` 32 lower-case hexadecimal digits, DEVICE empty exactly in `device-signin` and an
/// account name otherwise, KIND `confirm` only in `device-signin`, CODE 8 characters of the alphabet, and SECRET, which a
/// confirmation never has, 32 lower-case hexadecimal digits. It is the 1 owner of the form, for [`payload`] and
/// [`read_payload`].
fn in_form(fields: &[&str]) -> bool {
    let [format, version, flow, run_id, device, kind, code, rest @ ..] = fields else {
        return false;
    };
    let (Some(flow), Some(kind)) = (Flow::parse(flow), Kind::parse(kind)) else {
        return false;
    };
    let device_in_form = match flow {
        Flow::AgentInvite => false,
        Flow::DeviceInvite => check_account_name(device).is_ok(),
        Flow::DeviceSignin => device.is_empty(),
    };
    let secret_in_form = match rest {
        [] => true,
        [secret] => kind == Kind::Code && check_hex16(secret).is_ok(),
        _ => false,
    };
    *format == PAYLOAD_FORMAT
        && *version == PAYLOAD_VERSION
        && check_hex16(run_id).is_ok()
        && device_in_form
        && (kind == Kind::Code || flow == Flow::DeviceSignin)
        && code.len() == CODE_LENGTH
        && code.bytes().all(|character| ALPHABET.contains(&character))
        && secret_in_form
}

// The corpus's `pairing` family holds the formulas, the reading of typed codes and of payloads, and the payloads
// (tests/pairing_family.rs). These hold what no case of it reaches.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_id_in_upper_case_hex_is_refused() {
        let inputs = Inputs {
            flow: Flow::DeviceSignin,
            tenant: "",
            run_id: "2F2F2F2F2F2F2F2F2F2F2F2F2F2F2F2F",
            device: "",
            joiner_key: &[],
            commit_nonce: &[],
            answer_nonce: &[],
            head: &[],
        };
        assert_eq!(commitment(&inputs), Err(RunIdFault));
    }

    #[test]
    fn a_code_is_shown_as_its_first_4_characters_a_hyphen_and_its_last_4() {
        let code = read_typed(b"65E6H7P0").expect("a code of pairing.md's example");
        assert_eq!(code.shown(), "65E6-H7P0");
    }

    const LAPTOP: PayloadWant<'static> = PayloadWant {
        flow: Flow::DeviceInvite,
        run_id: "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f",
        device: "laptop",
        kind: Kind::Code,
        swap: false,
    };

    #[test]
    fn a_payload_over_its_cap_is_refused_at_step_1_before_it_is_split() {
        let separators = [b':'; MAX_PAYLOAD + 1];
        assert_eq!(
            read_payload(&separators, &LAPTOP),
            Err(PayloadRefusal::Size)
        );
    }

    #[test]
    fn the_new_device_reads_the_role_swaps_secret_from_the_approvers_payload() {
        let swap = PayloadWant {
            swap: true,
            ..LAPTOP
        };
        let payload = b"tlmaccess-pair:1:device-invite:3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f:laptop:code:4143E0PF:66666666666666666666666666666666";
        let scanned =
            read_payload(payload, &swap).expect("laptop's role swap payload of pairing.md");
        assert_eq!(scanned.secret, Some([0x66; SWAP_SECRET_LEN]));
    }
}
