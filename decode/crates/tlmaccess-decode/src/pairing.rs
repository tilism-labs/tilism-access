//! The pairing code (pairing.md): the commitment that comes before a code, the code, the confirmation code of a sign-in
//! join, the anchor check of a device token, and the reading of a code that the owner typed.
//!
//! Each hash is SHA-256 over its label and its inputs, each framed as `S(x)`, the 4-byte big-endian length of x and then
//! x ("Encoding"). The functions compute what the formulas give for the inputs that they are handed, and hold no state:
//! the order of commit and reveal, the pins and the count of tries are the flows' (pairing.md, "The invite flows",
//! "Device sign-in" and "The rules of every flow").

use std::fmt;

use sha2::{Digest, Sha256};

use crate::canonical::hex_digit;
use crate::head::HASH_LEN;
use crate::text::Text;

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

/// The bytes that a hash is over, and the SHA-256 of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashed {
    input: Vec<u8>,
    hash: [u8; 32],
}

impl Hashed {
    fn of(label: &str, fields: &[&[u8]]) -> Self {
        let mut input = Vec::new();
        for field in std::iter::once(label.as_bytes()).chain(fields.iter().copied()) {
            framed(&mut input, field);
        }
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

/// `field` after its 4-byte big-endian length, which is `S(field)`. A length over `u32::MAX` has no encoding, and no
/// input of a run comes close. The length saturates, so that were it ever reached, the hash would be no side's.
fn framed(out: &mut Vec<u8>, field: &[u8]) {
    let length = u32::try_from(field.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(field);
}

/// The bytes of `run_id` (pairing.md, "Encoding"): the 32 ASCII bytes of its text in an invite flow, and the 16 bytes that
/// its digits spell in `device-signin`.
fn run_id_bytes(flow: Flow, run_id: &str) -> Result<Vec<u8>, RunIdFault> {
    let digits = run_id.as_bytes();
    if digits.len() != RUN_ID_DIGITS {
        return Err(RunIdFault);
    }
    let values = digits
        .iter()
        .map(|&digit| hex_digit(digit))
        .collect::<Option<Vec<u8>>>()
        .ok_or(RunIdFault)?;
    if flow != Flow::DeviceSignin {
        return Ok(digits.to_vec());
    }
    Ok(values
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect())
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
        framed(&mut extra, inputs.joiner_key);
        framed(&mut extra, inputs.head);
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
        &[
            inputs.flow.name().as_bytes(),
            inputs.tenant.as_bytes(),
            &run_id,
            inputs.device.as_bytes(),
            inputs.joiner_key,
            inputs.commit_nonce,
            inputs.answer_nonce,
            inputs.head,
        ],
    ))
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

// The corpus's `pairing` family holds the formulas and the reading (tests/pairing_family.rs). These hold what no case
// of it reaches.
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
}
