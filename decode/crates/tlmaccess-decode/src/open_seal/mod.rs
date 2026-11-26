//! `open-seal` (signer.md, "`seal-pub` and `open-seal`"): the helper opens its own entry of an invite's seal and
//! answers the nonce E, so that the private half of its seal key never leaves it. It decodes the seal, finds the entry
//! by its seal key and opens it, and checks nothing else, because `tilism` runs every other step of agentdoc.md's
//! "Opening a seal" against its own verified head.
//!
//! The core stores nothing and holds no key. The caller's [`SealAgreement`] does the 1 step that needs the private
//! half, and [`open_seal`] runs the rest in this order, stopping at the first that fails:
//!
//! 1. The app's own seal key parses, the seal chunk is at most 8,192 bytes, and the `invite_key` chunk is at most
//!    1,024 bytes of UTF-8. A chunk over its cap breaks the framing of stdin (signer.md, "`seal-pub` and
//!    `open-seal`"), so it is `bad open-seal framing` and never the seal's `Limit`.
//! 2. The seal decodes and meets "The rules of the seal" (`seal`), or is refused with the reason that the rule names.
//! 3. Exactly 1 entry's `key` is the app's seal key, or `Scope`. A seal that names the key under 2 devices has no 1
//!    entry to open, so it is refused rather than opened at the first.
//! 4. That entry's encapsulated key is a P-256 point, or `Seal`, which is checked before the agreement runs, because an
//!    encapsulated key off the curve is the sealer's fault and a failing Enclave is the device's.
//! 5. The entry opens (`hpke`) under the associated data of agentdoc.md's "The construction", or `Seal`.
//!
//! A refusal reads `refusing to open this seal: ` and the reason's name, with nothing after it, so no byte of the input
//! reaches stderr. A step that cannot run reads `cannot open this seal: `, which signer.md's "Answers" makes "any other
//! failure", so `tilism` never takes it for `Seal`, after which it cancels the invite.

mod hpke;
mod seal;

use std::fmt;

use zeroize::Zeroizing;

use crate::canonical;
use crate::key_line::Curve;
use crate::seal_key::SealKey;

pub use hpke::{AgreementFailed, SealAgreement, Secret32};

use self::seal::{NONCE_BYTES, Seal};

/// The most bytes of the `invite_key` chunk, which is a key line of a document (signer.md, "`seal-pub` and
/// `open-seal`").
const INVITE_KEY_LIMIT: usize = 1024;

/// The most stdin of 1 `open-seal`: 2 length prefixes of 4 bytes, a seal at its cap of 8,192 bytes and a key line of
/// 1,024 bytes, which is 9,224 bytes. The app splits the 2 chunks itself, answers `bad open-seal framing` for a request
/// that is larger or is not 2 chunks, and reads stdin to this many bytes plus 1.
pub const OPEN_SEAL_LIMIT: usize = 2 * 4 + seal::MAX_BYTES + INVITE_KEY_LIMIT;

/// The reason after `refusing to open this seal: `, which is a name of agentdoc.md's "Refusals".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealReason {
    /// A refusal of the canonical reader: `NotCanonical`, `DuplicateKey`, `UnknownField`, `MissingField`, `FieldType`
    /// or `Limit`.
    Form(canonical::Reason),
    /// A `tenant` or a `device` outside its grammar.
    Name,
    /// An `invite_id`, a `version`, the recipients or a `sealed` that breaks its rule.
    Invalid,
    /// An entry's `key` that is not a P-256 point in its 1 spelling.
    Key,
    /// Not exactly 1 entry under the app's seal key.
    Scope,
    /// An entry whose encapsulated key is not a P-256 point, or that does not open.
    Seal,
}

impl SealReason {
    /// The name of agentdoc.md's "Refusals".
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Form(reason) => reason.name(),
            Self::Name => "Name",
            Self::Invalid => "Invalid",
            Self::Key => "Key",
            Self::Scope => "Scope",
            Self::Seal => "Seal",
        }
    }
}

/// A step of `open-seal` that could not run, which is no verdict on the seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CannotRun {
    /// The seal key that the app holds is not a P-256 point in its 1 spelling.
    OwnSealKey,
    /// The seal key's agreement did not run, or answered other than 32 bytes.
    Agreement,
    /// The decoder read a field that its own schema lacks, which is a bug of the decoder and no fault of the seal.
    Schema,
}

/// Why [`open_seal`] answered no E.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenSealRefusal {
    /// `bad open-seal framing`: the seal chunk is over 8,192 bytes, or the `invite_key` chunk is over 1,024 bytes or
    /// is not UTF-8.
    Framing,
    /// `refusing to open this seal: ` and the reason.
    Refused(SealReason),
    /// `cannot open this seal: ` and what could not run.
    CannotRun(CannotRun),
}

impl From<SealReason> for OpenSealRefusal {
    fn from(reason: SealReason) -> Self {
        Self::Refused(reason)
    }
}

impl From<canonical::Error> for OpenSealRefusal {
    fn from(error: canonical::Error) -> Self {
        match error.reason() {
            canonical::Reason::SchemaMisuse => Self::CannotRun(CannotRun::Schema),
            reason => Self::Refused(SealReason::Form(reason)),
        }
    }
}

impl fmt::Display for OpenSealRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Framing => f.write_str("bad open-seal framing"),
            Self::Refused(reason) => write!(f, "refusing to open this seal: {}", reason.name()),
            Self::CannotRun(what) => {
                f.write_str("cannot open this seal: ")?;
                f.write_str(match what {
                    CannotRun::OwnSealKey => {
                        "the app's own seal key is not a P-256 point in its 1 spelling"
                    }
                    CannotRun::Agreement => "the seal key's agreement did not run",
                    CannotRun::Schema => canonical::Reason::SchemaMisuse.text(),
                })
            }
        }
    }
}

/// Opens the entry of `seal` that is sealed to `own_seal_key` and answers its E, the 32 bytes that the helper writes
/// as `nonce <base64>` (signer.md, "`seal-pub` and `open-seal`", steps 1 to 4).
///
/// `seal` is the first chunk of stdin, `invite_key` the second, and `own_seal_key` the public half of the seal key that
/// `agreement` holds, in the spelling of a `seal_key`. `agreement` runs at most once, and only after the seal passed
/// every rule and its entry for `own_seal_key` has an encapsulated key on the curve. E is wiped when the answer drops.
///
/// # Errors
///
/// [`OpenSealRefusal::CannotRun`] for an `own_seal_key` that does not parse, an agreement that fails, and a field that
/// the reader of the seal reads and its own schema lacks ([`CannotRun::Schema`]), which is a bug of the decoder,
/// [`OpenSealRefusal::Framing`] for a `seal` over 8,192 bytes or an `invite_key` over 1,024 bytes or not UTF-8, and
/// [`OpenSealRefusal::Refused`] with the reason of the first step that refuses.
pub fn open_seal(
    seal: &[u8],
    invite_key: &[u8],
    own_seal_key: &str,
    agreement: &dyn SealAgreement,
) -> Result<Zeroizing<[u8; NONCE_BYTES]>, OpenSealRefusal> {
    let own = SealKey::parse(own_seal_key)
        .map_err(|_| OpenSealRefusal::CannotRun(CannotRun::OwnSealKey))?;
    if seal.len() > seal::MAX_BYTES {
        return Err(OpenSealRefusal::Framing);
    }
    let invite_key = (invite_key.len() <= INVITE_KEY_LIMIT)
        .then(|| std::str::from_utf8(invite_key).ok())
        .flatten()
        .ok_or(OpenSealRefusal::Framing)?;
    let object = seal::read(seal)?;
    let seal = Seal::of(&object)?;
    let mut own_entries = seal
        .recipients
        .iter()
        .filter(|entry| entry.key.point() == own.point());
    let (Some(entry), None) = (own_entries.next(), own_entries.next()) else {
        return Err(SealReason::Scope.into());
    };
    Curve::P256
        .checked_point(&entry.enc)
        .map_err(|_| SealReason::Seal)?;
    let aad = seal.associated_data(entry.device, invite_key);
    hpke::open(&entry.enc, own.point(), &entry.ciphertext, &aad, agreement).map_err(|fault| {
        match fault {
            hpke::OpenFault::Agreement => OpenSealRefusal::CannotRun(CannotRun::Agreement),
            hpke::OpenFault::Seal => SealReason::Seal.into(),
        }
    })
}
