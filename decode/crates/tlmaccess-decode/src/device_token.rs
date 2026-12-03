//! The device token (pairing.md, "The device token"): the 10 words that the owner carries by hand from the inviting
//! device to a new owner device, read by the 4 steps of agentdoc.md's "The join token" with `tlmaccess-device-` and
//! `tlmaccess-device-v1` in place of the join token's words.
//!
//! The words are held to the grammars that [`crate::names`] owns, and their anchor check is [`pairing::anchor_check`],
//! so a token and the documents of its invite share 1 rule for each field. The Go reader is `DecodeDeviceToken` in
//! internal/client/join, and the 2 accept and refuse the same lines (`tests/device_token.rs`).

use std::fmt;

use crate::canonical::{MAX_SAFE_INT, decimal};
use crate::head::HASH_LEN;
use crate::names::{
    check_account_name, check_audience, check_hex16, digest_bytes, hash_digest, is_digest,
};
use crate::pairing;

/// The first word, which names the format and its version.
const WORD: &str = "tlmaccess-device-v1";
/// What the first word of every version of the format starts with, so that a token of another version is refused by
/// saying so and not as text that is no token.
const FAMILY: &str = "tlmaccess-device-";
/// The most text that is read, which is refused before it is split (agentdoc.md, "The join token", step 1).
const LIMIT: usize = 1024;

/// Why text is not a device token that this version reads. Neither refusal repeats a byte of the text, which holds the
/// invite secret (pairing.md, "The device token"). The texts are the Go client's, so the CLI and the apps say 1 thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceTokenError {
    /// Text that is not a device token in its 1 spelling, a join token included.
    NotAToken,
    /// A first word of another version of the device token.
    OtherVersion,
}

impl fmt::Display for DeviceTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAToken => {
                "that is not a device token. Make a new device invite on one of your devices and give its token"
            }
            Self::OtherVersion => {
                "that device token was made by another version of Tilism Access. Make a device invite with a version that this one reads"
            }
        })
    }
}

impl std::error::Error for DeviceTokenError {}

/// A device token that [`read_device_token`] read, with what a signer holds of it (signer.md, "`read-token`") and the
/// account that the app confirms to `tilism`. Only the reader makes one, so its anchor check is always the check of its
/// own `INVITE_HASH` and `HASH`. `SECRET` is in no field of its own, because only the line carries it on to `tilism`.
///
/// [`DeviceTokenRecord::line`] holds the invite secret, so its [`fmt::Debug`] leaves the line out.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceTokenRecord {
    label: String,
    tenant: String,
    url: String,
    pin: String,
    invite_id: String,
    invite_hash: [u8; HASH_LEN],
    version: u64,
    hash: [u8; HASH_LEN],
    anchor_check: String,
    line: String,
}

impl DeviceTokenRecord {
    /// `LABEL`, the invite's `label`, which the new device shows and nothing trusts.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// `TENANT`, the owner's tenant, which the anchor holds and the signer's prompt shows.
    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    /// `URL`, the coordinator's origin in the spelling of a service URL, which the app gives back to `tilism` as the
    /// account that it confirms.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// `PIN`, the pin of the coordinator's certificate, a leaf or a `ca-sha256:` pin, which the app gives back to
    /// `tilism` beside `URL`.
    #[must_use]
    pub fn pin(&self) -> &str {
        &self.pin
    }

    /// `INVITE_ID`, the `invite_id` of the device invite that the token opens.
    #[must_use]
    pub fn invite_id(&self) -> &str {
        &self.invite_id
    }

    /// The 32 bytes that `INVITE_HASH` spells: the SHA-256 of the device invite's bytes, which a signer holds beside the
    /// anchor.
    #[must_use]
    pub fn invite_hash(&self) -> &[u8; HASH_LEN] {
        &self.invite_hash
    }

    /// `VERSION`, the version of the head that the inviting device had verified.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The 32 bytes that `HASH` spells after `sha256:`: the hash of that head.
    #[must_use]
    pub fn hash(&self) -> &[u8; HASH_LEN] {
        &self.hash
    }

    /// The anchor check of `INVITE_HASH` and `HASH`, 32 lower-case hexadecimal digits, which the signer's prompt shows
    /// beside `TENANT` and `VERSION` for the owner to compare with the inviting device.
    #[must_use]
    pub fn anchor_check(&self) -> &str {
        &self.anchor_check
    }

    /// The token's 10 words separated by single spaces, which a helper answers `read-token` with (signer.md,
    /// "`read-token`", step 7). It holds `SECRET`, so it goes into that answer and nowhere else.
    #[must_use]
    pub fn line(&self) -> &str {
        &self.line
    }
}

impl fmt::Debug for DeviceTokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceTokenRecord")
            .field("label", &self.label)
            .field("tenant", &self.tenant)
            .field("url", &self.url)
            .field("pin", &self.pin)
            .field("invite_id", &self.invite_id)
            .field("version", &self.version)
            .field("anchor_check", &self.anchor_check)
            .finish_non_exhaustive()
    }
}

/// Reads `text` as a device token in its 1 spelling, the 10 words
///
/// ```text
/// tlmaccess-device-v1 LABEL TENANT URL PIN INVITE_ID INVITE_HASH SECRET VERSION HASH
/// ```
///
/// split at runs of characters with Unicode's `White_Space` property, with leading and trailing white space dropped.
/// `LABEL` is an account name, `TENANT`, `URL` and `PIN` are an audience (readauth.md), so the 3 are held to its
/// grammars and its cap of 224 bytes, `INVITE_ID` is 32 and `INVITE_HASH` and `SECRET` are 64 lower-case hexadecimal
/// digits, `VERSION` is a decimal integer from 1 to 2^53-1 with no leading zero, and `HASH` is a hash. `PIN` may be a
/// `ca-sha256:` pin, which agentdoc.md's join token allows.
///
/// # Errors
///
/// [`DeviceTokenError::OtherVersion`] for a first word that starts with `tlmaccess-device-` and is not
/// `tlmaccess-device-v1`, whatever follows it, and [`DeviceTokenError::NotAToken`] for text over 1,024 bytes and for
/// any other text that is not a device token, a join token included.
pub fn read_device_token(text: &str) -> Result<DeviceTokenRecord, DeviceTokenError> {
    if text.len() > LIMIT {
        return Err(DeviceTokenError::NotAToken);
    }
    let words: Vec<&str> = text.split_whitespace().collect();
    let first = words.first().copied().unwrap_or_default();
    if first != WORD && first.starts_with(FAMILY) {
        return Err(DeviceTokenError::OtherVersion);
    }
    <[&str; 10]>::try_from(words.as_slice())
        .ok()
        .and_then(read_words)
        .ok_or(DeviceTokenError::NotAToken)
}

/// The record of a token's 10 words, or `None` when a word is outside its spelling.
fn read_words(words: [&str; 10]) -> Option<DeviceTokenRecord> {
    let [
        word,
        label,
        tenant,
        url,
        pin,
        invite_id,
        invite_hash,
        secret,
        version,
        hash,
    ] = words;
    let spelled = word == WORD
        && check_account_name(label).is_ok()
        && check_audience(&format!("{tenant} {url} {pin}")).is_ok()
        && check_hex16(invite_id).is_ok()
        && is_digest(secret);
    if !spelled {
        return None;
    }
    let invite_hash = digest_bytes(invite_hash)?;
    let version = decimal(version).filter(|version| (1..=MAX_SAFE_INT).contains(version))?;
    let hash = hash_digest(hash)?;
    Some(DeviceTokenRecord {
        label: label.to_owned(),
        tenant: tenant.to_owned(),
        url: url.to_owned(),
        pin: pin.to_owned(),
        invite_id: invite_id.to_owned(),
        invite_hash,
        version,
        hash,
        anchor_check: pairing::anchor_check(&invite_hash, &hash).check_digits(),
        line: words.join(" "),
    })
}
