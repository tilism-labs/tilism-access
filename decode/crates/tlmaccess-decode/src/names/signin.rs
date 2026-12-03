//! The grammars of a sign-in method change (signin.md, "The method change object"): a provider's subject, an email
//! that the provider verified, a GitHub login and a passkey's credential ID.

use super::{NameFault, ok_if};
use crate::base64::is_url_safe_unpadded;

/// The longest subject of Google or Apple, in bytes.
const MAX_SUBJECT: usize = 255;
/// The most digits of a GitHub user ID.
const MAX_USER_ID: usize = 20;
/// The shortest and the longest email, in bytes.
const MIN_EMAIL: usize = 3;
const MAX_EMAIL: usize = 254;
/// The longest GitHub login, in characters.
const MAX_LOGIN: usize = 39;
/// The most bytes that a credential ID spells.
const MAX_CREDENTIAL_BYTES: usize = 1023;

/// Whether `text` is bytes from 0x21 to 0x7E other than `"` and `\`, which a subject and an email share.
fn is_bare_printable(text: &str) -> bool {
    text.bytes()
        .all(|byte| matches!(byte, 0x21..=0x7e) && !matches!(byte, b'"' | b'\\'))
}

/// Checks the stable subject of `provider`, the document's word for it: for `google` or `apple`, 1 to 255 bytes from
/// 0x21 to 0x7E other than `"` and `\`, and for `github`, the decimal user ID of 1 to 20 digits with no leading zero.
/// Any other provider has no subject.
///
/// # Errors
///
/// [`NameFault::Subject`].
pub fn check_subject(provider: &str, subject: &str) -> Result<(), NameFault> {
    let holds = match provider {
        "google" | "apple" => {
            (1..=MAX_SUBJECT).contains(&subject.len()) && is_bare_printable(subject)
        }
        "github" => {
            (1..=MAX_USER_ID).contains(&subject.len())
                && subject.bytes().all(|byte| byte.is_ascii_digit())
                && !subject.starts_with('0')
        }
        _ => false,
    };
    ok_if(holds, NameFault::Subject)
}

/// Checks an email: 3 to 254 bytes from 0x21 to 0x7E other than `"` and `\`, with exactly 1 `@` that is neither the
/// first nor the last byte. signin.md's omission rule leaves any other address out of a document, so a document that
/// holds one is refused rather than shown.
///
/// # Errors
///
/// [`NameFault::Email`].
pub fn check_email(email: &str) -> Result<(), NameFault> {
    let one_inner_at = email.bytes().filter(|&byte| byte == b'@').count() == 1
        && !email.starts_with('@')
        && !email.ends_with('@');
    ok_if(
        (MIN_EMAIL..=MAX_EMAIL).contains(&email.len()) && is_bare_printable(email) && one_inner_at,
        NameFault::Email,
    )
}

/// Checks a GitHub login: 1 to 39 ASCII letters, digits and hyphens.
///
/// # Errors
///
/// [`NameFault::GithubLogin`].
pub fn check_github_login(login: &str) -> Result<(), NameFault> {
    ok_if(
        (1..=MAX_LOGIN).contains(&login.len())
            && login
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        NameFault::GithubLogin,
    )
}

/// Checks a passkey's credential ID: the 1 unpadded URL-safe base64 spelling of 1 to 1,023 bytes, so 2 to 1,364
/// characters. A length spells at most 1 byte count, and a length that spells none fails the spelling check.
///
/// # Errors
///
/// [`NameFault::CredentialId`].
pub fn check_credential_id(credential: &str) -> Result<(), NameFault> {
    let bytes = credential.len() * 6 / 8;
    ok_if(
        (1..=MAX_CREDENTIAL_BYTES).contains(&bytes) && is_url_safe_unpadded(credential, bytes),
        NameFault::CredentialId,
    )
}
