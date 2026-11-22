//! The key file inside a key handle document (policydoc.md, "The key handle document", rules 4 to 6): its text is
//! exactly what `ssh-keygen` writes, its header is that of an encrypted file that holds 1 key, and the key it embeds is
//! the document's.
//!
//! Nothing here decrypts. The header is read by hand because a library that reports "needs a passphrase" also takes a
//! file with the cipher `none`, which holds its key in the clear.

use crate::base64;
use crate::key_line::KeyLine;
use crate::wire::{read_string, read_u32};

const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
const END: &str = "-----END OPENSSH PRIVATE KEY-----\n";
/// The characters of a line of base64, the last line being shorter.
const LINE_WIDTH: usize = 70;

/// The magic of the key file, the cipher and the key derivation of `ssh-keygen -t ecdsa-sk -a 100` with no `-Z`.
const MAGIC: &[u8] = b"openssh-key-v1\0";
const CIPHER: &[u8] = b"aes256-ctr";
const KDF: &[u8] = b"bcrypt";
/// The salt of the key derivation, and the block of the cipher, which the encrypted section is a multiple of.
const SALT_LEN: usize = 16;
const BLOCK_LEN: usize = 16;
/// The fewest rounds of the key derivation, which is the default of `ssh-keygen`. The coordinator hands the file to
/// anyone who knows the key's fingerprint, so the rounds are the work of each guess at the passphrase.
const MIN_ROUNDS: u32 = 16;

const NOT_A_KEY_FILE: &str = "the handle is not an OpenSSH private key file";

/// Checks `text`, the `handle` of a document, against the rules of the text and of the file in it, for the document's
/// `key`. The error is the sentence for the first rule that fails.
pub(super) fn check(text: &str, key: &KeyLine) -> Result<(), &'static str> {
    check_header(&file_bytes(text)?, key)
}

/// The bytes of the key file that `text` holds, if `text` is the 1 text that `ssh-keygen` writes for them: the begin
/// line, the padded base64 in lines of [`LINE_WIDTH`] characters, and the end line, each ending in LF. The bytes are
/// written back and compared with `text`, so a line of another width, a CR, a PEM header, a missing or extra padding
/// character and anything before or after the lines are all refused by that 1 comparison.
fn file_bytes(text: &str) -> Result<Vec<u8>, &'static str> {
    let body = text
        .strip_prefix(BEGIN)
        .ok_or("the handle does not start with the begin line of an OpenSSH private key")?;
    let body = body
        .strip_suffix(END)
        .ok_or("the handle does not end with the end line of an OpenSSH private key")?;
    let file = base64::decode_canonical(&body.replace('\n', ""))
        .filter(|file| written(file) == text)
        .ok_or("the handle is not the text that ssh-keygen writes, which is base64 in lines of 70 characters")?;
    Ok(file)
}

/// The text that `ssh-keygen` writes for the bytes of a key file.
fn written(file: &[u8]) -> String {
    let encoded = base64::encode(file);
    let mut text = String::from(BEGIN);
    let mut rest = encoded.as_str();
    while !rest.is_empty() {
        // The base64 is ASCII, so every offset is a character boundary.
        let (line, tail) = rest.split_at_checked(LINE_WIDTH).unwrap_or((rest, ""));
        text.push_str(line);
        text.push('\n');
        rest = tail;
    }
    text.push_str(END);
    text
}

fn string<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], &'static str> {
    read_string(rest).ok_or(NOT_A_KEY_FILE)
}

/// Reads the head of the file in the order of PROTOCOL.key, up to the encrypted section, with nothing after it.
fn check_header(file: &[u8], key: &KeyLine) -> Result<(), &'static str> {
    let mut rest = file.strip_prefix(MAGIC).ok_or(NOT_A_KEY_FILE)?;
    let cipher = string(&mut rest)?;
    let kdf = string(&mut rest)?;
    let options = string(&mut rest)?;
    let keys = read_u32(&mut rest).ok_or(NOT_A_KEY_FILE)?;
    let public_key = string(&mut rest)?;
    let encrypted = string(&mut rest)?;
    if !rest.is_empty() {
        return Err(NOT_A_KEY_FILE);
    }

    if cipher != CIPHER || kdf != KDF {
        return Err("the handle is not encrypted with aes256-ctr and bcrypt");
    }
    check_options(options)?;
    if keys != 1 {
        return Err("the handle does not hold exactly 1 key");
    }
    if encrypted.is_empty() || !encrypted.len().is_multiple_of(BLOCK_LEN) {
        return Err("the encrypted section of the handle is not a positive multiple of 16 bytes");
    }
    if public_key != key.wire() {
        return Err("the handle holds another public key than the key of the document");
    }
    Ok(())
}

/// The options of the bcrypt derivation: a salt of [`SALT_LEN`] bytes and at least [`MIN_ROUNDS`] rounds, and nothing
/// else.
fn check_options(options: &[u8]) -> Result<(), &'static str> {
    const WRONG: &str =
        "the key derivation options of the handle are not a 16-byte salt and at least 16 rounds";
    let mut rest = options;
    let salt = string(&mut rest).map_err(|_| WRONG)?;
    let rounds = read_u32(&mut rest).ok_or(WRONG)?;
    if salt.len() == SALT_LEN && rounds >= MIN_ROUNDS && rest.is_empty() {
        Ok(())
    } else {
        Err(WRONG)
    }
}
