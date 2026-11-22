//! The PEM text of 1 certificate, as the owner's signer reads a service's root (policydoc.md, "The services object").

use crate::base64;

const BEGIN: &str = "-----BEGIN CERTIFICATE-----\n";
const END: &str = "-----END CERTIFICATE-----";

/// The DER bytes of `text`, if `text` is exactly 1 PEM `CERTIFICATE` block and nothing else.
///
/// The block is the begin line, the base64 of the certificate in lines that are not empty, and the end line, with at
/// most 1 line feed after it. Nothing comes before the begin line, no header lines are allowed, and the base64 is the
/// 1 text that encoding its bytes writes. This is narrower than Go's `pem.Decode`, which skips text before the block
/// and ignores whitespace, so a root that this accepts is a root that Go accepts. The bytes are not parsed as X.509.
pub(crate) fn certificate_der(text: &str) -> Option<Vec<u8>> {
    let (body, after) = text.strip_prefix(BEGIN)?.split_once(END)?;
    if !matches!(after, "" | "\n") {
        return None;
    }
    let mut encoded = String::with_capacity(body.len());
    for line in body.strip_suffix('\n')?.split('\n') {
        if line.is_empty() {
            return None;
        }
        encoded.push_str(line);
    }
    base64::decode_canonical(&encoded)
}
