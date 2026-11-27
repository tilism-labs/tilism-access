//! The key check: the 1 signature the owner's tool asks of its own key to learn that the key signs, and that a FIDO key
//! sets the user-presence flag (sshsig.md, "Namespaces").

use crate::decoded::{Decoded, ToSign};
use crate::description::{Description, Detail};
use crate::refusal::Refusal;
use crate::request::Context;
use crate::sshsig::Request;
use crate::text::Text;

pub(crate) const NAMESPACE: &str = "tlmaccess-key-check";

/// The message starts with this text and then holds [`RANDOM_LEN`] random bytes, 52 bytes in all.
const PREFIX: &[u8] = b"tlmaccess-key-check\n";
const RANDOM_LEN: usize = 32;
/// The reason names the check by this many of its random bytes, which is 8 hex digits. The details hold all of them.
const SHORT_LEN: usize = 4;

/// Describes a key check so that 2 checks never read as 1: the reason and the details carry the random bytes, which
/// the tool chooses afresh for each check. Nothing else reads a signature in this namespace, so the check moves no
/// baseline.
pub(crate) fn describe(_context: &Context, request: &Request<'_>) -> Result<Decoded, Refusal> {
    let malformed = |why| Refusal::Malformed {
        namespace: NAMESPACE,
        why,
    };
    let random = request
        .message
        .strip_prefix(PREFIX)
        .ok_or_else(|| malformed("the message does not start with the key-check text"))?;
    if random.len() != RANDOM_LEN {
        return Err(malformed("the message does not end with 32 random bytes"));
    }
    let short = Text::hex(random.get(..SHORT_LEN).unwrap_or_default());
    let description = Description::new(
        Text::join([
            Text::fixed("check that this key can sign (check "),
            short,
            Text::fixed(")"),
        ]),
        Text::fixed("Key check"),
        vec![Text::fixed(
            "This signs a test message, to check that this key works. Nothing else reads the signature.",
        )],
        None,
        vec![
            Detail::new(Text::fixed("namespace"), Text::fixed(NAMESPACE)),
            Detail::new(Text::fixed("random bytes"), Text::hex(random)),
        ],
    )?;
    Ok(Decoded::single(
        description,
        ToSign::new(Some(NAMESPACE), request.preimage.to_vec()),
    ))
}
