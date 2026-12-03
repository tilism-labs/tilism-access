//! The key check: the 1 signature the owner's tool asks of its own key to learn that the key signs, and that a FIDO key
//! sets the user-presence flag (sshsig.md, "Namespaces").

use crate::decoded::{Decoded, ToSign};
use crate::description::{Description, Detail};
use crate::headline::{Line, reason_from};
use crate::refusal::Refusal;
use crate::request::Context;
use crate::sshsig::Request;
use crate::text::Text;

pub(crate) const NAMESPACE: &str = "tlmaccess-key-check";

/// The message starts with this text and then holds [`RANDOM_LEN`] random bytes, 52 bytes in all.
const PREFIX: &[u8] = b"tlmaccess-key-check\n";
const RANDOM_LEN: usize = 32;

/// Describes a key check by signer.md's fixed form ("Approval headlines"), because it changes no document of the
/// account. The details carry the random bytes, which the tool chooses afresh for each check. Nothing else reads a
/// signature in this namespace, so the check moves no baseline.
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
    let headlines = vec![Line::fixed("Check that this key signs")];
    let description = Description::new(
        reason_from(&headlines),
        Text::fixed("Key check"),
        headlines,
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
