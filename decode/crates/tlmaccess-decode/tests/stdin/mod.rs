//! Builds the stdin that the helper reads for `sign --message-stdin`: the length of an SSHSIG preimage, the preimage and
//! the message. It is written apart from the decoder on purpose: a change that makes both wrong in the same way is not
//! a thing that a shared helper could catch.
// Each test crate that includes this module uses some of it.
#![allow(dead_code)]

use sha2::{Digest, Sha512};

/// `bytes` after its length, as the SSH wire format writes a string.
pub fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(
        &u32::try_from(bytes.len())
            .expect("a test field fits 4 bytes")
            .to_be_bytes(),
    );
    out.extend_from_slice(bytes);
}

/// The sha512 preimage that a signature in `namespace` commits to for `message`.
pub fn preimage(namespace: &str, message: &[u8]) -> Vec<u8> {
    let mut out = b"SSHSIG".to_vec();
    for field in [
        namespace.as_bytes(),
        b"",
        b"sha512",
        Sha512::digest(message).as_slice(),
    ] {
        string(&mut out, field);
    }
    out
}

/// The stdin of a call that signs `message` with the preimage `preimage`, which a test may have broken.
pub fn frame(preimage: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(preimage.len())
        .expect("a test preimage fits 4 bytes")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(preimage);
    out.extend_from_slice(message);
    out
}

/// The stdin of a call that signs `message` in `namespace`.
pub fn stdin(namespace: &str, message: &[u8]) -> Vec<u8> {
    frame(&preimage(namespace, message), message)
}
