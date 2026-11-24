//! RFC 9180's base-mode open of 1 seal entry, with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305
//! (agentdoc.md, "The construction"), at sequence number 0, so the AEAD nonce is the base nonce.
//!
//! It is composed by hand because every HPKE crate takes the recipient's private key, and a seal key in the Secure
//! Enclave never leaves it: the 1 operation with the private key, the ECDH of section 4.1's `Decap`, is the caller's
//! [`SealAgreement`]. Everything else is `hkdf` and `chacha20poly1305`, and the open vector, which Go's `crypto/hpke`
//! sealed, is what shows that the composition is RFC 9180's. The ECDH output, every PRK, the shared secret, the key, the
//! base nonce and E sit in [`Zeroizing`] buffers, so they are wiped when the call ends. The HMAC state inside each
//! [`HkdfExtract`] and [`Hkdf`], 2 SHA-256 states and a block buffer, is wiped on drop by `sha2`'s `zeroize` feature.
//! What stays are the stack temporaries inside `hmac`, `digest` and `hkdf`, which this module cannot reach: the HMAC
//! key block under each of its pads (a salt or a PRK), the inner hash of each HMAC, and each block of an expand (the
//! bytes of the shared secret, the key and the base nonce). Later calls overwrite them, and nothing wipes them.

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::{Hkdf, HkdfExtract};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::seal::{CIPHERTEXT_BYTES, ENC_BYTES, NONCE_BYTES};

/// The `suite_id` of the KEM (RFC 9180 section 4.1): `KEM` and the id of DHKEM(P-256, HKDF-SHA256), 0x0010.
const KEM_SUITE: &[u8] = b"KEM\x00\x10";

/// The `suite_id` of the key schedule (section 5.1): `HPKE` and the ids 0x0010, 0x0001 and 0x0003.
const HPKE_SUITE: &[u8] = b"HPKE\x00\x10\x00\x01\x00\x03";

/// The domain separation of every labelled extract and expand (section 4).
const HPKE_V1: &[u8] = b"HPKE-v1";

/// The `info` of every entry (agentdoc.md, "The construction").
const INFO: &[u8] = b"tlmaccess-invite-seal-v1";

/// `mode_base` of section 5.1.
const MODE_BASE: u8 = 0x00;

/// `Nsecret`, which is also the length of the ECDH output and of an HKDF-SHA256 PRK, `Nk` and `Nn` (section 7).
const SECRET_BYTES: usize = 32;
const KEY_BYTES: usize = 32;
const BASE_NONCE_BYTES: usize = 12;

/// A secret of 32 bytes, wiped when it drops.
pub type Secret32 = Zeroizing<[u8; SECRET_BYTES]>;

/// That a seal key's key agreement did not run: the key is not reachable, the user declined, or the hardware failed.
/// It is the device's fault and never the seal's, so `open-seal` answers it as a failure and never as `Seal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgreementFailed;

/// The key agreement of the seal key whose entry is opened, which holds the private half.
pub trait SealAgreement {
    /// The x-coordinate, 32 bytes big-endian, of the product of the seal key's private scalar and `ephemeral`, which
    /// is an uncompressed P-256 point that is on the curve. This is RFC 9180's `DH(skR, pkE)` for DHKEM(P-256).
    ///
    /// # Errors
    ///
    /// [`AgreementFailed`] when the agreement does not run.
    fn agree(&self, ephemeral: &[u8; ENC_BYTES]) -> Result<Secret32, AgreementFailed>;
}

/// Why [`open`] gave no plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OpenFault {
    /// The agreement did not run.
    Agreement,
    /// The ciphertext does not open under the key that the agreement gave.
    Seal,
}

/// `LabeledExtract(salt, label, ikm)` of section 4, under `suite`: the PRK, and the HKDF that expands it.
fn labeled_extract(
    suite: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> (Secret32, Hkdf<Sha256>) {
    let mut extract = HkdfExtract::<Sha256>::new(Some(salt));
    for part in [HPKE_V1, suite, label, ikm] {
        extract.input_ikm(part);
    }
    let (mut prk, hkdf) = extract.finalize();
    let mut kept = Zeroizing::new([0; SECRET_BYTES]);
    kept.copy_from_slice(&prk);
    prk.as_mut_slice().zeroize();
    (kept, hkdf)
}

/// `LabeledExpand(prk, label, info, L)` of section 4, under `suite`, into `okm`, whose length is `L`.
fn labeled_expand(suite: &[u8], prk: &Hkdf<Sha256>, label: &[u8], info: &[u8], okm: &mut [u8]) {
    let length = u16::try_from(okm.len())
        .expect("an HPKE output is shorter than 2^16 bytes")
        .to_be_bytes();
    prk.expand_multi_info(&[&length, HPKE_V1, suite, label, info], okm)
        .expect("an HPKE output is shorter than 255 blocks of HKDF-SHA256");
}

/// Opens `ciphertext`, the encrypted E and its tag, of the entry whose encapsulated key is `enc`, a P-256 point that
/// the caller checked, sealed to `recipient`, the 65 bytes of the seal key's point, under `aad`.
///
/// # Errors
///
/// [`OpenFault::Agreement`] when `agreement` fails, and [`OpenFault::Seal`] when the AEAD refuses the tag.
pub(super) fn open(
    enc: &[u8; ENC_BYTES],
    recipient: &[u8],
    ciphertext: &[u8; CIPHERTEXT_BYTES],
    aad: &[u8],
    agreement: &dyn SealAgreement,
) -> Result<Zeroizing<[u8; NONCE_BYTES]>, OpenFault> {
    // Decap and ExtractAndExpand (section 4.1), with kem_context = enc || pkRm.
    let dh = agreement.agree(enc).map_err(|_| OpenFault::Agreement)?;
    let (_, eae_prk) = labeled_extract(KEM_SUITE, b"", b"eae_prk", &*dh);
    let kem_context = [enc.as_slice(), recipient].concat();
    let mut shared_secret = Zeroizing::new([0; SECRET_BYTES]);
    labeled_expand(
        KEM_SUITE,
        &eae_prk,
        b"shared_secret",
        &kem_context,
        &mut *shared_secret,
    );

    // KeySchedule (section 5.1) in base mode, with an empty psk and psk_id.
    let (psk_id_hash, _) = labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"");
    let (info_hash, _) = labeled_extract(HPKE_SUITE, b"", b"info_hash", INFO);
    let context = [&[MODE_BASE][..], &*psk_id_hash, &*info_hash].concat();
    let (_, secret) = labeled_extract(HPKE_SUITE, &*shared_secret, b"secret", b"");
    let mut key = Zeroizing::new([0; KEY_BYTES]);
    labeled_expand(HPKE_SUITE, &secret, b"key", &context, &mut *key);
    let mut base_nonce = Zeroizing::new([0; BASE_NONCE_BYTES]);
    labeled_expand(
        HPKE_SUITE,
        &secret,
        b"base_nonce",
        &context,
        &mut *base_nonce,
    );

    // Open at sequence number 0 (section 5.2), where the nonce is the base nonce. The cipher wipes its key on drop.
    let cipher = ChaCha20Poly1305::new_from_slice(&*key).expect("the key is 32 bytes");
    let (encrypted, tag) = ciphertext.split_at(NONCE_BYTES);
    let tag = <&Tag>::try_from(tag).expect("the tag is 16 bytes");
    let nonce = <&Nonce>::try_from(base_nonce.as_slice()).expect("the base nonce is 12 bytes");
    let mut plaintext = Zeroizing::new([0; NONCE_BYTES]);
    plaintext.copy_from_slice(encrypted);
    cipher
        .decrypt_inout_detached(nonce, aad, plaintext.as_mut_slice().into(), tag)
        .map_err(|_| OpenFault::Seal)?;
    Ok(plaintext)
}
