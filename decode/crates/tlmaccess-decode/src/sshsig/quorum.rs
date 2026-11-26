//! The check of a list of signatures against the number of signers a caller needs (sshsig.md, "Verifying a list of
//! signatures").

use super::blob::Blob;
use super::digest::Digests;
use super::{Reason, verify};
use crate::{KeyLine, KeyType, wire};

/// The most signatures that a list holds, so that a quorum is at most 15.
const MAX_SIGNATURES: usize = 16;

/// Checks that at least `needed` distinct trusted signers made a good SSHSIG signature over `message` in `namespace`,
/// and returns each of those keys, in the order of the signatures. The caller compares the number of keys with what it
/// needs. A key and its FIDO twin are 1 signer, because whoever holds the secret of one signs as the other, so a quorum
/// is never filled twice by 1 secret.
///
/// The order of the checks is that of sshsig.md, and the first failure decides the reason:
///
/// 1. `namespace` follows the grammar (`Namespace`);
/// 2. `needed` is at least 1 (`Quorum`), and the list holds from 1 to 16 signatures (`SignatureCount`);
/// 3. each signature in turn has a well-formed armor and blob (`Armor`, `Format`) and a signer that no earlier
///    signature has (`DuplicateSigner`), whether or not the key is trusted, and no message is hashed until the whole
///    list is read;
/// 4. each signature by a trusted key is checked as [`verify`] checks 3 to 7, and 1 failure refuses the whole list
///    with its reason. A signature by a key that is not trusted is ignored: it is not counted, its namespace is not
///    read and it costs no hash, so that a stray signature cannot sink a list whose quorum is met;
/// 5. fewer than `needed` good signers is a `Quorum`, which carries whether the list also held an untrusted signature.
///
/// # Errors
///
/// Returns the [`Reason`] of the first check that fails.
pub fn verify_quorum<'k, S: AsRef<[u8]>>(
    signatures: &[S],
    namespace: &str,
    message: &[u8],
    trusted: &'k [KeyLine],
    needed: usize,
) -> Result<Vec<&'k KeyLine>, Reason> {
    let accepted = accepted_quorum(signatures, namespace, message, trusted, needed)?;
    Ok(accepted.into_iter().map(|accepted| accepted.key).collect())
}

/// A signature of a list that passed the checks of [`verify_quorum`]: where it is in the list, and the trusted key that
/// made it. A caller that must check each good signature again, as sshsig.md's second check does, needs the signature
/// and not only its key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Accepted<'k> {
    /// The place of the signature in the list that was given.
    pub(crate) index: usize,
    pub(crate) key: &'k KeyLine,
}

/// [`verify_quorum`], giving each good signature with the key that made it.
pub(crate) fn accepted_quorum<'k, S: AsRef<[u8]>>(
    signatures: &[S],
    namespace: &str,
    message: &[u8],
    trusted: &'k [KeyLine],
    needed: usize,
) -> Result<Vec<Accepted<'k>>, Reason> {
    verify::require_grammar(namespace)?;
    if needed == 0 {
        return Err(Reason::Quorum {
            untrusted_key: false,
        });
    }
    if !(1..=MAX_SIGNATURES).contains(&signatures.len()) {
        return Err(Reason::SignatureCount);
    }
    let list = List::read(signatures, trusted)?;
    let digests = Digests::new(message);
    let mut signers = Vec::with_capacity(list.by_trusted_keys.len());
    for (index, blob, key) in list.by_trusted_keys {
        blob.in_namespace(namespace)?;
        verify::check(&blob, key, &digests)?;
        signers.push(Accepted { index, key });
    }
    if signers.len() < needed {
        return Err(Reason::Quorum {
            untrusted_key: list.has_untrusted_key,
        });
    }
    Ok(signers)
}

/// The trusted keys that the blobs of `signatures` name, in the order of the list, read as [`accepted_quorum`] reads
/// them and never checked. Each is a claim by whoever made the bytes, so it only chooses what a caller checks first,
/// and it holds every key that [`accepted_quorum`] could accept. A signature whose armor or blob does not read names
/// none, because that check refuses it.
pub(crate) fn claimed_signers<'k, S: AsRef<[u8]>>(
    signatures: &[S],
    trusted: &'k [KeyLine],
) -> Vec<&'k KeyLine> {
    signatures
        .iter()
        .filter_map(|armored| Blob::read(armored.as_ref()).ok())
        .filter_map(|blob| verify::trusted_key(trusted, &blob.key))
        .collect()
}

/// The signatures of a list that has been read and not yet checked.
struct List<'k> {
    /// The signatures by a trusted key, each with its place in the list and that key, in the order of the list.
    by_trusted_keys: Vec<(usize, Blob, &'k KeyLine)>,
    /// Whether the list also held a signature by a key that is not trusted.
    has_untrusted_key: bool,
}

impl<'k> List<'k> {
    /// Reads the armor and the blob of every signature. A signer that repeats refuses the list, whether the key is
    /// trusted or not, and 2 signatures are by 1 signer when [`signer_id`] gives their keys 1 name.
    fn read<S: AsRef<[u8]>>(signatures: &[S], trusted: &'k [KeyLine]) -> Result<Self, Reason> {
        let mut signers = Vec::with_capacity(signatures.len());
        let mut list = Self {
            by_trusted_keys: Vec::with_capacity(signatures.len()),
            has_untrusted_key: false,
        };
        for (index, armored) in signatures.iter().enumerate() {
            let blob = Blob::read(armored.as_ref())?;
            let signer = signer_id(&blob.key);
            if signers.contains(&signer) {
                return Err(Reason::DuplicateSigner);
            }
            signers.push(signer);
            let key = verify::trusted_key(trusted, &blob.key);
            match key {
                Some(key) => list.by_trusted_keys.push((index, blob, key)),
                None => list.has_untrusted_key = true,
            }
        }
        Ok(list)
    }
}

/// The name of the secret behind the wire form of a key, as `signerID` of `pkg/sshsig` writes it, so that 2 keys have 1
/// name exactly when Go counts them as 1 signer (sshsig.md, "Verifying a list of signatures").
///
/// It reads the type, then the point of an Ed25519 key or the curve and the point of an ECDSA key, and nothing else:
/// no cap on the length, no check of the curve or the point, and no look at what follows or at a FIDO key's
/// application string. That is deliberate. A signature by a key that nobody trusts is checked for being a repeat before
/// anything else about its key, so a key that [`KeyLine`] would refuse, such as a FIDO twin with a long application
/// string, must still be named as its twin, or an attacker could append it to split the verdict from Go's. The curve and
/// the point are joined as Go joins them, so that a key and its twin are equal here exactly when they are equal there.
/// Every other wire form, which includes a key that is cut short, is its own name.
fn signer_id(key: &[u8]) -> Vec<u8> {
    secret_of(key).unwrap_or_else(|| [b"blob:".as_slice(), key].concat())
}

/// The name that [`signer_id`] gives a key by its fields, or `None` when the key is not named by them.
fn secret_of(key: &[u8]) -> Option<Vec<u8>> {
    let mut rest = key;
    let type_name = std::str::from_utf8(wire::read_string(&mut rest)?).ok()?;
    // Every type is named, so that a type added later does not compile until it is read here.
    match KeyType::from_name(type_name)? {
        KeyType::Ed25519 | KeyType::SkEd25519 => {
            Some([b"ed25519:".as_slice(), wire::read_string(&mut rest)?].concat())
        }
        KeyType::EcdsaP256 | KeyType::EcdsaP384 | KeyType::EcdsaP521 | KeyType::SkEcdsaP256 => {
            let curve = wire::read_string(&mut rest)?;
            let point = wire::read_string(&mut rest)?;
            Some([b"ecdsa:".as_slice(), curve, b":", point].concat())
        }
        KeyType::Rsa => None,
    }
}
