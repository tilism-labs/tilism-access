//! Step 6 of `follow`: the grants entries, read in runs, and the base that each run that passes gives its server
//! (signer.md, "`follow`" and "Bundles").
//!
//! The entries are grouped by the namespace of their signatures, which the armor gives before any verification, because
//! bundle.md forbids decoding an object to choose its keys. A `tlmaccess-grants` entry starts a run and each
//! `tlmaccess-grants-delegated` entry belongs to the run before it. A run that fails at any entry gives no base and
//! the request goes on, because a bundle with no base is shown in full, which only costs the owner a longer read. Its
//! server is not known either, since the entry that names it did not verify.

use super::Base;
use super::delegated;
use super::frame::{Entry, Kind};
use crate::KeyLine;
use crate::canonical::Object;
use crate::grants::{self, Grants};
use crate::head::BundleHead;
use crate::policy;
use crate::signed_entry::{SecondVerifier, Signed};

/// A grants document of a run that passed what is asked of it so far.
pub(super) struct Document {
    grants: Grants,
    /// The document as the canonical reader read it, which a delegated successor is compared with field by field.
    pub(super) object: Object,
    pub(super) head: BundleHead,
}

impl Document {
    /// Reads `bytes`, whose signatures have verified, as a grants document, `delegated` being whether they verified in
    /// the namespace `tlmaccess-grants-delegated`.
    pub(super) fn read(bytes: &[u8], delegated: bool) -> Option<Self> {
        let (grants, object) = Grants::read_verified(bytes).ok()?;
        if delegated {
            grants::check_delegated(grants.doc()).ok()?;
        }
        let head = BundleHead::of_signed(grants.doc().version, bytes).with_delegated(delegated);
        Some(Self {
            grants,
            object,
            head,
        })
    }

    pub(super) fn doc(&self) -> &grants::Doc {
        self.grants.doc()
    }
}

/// The base of each server that a run of `entries` gives, when `baseline` is the policy that holds the keys. A later run
/// of a server takes the place of an earlier one.
pub(super) fn read(
    baseline: &policy::Doc,
    entries: &[Entry<'_>],
    verifier: &dyn SecondVerifier,
) -> Vec<Base> {
    let admin_keys = baseline.admin_key_lines();
    let mut bases: Vec<Base> = Vec::new();
    for run in entries.chunk_by(|_, next| next.kind == Kind::Delegated) {
        let Some(base) = of_run(baseline, &admin_keys, run, verifier) else {
            continue;
        };
        match bases.iter_mut().find(|held| held.server == base.server) {
            Some(held) => *held = base,
            None => bases.push(base),
        }
    }
    bases
}

/// The last document of `run`, when every entry of the run passes.
fn of_run(
    baseline: &policy::Doc,
    admin_keys: &[KeyLine],
    run: &[Entry<'_>],
    verifier: &dyn SecondVerifier,
) -> Option<Base> {
    let (first, later) = run.split_first()?;
    let owner = owner(baseline, admin_keys, first, verifier)?;
    let last = later
        .iter()
        .try_fold(owner, |was, entry| delegated::step(&was, entry, verifier))?;
    Some(Base {
        server: last.doc().server.clone(),
        head: last.head,
    })
}

/// A run's first entry: an owner document of the baseline's tenant that at least the baseline's `admin_threshold` of its
/// admin keys signed, `admin_keys` being the baseline's. It is not held to its server's chain, because `follow` follows
/// the owner's policy chain and not each server's.
fn owner(
    baseline: &policy::Doc,
    admin_keys: &[KeyLine],
    entry: &Entry<'_>,
    verifier: &dyn SecondVerifier,
) -> Option<Document> {
    let needed = usize::try_from(baseline.admin_threshold).ok()?;
    Signed {
        verifier,
        namespace: grants::NAMESPACE,
        message: entry.document,
        signatures: &entry.signatures,
    }
    .verified(admin_keys, needed)
    .ok()?;
    let document = Document::read(entry.document, false)?;
    (document.doc().tenant == baseline.tenant).then_some(document)
}
