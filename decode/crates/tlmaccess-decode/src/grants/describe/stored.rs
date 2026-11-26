//! The grants document that the app holds for a server, checked before a grants document is compared with it, and the
//! rule of when it is that document's base.

use super::explain::{Against, NoBase, Relation};
use super::refuse;
use crate::grants::{Doc, Grants, NAMESPACE};
use crate::head::BundleHead;
use crate::refusal::{Refusal, StoredFault};

/// A stored grants document that has been held to what the head says it is, and to being of the tenant and the server
/// that a document is for.
pub(super) struct Stored<'a> {
    head: &'a BundleHead,
    grants: Grants,
}

impl<'a> Stored<'a> {
    /// Opens `head` as the stored document of `server` of `tenant`: its document must be no longer than a document may
    /// be, hash to its hash, be a grants document that the reader accepts, be at its version, and be for that tenant and
    /// server, since 1 chain has 1 of each (bundle.md, "Version, chain and hash"). The app was asked for the document of
    /// `server`, so a document of another server is an app that mixed its documents up, and bytes that are not what the
    /// app says they are would describe the wrong change or judge the wrong server.
    pub(super) fn open(head: &'a BundleHead, tenant: &str, server: &str) -> Result<Self, Refusal> {
        head.check_document().map_err(Refusal::StoredBundle)?;
        let grants = Grants::read(NAMESPACE, head.document()).map_err(|fault| {
            refuse(fault, |fault| {
                Refusal::StoredBundle(StoredFault::Grants(fault))
            })
        })?;
        let doc = grants.doc();
        head.check_version(doc.version)
            .map_err(Refusal::StoredBundle)?;
        if doc.tenant != tenant || doc.server != server {
            return Err(Refusal::StoredBundle(StoredFault::Subject));
        }
        Ok(Self { head, grants })
    }

    pub(super) fn doc(&self) -> &Doc {
        self.grants.doc()
    }

    pub(super) fn into_grants(self) -> Grants {
        self.grants
    }

    /// How `next` stands against this document as its base (signer.md, "Bundles"), and the only place that decides it.
    /// The document is `next`'s base when `next` names it as its `previous`, or when it is a delegated document with
    /// `next`'s version and `previous`, because a host then takes `next` in its place: a delegated document is replaced
    /// by an owner document that follows the same one, and only then does a host take a document at its applied version
    /// (bundle.md, "Version, chain and hash"). The bytes of the stored document do not say who signed it, so the app's
    /// word that it is delegated ([`BundleHead::delegated`]) decides, and an owner document there is no base: a host may
    /// have been put back on the delegated document that `next` replaces, so a description against the owner document
    /// could show less than `next` applies. Any other document is not what a host goes from either, so `next` is
    /// described in full and never against an older document that may hide what it restores.
    pub(super) fn against(&self, next: &Doc) -> Against<'_> {
        let base = self.doc();
        let stored = base.version;
        if self.head.is_named_by(next.previous.as_deref()) {
            Against::Compared {
                base,
                relation: Relation::Follows,
            }
        } else if !shares_place(base, next) {
            Against::InFull(NoBase::Unrelated { stored })
        } else if self.head.delegated() {
            Against::Compared {
                base,
                relation: Relation::Replaces,
            }
        } else {
            Against::InFull(NoBase::Owner { stored })
        }
    }
}

/// Whether `next` has `base`'s version and its `previous`, which is the place of 1 document in a server's chain. A first
/// document has no `previous`, and 2 of them are no 1 place.
fn shares_place(base: &Doc, next: &Doc) -> bool {
    next.previous.is_some() && next.previous == base.previous && next.version == base.version
}
