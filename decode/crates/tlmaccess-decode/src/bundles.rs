//! Where the decoder asks the app for the grants document that it holds for a server.
//!
//! The app cannot hand the decoder the document up front, because the server that a grants document is for is in the
//! document, which only the decoder reads. So the decoder asks, by server, after it has read the document.

use std::fmt;
use std::sync::Arc;

use crate::head::BundleHead;
use crate::refusal::Refusal;

/// The grants documents that the app keeps, 1 for each server.
pub trait BundleStore {
    /// The base that the app holds for `server`, which is the document of `follow`'s step 6 or a bundle that this Mac
    /// signed under the current baseline (signer.md, "Bundles"), or `None` when the app holds none for it.
    ///
    /// The decoder describes a document against it only when the document follows it, or replaces it as a delegated
    /// document, and describes the document in full otherwise. The app sets [`BundleHead::delegated`] when the document
    /// came in under the namespace `tlmaccess-grants-delegated` in `follow`'s step 6, and leaves it unset for a
    /// document under `tlmaccess-grants` and for a bundle that this Mac signed. The bytes do not say who signed them,
    /// so an app that cannot tell leaves it unset, which describes a replacing document in full. What the app returns
    /// is not trusted: the decoder checks it as it checks a stored policy.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when the app cannot say, which is [`Refusal::BundleStore`] for a store that fails to read. It is a
    /// refusal and never `None`, because a document that is described in full when a base exists hides what it
    /// changes.
    fn stored(&self, server: &str) -> Result<Option<BundleHead>, Refusal>;
}

/// A function of the server is a store, so that a test can pass a map's lookup.
impl<F> BundleStore for F
where
    F: Fn(&str) -> Result<Option<BundleHead>, Refusal>,
{
    fn stored(&self, server: &str) -> Result<Option<BundleHead>, Refusal> {
        self(server)
    }
}

/// The store that a [`Context`](crate::Context) holds, which a context prints without its contents.
#[derive(Clone)]
pub(crate) struct Bundles(Arc<dyn BundleStore>);

impl Bundles {
    pub(crate) fn new(store: Arc<dyn BundleStore>) -> Self {
        Self(store)
    }

    pub(crate) fn stored(&self, server: &str) -> Result<Option<BundleHead>, Refusal> {
        self.0.stored(server)
    }
}

impl fmt::Debug for Bundles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Bundles")
    }
}
