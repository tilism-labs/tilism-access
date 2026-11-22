//! The host certificate of a grants document: the key that it certifies, or the word that the host keeps the certificate it
//! has. The certificate's signature, window and names are the host's to check, and the reader does not read them, so the
//! key is the 1 thing that the owner is shown (bundle.md, "Host certificates").

use super::report::{Kind, Report};
use crate::KeyLine;
use crate::change::{Action, Shown, push_single, which_differ};
use crate::grants::{Doc, HostCert};
use crate::show::key;
use crate::text::Text;

/// What the change sentence calls the key that a host certificate certifies.
const KEY_LABEL: &str = "host certificate key";

/// Writes a row when the certified key is added, removed or changed, and a row when the document starts or stops telling
/// the host to keep the certificate it has.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    push_single(
        report,
        Kind::HostCertificate,
        KEY_LABEL,
        old.host_cert.as_ref(),
        new.host_cert.as_ref(),
    );
    report.name_key_changes(
        Kind::HostCertificate,
        KEY_LABEL,
        &certified(old),
        &certified(new),
    );
    let action = match (old.host_cert_keep, new.host_cert_keep) {
        (false, true) => Action::Added,
        (true, false) => Action::Removed,
        _ => return,
    };
    report.push(
        Kind::HostCertificate,
        action,
        "host certificate kept",
        kept(),
    );
}

/// What a document that keeps the host's certificate says to the host.
pub(super) fn kept() -> Text {
    Text::fixed("the host keeps serving the certificate it has")
}

/// The key that the document's host certificate certifies, as a list of at most 1 key.
fn certified(doc: &Doc) -> Vec<KeyLine> {
    doc.host_cert.iter().map(|cert| cert.key.clone()).collect()
}

impl Shown for HostCert {
    fn show(&self) -> Text {
        key(&self.key)
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        // The bytes of the certificate are what the certificate record holds it to, and the owner is shown the key. The key
        // ID is the server's name, which `sign-publish` holds to the bundle's server.
        let Self {
            key,
            key_id: _,
            to_sign: _,
            signature_field: _,
        } = self;
        which_differ([("key", key.identity() != old.key.identity())])
    }
}
