//! The record of an approved publish, as `sign-publish` computes it for its own request (signer.md, "The checks", step 3).
//! The app compares it with the record that `sign-host-certs` made, and the helper signs with no prompt only when they are
//! equal. `sign-host-certs` computes its record with the same [`Publish::approved_digest`], over the bundles as they were
//! before their `host_cert` was added.

use std::collections::BTreeSet;

use crate::batch::Publish;
use crate::canonical;
use crate::grants::Described;
use crate::host_cert::HostCert;
use crate::request::Context;

/// The member of a bundle that `sign-host-certs` adds after the request.
const HOST_CERT: &str = "host_cert";

/// The digest of `request` for the app to compare with its record, or `None` when no record may let the request through
/// unprompted. With a fresh record the app refuses such a request as not the one approved, and with none step 4's
/// approval runs (`Decoded::publish_digest` has the contract). That is a request that:
///
/// - carries a login certificate or the dropped keys' records, which step 3 never signs without a prompt;
/// - leaves out a certificate that the context's record holds, because the bundle of each server that the record holds a
///   certificate for must carry it, and the record of bundles cannot tell, since it cuts `host_cert`;
/// - holds a bundle that is not canonical in a way that the cut cannot read, which no bundle that decoded does.
pub(super) fn digest(
    context: &Context,
    request: &Publish<'_>,
    bundles: &[Described],
) -> Option<[u8; 32]> {
    let records = !(request.entries.is_empty() && request.record_pairs.is_empty());
    if request.login.is_some() || records || !carries_every_certificate(context, bundles) {
        return None;
    }
    let cut: Option<Vec<_>> = request
        .bundles
        .iter()
        .map(|pair| canonical::without_member(pair.message, HOST_CERT))
        .collect();
    Some(request.approved_digest(cut?))
}

/// Whether every hash of the certificate record is the certificate of some bundle of the request.
fn carries_every_certificate(context: &Context, bundles: &[Described]) -> bool {
    let carried: BTreeSet<[u8; 32]> = bundles
        .iter()
        .filter_map(|bundle| bundle.grants.doc().host_cert.as_ref())
        .map(HostCert::record_hash)
        .collect();
    context
        .certificate_record()
        .iter()
        .all(|hash| carried.contains(hash))
}
