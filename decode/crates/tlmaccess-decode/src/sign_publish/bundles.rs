//! The bundles of `sign-publish` and `sign-host-certs` (signer.md, "Bundles" and "The bundle tie"): each tied to the policy
//! of the same request, for a distinct server of it, and described against its base or in full. `sign-publish` also holds
//! a `host_cert` to the certificate record of `sign-host-certs`, and `sign-host-certs` refuses one, so each calls
//! [`decode_all`] for the checks that both make.

use std::collections::BTreeSet;

use crate::batch::Pair;
use crate::grants::{self, Described, Under};
use crate::host_cert::HostCert;
use crate::policy::Doc as PolicyDoc;
use crate::refusal::Refusal;
use crate::request::Context;
use crate::sign_publish::PublishFault;
use crate::sshsig;
use crate::text::Quoted;

/// Checks `pairs`, the bundle pairs of a `sign-publish`, against `policy`, the policy of the same request after
/// `baseline`, and holds each `host_cert` to the certificate record of the context.
///
/// # Errors
///
/// [`PublishFault::HostCertNotRecorded`], [`PublishFault::HostCertSignature`] and [`PublishFault::HostCertServer`] for a
/// `host_cert` that the record does not hold, and the refusals of [`decode_all`].
pub(super) fn check(
    context: &Context,
    pairs: &[Pair<'_>],
    policy: &PolicyDoc,
    baseline: Option<&PolicyDoc>,
) -> Result<Vec<Described>, Refusal> {
    let messages: Vec<&[u8]> = pairs.iter().map(|pair| pair.message).collect();
    let bundles = decode_all(context, &messages, policy, baseline)?;
    for bundle in &bundles {
        if let Some(cert) = &bundle.grants.doc().host_cert {
            held_to_record(context, &bundle.grants.doc().server, cert)?;
        }
    }
    Ok(bundles)
}

/// Decodes `messages`, the bundles of a request, and ties each to `policy`, the policy of the same request, which
/// follows `baseline`, or none for a first publish. Each is described under that change, so that a login that the
/// policy's change brings is the policy's headline alone. The count comes first, so that a request of more bundles than
/// the policy has servers costs no decoding.
///
/// # Errors
///
/// [`PublishFault::TooManyBundles`] and [`PublishFault::DuplicateBundle`] for the rules of the request, and the refusal of
/// the grants reader and of the bundle tie for a document that breaks them.
pub(crate) fn decode_all(
    context: &Context,
    messages: &[&[u8]],
    policy: &PolicyDoc,
    baseline: Option<&PolicyDoc>,
) -> Result<Vec<Described>, Refusal> {
    let servers = policy.hosts.len();
    if messages.len() > servers {
        return Err(Refusal::Publish(PublishFault::TooManyBundles {
            bundles: messages.len(),
            servers,
        }));
    }
    let mut seen = BTreeSet::new();
    let mut bundles = Vec::with_capacity(messages.len());
    for message in messages {
        let grants = grants::read_bundle(message)?;
        let server = grants.doc().server.clone();
        if !seen.insert(server.clone()) {
            return Err(Refusal::Publish(PublishFault::DuplicateBundle {
                server: Quoted::new(&server),
            }));
        }
        let under = Under::Change {
            next: policy,
            baseline,
        };
        bundles.push(grants::describe_under(context, grants, message, under)?);
    }
    Ok(bundles)
}

/// Holds `cert`, the host certificate of the bundle for `server`, to the certificate record: the hash of its bytes to sign,
/// recomputed from the certificate, is in the record, its signature verifies under the key of this call, and its key ID
/// is `server`, which is the name that the host certificate table gives the key ID, so that a certificate that the helper
/// signed for 1 server never goes into the bundle of another.
fn held_to_record(context: &Context, server: &str, cert: &HostCert) -> Result<(), Refusal> {
    if !context.certificate_record().contains(&cert.record_hash()) {
        return Err(Refusal::Publish(PublishFault::HostCertNotRecorded {
            server: Quoted::new(server),
        }));
    }
    sshsig::verify_field(&context.key, &cert.signature_field, &cert.to_sign).map_err(|_| {
        Refusal::Publish(PublishFault::HostCertSignature {
            server: Quoted::new(server),
        })
    })?;
    if cert.key_id != server.as_bytes() {
        return Err(Refusal::Publish(PublishFault::HostCertServer {
            server: Quoted::new(server),
        }));
    }
    Ok(())
}
