//! The host-key pairs of `sign-publish` (signer.md, "Host-key pairs"): each names a server of the policy and its tenant, and
//! no 2 name the same server.

use std::collections::BTreeSet;

use crate::batch::Pair;
use crate::enrolment::host_key::{self, HostKey};
use crate::policy::Doc as PolicyDoc;
use crate::refusal::Refusal;
use crate::sign_publish::PublishFault;
use crate::text::Quoted;

/// Checks `pairs`, the host-key pairs of a request, against `policy`, the policy of the same request.
///
/// # Errors
///
/// [`PublishFault::HostKeyTenant`], [`PublishFault::HostKeyServer`] and [`PublishFault::DuplicateHostKey`] for a document
/// that breaks the rules, and the refusal of the host key reader for a document that it does not accept.
pub(crate) fn check(pairs: &[Pair<'_>], policy: &PolicyDoc) -> Result<Vec<HostKey>, Refusal> {
    let servers: BTreeSet<&str> = policy.hosts.members().map(|(name, _)| name).collect();
    let mut seen = BTreeSet::new();
    let mut keys = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let key = host_key::read(pair.message)?;
        let quoted = || Quoted::new(&key.host);
        if key.tenant != policy.tenant {
            return Err(Refusal::Publish(PublishFault::HostKeyTenant));
        }
        if !servers.contains(key.host.as_str()) {
            return Err(Refusal::Publish(PublishFault::HostKeyServer {
                server: quoted(),
            }));
        }
        if !seen.insert(key.host.clone()) {
            return Err(Refusal::Publish(PublishFault::DuplicateHostKey {
                server: quoted(),
            }));
        }
        keys.push(key);
    }
    Ok(keys)
}
