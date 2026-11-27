//! What a successful decode gives the helper: the owner's description and the bytes to sign.

use crate::KeyLine;
use crate::description::Description;
use crate::head::{BundleHead, PolicyHead};
use crate::sign_host_certs::HostCerts;

/// One signature the helper makes if the owner approves. Only the decoder makes one, so its bytes are always the ones
/// it described.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ToSign {
    namespace: Option<&'static str>,
    bytes: Vec<u8>,
}

impl ToSign {
    pub(crate) fn new(namespace: Option<&'static str>, bytes: Vec<u8>) -> Self {
        Self { namespace, bytes }
    }

    /// The SSHSIG namespace of [`ToSign::bytes`], which is always an entry of the namespace table, or `None` for
    /// certificate bytes.
    #[must_use]
    pub fn namespace(&self) -> Option<&'static str> {
        self.namespace
    }

    /// Exactly the bytes the key signs: an SSHSIG preimage with the message left out, or the to-be-signed bytes of a
    /// certificate.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// An agent's key that a policy brings in: the agent's name and the key line that the policy gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AgentKey {
    name: String,
    line: String,
}

impl AgentKey {
    pub(crate) fn new(name: &str, key: &KeyLine) -> Self {
        Self {
            name: name.to_owned(),
            line: key.line(),
        }
    }

    /// The agent's name, as the policy spells it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The key line of the policy, which [`KeyLine::parse`] accepts. Its wire form is what the pairing code binds
    /// (agentdoc.md, "The pairing code").
    #[must_use]
    pub fn line(&self) -> &str {
        &self.line
    }
}

/// A request that decoded fully, so the helper may show [`Decoded::description`] and, once the owner approves, sign
/// [`Decoded::to_sign`]. [`crate::decode`] is the only way to get one.
///
/// Nothing in it is a decision: the helper still applies its own state rules and its rate limit before it asks the
/// owner.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Decoded {
    description: Description,
    to_sign: Vec<ToSign>,
    policy: Option<(PolicyHead, String)>,
    bundles: Vec<(String, BundleHead)>,
    publish_digest: Option<[u8; 32]>,
    host_certs: Option<HostCerts>,
    agent_keys: Vec<AgentKey>,
}

impl Decoded {
    /// A request that signs 1 thing.
    pub(crate) fn single(description: Description, to_sign: ToSign) -> Self {
        Self {
            description,
            to_sign: vec![to_sign],
            policy: None,
            agent_keys: Vec::new(),
            bundles: Vec::new(),
            publish_digest: None,
            host_certs: None,
        }
    }

    /// The same request, which also tells the app what to store as the policy once the signature is made, and the
    /// `tenant` of the document that the head holds, which the caller read from that document. Only the describer of
    /// policy documents and the describer of a publish call it. The head and its tenant are 1 field, so that
    /// [`Decoded::policy_tenant`] is `Some` exactly when [`Decoded::policy_head`] is.
    pub(crate) fn with_policy_head(mut self, head: PolicyHead, tenant: &str) -> Self {
        self.policy = Some((head, tenant.to_owned()));
        self
    }

    /// The same request, which also names the agent keys that its policy brings in. Only the describer of policy
    /// documents and the describers of the publishes, whose pair is a policy, call it.
    pub(crate) fn with_agent_keys(mut self, keys: Vec<AgentKey>) -> Self {
        self.agent_keys = keys;
        self
    }

    /// The same request, which also tells the app what to store as the grants document of `server` once the signature is
    /// made. Only the describer of grants documents and the describer of a publish call it.
    pub(crate) fn with_bundle_head(mut self, server: &str, head: BundleHead) -> Self {
        self.bundles.push((server.to_owned(), head));
        self
    }

    /// A request that signs the documents of a batch under 1 description, in the order of the helper's answer. The
    /// describer of the batch then adds the heads that the app stores.
    pub(crate) fn batch(description: Description, to_sign: Vec<ToSign>) -> Self {
        Self {
            description,
            to_sign,
            policy: None,
            agent_keys: Vec::new(),
            bundles: Vec::new(),
            publish_digest: None,
            host_certs: None,
        }
    }

    /// The same request, which also tells the app the digest of the documents that a later `sign-publish` is compared
    /// with (see [`Decoded::publish_digest`]).
    pub(crate) fn with_publish_digest(mut self, digest: [u8; 32]) -> Self {
        self.publish_digest = Some(digest);
        self
    }

    /// What the owner reads before approving.
    #[must_use]
    pub fn description(&self) -> &Description {
        &self.description
    }

    /// In the order of the signatures in the helper's answer. 1 item for `sign`, and more for the batch subcommands.
    #[must_use]
    pub fn to_sign(&self) -> &[ToSign] {
        &self.to_sign
    }

    /// For a policy document, the head that the app stores as the new baseline once the signature is made: the version
    /// that the document says, the hash of the bytes the key signs, and those bytes. It is `None` for every other
    /// request. The app checks it against the head it holds before it signs (no policy goes back to a lower version).
    #[must_use]
    pub fn policy_head(&self) -> Option<&PolicyHead> {
        self.policy.as_ref().map(|(head, _)| head)
    }

    /// The `tenant` of the document that [`Decoded::policy_head`] holds, so that the app parses no policy to add the
    /// tenant to its held tenants ([`crate::Context::with_held_tenants`]). It is `Some` exactly when the head is. The
    /// app adds it with the store of the head, except for a version 1 that the helper signed with no baseline before
    /// it, which is the 1 baseline that the held tenants leave out. The rule is on `Decoded::policy_tenant` of the
    /// `tlmaccess-decode-ffi` crate, which is the type that the app reads.
    #[must_use]
    pub fn policy_tenant(&self) -> Option<&str> {
        self.policy.as_ref().map(|(_, tenant)| tenant.as_str())
    }

    /// For a policy that the request signs or approves, each agent whose key the policy adds or replaces against the
    /// stored policy, by name. That is the policy of `sign --message-stdin`, of `sign-first-publish`, of `sign-publish`
    /// and of `sign-host-certs`. With no stored policy, at any version, that is every agent. An agent whose key the
    /// policy keeps, and an agent that it removes, are not here. The app asks the owner for each one's pairing code
    /// before it signs (signer.md, "An agent's key"), and for `sign-host-certs` it asks at that approval, because the
    /// `sign-publish` that follows may be signed with no prompt. It is empty for every other request, and for a policy
    /// that adds no agent key.
    #[must_use]
    pub fn agent_keys(&self) -> &[AgentKey] {
        &self.agent_keys
    }

    /// For each grants document of the request, in the order that the request had them, its server and the head that the
    /// app stores for that server once the signature is made: the version that the document says, the hash of the bytes
    /// the key signs, and those bytes. A request with no grants document has none, a `sign` of 1 has 1, and a publish
    /// has 1 for each server that it carries a document for, and never 2 for 1 server. The server is the document's
    /// own, because only the decoder reads it. The app checks each head against the one it holds for that server before
    /// it signs (no grants document goes back to a lower version, or changes at its own version).
    #[must_use]
    pub fn bundle_heads(&self) -> &[(String, BundleHead)] {
        &self.bundles
    }

    /// The same request, which also tells the app what it keeps of a `sign-host-certs` request.
    pub(crate) fn with_host_certs(mut self, host_certs: HostCerts) -> Self {
        self.host_certs = Some(host_certs);
        self
    }

    /// For a `sign-host-certs`, the nonce, the expiry, the certificates' hashes and the digest line that the app keeps
    /// or answers with (see [`HostCerts`]). `None` for every other request.
    #[must_use]
    pub fn host_certs(&self) -> Option<&HostCerts> {
        self.host_certs.as_ref()
    }

    /// For a `sign-publish` and a `sign-host-certs`, the digest that the helper's approved-publish record holds and that
    /// a later `sign-publish` is compared with (signer.md, "`sign-publish`", step 3): the SHA-256 of the policy pair, the
    /// bundles and the host-key pairs, as the chunks of the request framed them, lengths included and in the order they
    /// came. A bundle is its canonical bytes with its `host_cert` left out, and it has no preimage in the record. So the
    /// record that `sign-host-certs` makes, from the bundles that its request carries, is the digest that `sign-publish`
    /// computes for the publish that follows, once that publish has added the certificates. It is `None` for every
    /// other request, and for a `sign-publish` that step 3 never signs with no prompt: one that carries a login
    /// certificate, because step 3 signs with no prompt only a request that "carries no login certificate", and one that
    /// leaves out a certificate that the certificate record holds ([`crate::Context::with_certificate_record`]),
    /// because step 3 signs with no prompt only a request whose bundle for each certified server carries that
    /// certificate.
    ///
    /// The app decides whether a record is fresh, and what follows from `None` depends on that. When it holds a fresh
    /// record, `None` and any digest but the record's are a mismatch, which step 3 refuses with `refusing a publish that
    /// is not the one approved`, so the owner gets no second prompt. When it holds no fresh record, step 4's approval
    /// runs whatever this returns.
    #[must_use]
    pub fn publish_digest(&self) -> Option<&[u8; 32]> {
        self.publish_digest.as_ref()
    }
}
