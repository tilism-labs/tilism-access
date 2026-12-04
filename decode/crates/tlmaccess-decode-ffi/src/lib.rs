//! The `UniFFI` bindings of `tlmaccess-decode`. They hold no logic of their own: every record is a copy of what the
//! core's accessors return, and every refusal is the core's own message, including the refusal of a helper's own key
//! that is not a key line, which [`decode`] takes as the line that the app holds and parses with the core's
//! `KeyLine::parse`.
//!
//! The boundary the core keeps stays closed here. [`Decoded`] and [`ToSign`] are objects, not records: they have no
//! exported constructor and their fields are private, so the Swift that `UniFFI` generates has no memberwise
//! initializer for either, and the only way to get one from the library is [`decode`]. Swift can still subclass the
//! generated class and fake one, which `UniFFI` cannot prevent, so the app copies a [`Decoded`] into types of its own
//! before anything signs. [`Description`] and [`DetailField`] are records, because they are only shown to the owner: no
//! exported function takes one, and no signature is made from one. They map 1 for 1 onto `Description` and
//! `DetailField` of the Mac app's `AppCore` (see the adapter in the access-apps repository).

use std::fmt;
use std::panic::UnwindSafe;
use std::sync::Arc;

use tlmaccess_decode as core;
use zeroize::Zeroize;

uniffi::setup_scaffolding!();

/// 1 labelled raw field for the details view.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DetailField {
    pub label: String,
    pub value: String,
}

impl From<&core::Detail> for DetailField {
    fn from(detail: &core::Detail) -> Self {
        Self {
            label: detail.label().to_owned(),
            value: detail.value().to_owned(),
        }
    }
}

/// What the owner reads before approving. Every text in it is non-empty printable ASCII, which the core checked.
/// `headlines` are the lines at the top of the screen in the order to show them, at least 1, each 1 line with no line
/// separator, which say what changes in the owner's words and hold no free text of the documents (signer.md, "Approval
/// headlines"). `change` holds the open values, the values that the owner compares with another device, a file or an
/// earlier value, which an app shows open under the headlines, and `details` hold the rest, which an app may show
/// closed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Description {
    pub reason: String,
    pub kind: String,
    pub headlines: Vec<String>,
    pub change: Option<String>,
    pub details: Vec<DetailField>,
}

impl From<&core::Description> for Description {
    fn from(description: &core::Description) -> Self {
        Self {
            reason: description.reason().to_owned(),
            kind: description.kind().to_owned(),
            headlines: description
                .headlines()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            change: description.change().map(str::to_owned),
            details: description
                .details()
                .iter()
                .map(DetailField::from)
                .collect(),
        }
    }
}

/// 1 signature the helper makes if the owner approves: exactly the bytes the key signs, and their SSHSIG namespace, or
/// `None` for certificate bytes. Only [`decode`] makes one.
#[derive(Debug, PartialEq, Eq, uniffi::Object)]
pub struct ToSign {
    namespace: Option<String>,
    bytes: Vec<u8>,
}

#[uniffi::export]
impl ToSign {
    /// The SSHSIG namespace of [`ToSign::bytes`], or `None` for certificate bytes.
    #[must_use]
    pub fn namespace(&self) -> Option<String> {
        self.namespace.clone()
    }

    /// Exactly the bytes the key signs.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

impl From<&core::ToSign> for ToSign {
    fn from(to_sign: &core::ToSign) -> Self {
        Self {
            namespace: to_sign.namespace().map(str::to_owned),
            bytes: to_sign.bytes().to_vec(),
        }
    }
}

/// The policy that the app last signed: its version, the SHA-256 digest of its document, and the document, which are the
/// app's `PolicyHead`. The app gives 1 to [`decode`] as the baseline of the next policy, and gets 1 back on [`Decoded`]
/// for the policy it is about to sign. The core holds the rules of what a head is: its hash is 32 bytes, and it is
/// checked against its document when it is used.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyHead {
    pub version: u64,
    pub hash: Vec<u8>,
    pub document: Vec<u8>,
}

impl From<&core::PolicyHead> for PolicyHead {
    fn from(head: &core::PolicyHead) -> Self {
        Self {
            version: head.version(),
            hash: head.hash().to_vec(),
            document: head.document().to_vec(),
        }
    }
}

impl TryFrom<PolicyHead> for core::PolicyHead {
    type Error = core::Refusal;

    fn try_from(head: PolicyHead) -> Result<Self, Self::Error> {
        Self::new(head.version, &head.hash, head.document)
    }
}

/// The grants document that the app holds as the base of 1 server: its version, the SHA-256 digest of its document,
/// and the document, as [`PolicyHead`] holds a policy. The app gives 1 to [`decode`] through its [`BundleStore`], when
/// the decoder asks for the server of the grants document it is reading, and gets 1 back on [`Decoded`] for the
/// document it is about to sign. The core holds the rules of what a head is.
///
/// `delegated` is for the app to set: it is true when the document came in under the namespace
/// `tlmaccess-grants-delegated` in `follow`'s step 6, which the bytes of the document cannot say. A document that came in
/// under `tlmaccess-grants`, and a bundle that this Mac signed, is not delegated. A bundle that has the version and the
/// `previous` of a stored document replaces it only when it is delegated, and is described in full otherwise.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StoredBundle {
    pub version: u64,
    pub hash: Vec<u8>,
    pub document: Vec<u8>,
    pub delegated: bool,
}

impl From<&core::BundleHead> for StoredBundle {
    fn from(head: &core::BundleHead) -> Self {
        Self {
            version: head.version(),
            hash: head.hash().to_vec(),
            document: head.document().to_vec(),
            delegated: head.delegated(),
        }
    }
}

impl TryFrom<StoredBundle> for core::BundleHead {
    type Error = core::Refusal;

    fn try_from(head: StoredBundle) -> Result<Self, Self::Error> {
        Ok(Self::new(head.version, &head.hash, head.document)?.with_delegated(head.delegated))
    }
}

/// The grants document that the app stores for `server` once the signature is made. The server is the document's own,
/// because only the decoder reads it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SignedBundle {
    pub server: String,
    pub bundle: StoredBundle,
}

/// That the app could not read the grants document that it stored for a server. It is the 1 error that [`BundleStore`]
/// answers with: the core refuses on it, because a grants document that is described in full when a base exists hides
/// what it changes. Any other error that the foreign code throws arrives as this one.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum BundleStoreError {
    Unreadable,
}

impl fmt::Display for BundleStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the stored grants document cannot be read")
    }
}

impl From<uniffi::UnexpectedUniFFICallbackError> for BundleStoreError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Unreadable
    }
}

/// The grants documents that the app keeps, which the foreign code implements (the keychain of the Mac app). The decoder
/// asks for the document of 1 server after it has read the server out of the grants document it is asked to sign.
#[uniffi::export(with_foreign)]
pub trait BundleStore: Send + Sync {
    /// The base that the app holds for `server`, which is the document of `follow`'s step 6 or a bundle that this Mac
    /// signed under the current baseline (signer.md, "Bundles"), or `None` when the app holds none. The core describes a
    /// document against it only when the document follows it, or replaces it as a delegated document
    /// ([`StoredBundle::delegated`]), and in full otherwise.
    ///
    /// # Errors
    ///
    /// [`BundleStoreError::Unreadable`] when the app cannot read what it stored, which is a refusal and never `None`.
    fn stored(&self, server: String) -> Result<Option<StoredBundle>, BundleStoreError>;
}

/// The foreign store as the core asks for it. A failure of the store, and a head that is not 32 bytes of hash, are
/// refusals: the core never describes in full for a store that cannot answer.
struct ForeignStore(Arc<dyn BundleStore>);

impl core::BundleStore for ForeignStore {
    fn stored(&self, server: &str) -> Result<Option<core::BundleHead>, core::Refusal> {
        self.0
            .stored(server.to_owned())
            .map_err(|_| core::Refusal::BundleStore)?
            .map(core::BundleHead::try_from)
            .transpose()
    }
}

/// What the app keeps of a `sign-host-certs` request that decoded (signer.md, "`sign-host-certs`").
///
/// The decoder holds no state, so the app keeps the nonce: it refuses a request whose nonce it has seen, and spends the
/// nonce before it shows the approval. On yes it records [`Decoded::publish_digest`] with the time of the approval,
/// and `certificates` for 15 minutes, before it signs, and it answers `digest_line` and then 1 signature line for each
/// of the decoded request's `to_sign`, in order.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HostCerts {
    /// The 32 bytes of the request's nonce.
    pub nonce: Vec<u8>,
    /// The Unix second at which the request expires, which the app keeps the nonce until.
    pub expiry: i64,
    /// The SHA-256 of the bytes to sign of each certificate, in the order of `to_sign`, which is the certificate record
    /// that a `sign-publish` within 15 minutes is given.
    pub certificates: Vec<Vec<u8>>,
    /// The first line of the answer: `digest ` and 64 lower-case hexadecimal digits.
    pub digest_line: String,
}

impl From<&core::HostCerts> for HostCerts {
    fn from(host_certs: &core::HostCerts) -> Self {
        Self {
            nonce: host_certs.nonce().to_vec(),
            expiry: host_certs.expiry(),
            certificates: host_certs
                .certificates()
                .iter()
                .map(|hash| hash.to_vec())
                .collect(),
            digest_line: host_certs.digest_line().to_owned(),
        }
    }
}

/// An agent's key that a policy adds or replaces, which the owner must pair before the app signs it (agentdoc.md, "The
/// pairing code").
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AgentKey {
    /// The agent's name, as the policy spells it.
    pub name: String,
    /// The key line of the policy, whose wire form the pairing code binds.
    pub key_line: String,
}

impl From<&core::AgentKey> for AgentKey {
    fn from(key: &core::AgentKey) -> Self {
        Self {
            name: key.name().to_owned(),
            key_line: key.line().to_owned(),
        }
    }
}

/// A request that decoded fully. Only [`decode`] makes one.
#[derive(Debug, PartialEq, Eq, uniffi::Object)]
pub struct Decoded {
    description: Description,
    to_sign: Vec<Arc<ToSign>>,
    policy_head: Option<PolicyHead>,
    policy_tenant: Option<String>,
    agent_keys: Vec<AgentKey>,
    bundle_heads: Vec<SignedBundle>,
    publish_digest: Option<Vec<u8>>,
    host_certs: Option<HostCerts>,
}

#[uniffi::export]
impl Decoded {
    /// What the owner reads before approving.
    #[must_use]
    pub fn description(&self) -> Description {
        self.description.clone()
    }

    /// In the order of the signatures in the helper's answer.
    #[must_use]
    pub fn to_sign(&self) -> Vec<Arc<ToSign>> {
        self.to_sign.clone()
    }

    /// For a policy document, the head that the app stores as the policy once the signature is made, and `None` for every
    /// other request.
    #[must_use]
    pub fn policy_head(&self) -> Option<PolicyHead> {
        self.policy_head.clone()
    }

    /// The `tenant` of the document that [`Decoded::policy_head`] holds, and `Some` exactly when that is, so that the
    /// app parses no policy to add a held tenant (see `held_tenants` of [`decode`]).
    ///
    /// This is the 1 statement of which stores add a held tenant. The app adds the tenant in the same step as every
    /// store of a baseline or an anchor: of the head of a `sign-recovery-publish`, a `sign-move-publish` or a
    /// `sign-publish`, of a version that [`follow`] or [`follow_anchor`] took, and of an anchor. It adds none for a
    /// version 1 that the helper signed with no baseline before it, because that is the 1 baseline that the held
    /// tenants leave out (signer.md, "Notation"), and it is stored as [`BaselineOrigin::Signed`] with `before: None`. A
    /// `sign-first-publish` signs one, and so does a plain `sign --message-stdin` of a version 1 when nothing is
    /// stored, which signer.md allows because it is the helper's own signed version 1. The Mac app always gives
    /// `seal_pub`, with which a plain `sign` of a policy is refused, so it stores only the first of the 2.
    #[must_use]
    pub fn policy_tenant(&self) -> Option<String> {
        self.policy_tenant.clone()
    }

    /// For a policy that the request signs or approves, each agent whose key the policy adds or replaces against the
    /// stored policy, by name, and every agent when nothing is stored. That is the policy of `sign --message-stdin`, of
    /// `sign-first-publish`, of `sign-publish` and of `sign-host-certs`. The app asks the owner for the pairing code of
    /// each before it signs, and for `sign-host-certs` at that approval, because the `sign-publish` that follows may be
    /// signed with no prompt. Empty for every other request.
    #[must_use]
    pub fn agent_keys(&self) -> Vec<AgentKey> {
        self.agent_keys.clone()
    }

    /// For each grants document of the request, in the order that the request had them, its server and the head that the
    /// app stores for that server once the signature is made. A publish has 1 for each server that it carries a grants
    /// document for, and never 2 for 1 server, and a request with no grants document has none.
    #[must_use]
    pub fn bundle_heads(&self) -> Vec<SignedBundle> {
        self.bundle_heads.clone()
    }

    /// For a `sign-publish` and a `sign-host-certs`, the 32 bytes that the helper's record of an approved publish holds
    /// and that a later `sign-publish` is compared with: the SHA-256 of the policy pair, the bundles with their
    /// `host_cert` left out, and the host-key pairs of the request, as the chunks framed them. `None` for every other
    /// request, for a publish that carries a login certificate, and for a publish that leaves out a certificate that the
    /// certificate record holds, because signer.md, "The checks", step 3 signs with no prompt only a request that "carries
    /// no login certificate" and whose bundles carry every certified server's certificate.
    ///
    /// With a fresh record, `None` and any digest but the record's are a mismatch, which step 3 refuses with `refusing a
    /// publish that is not the one approved`, so the owner gets no second prompt. With no fresh record, step 4's approval
    /// runs whatever this returns.
    #[must_use]
    pub fn publish_digest(&self) -> Option<Vec<u8>> {
        self.publish_digest.clone()
    }

    /// For a `sign-host-certs`, what the app keeps and answers with, and `None` for every other request.
    #[must_use]
    pub fn host_certs(&self) -> Option<HostCerts> {
        self.host_certs.clone()
    }
}

impl From<&core::Decoded> for Decoded {
    fn from(decoded: &core::Decoded) -> Self {
        Self {
            description: Description::from(decoded.description()),
            to_sign: decoded
                .to_sign()
                .iter()
                .map(|to_sign| Arc::new(ToSign::from(to_sign)))
                .collect(),
            policy_head: decoded.policy_head().map(PolicyHead::from),
            policy_tenant: decoded.policy_tenant().map(str::to_owned),
            agent_keys: decoded.agent_keys().iter().map(AgentKey::from).collect(),
            bundle_heads: decoded
                .bundle_heads()
                .iter()
                .map(|(server, head)| SignedBundle {
                    server: server.clone(),
                    bundle: StoredBundle::from(head),
                })
                .collect(),
            publish_digest: decoded.publish_digest().map(|digest| digest.to_vec()),
            host_certs: decoded.host_certs().map(HostCerts::from),
        }
    }
}

/// Which of the device's keys a call uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum KeyRole {
    Admin,
    Read,
}

impl From<KeyRole> for core::KeyRole {
    fn from(role: KeyRole) -> Self {
        match role {
            KeyRole::Admin => Self::Admin,
            KeyRole::Read => Self::Read,
        }
    }
}

/// The helper subcommands that read stdin.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Subcommand {
    Sign {
        message_stdin: bool,
    },
    /// `sign-publish`: the chunks of a publish after the first. Its stdin is read to [`batch_stdin_limit`] bytes.
    SignPublish,
    /// `sign-first-publish`: the same chunks, for a tenant's first publish, which no stored policy precedes. Its stdin is
    /// read to [`batch_stdin_limit`] bytes. A policy of a held tenant (`held_tenants` of [`decode`]) is refused before any
    /// prompt.
    ///
    /// In 1 step with the store of the baseline, and before it answers any signature line, the app checks again that the
    /// policy's tenant is still none of its held tenants and that it still holds no anchor and no baseline, and
    /// otherwise refuses and stores nothing. It stores the answer's policy head as [`BaselineOrigin::Signed`] with
    /// `before: None` and `matched: false`, and does not add the tenant to its held tenants, because that baseline is
    /// the 1 that they leave out (signer.md, "Notation").
    SignFirstPublish,
    /// `sign-recovery-publish`: the 4 chunks of `sign-first-publish` and the chunk of the policy's signatures, and nothing
    /// after it. Its stdin is read to [`recovery_stdin_limit`] bytes. It needs the admin key, no anchor, no `policy` or an
    /// unmatched [`BaselineOrigin::Recovery`] or [`BaselineOrigin::Move`] with its origin, and a `second_verifier` of
    /// [`decode`], because without one it refuses with `CannotVerify`.
    ///
    /// The app keeps these parts of signer.md's step 2 of "`sign-recovery-publish`", which [`decode`] cannot see. It
    /// refuses the call while another `sign-recovery-publish`, a `sign-move-publish`, a `read-token` or a
    /// `sign-first-publish` is open. It checks again, in 1 step with the store of the baseline and before it answers any
    /// signature line, that it holds no anchor and the baseline it held when the call started, still unmatched. It then
    /// stores the decoded head as [`BaselineOrigin::Recovery`] with `matched: false`, in place of any unmatched recovery
    /// baseline and at whatever version, which its no-downgrade rule must allow because nothing verified the baseline
    /// that it replaces. In that same step it drops every grants base that it holds, because each was verified under the
    /// keys of the baseline that this one replaces (signer.md, "Notation"), and adds the answer's
    /// [`Decoded::policy_tenant`] to its held tenants.
    SignRecoveryPublish,
    /// `sign-host-certs`: the request line, the chunks of the publish that follows and the host certificates. Its stdin is
    /// read to [`batch_stdin_limit`] bytes. A request of another version is [`DecodeError::UnknownCommand`].
    SignHostCerts,
    /// `sign-move-publish`: the 4 chunks of the pair, the chunk of the head that the policy follows and the chunk of OLD's
    /// signatures over the policy. Its stdin is read to [`move_stdin_limit`] bytes. It needs the admin key, a
    /// `second_verifier`, no anchor, and either no `policy` or one whose `baseline_origin` is an unmatched
    /// [`BaselineOrigin::Recovery`] or [`BaselineOrigin::Move`]. The answer signs the policy and the key list.
    ///
    /// The rest is the app's (signer.md, "`sign-move-publish`", step 2). It refuses the call while another
    /// `sign-move-publish`, a `sign-recovery-publish`, a `read-token` or a `sign-first-publish` is open, and refuses each
    /// of those 4 while a `sign-move-publish` is open. On yes it checks again, in 1 step with the store, that it holds no
    /// anchor and the same baseline as when the call started, still unmatched, and otherwise refuses and stores nothing.
    /// It then stores the answer's policy head as [`BaselineOrigin::Move`] with `matched: false`, in place of what it
    /// held and at whatever version, which its no-downgrade rule must allow, and drops every grants base that it holds,
    /// because each was verified under the keys of the baseline that the store replaces (signer.md, "Notation"), and
    /// adds the answer's [`Decoded::policy_tenant`] to its held tenants in that same step. It answers no signature line
    /// unless the store succeeded.
    SignMovePublish,
    /// `sign-record`: the `tlmaccess-revoke-owner` preimage, the owner's record, and 1 chunk for each distinct ID of
    /// the record's `retire`, in the order of first naming, each the canonical bytes of the record that hashes to that
    /// ID. Its stdin is read to [`sign_record_stdin_limit`] bytes, and the app sends at most 256 named records. It
    /// needs the admin key and the `policy` that this Mac last signed, and reads no `bundles`, `second_verifier` or
    /// `certificate_record`. The answer is 1 [`ToSign`] of the preimage, in `tlmaccess-revoke-owner`, after a
    /// description that headlines every entry that a retire in the record ends.
    ///
    /// Unlike the other subcommands that the baseline refuses, it reads its framing before it holds the baseline, so a
    /// badly framed request is refused as `bad sign-record framing` and a framed one on an unmatched recovery or move
    /// baseline as `refusing to sign: unconfirmed baseline` (signer.md, "`sign-record`", steps 1 to 3). Every later
    /// refusal starts `refusing to sign this record`.
    SignRecord,
    /// `forget-first-publish <hash>`: `hash` is the argument as the app was given it, and stdin is not read. The answer has
    /// nothing to sign. Only a version 1 held as [`BaselineOrigin::Signed`] with `before: None` is forgotten, and a
    /// version 1 held with a `before` is refused, because its tenant is held. When the app clears its baseline on yes, it
    /// drops every grants base that it holds in the same step, because each was verified under the keys of the baseline
    /// that it clears (signer.md, "Notation"), and removes no held tenant.
    ForgetFirstPublish {
        hash: String,
    },
}

impl From<Subcommand> for core::Subcommand {
    fn from(subcommand: Subcommand) -> Self {
        match subcommand {
            Subcommand::Sign { message_stdin } => Self::Sign { message_stdin },
            Subcommand::SignPublish => Self::SignPublish,
            Subcommand::SignFirstPublish => Self::SignFirstPublish,
            Subcommand::SignRecoveryPublish => Self::SignRecoveryPublish,
            Subcommand::SignHostCerts => Self::SignHostCerts,
            Subcommand::SignMovePublish => Self::SignMovePublish,
            Subcommand::SignRecord => Self::SignRecord,
            Subcommand::ForgetFirstPublish { hash } => Self::ForgetFirstPublish { hash },
        }
    }
}

/// Why the decoder will not describe a request. The helper signs nothing and shows no prompt. [`follow_on`] refuses
/// with it too, after the owner has said yes to a `sign-host-certs`, and its contract says what the helper does then.
///
/// `message` is the line the core writes for the refusal, which clips and escapes any text from the input, so it is safe
/// to show. Every refusal but 1 is [`DecodeError::Refused`], because the signer protocol gives a helper's refusals 1
/// status (any non-zero) and puts the reason on stderr, so nothing downstream branches on which refusal it was. The 1
/// other, [`DecodeError::UnknownCommand`], is the one that the protocol gives status 2.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum DecodeError {
    Refused {
        message: String,
    },
    /// The core's `Refusal::UnknownCommand`: a request of a version that this decoder does not implement. The signer
    /// protocol answers it `unknown command` with exit status 2, which is how its caller learns to fall back, so the app
    /// exits 2 on it and 1 on [`DecodeError::Refused`].
    UnknownCommand,
    /// A step of [`open_seal`] that could not run, which is no verdict on the seal: the seal key's agreement failed or
    /// answered other than 32 bytes, the app's own seal key does not parse, or the decoder read a field that its own
    /// schema lacks, which is a bug of the decoder and no fault of the seal. `message` starts `cannot open this
    /// seal: `. The app exits 1 on it and writes `message` to stderr, which signer.md's "Answers" makes "any other
    /// failure". It must never read as the refusal `Seal`, because `tilism` cancels the invite after `Seal`.
    CannotRun {
        message: String,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { message } | Self::CannotRun { message } => f.write_str(message),
            Self::UnknownCommand => f.write_str(&core::Refusal::UnknownCommand.to_string()),
        }
    }
}

impl From<&core::Refusal> for DecodeError {
    fn from(refusal: &core::Refusal) -> Self {
        match refusal {
            core::Refusal::UnknownCommand => Self::UnknownCommand,
            other => Self::Refused {
                message: other.to_string(),
            },
        }
    }
}

/// Decodes what a helper call is asked to sign, from the raw bytes of its stdin. It is the core's `decode`, with the
/// own key parsed by the core's `KeyLine::parse` first: see there for what it refuses.
///
/// `own_key` is the OpenSSH key line of the key this call signs with, the line the app holds for it. The core signs a
/// certificate only when that key is the certificate's signature key.
///
/// `now` is the clock of this call in whole Unix seconds, which the core reads as the time. This library reads no clock
/// of its own, so the app passes its system clock in production, and a test passes the clock of the case that it runs.
/// A `now` before 1970 is refused as `Refusal::Clock` before anything else runs.
///
/// `policy` is the app's baseline, whether this Mac signed it or [`follow`] or [`follow_anchor`] took it, or `None`
/// when it holds none. The app passes its stored baseline whatever its origin, because `sign-first-publish` refuses
/// only while a baseline is given. The core describes a policy document as the change against it, and refuses a
/// `policy` that is not what its hash and version say.
///
/// `baseline_origin` is how the app came to hold `policy` (the `origin` of its stored [`Baseline`]). It is given exactly
/// when `policy` is, and a call with only 1 of them is refused before anything is decoded. `forget-first-publish`
/// forgets only a recovery or move baseline, matched or not, or a version 1 held as [`BaselineOrigin::Signed`] with no
/// `before` that no `follow` has matched, which is the baseline that `sign-first-publish` stores. It refuses one that
/// `follow` took, from the coordinator or from an anchor, and a version 1 held with a `before`, whose tenant is held.
/// While it is [`BaselineOrigin::Recovery`] or [`BaselineOrigin::Move`] with `matched` false, every subcommand but
/// `forget-first-publish`, [`Subcommand::SignRecoveryPublish`], [`Subcommand::SignMovePublish`] and
/// [`Subcommand::SignRecord`] is refused before `stdin` is read, whatever the key. [`Subcommand::SignRecord`] reads its
/// framing before the baseline, as signer.md orders its steps, and is refused after it.
///
/// `tenant` is the coordinator's ID of the tenant that this device is enrolled in, a UUID of 36 bytes in lower case, or
/// `None` when the app has none. A read or call token is signed only for the tenant of the `policy` when there is one,
/// and otherwise only for `tenant`. When both are given and differ, no token is signed, and with neither the read key
/// signs none. A first policy is refused when `tenant` is given and the policy is for another tenant.
///
/// `anchor` is the anchor that the app holds in place of a baseline, which `read-token` took from the owner, or `None`
/// when it holds none (see [`Anchor`] for what the app keeps of it). A device join is signed only for the anchor's
/// tenant, and with `None` its tenant is shown and not compared. A device join is never signed while `policy` is
/// given, because a rerun resends the stored join. With an anchor and no `policy`, a policy document and
/// `sign-first-publish` are refused, because the first baseline comes only from the anchor, by [`follow_anchor`].
///
/// `held_tenants` is the tenant of every anchor that the app has held and of every baseline that it has stored, except a
/// version 1 that the helper signed with no baseline before it (signer.md, "Notation"; [`Decoded::policy_tenant`] has
/// the rule), in any order, or empty when it has held none. `sign-first-publish` refuses a policy of a held tenant
/// before any prompt, because the chain of that tenant may hold this device's key, and so does a plain
/// `sign --message-stdin` of a version 1 policy of one. The app adds a tenant in the same step as the store that holds
/// it, and never removes one, whether an anchor lapses, `forget-first-publish` clears a baseline or a later baseline
/// replaces it. At its migration it adds the tenant of every anchor and baseline that it has stored, except a
/// [`BaselineOrigin::Signed`] baseline with no `before`, reading a baseline's tenant with [`policy_tenant`]. The app
/// keeps the held tenants, like its baseline and its anchor, where no other process of the owner's session can write
/// them (signer.md, "Notation"), because a process that could write them could empty the list and let the helper sign a
/// second version 1 of a held tenant.
///
/// `seal_pub` is the app's own `seal-pub` answer, the 1 spelling of its seal key's public half, or `None` when the helper
/// answers `seal-pub` with `unknown command`. With an answer, `sign-publish` and `sign-host-certs` sign only a policy
/// that gives this device's own read key the baseline's `seal_key` or the answer, and `sign-first-publish` only one that
/// gives it the answer, a device join is signed only with the answer as its `seal_key`, and a plain `sign` of a policy
/// is refused. With `None`, no `seal_key` is held to anything.
///
/// `second_verifier` is the app's second check of a signature (sshsig.md, "The second check"), the one that [`follow`]
/// takes, or `None` when the app gives none. `sign-publish` runs it on each signature of a dropped key's record that the
/// core's own check accepts, `sign-recovery-publish` on each signature of a recovery key over the policy, and
/// `sign-move-publish` on each signature of OLD over the policy that the core's own check accepts. With `None` each
/// refuses with `CannotVerify` once the core's own check has accepted a signature. A check that throws is no verdict.
///
/// `bundles` is where the app keeps the base of each server, or `None` when it keeps none. The core asks it for the
/// document of the server that a grants document is for, once it has read the server, and describes the document as the
/// change against the answer when it follows or replaces it, and in full otherwise. A grants document is signed only as
/// the compile of the `policy`, so it is refused when `policy` is `None`, whatever `bundles` is.
///
/// `certificate_record` is the SHA-256 of the bytes to sign of each host certificate that this helper signed in
/// `sign-host-certs` in the last 15 minutes, 32 bytes each, or empty when it holds none. A bundle of a `sign-publish`
/// that carries a `host_cert` is signed only when the hash of that certificate's bytes to sign is in it, so the app gives
/// the record that is still fresh and spends it after the request.
///
/// # Errors
///
/// Returns [`DecodeError::Refused`] for anything the core refuses, for an `own_key` that is not a key line, which the
/// core refuses as `Refusal::OwnKey`, for a `policy` or a `baseline_origin` whose hash is not 32 bytes, for a `tenant`
/// that is not a UUID, which is `Refusal::TenantId`, for an `anchor` whose tenant is not a UUID or whose hash is not
/// 32 bytes, which is `Refusal::Anchor`, for a `held_tenants` entry that is not a UUID of 36 bytes in lower case, which
/// is `Refusal::HeldTenantId` and never a shorter list, for a `seal_pub` that is not the spelling of a `seal_key`, which
/// is `Refusal::OwnSealKey` and never `None`, for a `now` before 1970, which is `Refusal::Clock`, and
/// for a `bundles` that fails or gives a document whose hash is not 32 bytes, which is `Refusal::BundleStore` and
/// `Refusal::StoredBundle`, and for a `certificate_record` of a hash that is not 32 bytes, which is
/// `Refusal::CertificateRecord`.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers bytes and strings only as owned values"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is 1 piece of the state that the app keeps, and the app gives them as they are"
)]
pub fn decode(
    subcommand: Subcommand,
    role: KeyRole,
    own_key: String,
    policy: Option<PolicyHead>,
    baseline_origin: Option<BaselineOrigin>,
    tenant: Option<String>,
    anchor: Option<Anchor>,
    held_tenants: Vec<String>,
    seal_pub: Option<String>,
    second_verifier: Option<Arc<dyn SecondVerifier>>,
    bundles: Option<Arc<dyn BundleStore>>,
    certificate_record: Vec<Vec<u8>>,
    now: i64,
    stdin: Vec<u8>,
) -> Result<Arc<Decoded>, DecodeError> {
    if now < 0 {
        return Err(DecodeError::from(&core::Refusal::Clock));
    }
    hold_origin_beside_policy(policy.is_some(), baseline_origin.is_some())?;
    let key = own_key_line(&own_key)?;
    let mut context = core::Context::new(role.into(), &key, now);
    if let Some(head) = policy {
        let head =
            core::PolicyHead::try_from(head).map_err(|refusal| DecodeError::from(&refusal))?;
        context = context.with_policy(head);
    }
    if let Some(origin) = baseline_origin {
        let origin = core::follow::Origin::try_from(origin)
            .map_err(|refusal| DecodeError::from(&refusal))?;
        context = context.with_baseline_origin(origin);
    }
    if let Some(id) = tenant {
        context = context
            .with_tenant(&id)
            .map_err(|refusal| DecodeError::from(&refusal))?;
    }
    if let Some(anchor) = anchor {
        let anchor = core::follow::Anchor::try_from(anchor)
            .map_err(|fault| DecodeError::from(&core::Refusal::Anchor(fault)))?;
        context = context.with_anchor(anchor);
    }
    context = context
        .with_held_tenants(held_tenants)
        .map_err(|refusal| DecodeError::from(&refusal))?;
    if let Some(answer) = seal_pub {
        let answer = core::SealKey::parse(&answer)
            .map_err(|_| DecodeError::from(&core::Refusal::OwnSealKey))?;
        context = context.with_seal_pub(answer);
    }
    if let Some(verifier) = second_verifier {
        context = context.with_second_verifier(Arc::new(ForeignVerifier(verifier)));
    }
    if let Some(store) = bundles {
        context = context.with_bundles(Arc::new(ForeignStore(store)));
    }
    context = context
        .with_certificate_record(certificate_record)
        .map_err(|refusal| DecodeError::from(&refusal))?;
    core::decode(subcommand.into(), &context, &stdin)
        .map(|decoded| Arc::new(Decoded::from(&decoded)))
        .map_err(|refusal| DecodeError::from(&refusal))
}

/// Refuses a `policy` that [`decode`] is given with no `baseline_origin`, and a `baseline_origin` with no `policy`. A
/// policy with no origin would pass the gate of an unmatched recovery or move baseline, which the app stores as the
/// answer of `sign-recovery-publish` and `sign-move-publish`, and an origin with no policy says nothing of any baseline.
/// Either is a fault of the app, so nothing is decoded.
///
/// # Errors
///
/// [`DecodeError::Refused`], whose message names what the app left out.
fn hold_origin_beside_policy(policy: bool, origin: bool) -> Result<(), DecodeError> {
    let missing = match (policy, origin) {
        (true, false) => {
            "the app gives a policy with no baseline origin, so nothing says how this device came to hold it"
        }
        (false, true) => "the app gives a baseline origin with no policy that it is the origin of",
        (true, true) | (false, false) => return Ok(()),
    };
    Err(DecodeError::Refused {
        message: missing.to_owned(),
    })
}

/// How the app came to hold its baseline, which `follow`'s step 4 reads. It is the core's `Origin`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum BaselineOrigin {
    /// A version that `follow` verified.
    Followed,
    /// A version that this Mac signed. `before` is the baseline before it, or `None` for a first policy, and `matched`
    /// is whether an entry of a `follow` has had its hash since. `before: None` says that it is a version 1 that the
    /// helper signed with nothing stored before it, because `sign-publish` always stores a `before`. Its tenant is the
    /// 1 that the held tenants leave out, by the rule of [`Decoded::policy_tenant`].
    Signed {
        before: Option<PolicyHead>,
        matched: bool,
    },
    /// A version that this Mac signed by `sign-recovery-publish`, which has no baseline before it. `matched` is whether
    /// an entry of a `follow` has had its bytes since. While it is `false`, [`decode`] refuses every subcommand but
    /// `forget-first-publish`, and [`follow`] answers `recovery` and moves only once an entry with its bytes matches it.
    Recovery { matched: bool },
    /// A version that this Mac signed by `sign-move-publish`, which has no baseline before it. It is held as
    /// [`BaselineOrigin::Recovery`] is, and `forget-first-publish` and the refusals of a sign name the move publish.
    Move { matched: bool },
}

/// The policy that the app holds as its baseline and how it came to hold it, which the app gives to [`follow`] and stores
/// again from its answer.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Baseline {
    pub head: PolicyHead,
    pub origin: BaselineOrigin,
}

impl From<&core::follow::Origin> for BaselineOrigin {
    fn from(origin: &core::follow::Origin) -> Self {
        match origin {
            core::follow::Origin::Followed => Self::Followed,
            core::follow::Origin::Signed { before, matched } => Self::Signed {
                before: before.as_ref().map(PolicyHead::from),
                matched: *matched,
            },
            core::follow::Origin::Recovery { matched } => Self::Recovery { matched: *matched },
            core::follow::Origin::Move { matched } => Self::Move { matched: *matched },
        }
    }
}

impl TryFrom<BaselineOrigin> for core::follow::Origin {
    type Error = core::Refusal;

    fn try_from(origin: BaselineOrigin) -> Result<Self, Self::Error> {
        Ok(match origin {
            BaselineOrigin::Followed => Self::Followed,
            BaselineOrigin::Signed { before, matched } => Self::Signed {
                before: before.map(core::PolicyHead::try_from).transpose()?,
                matched,
            },
            BaselineOrigin::Recovery { matched } => Self::Recovery { matched },
            BaselineOrigin::Move { matched } => Self::Move { matched },
        })
    }
}

impl From<&core::follow::Baseline> for Baseline {
    fn from(baseline: &core::follow::Baseline) -> Self {
        Self {
            head: PolicyHead::from(&baseline.head),
            origin: BaselineOrigin::from(&baseline.origin),
        }
    }
}

impl TryFrom<Baseline> for core::follow::Baseline {
    type Error = core::Refusal;

    fn try_from(baseline: Baseline) -> Result<Self, Self::Error> {
        Ok(Self {
            head: core::PolicyHead::try_from(baseline.head)?,
            origin: core::follow::Origin::try_from(baseline.origin)?,
        })
    }
}

/// The anchor that the app holds in place of a baseline: the `TENANT`, the `VERSION` and the 32 bytes that the `HASH`
/// of a device token spells after `sha256:`, which the owner approved (signer.md, "`read-token`"). The app gives it to
/// [`follow_anchor`], and gets it back on [`FollowResult`] once a baseline came from it. It is the core's `Anchor`.
///
/// The core holds no clock between calls and no state, so 2 rules of signer.md, "`read-token`", are the app's. It drops
/// the anchor 86,400 seconds after the owner approved it, and it never holds an anchor beside a baseline: it calls
/// [`follow_anchor`] only while it holds no baseline, and once a baseline came from the anchor it clears the anchor.
///
/// The app adds the anchor's `tenant` to its held tenants in 1 step with storing the anchor, and never removes it when
/// the anchor lapses or a baseline replaces it, because the chain of that tenant may hold this device's key.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Anchor {
    pub tenant: String,
    pub version: u64,
    pub hash: Vec<u8>,
}

impl From<&core::follow::Anchor> for Anchor {
    fn from(anchor: &core::follow::Anchor) -> Self {
        Self {
            tenant: anchor.tenant().to_owned(),
            version: anchor.version(),
            hash: anchor.hash().to_vec(),
        }
    }
}

impl TryFrom<Anchor> for core::follow::Anchor {
    type Error = core::follow::AnchorFault;

    fn try_from(anchor: Anchor) -> Result<Self, Self::Error> {
        Self::new(&anchor.tenant, anchor.version, &anchor.hash)
    }
}

/// What the second check said of 1 signature (sshsig.md, "The second check").
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Verdict {
    /// The check accepted the signature.
    Good,
    /// The check ran to its end and failed, which includes a key other than the one expected, a bad signature, another
    /// namespace and a signature or a key that the check cannot parse.
    Refused,
    /// The check did not run to its end, such as a crash, a resource failure, a timeout or a callback that never
    /// answered.
    NoVerdict,
}

impl From<Verdict> for core::follow::Verdict {
    fn from(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Good => Self::Good,
            Verdict::Refused => Self::Refused,
            Verdict::NoVerdict => Self::NoVerdict,
        }
    }
}

/// That the app could not run the second check at all. It is the 1 error that [`SecondVerifier`] answers with, and the
/// core takes it as no verdict. Any other error that the foreign code throws arrives as this one.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum SecondVerifierError {
    Failed,
}

impl fmt::Display for SecondVerifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the second check could not run")
    }
}

impl From<uniffi::UnexpectedUniFFICallbackError> for SecondVerifierError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

/// The second check of a signature, which the foreign code implements: `ssh-keygen -Y verify` on the Mac, and pkg/sshsig
/// on the iPhone (sshsig.md, "The second check"). The core calls it for each signature that its own check accepted,
/// before it moves the baseline.
#[uniffi::export(with_foreign)]
pub trait SecondVerifier: Send + Sync {
    /// Whether `signature`, an armored SSHSIG, is a good signature in `namespace` over `message` by `allowed_key`, which
    /// is a key without a comment, `<key type> <base64 key>`, and the only key that the check trusts.
    ///
    /// # Errors
    ///
    /// [`SecondVerifierError::Failed`] when the check cannot run, which the core takes as [`Verdict::NoVerdict`].
    fn verify(
        &self,
        namespace: String,
        message: Vec<u8>,
        signature: Vec<u8>,
        allowed_key: String,
    ) -> Result<Verdict, SecondVerifierError>;
}

/// The foreign verifier as the core calls it. A check that cannot run is no verdict.
struct ForeignVerifier(Arc<dyn SecondVerifier>);

impl core::follow::SecondVerifier for ForeignVerifier {
    fn verify(
        &self,
        namespace: &str,
        message: &[u8],
        signature: &[u8],
        allowed_key: &core::KeyLine,
    ) -> core::follow::Verdict {
        self.0
            .verify(
                namespace.to_owned(),
                message.to_vec(),
                signature.to_vec(),
                allowed_key.key_text(),
            )
            .map_or(
                core::follow::Verdict::NoVerdict,
                core::follow::Verdict::from,
            )
    }
}

/// The bounds of [`check_signature`], which are those of `TilismJudge` in the Go client (cmd/tilism/archive.go and
/// judge.go), so that the first check and the second give no verdict on the same inputs and on no others.
///
/// A signed message is a document, so [`MAX_MESSAGE`] is the cap of a grants or policy document, as Go takes its bound as
/// max(`policydoc.MaxDocument`, `MaxGrantsObject`), the caps of a policy and of a grants object, which are both 4,194,304
/// bytes (policydoc.md, "Limits of the decoder", and proto.md). Both follow the documents when a cap moves. The other 3
/// are literals.
pub const MAX_SIGNATURE: usize = 1 << 20;
pub const MAX_MESSAGE: usize = core::canonical::Limits::GRANTS.max_bytes;
pub const MAX_NAMESPACE: usize = 256;
pub const MAX_KEY_LINE: usize = 64 << 10;

/// The second check of 1 signature (sshsig.md, "The second check"), for the app to answer `TilismSetVerifier` with: the
/// core's `sshsig::verify` of the armored `signature` over `message` in `namespace`, trusting `allowed_key` and no
/// other key. The check is the core's alone, so what `follow` accepts and what the Go client's callback accepts cannot
/// differ.
///
/// [`Verdict::Good`] is an acceptance. [`Verdict::Refused`] is every refusal of `sshsig::verify`, which includes an
/// `allowed_key` that is not a key line. [`Verdict::NoVerdict`] is an input over [`MAX_SIGNATURE`], [`MAX_MESSAGE`],
/// [`MAX_NAMESPACE`] or [`MAX_KEY_LINE`] bytes, which is not looked at, and a check that panics, and nothing else.
///
/// `allowed_key` is held to the document grammar of a key line (1,024 bytes, and RSA of at least 2,048 bits), which is
/// narrower than the keys that `pkg/sshsig` trusts. A key outside it is [`Verdict::Refused`] here, which fails closed,
/// and no document can carry such a key.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers bytes and strings only as owned values"
)]
#[must_use]
pub fn check_signature(
    namespace: String,
    message: Vec<u8>,
    signature: Vec<u8>,
    allowed_key: String,
) -> Verdict {
    bounded(&namespace, &message, &signature, &allowed_key, verify)
}

/// A check of 1 signature, given the namespace, the message, the armored signature and the allowed key.
type Check = fn(&str, &[u8], &[u8], &str) -> Verdict;

/// [`check_signature`] with `check` as the check: [`Verdict::NoVerdict`] for an input over its bound, and otherwise what
/// `check` answers, under [`no_verdict_on_panic`]. The check is an argument so that a test can give one that panics.
fn bounded(
    namespace: &str,
    message: &[u8],
    signature: &[u8],
    allowed_key: &str,
    check: Check,
) -> Verdict {
    if signature.len() > MAX_SIGNATURE
        || message.len() > MAX_MESSAGE
        || namespace.len() > MAX_NAMESPACE
        || allowed_key.len() > MAX_KEY_LINE
    {
        return Verdict::NoVerdict;
    }
    no_verdict_on_panic(|| check(namespace, message, signature, allowed_key))
}

/// The core's check: `allowed_key` as a key line, and `sshsig::verify` of the signature under it alone.
fn verify(namespace: &str, message: &[u8], signature: &[u8], allowed_key: &str) -> Verdict {
    let Ok(key) = core::KeyLine::parse(allowed_key) else {
        return Verdict::Refused;
    };
    if core::sshsig::verify(signature, namespace, message, &[key]).is_ok() {
        Verdict::Good
    } else {
        Verdict::Refused
    }
}

/// Runs `check`, and answers [`Verdict::NoVerdict`] when it panics. A panic that left a non-throwing `UniFFI` function
/// would reach the generated Swift as a `try!` and crash the app, and sshsig.md gives a panic in the second check as no
/// verdict. The bound holds `check` to what it may capture, which is shared borrows of inputs that a panic cannot leave
/// half changed.
fn no_verdict_on_panic(check: impl FnOnce() -> Verdict + UnwindSafe) -> Verdict {
    std::panic::catch_unwind(check).unwrap_or(Verdict::NoVerdict)
}

/// A policy version that `follow` crossed: what it changed against the version before it, which the next approval shows.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CrossedVersion {
    pub version: u64,
    /// `sha256:` and 64 lower-case hexadecimal digits.
    pub hash: String,
    pub change: String,
    pub details: Vec<DetailField>,
}

impl From<&core::follow::Crossed> for CrossedVersion {
    fn from(crossed: &core::follow::Crossed) -> Self {
        Self {
            version: crossed.version(),
            hash: crossed.hash().to_owned(),
            change: crossed.change().to_owned(),
            details: crossed.details().iter().map(DetailField::from).collect(),
        }
    }
}

/// The version of this Mac that another device's version took the place of, which the next approval names as not
/// published.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReplacedVersion {
    pub version: u64,
    pub hash: String,
}

/// What `follow` did. The app stores `baseline`, and when `moved` it first drops every base that it holds and then
/// stores `bases`. It prints `answer` when there is one, and otherwise exits non-zero with `refusal` on stderr. A refusal
/// is not an error here, because the entries before it have moved the baseline and the app stores that.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FollowResult {
    pub baseline: Option<Baseline>,
    /// The `tenant` of the document that `baseline` holds, or `None` when the call never opened the baseline, which is a
    /// request that fails framing and a baseline that does not open, and then `baseline` is the one that the app gave.
    /// When the app stores `baseline`, it adds this tenant to its held tenants in the same step, unless the origin is
    /// [`BaselineOrigin::Signed`] with no `before`, which `sign-first-publish` stored (signer.md, "Notation").
    pub baseline_tenant: Option<String>,
    pub moved: bool,
    pub crossed: Vec<CrossedVersion>,
    pub replaced: Option<ReplacedVersion>,
    /// The base of each server whose run passed. `delegated` is set from the namespace of the run's last entry.
    pub bases: Vec<SignedBundle>,
    /// The anchor that `baseline` came from, when this call took the baseline from it. The app stores it with the baseline
    /// and drops the anchor that it held, whether or not `refusal` is set. It is `None` when the call started from a
    /// baseline or took no policy.
    pub from_anchor: Option<Anchor>,
    /// The answer line, `policy <version> <hash>`, `recovery <version> <hash>` for an unmatched recovery baseline,
    /// `anchor <version> <hash>` or `policy none`, with no line feed.
    pub answer: Option<String>,
    /// The core's refusal text, which is signer.md's.
    pub refusal: Option<String>,
}

impl From<&core::follow::Followed> for FollowResult {
    fn from(followed: &core::follow::Followed) -> Self {
        Self {
            baseline: followed.baseline().map(Baseline::from),
            baseline_tenant: followed.baseline_tenant().map(str::to_owned),
            moved: followed.moved(),
            crossed: followed
                .crossed()
                .iter()
                .map(CrossedVersion::from)
                .collect(),
            replaced: followed.replaced().map(|replaced| ReplacedVersion {
                version: replaced.version(),
                hash: replaced.hash().to_owned(),
            }),
            bases: followed
                .bases()
                .iter()
                .map(|base| SignedBundle {
                    server: base.server().to_owned(),
                    bundle: StoredBundle::from(base.head()),
                })
                .collect(),
            from_anchor: followed.from_anchor().map(Anchor::from),
            answer: followed.answer(),
            refusal: followed.refusal().map(ToString::to_string),
        }
    }
}

/// Follows the policy chain that other devices published, from the app's baseline, and reads the grants documents that the
/// bundles of the next publish follow (signer.md, "`follow`"). It is the core's `follow` and stores nothing.
///
/// `baseline` is the policy that the app holds, with how it came to hold it, or `None` when it holds none. `stdin` is the
/// helper's whole input, at most [`follow_stdin_limit`] bytes. `verifier` runs the second check.
///
/// When the app stores the result's `baseline`, it adds [`FollowResult::baseline_tenant`] to its held tenants in the
/// same step, unless the baseline's origin is [`BaselineOrigin::Signed`] with no `before`, which `sign-first-publish`
/// stored.
///
/// # Errors
///
/// [`DecodeError::Refused`] for a `baseline` whose hash is not 32 bytes. Every other refusal is in the result.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers bytes and records only as owned values"
)]
pub fn follow(
    baseline: Option<Baseline>,
    stdin: Vec<u8>,
    verifier: Arc<dyn SecondVerifier>,
) -> Result<FollowResult, DecodeError> {
    let baseline = baseline
        .map(core::follow::Baseline::try_from)
        .transpose()
        .map_err(|refusal| DecodeError::from(&refusal))?;
    let followed = core::follow::follow(baseline.as_ref(), &stdin, &ForeignVerifier(verifier));
    Ok(FollowResult::from(&followed))
}

/// [`follow`] for an app that holds `anchor` and no baseline (signer.md, "`follow`", step 2). It is the core's
/// `follow_anchor` and stores nothing. An empty `stdin` answers `anchor <version> <hash>`. Otherwise the first policy
/// entry becomes the baseline when it is the policy that the anchor names, or the call is refused naming the anchor's
/// version.
///
/// Whenever the result's `from_anchor` is set, the anchor's entry was taken, so the app stores `baseline` with
/// `from_anchor` and clears its anchor, even when `refusal` is also set, because a refusal of a later entry leaves the
/// baseline at the last entry that passed (signer.md, "`follow`", step 2). Only a result with no `from_anchor`, which is
/// an empty request or a refusal before the anchor's entry was taken, leaves the app holding its anchor.
///
/// The baseline's origin is [`BaselineOrigin::Followed`], so when the app stores the result's `baseline` it adds
/// [`FollowResult::baseline_tenant`] to its held tenants in the same step.
///
/// # Errors
///
/// [`DecodeError::Refused`] with signer.md's `refusing to follow` for an `anchor` whose tenant is not a UUID or whose
/// hash is not 32 bytes. Every other refusal is in the result.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers bytes and records only as owned values"
)]
pub fn follow_anchor(
    anchor: Anchor,
    stdin: Vec<u8>,
    verifier: Arc<dyn SecondVerifier>,
) -> Result<FollowResult, DecodeError> {
    let anchor = core::follow::Anchor::try_from(anchor).map_err(|fault| DecodeError::Refused {
        message: core::follow::FollowRefusal::HeldAnchor(fault).to_string(),
    })?;
    let followed = core::follow::follow_anchor(&anchor, &stdin, &ForeignVerifier(verifier));
    Ok(FollowResult::from(&followed))
}

/// The `tenant` of the policy that `policy` holds, which the app reads to add the tenant of a baseline that it has
/// stored to its held tenants, so that it parses no policy. At its migration the app adds the tenant of every anchor and
/// baseline that it has stored, except a baseline held as [`BaselineOrigin::Signed`] with no `before` (the rule is on
/// [`Decoded::policy_tenant`]), and reads a baseline's tenant here.
///
/// `policy` is opened as a baseline is: its document must be no longer than a document may be, hash to its hash, be a
/// policy that the reader accepts and be at its version.
///
/// A baseline that does not open is damaged state, and it fails closed. The migration keeps that baseline, adds no
/// tenant for it and does not finish, and it does not drop the baseline as unusable, because that would lose the
/// tenant. While the app holds one, it refuses every signing call. It does not send `sign-recovery-publish` or
/// `sign-move-publish` to replace the baseline, although the core's `hold_replaceable` would replace an unmatched
/// [`BaselineOrigin::Recovery`] or [`BaselineOrigin::Move`] baseline without opening it, because that replacement
/// would drop a tenant that the app never learned. The owner's way out is a new device key, as signer.md gives for a
/// helper that cannot forget its baseline.
///
/// # Errors
///
/// [`DecodeError::Refused`] with the text of the stored policy's refusal for a `policy` that does not open, and for one
/// whose hash is not 32 bytes. It is never an empty tenant.
#[uniffi::export]
pub fn policy_tenant(policy: PolicyHead) -> Result<String, DecodeError> {
    let head = core::PolicyHead::try_from(policy).map_err(|refusal| DecodeError::from(&refusal))?;
    core::policy::tenant_of(&head).map_err(|refusal| DecodeError::from(&refusal))
}

/// The account of a stored policy: its `tenant`, `services.coordinator_url` and `services.coordinator_pin`. It is the
/// core's `Account`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyAccount {
    pub tenant: String,
    pub coordinator_url: String,
    pub coordinator_pin: String,
}

impl From<core::policy::Account> for PolicyAccount {
    fn from(account: core::policy::Account) -> Self {
        Self {
            tenant: account.tenant,
            coordinator_url: account.coordinator_url,
            coordinator_pin: account.coordinator_pin,
        }
    }
}

/// The [`PolicyAccount`] of the policy whose canonical bytes are `document`, so that the app compares a device's account
/// with the account of the version 1 that its helper holds and parses no policy. The app gives it the `document` of the
/// `PolicyHead` in its data-protection keychain item.
///
/// This reads no signature and no hash, because that item is the app's own copy, which only its signed binary can
/// write. It is no check of a document that any other source gave, and the app gives it nothing else.
///
/// # Errors
///
/// [`DecodeError::Refused`] with the text of the policy reader's refusal for bytes that are no policy document, and
/// with `the policy document writes no coordinator` for a policy that has no services object or no coordinator in it.
/// It is never a [`PolicyAccount`] with an empty field.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers bytes only as owned values"
)]
pub fn policy_account(document: Vec<u8>) -> Result<PolicyAccount, DecodeError> {
    core::policy::account_of(&document)
        .map(PolicyAccount::from)
        .map_err(|refusal| DecodeError::from(&refusal))
}

/// The servers that the policy whose canonical bytes are `document` names, each by the host name that the policy keys it
/// under, in the key order of the document and with none twice. The app compares them with the bundles that it holds, so
/// that it can drop the bundle of a server that a newer policy no longer names and keep that bundle's head as its
/// no-downgrade record, and it parses no policy. The app gives it the `document` of the `PolicyHead` in its
/// data-protection keychain item.
///
/// The list is only for that comparison and grants nothing: it says nothing about who may log in to a server, which
/// [`who_can_log_in`] answers. Like [`policy_account`], this reads no signature and no hash, because that item is the
/// app's own copy, and it is no check of a document that any other source gave.
///
/// # Errors
///
/// [`DecodeError::Refused`] with the text of the policy reader's refusal for bytes that are no policy document. A policy
/// that names no server gives an empty list, which is no refusal.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers bytes only as owned values"
)]
pub fn policy_servers(document: Vec<u8>) -> Result<Vec<String>, DecodeError> {
    core::policy::servers_of(&document).map_err(|refusal| DecodeError::from(&refusal))
}

/// Whose grant a login is. It is the core's `LoginSource`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LoginSource {
    Owner,
    Agent,
    Delegated,
}

impl From<core::LoginSource> for LoginSource {
    fn from(source: core::LoginSource) -> Self {
        match source {
            core::LoginSource::Owner => Self::Owner,
            core::LoginSource::Agent => Self::Agent,
            core::LoginSource::Delegated => Self::Delegated,
        }
    }
}

/// 1 way to log in to a server. It is the core's `LoginLine`, with `sentence` as the escaped text that the owner reads.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LoginLine {
    pub principal: String,
    pub who: String,
    pub source: LoginSource,
    pub until: Option<i64>,
    pub sentence: String,
}

impl From<&core::LoginLine> for LoginLine {
    fn from(line: &core::LoginLine) -> Self {
        Self {
            principal: line.principal.clone(),
            who: line.who.clone(),
            source: line.source.into(),
            until: line.until,
            sentence: line.sentence.as_str().to_owned(),
        }
    }
}

/// Who can log in to 1 server. It is the core's `Logins`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Logins {
    pub lines: Vec<LoginLine>,
    pub none_held: Option<String>,
}

impl From<&core::Logins> for Logins {
    fn from(logins: &core::Logins) -> Self {
        Self {
            lines: logins.lines.iter().map(LoginLine::from).collect(),
            none_held: logins
                .none_held
                .as_ref()
                .map(|sentence| sentence.as_str().to_owned()),
        }
    }
}

/// Who can log in to `server`, from `policy`, which is the app's stored baseline whatever its origin, and the base that
/// `bundles` holds for the server, for the Servers tab. It is the core's `who_can_log_in`, and the app gives it no
/// grants bytes of its own.
///
/// The lines are the owner's, then the agents', then the delegates', each by account. A server that `bundles` holds no
/// base for has no lines and a `none_held` sentence. A delegated line's `until` is the Unix time at which its delegation
/// ends, and the app reads it against its own clock.
///
/// # Errors
///
/// [`DecodeError::Refused`] with the core's line for a `policy` that does not open or whose hash is not 32 bytes, for a
/// `server` that the policy does not list, for a `bundles` that fails, and for a base that is not what its head says or
/// is of another tenant or server than the policy's and `server`. The app shows each as the 1 fact it cannot show.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers strings only as owned values"
)]
pub fn who_can_log_in(
    policy: PolicyHead,
    server: String,
    bundles: Arc<dyn BundleStore>,
) -> Result<Logins, DecodeError> {
    let head = core::PolicyHead::try_from(policy).map_err(|refusal| DecodeError::from(&refusal))?;
    core::who_can_log_in(&head, &server, &ForeignStore(bundles))
        .map(|logins| Logins::from(&logins))
        .map_err(|refusal| DecodeError::from(&refusal))
}

/// The most stdin that [`follow`] reads for 1 call, so the app reads it from here and stops at that many bytes plus 1.
#[uniffi::export]
#[must_use]
pub fn follow_stdin_limit() -> u64 {
    core::follow::FOLLOW_LIMIT as u64
}

/// That the seal key's agreement could not run. It is the 1 error that [`SealAgreement`] answers with, and any other
/// error that the foreign code throws arrives as this one.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum SealAgreementError {
    Failed,
}

impl fmt::Display for SealAgreementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the seal key's agreement could not run")
    }
}

impl From<uniffi::UnexpectedUniFFICallbackError> for SealAgreementError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

/// The key agreement of the app's seal key, which the foreign code implements with the key in the Secure Enclave, so
/// that its private half never leaves it (signer.md, "`seal-pub` and `open-seal`").
#[uniffi::export(with_foreign)]
pub trait SealAgreement: Send + Sync {
    /// The x-coordinate, 32 bytes big-endian, of the product of the seal key's private scalar and `ephemeral`, an
    /// uncompressed P-256 point of 65 bytes that the core checked is on the curve. This is the shared secret of ECDH
    /// on P-256, as `SecKeyCopyKeyExchangeResult` with `ecdhKeyExchangeStandard` gives it.
    ///
    /// # Errors
    ///
    /// [`SealAgreementError::Failed`] when the agreement cannot run, which [`open_seal`] answers as
    /// [`DecodeError::CannotRun`].
    fn agree(&self, ephemeral: Vec<u8>) -> Result<Vec<u8>, SealAgreementError>;
}

/// The foreign agreement as the core calls it. An error, or an answer that is not 32 bytes, is the core's
/// `AgreementFailed`.
///
/// This adapter wipes the `Vec` that `UniFFI` lifts the answer into, once its bytes are copied out, and the core wipes
/// that copy. The answer's other copies are outside the wipe: the `RustBuffer` that carries it across, which `UniFFI`
/// reads byte by byte and then frees unwiped, and every buffer on the foreign side, such as the `Data` that
/// `SecKeyCopyKeyExchangeResult` gives. Keeping signer.md's "`seal-pub` and `open-seal`", step 4 on that side is the
/// app's job.
struct ForeignAgreement(Arc<dyn SealAgreement>);

impl core::SealAgreement for ForeignAgreement {
    fn agree(&self, ephemeral: &[u8; 65]) -> Result<core::Secret32, core::AgreementFailed> {
        let mut answer = self
            .0
            .agree(ephemeral.to_vec())
            .map_err(|_| core::AgreementFailed)?;
        let mut agreed = core::Secret32::default();
        let fits = answer.len() == agreed.len();
        if fits {
            agreed.copy_from_slice(&answer);
        }
        answer.as_mut_slice().zeroize();
        fits.then_some(agreed).ok_or(core::AgreementFailed)
    }
}

impl From<&core::OpenSealRefusal> for DecodeError {
    fn from(refusal: &core::OpenSealRefusal) -> Self {
        let message = refusal.to_string();
        match refusal {
            core::OpenSealRefusal::CannotRun(_) => Self::CannotRun { message },
            core::OpenSealRefusal::Framing | core::OpenSealRefusal::Refused(_) => {
                Self::Refused { message }
            }
        }
    }
}

/// Opens the app's own entry of an invite's seal and answers its nonce E, the 32 bytes that the helper writes as
/// `nonce`, 1 space and their standard padded base64 (signer.md, "`seal-pub` and `open-seal`"). It is the core's
/// `open_seal` and stores nothing.
///
/// `seal` and `invite_key` are the 2 chunks of stdin, which the app splits, answering `bad open-seal framing` itself
/// for a request over [`open_seal_stdin_limit`] bytes or one that is not 2 chunks. `own_seal_key` is the public half of
/// the seal key that `agreement` holds, in the spelling of a `seal_key`. `agreement` runs at most once, and only after
/// the seal passed every rule and its entry for `own_seal_key` has an encapsulated key on the curve.
///
/// The core wipes its own copy of E when the call returns. The `Vec` answered here is not wiped: `UniFFI` copies it
/// into a `RustBuffer` and drops it, and the foreign side reads that buffer into its own `Data` and frees it, and
/// neither copy is wiped. The app holds E for the call only, and wiping the copies on its side, as signer.md's
/// "`seal-pub` and `open-seal`", step 4 requires, is the app's job.
///
/// # Errors
///
/// [`DecodeError::Refused`] with `refusing to open this seal: ` and the reason (`Seal` among them, after which `tilism`
/// cancels the invite), or with `bad open-seal framing` for a `seal` over 8,192 bytes or an `invite_key` over 1,024
/// bytes or not UTF-8.
/// [`DecodeError::CannotRun`] for an agreement that fails or answers other than 32 bytes, for an `own_seal_key` that
/// does not parse, and for a field that the decoder's own schema lacks.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers bytes, strings and objects only as owned values"
)]
pub fn open_seal(
    seal: Vec<u8>,
    invite_key: Vec<u8>,
    own_seal_key: String,
    agreement: Arc<dyn SealAgreement>,
) -> Result<Vec<u8>, DecodeError> {
    core::open_seal(
        &seal,
        &invite_key,
        &own_seal_key,
        &ForeignAgreement(agreement),
    )
    .map(|nonce| nonce.to_vec())
    .map_err(|refusal| DecodeError::from(&refusal))
}

/// The most stdin of 1 `open-seal`, 9,224 bytes, so the app reads it from here and stops at that many bytes plus 1.
#[uniffi::export]
#[must_use]
pub fn open_seal_stdin_limit() -> u64 {
    core::OPEN_SEAL_LIMIT as u64
}

/// A device token that [`read_device_token`] read (pairing.md, "The device token"), with what a signer holds of it
/// (signer.md, "`read-token`"). It is the core's `DeviceTokenRecord`.
///
/// `label` is `LABEL`, which the app may show and nothing trusts. `tenant`, `version` and `anchor_check` are what the
/// approval prompt shows for the owner to compare with the inviting device. `hash` is the 32 bytes that `HASH` spells
/// after `sha256:` and `invite_hash` the 32 bytes of `INVITE_HASH`, so `tenant`, `version` and `hash` are the
/// [`Anchor`] that the app holds once the owner approves, and `invite_hash` is what it holds beside it. `url` and `pin`
/// are `URL` and `PIN` as the token spells them, which the app gives `tilism` as the account that it confirms.
/// `invite_id` is `INVITE_ID`.
///
/// `line` is the token's 10 words separated by single spaces, the answer of `read-token`'s step 7. It holds the invite
/// secret, which has no field of its own, because the line alone carries it on to `tilism`. The app writes the line
/// nowhere but that answer, so the record has no `Debug`. The core does not wipe the
/// copies of it, nor of the text that the app passed in: the app keeps both for the call that needs them only.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceTokenRecord {
    pub label: String,
    pub tenant: String,
    pub url: String,
    pub pin: String,
    pub invite_id: String,
    pub invite_hash: Vec<u8>,
    pub version: u64,
    pub hash: Vec<u8>,
    pub anchor_check: String,
    pub line: String,
}

impl From<&core::DeviceTokenRecord> for DeviceTokenRecord {
    fn from(record: &core::DeviceTokenRecord) -> Self {
        Self {
            label: record.label().to_owned(),
            tenant: record.tenant().to_owned(),
            url: record.url().to_owned(),
            pin: record.pin().to_owned(),
            invite_id: record.invite_id().to_owned(),
            invite_hash: record.invite_hash().to_vec(),
            version: record.version(),
            hash: record.hash().to_vec(),
            anchor_check: record.anchor_check().to_owned(),
            line: record.line().to_owned(),
        }
    }
}

/// Why text is not a device token that this version reads. It is the core's `DeviceTokenError`, and its `message` is
/// the core's fixed text, which repeats no byte of the text that the app passed, because that text may hold the invite
/// secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error)]
#[uniffi(flat_error)]
pub enum DeviceTokenError {
    /// Text that is not a device token, a join token included. The app asks again.
    NotAToken,
    /// A device token of another version of tilism.
    OtherVersion,
}

impl From<core::DeviceTokenError> for DeviceTokenError {
    fn from(error: core::DeviceTokenError) -> Self {
        match error {
            core::DeviceTokenError::NotAToken => Self::NotAToken,
            core::DeviceTokenError::OtherVersion => Self::OtherVersion,
        }
    }
}

impl From<DeviceTokenError> for core::DeviceTokenError {
    fn from(error: DeviceTokenError) -> Self {
        match error {
            DeviceTokenError::NotAToken => Self::NotAToken,
            DeviceTokenError::OtherVersion => Self::OtherVersion,
        }
    }
}

impl fmt::Display for DeviceTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        core::DeviceTokenError::from(*self).fmt(f)
    }
}

/// Reads `text`, which the owner gave the app on a surface of its own, as a device token (pairing.md, "The device
/// token", and signer.md, "`read-token`", step 2). It is the core's `read_device_token` and stores nothing: holding the
/// anchor after the owner's approval, and the 86,400 seconds of it, are the app's.
///
/// # Errors
///
/// [`DeviceTokenError::OtherVersion`] for a token of another version of the format, and [`DeviceTokenError::NotAToken`]
/// for text over 1,024 bytes and any other text that is not a device token.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers strings only as owned values"
)]
pub fn read_device_token(text: String) -> Result<DeviceTokenRecord, DeviceTokenError> {
    core::read_device_token(&text)
        .map(|record| DeviceTokenRecord::from(&record))
        .map_err(DeviceTokenError::from)
}

/// What step 4 of `read-join-confirm` shows the owner of the head that a sign-in join committed to (signer.md,
/// "`read-join-confirm`"). It is the core's `JoinHead`.
///
/// `headline` opens the approval and `lines` are its sentences: the tenant, the version, and every key of the head by its
/// label and fingerprint, with the recovery keys apart. `tenant`, `version` and `hash`, the head's SHA-256 of 32
/// bytes, are the [`Anchor`] that the app holds once a code matches and the owner approves (steps 7 and 8).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinHead {
    pub headline: String,
    pub tenant: String,
    pub version: u64,
    pub hash: Vec<u8>,
    pub lines: Vec<String>,
}

impl From<&core::JoinHead> for JoinHead {
    fn from(head: &core::JoinHead) -> Self {
        Self {
            headline: core::JOIN_HEAD_HEADLINE.to_owned(),
            tenant: head.tenant().to_owned(),
            version: head.version(),
            hash: head.hash().to_vec(),
            lines: head
                .lines()
                .iter()
                .map(|line| line.as_str().to_owned())
                .collect(),
        }
    }
}

/// 1 input of the owner's for the confirmation code, unchanged (pairing.md, "What the owner's tool gives an app"):
/// the line that the owner typed without its line ending, or the bytes that the camera's QR decoder returned.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ConfirmInput {
    Typed { line: String },
    Scanned { payload: Vec<u8> },
}

/// What 1 input did. It is the core's `ConfirmVerdict`, and each `message` is the core's fixed text.
///
/// After [`ConfirmVerdict::Typo`], [`ConfirmVerdict::PayloadRefused`] and [`ConfirmVerdict::Differs`] the app asks
/// again at step 5, and after a scan that differs it reads no further scan until the owner asks for one. On
/// [`ConfirmVerdict::Matches`] it takes the approval of step 7, holds the anchor of step 8 and answers `code`, the 8
/// characters upper case with no hyphen (step 9).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ConfirmVerdict {
    Typo { message: String },
    PayloadRefused { message: String },
    Differs,
    Matches { code: String },
}

impl From<core::ConfirmVerdict> for ConfirmVerdict {
    fn from(verdict: core::ConfirmVerdict) -> Self {
        match verdict {
            core::ConfirmVerdict::Typo(typo) => Self::Typo {
                message: typo.to_string(),
            },
            core::ConfirmVerdict::Payload(refusal) => Self::PayloadRefused {
                message: refusal.to_string(),
            },
            core::ConfirmVerdict::Differs => Self::Differs,
            core::ConfirmVerdict::Matches(code) => Self::Matches {
                code: code.as_str().to_owned(),
            },
        }
    }
}

/// The first call of `read-join-confirm` (signer.md, "`read-join-confirm`", steps 1 to 4): it verifies the join request
/// of `stdin`, its 5 chunks as `tilism` sent them, under `own_key`, the helper's key line, and N against its commitment
/// and the head against its `head`, and gives what step 4 shows. It is the core's `join_head`, reads no code and stores
/// nothing. Refusing a call while another of the calls that step 1 names is open, or while the app holds a baseline, is
/// the app's, before it calls this.
///
/// # Errors
///
/// [`DecodeError::Refused`] with `bad read-join-confirm framing: ` and the fault for stdin that is not the 5 chunks, and
/// with `refusing to read a confirmation: ` and the reason for a request, a commitment or a head that fails its check,
/// and the core's line for an `own_key` that is not a key line.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers bytes and strings only as owned values"
)]
pub fn read_join_head(own_key: String, stdin: Vec<u8>) -> Result<JoinHead, DecodeError> {
    let own_key = own_key_line(&own_key)?;
    core::join_head(&own_key, &stdin)
        .map(|head| JoinHead::from(&head))
        .map_err(|refusal| DecodeError::from(&refusal))
}

/// The second call of `read-join-confirm` (steps 5 and 6): it verifies the same `stdin` under `own_key` again, as
/// [`read_join_head`] does, so that no state of the first call crosses to it, and judges `input` against the run's
/// confirmation code. It is the core's `check_join_confirmation`.
///
/// # Errors
///
/// The errors of [`read_join_head`], which judge no input.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers bytes and strings only as owned values"
)]
pub fn check_join_confirmation(
    own_key: String,
    stdin: Vec<u8>,
    input: ConfirmInput,
) -> Result<ConfirmVerdict, DecodeError> {
    let own_key = own_key_line(&own_key)?;
    let input = match &input {
        ConfirmInput::Typed { line } => core::ConfirmInput::Typed(line.as_bytes()),
        ConfirmInput::Scanned { payload } => core::ConfirmInput::Scanned(payload),
    };
    core::check_join_confirmation(&own_key, &stdin, input)
        .map(ConfirmVerdict::from)
        .map_err(|refusal| DecodeError::from(&refusal))
}

/// The most stdin of 1 call of [`read_join_head`] or [`check_join_confirmation`], 4,212,824 bytes, so the app reads it
/// from here and stops at that many bytes plus 1.
#[uniffi::export]
#[must_use]
pub fn join_confirm_stdin_limit() -> u64 {
    core::JOIN_CONFIRM_LIMIT as u64
}

/// `own_key` as a key line, or the core's refusal of the helper's own key.
fn own_key_line(own_key: &str) -> Result<core::KeyLine, DecodeError> {
    core::KeyLine::parse(own_key).map_err(|_| DecodeError::from(&core::Refusal::OwnKey))
}

/// The core's `FollowOn`: the `sign-publish` that follows a `sign-host-certs` (signer.md, "`sign-host-certs`", step 8)
/// as the app keeps it. `preimages` are the bytes to sign of each of its pairs, in the order of its signatures, and
/// `digest` is the SHA-256 of its stdin, which is its chunks, each with its 4-byte length in front.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FollowOn {
    pub preimages: Vec<Vec<u8>>,
    pub digest: Vec<u8>,
}

impl From<&core::FollowOn> for FollowOn {
    fn from(follow_on: &core::FollowOn) -> Self {
        Self {
            preimages: follow_on.preimages().to_vec(),
            digest: follow_on.digest().to_vec(),
        }
    }
}

/// The follow-on of a `sign-host-certs` request. `stdin` is the request that [`decode`] took, `approved` is the
/// [`Decoded::publish_digest`] that it gave, and `signatures` are the DER signatures that the app made of its
/// [`HostCerts`] certificates, in their order. It is the core's `follow_on`: on yes, the app signs the preimages under
/// the approval of the certificates and keeps the signatures and the digest with the approved record, and a
/// `sign-publish` whose stdin has that SHA-256 gets the signatures with no prompt ("The checks", step 3).
///
/// # Errors
///
/// [`DecodeError::Refused`] with the core's text for a request that does not give `approved`, and for a follow-on that
/// the request and the signatures cannot build. The app then refuses the whole `sign-host-certs`: it answers no
/// certificate and keeps nothing of the call, neither the record nor a signature, so a follow-on finds nothing kept and
/// is refused.
#[uniffi::export]
#[expect(
    clippy::needless_pass_by_value,
    reason = "UniFFI lowers bytes only as owned values"
)]
pub fn follow_on(
    stdin: Vec<u8>,
    approved: Vec<u8>,
    signatures: Vec<Vec<u8>>,
) -> Result<FollowOn, DecodeError> {
    core::follow_on(&stdin, &approved, &signatures)
        .map(|follow_on| FollowOn::from(&follow_on))
        .map_err(|fault| DecodeError::Refused {
            message: fault.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{
        Baseline, BaselineOrigin, BundleStore, BundleStoreError, Check, DecodeError, Description,
        ForeignAgreement, ForeignStore, ForeignVerifier, KeyRole, PolicyHead, SealAgreement,
        SealAgreementError, SecondVerifier, SecondVerifierError, StoredBundle, Subcommand, Verdict,
        bounded, core, decode, follow_on, no_verdict_on_panic,
    };

    /// A store that answers every server with the same thing.
    struct Fixed(Result<Option<StoredBundle>, BundleStoreError>);

    impl BundleStore for Fixed {
        fn stored(&self, _server: String) -> Result<Option<StoredBundle>, BundleStoreError> {
            self.0.clone()
        }
    }

    fn asked(
        answer: Result<Option<StoredBundle>, BundleStoreError>,
    ) -> Result<Option<core::BundleHead>, core::Refusal> {
        core::BundleStore::stored(&ForeignStore(Arc::new(Fixed(answer))), "s1")
    }

    #[test]
    fn a_follow_on_that_cannot_be_built_crosses_the_boundary_as_a_refusal_with_the_cores_text() {
        let fault = core::FollowOnFault::Framing;
        assert_eq!(
            follow_on(vec![0, 0, 0, 9], vec![0; 32], Vec::new()),
            Err(DecodeError::Refused {
                message: fault.to_string()
            })
        );
    }

    #[test]
    fn a_description_of_3_headlines_crosses_the_boundary_as_3_lines_in_their_order() {
        let lines = ["the first line", "the second line", "the third line"];
        let description = core::Description::new(
            core::escape("check the lines"),
            core::escape("Lines"),
            lines.into_iter().map(core::Line::fixed).collect(),
            None,
            Vec::new(),
        )
        .expect("a description of printable lines");
        assert_eq!(Description::from(&description).headlines, lines);
    }

    #[test]
    fn a_stored_bundle_crosses_the_boundary_as_it_is_and_a_store_that_fails_or_lies_is_a_refusal() {
        let record = StoredBundle {
            version: 3,
            hash: vec![0xcd; 32],
            document: b"{}".to_vec(),
            delegated: true,
        };
        let head = asked(Ok(Some(record.clone())))
            .expect("a head")
            .expect("a stored bundle");
        assert!(head.delegated());
        assert_eq!(StoredBundle::from(&head), record);
        assert_eq!(asked(Ok(None)), Ok(None));

        assert_eq!(
            asked(Err(BundleStoreError::Unreadable)),
            Err(core::Refusal::BundleStore)
        );
        let short = StoredBundle {
            hash: vec![0; 31],
            ..record
        };
        assert_eq!(
            asked(Ok(Some(short))),
            Err(core::Refusal::StoredBundle(core::StoredFault::HashLength))
        );
    }

    #[test]
    fn a_policy_head_crosses_the_boundary_as_it_is_and_a_hash_that_is_not_32_bytes_is_refused() {
        let record = PolicyHead {
            version: 7,
            hash: vec![0xab; 32],
            document: b"{}".to_vec(),
        };
        let head = core::PolicyHead::try_from(record.clone()).expect("a head of a 32-byte hash");
        assert_eq!(PolicyHead::from(&head), record);

        for length in [0, 31, 33] {
            let short = PolicyHead {
                hash: vec![0; length],
                ..record.clone()
            };
            assert_eq!(
                core::PolicyHead::try_from(short),
                Err(core::Refusal::StoredPolicy(core::StoredFault::HashLength)),
                "a hash of {length} bytes"
            );
        }
    }

    #[test]
    fn a_baseline_crosses_the_boundary_as_it_is_and_a_hash_that_is_not_32_bytes_is_refused() {
        let head = PolicyHead {
            version: 7,
            hash: vec![0xab; 32],
            document: b"{}".to_vec(),
        };
        let record = Baseline {
            head: head.clone(),
            origin: BaselineOrigin::Signed {
                before: Some(head),
                matched: true,
            },
        };
        let baseline =
            core::follow::Baseline::try_from(record.clone()).expect("a baseline of 32-byte hashes");
        assert_eq!(Baseline::from(&baseline), record);

        let short_before = Baseline {
            origin: BaselineOrigin::Signed {
                before: Some(PolicyHead {
                    hash: vec![0; 31],
                    ..record.head.clone()
                }),
                matched: false,
            },
            ..record
        };
        assert_eq!(
            core::follow::Baseline::try_from(short_before),
            Err(core::Refusal::StoredPolicy(core::StoredFault::HashLength))
        );
    }

    #[test]
    fn every_baseline_origin_crosses_the_boundary_as_the_cores_and_back() {
        let head = PolicyHead {
            version: 1,
            hash: vec![0xab; 32],
            document: b"{}".to_vec(),
        };
        let core_head = core::PolicyHead::try_from(head.clone()).expect("a head of a 32-byte hash");
        // The first 2 are what the previous app binary stored, which convert as they always did.
        let rows = [
            (BaselineOrigin::Followed, core::follow::Origin::Followed),
            (
                BaselineOrigin::Signed {
                    before: Some(head),
                    matched: false,
                },
                core::follow::Origin::Signed {
                    before: Some(core_head),
                    matched: false,
                },
            ),
            (
                BaselineOrigin::Recovery { matched: false },
                core::follow::Origin::Recovery { matched: false },
            ),
            (
                BaselineOrigin::Recovery { matched: true },
                core::follow::Origin::Recovery { matched: true },
            ),
            (
                BaselineOrigin::Move { matched: false },
                core::follow::Origin::Move { matched: false },
            ),
            (
                BaselineOrigin::Move { matched: true },
                core::follow::Origin::Move { matched: true },
            ),
        ];
        for (given, want) in rows {
            assert_eq!(
                core::follow::Origin::try_from(given.clone()).as_ref(),
                Ok(&want),
                "{given:?} into the core"
            );
            assert_eq!(
                BaselineOrigin::from(&want),
                given,
                "{want:?} out of the core"
            );
        }
    }

    #[test]
    fn a_check_that_panics_is_no_verdict_and_one_that_answers_keeps_its_answer() {
        assert_eq!(
            no_verdict_on_panic(|| panic!("a check that fails")),
            Verdict::NoVerdict
        );
        for verdict in [Verdict::Good, Verdict::Refused] {
            assert_eq!(no_verdict_on_panic(|| verdict), verdict);
        }
    }

    #[test]
    fn check_signature_is_no_verdict_when_its_check_panics() {
        let panics: Check = |_, _, _, _| panic!("a check that fails");
        assert_eq!(bounded("", b"", b"", "", panics), Verdict::NoVerdict);
    }

    /// A verifier whose check cannot run.
    struct Broken;

    impl SecondVerifier for Broken {
        fn verify(
            &self,
            _namespace: String,
            _message: Vec<u8>,
            _signature: Vec<u8>,
            _allowed_key: String,
        ) -> Result<Verdict, SecondVerifierError> {
            Err(SecondVerifierError::Failed)
        }
    }

    #[test]
    fn a_second_check_that_cannot_run_is_no_verdict_and_never_a_good_one() {
        let key = core::KeyLine::parse(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV",
        )
        .expect("a key line");
        let verdict = core::follow::SecondVerifier::verify(
            &ForeignVerifier(Arc::new(Broken)),
            "tlmaccess-policy",
            b"message",
            b"signature",
            &key,
        );
        assert_eq!(verdict, core::follow::Verdict::NoVerdict);
    }

    /// A verifier that gives 1 verdict and holds what it was asked.
    struct Answers(Verdict, std::sync::Mutex<Vec<Asked>>);

    /// The namespace, message, signature and key text of 1 call.
    type Asked = (String, Vec<u8>, Vec<u8>, String);

    impl SecondVerifier for Answers {
        fn verify(
            &self,
            namespace: String,
            message: Vec<u8>,
            signature: Vec<u8>,
            allowed_key: String,
        ) -> Result<Verdict, SecondVerifierError> {
            self.1
                .lock()
                .expect("a lock")
                .push((namespace, message, signature, allowed_key));
            Ok(self.0)
        }
    }

    #[test]
    fn each_verdict_and_each_argument_of_the_second_check_crosses_the_boundary_as_it_is() {
        let text =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV";
        let key = core::KeyLine::parse(text).expect("a key line");
        for (given, want) in [
            (Verdict::Good, core::follow::Verdict::Good),
            (Verdict::Refused, core::follow::Verdict::Refused),
            (Verdict::NoVerdict, core::follow::Verdict::NoVerdict),
        ] {
            let answers = Arc::new(Answers(given, std::sync::Mutex::default()));
            let verdict = core::follow::SecondVerifier::verify(
                &ForeignVerifier(answers.clone()),
                "tlmaccess-policy",
                b"message",
                b"signature",
                &key,
            );
            assert_eq!(verdict, want);
            assert_eq!(
                *answers.1.lock().expect("a lock"),
                [(
                    "tlmaccess-policy".to_owned(),
                    b"message".to_vec(),
                    b"signature".to_vec(),
                    text.to_owned()
                )]
            );
        }
    }

    /// An agreement that gives 1 answer.
    struct Agrees(Result<Vec<u8>, SealAgreementError>);

    impl SealAgreement for Agrees {
        fn agree(&self, _ephemeral: Vec<u8>) -> Result<Vec<u8>, SealAgreementError> {
            self.0.clone()
        }
    }

    #[test]
    fn a_foreign_agreement_that_fails_or_answers_other_than_32_bytes_cannot_run_and_32_bytes_cross_as_they_are()
     {
        let agree = |answer| {
            core::SealAgreement::agree(&ForeignAgreement(Arc::new(Agrees(answer))), &[0x04; 65])
                .map(|agreed| agreed.to_vec())
        };
        assert_eq!(
            agree(Err(SealAgreementError::Failed)),
            Err(core::AgreementFailed)
        );
        for length in [0, 31, 33] {
            assert_eq!(
                agree(Ok(vec![0x5a; length])),
                Err(core::AgreementFailed),
                "an answer of {length} bytes"
            );
        }
        assert_eq!(agree(Ok(vec![0x5a; 32])), Ok(vec![0x5a; 32]));
    }

    #[test]
    fn an_open_seal_step_that_cannot_run_crosses_as_cannot_run_and_never_as_a_refusal() {
        for what in [
            core::CannotRun::OwnSealKey,
            core::CannotRun::Agreement,
            core::CannotRun::Schema,
        ] {
            let refusal = core::OpenSealRefusal::CannotRun(what);
            assert_eq!(
                DecodeError::from(&refusal),
                DecodeError::CannotRun {
                    message: refusal.to_string()
                },
                "{what:?}"
            );
        }
        for refusal in [
            core::OpenSealRefusal::Framing,
            core::OpenSealRefusal::Refused(core::SealReason::Seal),
        ] {
            assert_eq!(
                DecodeError::from(&refusal),
                DecodeError::Refused {
                    message: refusal.to_string()
                },
                "{refusal:?}"
            );
        }
    }

    #[test]
    fn only_a_request_of_an_unknown_version_crosses_as_unknown_command_and_the_subcommands_cross_as_they_are()
     {
        let unknown = DecodeError::from(&core::Refusal::UnknownCommand);
        assert_eq!(unknown, DecodeError::UnknownCommand);
        assert_eq!(unknown.to_string(), "unknown command");
        let other = DecodeError::from(&core::Refusal::EmptyInput);
        assert_eq!(
            other,
            DecodeError::Refused {
                message: core::Refusal::EmptyInput.to_string()
            }
        );
        assert_eq!(
            core::Subcommand::from(Subcommand::SignHostCerts),
            core::Subcommand::SignHostCerts
        );
        assert_eq!(
            core::Subcommand::from(Subcommand::SignRecoveryPublish),
            core::Subcommand::SignRecoveryPublish
        );
        assert_eq!(
            core::Subcommand::from(Subcommand::SignRecord),
            core::Subcommand::SignRecord
        );
        let hash = "sha256:00".to_owned();
        assert_eq!(
            core::Subcommand::from(Subcommand::ForgetFirstPublish { hash: hash.clone() }),
            core::Subcommand::ForgetFirstPublish { hash }
        );
    }

    #[test]
    fn a_clock_before_1970_is_the_clock_refusal_before_any_other_argument_is_read() {
        // The own key is no key line and the policy has no origin, so any check that ran first would refuse otherwise.
        let got = decode(
            Subcommand::SignFirstPublish,
            KeyRole::Admin,
            "not a key line".to_owned(),
            Some(PolicyHead {
                version: 1,
                hash: Vec::new(),
                document: Vec::new(),
            }),
            None,
            None,
            None,
            Vec::new(),
            None,
            None,
            None,
            Vec::new(),
            -1,
            Vec::new(),
        );
        assert_eq!(got.err(), Some(DecodeError::from(&core::Refusal::Clock)));
    }

    #[test]
    fn a_seal_pub_answer_that_is_not_a_seal_key_refuses_the_call_and_is_never_read_as_none() {
        let own_key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV";
        let got = decode(
            Subcommand::SignFirstPublish,
            KeyRole::Admin,
            own_key.to_owned(),
            None,
            None,
            None,
            None,
            Vec::new(),
            Some("B".repeat(87)),
            None,
            None,
            Vec::new(),
            0,
            Vec::new(),
        );
        assert_eq!(
            got.err(),
            Some(DecodeError::from(&core::Refusal::OwnSealKey))
        );
    }
}

/// The most stdin that [`decode`] reads for a `sign`, so the app reads it from here and keeps no copy of its own.
#[uniffi::export]
#[must_use]
pub fn stdin_limit() -> u64 {
    core::STDIN_LIMIT as u64
}

/// The most stdin that [`decode`] reads for `sign-publish`, `sign-first-publish` and `sign-host-certs`, so the app reads
/// it from here and keeps no copy of its own.
#[uniffi::export]
#[must_use]
pub fn batch_stdin_limit() -> u64 {
    core::BATCH_LIMIT as u64
}

/// The most stdin that [`decode`] reads for `sign-recovery-publish`, so the app reads it from here and keeps no copy of
/// its own.
#[uniffi::export]
#[must_use]
pub fn recovery_stdin_limit() -> u64 {
    core::RECOVERY_LIMIT as u64
}

/// The most stdin that [`decode`] reads for `sign-move-publish`, 8,708,397 bytes, so the app reads it from here and keeps
/// no copy of its own.
#[uniffi::export]
#[must_use]
pub fn move_stdin_limit() -> u64 {
    core::MOVE_LIMIT as u64
}

/// The most stdin that [`decode`] reads for `sign-record`, 16,843,898 bytes, so the app reads it from here and keeps
/// no copy of its own. It is the preimage's chunk, the record's chunk and 256 named records of 64 KiB, each chunk
/// behind its length of 4 bytes, so a request of at most 256 named records is never refused as too large.
#[uniffi::export]
#[must_use]
pub fn sign_record_stdin_limit() -> u64 {
    core::RECORD_LIMIT as u64
}
