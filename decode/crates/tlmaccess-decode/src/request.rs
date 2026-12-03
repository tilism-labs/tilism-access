//! What the caller tells the decoder about 1 helper invocation, besides the bytes on stdin.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use crate::bundles::{BundleStore, Bundles};
use crate::follow::{Anchor, Origin};
use crate::head::{BundleHead, PolicyHead};
use crate::key_line::KeyLine;
use crate::names::check_tenant_uuid;
use crate::refusal::Refusal;
use crate::seal_key::SealKey;
use crate::show::quoted_account;
use crate::sign_publish::PublishFault;
use crate::signed_entry::{SecondVerifier, Verifier};

/// Which of the device's keys a call uses. Each key signs only the namespaces that `namespaces` lists for its role. The
/// read key's are the tokens, the agent revocation and the device invite, and the admin key's are the other owner
/// documents. Only the admin key signs a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    Admin,
    Read,
}

impl fmt::Display for KeyRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Admin => "admin",
            Self::Read => "read",
        })
    }
}

/// The helper subcommands that read stdin (spec/signer.md, "The subcommands"), and `forget-first-publish`, which reads
/// none. The batch subcommands join when the issue that decodes them lands, and a caller must match this enum with a
/// refusing arm for the ones it does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Subcommand {
    /// `sign`. With `message_stdin`, stdin is the 4-byte big-endian length of an SSHSIG preimage, the preimage, then
    /// the message to the end of input. Without it, stdin is certificate bytes. A policy at version 1 of a held tenant
    /// ([`Context::with_held_tenants`]) is refused before any prompt, as `sign-first-publish` refuses it.
    Sign { message_stdin: bool },
    /// `sign-publish`. Stdin is the chunks of a publish after the first (signer.md, "`sign-publish`"), at most
    /// [`crate::BATCH_LIMIT`] bytes. It needs the admin key and the policy that this machine last signed or followed.
    SignPublish,
    /// `sign-first-publish`. Stdin is the chunks of `sign-publish`, which the first publish of a tenant may carry in
    /// full (signer.md, "`sign-first-publish`"), at most [`crate::BATCH_LIMIT`] bytes. It needs the admin key, no stored
    /// policy, and a policy whose tenant is none of the held tenants ([`Context::with_held_tenants`]).
    ///
    /// In 1 step with the store of the baseline, and before it answers any signature line, the app checks again that the
    /// tenant is still none of its held tenants and that it still holds no anchor and no baseline, and otherwise refuses
    /// and stores nothing. It stores the decoded head as [`Origin::Signed`] with `before: None` and `matched: false`,
    /// and adds no tenant to its held tenants, because a version 1 that this call signed is the 1 baseline that they
    /// leave out (signer.md, "Notation").
    SignFirstPublish,
    /// `sign-recovery-publish`. Stdin is the 4 chunks of the pair and 1 chunk of the policy's signatures that `tilism`
    /// holds, and nothing after them (signer.md, "`sign-recovery-publish`"), at most [`crate::RECOVERY_LIMIT`] bytes. It
    /// needs the admin key, no anchor, either no stored policy or an unmatched recovery or move baseline given with its
    /// origin, and the app's second check ([`Context::with_second_verifier`]). It signs the policy and the key list.
    ///
    /// The app refuses the call while another `sign-recovery-publish`, a `sign-move-publish`, a `read-token` or a
    /// `sign-first-publish` is open, and checks again in 1 step with the store that it holds no anchor and the same
    /// baseline as when the call started, still unmatched. It then stores the decoded head as [`Origin::Recovery`] with
    /// `matched: false`, in place of any unmatched recovery baseline and at whatever version, which its no-downgrade rule
    /// must allow, because nothing verified the baseline that it replaces (signer.md, "`sign-recovery-publish`"). In the
    /// same step it drops every grants base that it holds, because each was verified under the keys of the baseline
    /// that the store replaces (signer.md, "Notation"), and adds [`crate::Decoded::policy_tenant`] to its held tenants.
    SignRecoveryPublish,
    /// `sign-move-publish`. Stdin is the 4 chunks of the pair, 1 chunk of the bytes of the head that the policy follows,
    /// and 1 chunk of the policy's signatures that `tilism` holds, which in a move is OLD's, and nothing after them
    /// (signer.md, "`sign-move-publish`"), at most [`crate::MOVE_LIMIT`] bytes. It needs what `sign-recovery-publish`
    /// needs: the admin key, no anchor, either no stored policy or an unmatched recovery or move baseline given with its
    /// origin, and the app's second check. It signs the policy and the key list.
    ///
    /// The app refuses the call while another `sign-move-publish`, a `sign-recovery-publish`, a `read-token` or a
    /// `sign-first-publish` is open, and refuses each of those 4 while a `sign-move-publish` is open. It checks again in
    /// 1 step with the store that it holds no anchor and the same baseline as when the call started, still unmatched.
    /// It then stores the decoded head as [`Origin::Move`] with `matched: false`, in place of any unmatched recovery
    /// baseline and at whatever version, which its no-downgrade rule must allow, and drops every grants base that it
    /// holds in the same step, as for `sign-recovery-publish`. In that step it also adds [`crate::Decoded::policy_tenant`]
    /// to its held tenants. It answers no signature line unless the store succeeded.
    SignMovePublish,
    /// `sign-host-certs`. Stdin is the request line, the 4 chunks of the policy pair of the `sign-publish` that follows,
    /// its n bundles with no `host_cert`, its k host-key pairs and the bytes to sign of each host certificate, at most
    /// [`crate::BATCH_LIMIT`] bytes. It needs the admin key and the policy that this machine last signed or followed.
    ///
    /// The answer holds the nonce of the request, which the app keeps (see [`crate::HostCerts`]). The decoder holds no
    /// state, so the app refuses a nonce it has seen, and spends the nonce before it shows the approval.
    SignHostCerts,
    /// `sign-record`. Stdin is the chunks of an owner revocation record: the `tlmaccess-revoke-owner` preimage, the
    /// record, and 1 chunk for each distinct ID of the record's `retire`, in the order of first naming, each the
    /// canonical bytes of the record that hashes to that ID (signer.md, "`sign-record`"), at most
    /// [`crate::RECORD_LIMIT`] bytes. It needs the admin key and, to judge the record, the policy that this machine
    /// last signed. It reads no bundles, second check or certificate record. It signs the preimage.
    ///
    /// It reads its framing before the gate of an unmatched recovery or move baseline, which every other subcommand
    /// that the gate refuses meets before its stdin is read, because signer.md orders the steps so: a badly framed
    /// request answers `bad sign-record framing` and a framed one `refusing to sign: unconfirmed baseline`.
    SignRecord,
    /// `forget-first-publish <hash>`, where `hash` is the argument as the caller was given it. Stdin is not read. It
    /// needs the admin key and the policy that this machine holds, which must have this hash and either be a recovery
    /// or move baseline, matched or not, or be version 1 and held as [`Origin::Signed`] with `before: None` and
    /// `matched: false`, the baseline that `sign-first-publish` stores ([`Context::with_baseline_origin`]), and it signs
    /// nothing: the answer holds the approval and no document to sign. A version 1 held with a `before` is refused,
    /// because its tenant is held. It, `sign-recovery-publish` and `sign-move-publish` are the only subcommands that
    /// run on an unmatched recovery or move baseline. When the app clears the baseline on yes, it drops every grants
    /// base that it holds in the same step (signer.md, "Notation"), and removes no held tenant.
    ForgetFirstPublish { hash: String },
}

/// What the decoder knows about the call besides stdin. Build it with [`Context::new`], so that a field added later
/// does not break a caller.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Context {
    /// The key this call signs with.
    pub role: KeyRole,
    /// The public key of that key. A certificate is signed only when it names this key, in the same wire form, as its
    /// signature key, because a certificate that names another signer, or the same secret in another form (a FIDO
    /// twin), would be one that this signature does not make.
    pub key: KeyLine,
    /// The helper's clock, in whole Unix seconds. A token that the key signs without asking the owner is held to it,
    /// so that the helper does not sign a token for a time that is not near.
    pub now: i64,
    /// The policy that this machine last signed, which a policy document is described as a change against. It is
    /// `None` until this machine has signed one, and then the document is described in full. The app owns the rule
    /// that no policy goes back to a lower version or changes at its own version; the decoder describes what it is
    /// given and holds the head to what it can check from the head itself. A key list is signed only as the list of
    /// this policy, so with `None` a key list is refused.
    pub policy: Option<PolicyHead>,
    /// How the app came to hold `policy`, which `forget-first-publish`, `sign-recovery-publish` and `sign-move-publish`
    /// read, and which refuses every other subcommand while it is an unmatched recovery or move baseline. Private, so
    /// that the only way to set it is [`Context::with_baseline_origin`].
    baseline_origin: Option<Origin>,
    /// The coordinator's ID of the tenant that this device is enrolled in, which is also the `tenant` of every policy
    /// document (README.md, "Terms"). The stored policy's own `tenant` binds a token when there is one, and this binds
    /// it when there is none. Private, so that the only way to set it is [`Context::with_tenant`], which holds it to its
    /// grammar.
    tenant: Option<String>,
    /// Where the head of a server's grants chain is asked for, once the decoder knows the
    /// server. `None` when the app keeps none, and then a grants document is described in full. Private, so that the only
    /// way to set it is [`Context::with_bundles`].
    bundles: Option<Bundles>,
    /// The certificate record of `sign-host-certs` (signer.md, "`sign-host-certs`"): the SHA-256 of the bytes to sign of
    /// each certificate that this helper signed in its last 15 minutes. Private, so that the only way to set it is
    /// [`Context::with_certificate_record`].
    certificate_record: Vec<[u8; 32]>,
    /// The anchor that this device holds in place of a baseline (signer.md, "`read-token`"), which a device join is held
    /// to. Private, so that the only way to set it is [`Context::with_anchor`].
    anchor: Option<Anchor>,
    /// The tenants whose chain may hold this device's key (signer.md, "Notation"), which `sign-first-publish` refuses.
    /// Private, so that the only way to set it is [`Context::with_held_tenants`], which holds each to its grammar.
    held_tenants: BTreeSet<String>,
    /// The helper's `seal-pub` answer, which a document's own `seal_key` is held to. Private, so that the only way to
    /// set it is [`Context::with_seal_pub`].
    seal_pub: Option<SealKey>,
    /// The app's second check of a signature (sshsig.md, "The second check"). Private, so that the only way to set it
    /// is [`Context::with_second_verifier`].
    second_verifier: Option<Verifier>,
}

/// What a document may give this device's own read key as its `seal_key`, besides the `seal-pub` answer (signer.md,
/// "`seal-pub` and `open-seal`").
#[derive(Debug, Clone, Copy)]
pub(crate) enum SealRule<'a> {
    /// Only the answer: a first publish or a device join, which no document before it vouches for.
    Answer,
    /// The answer or `kept`, which is what the baseline gives this device: the pair of "The checks".
    AnswerOrKept(Option<&'a SealKey>),
}

impl Context {
    /// A call that signs with the key `key`, which holds `role`, at the time `now` in whole Unix seconds (the helper's
    /// clock, with any fraction dropped). It has no default, so that no caller builds a context that skips the clock.
    /// It holds no stored policy until [`Context::with_policy`] gives it one.
    #[must_use]
    pub fn new(role: KeyRole, key: &KeyLine, now: i64) -> Self {
        Self {
            role,
            key: key.clone(),
            now,
            policy: None,
            baseline_origin: None,
            tenant: None,
            bundles: None,
            certificate_record: Vec::new(),
            anchor: None,
            held_tenants: BTreeSet::new(),
            seal_pub: None,
            second_verifier: None,
        }
    }

    /// The same call with `record` as the certificate record of `sign-host-certs`: the SHA-256 of the bytes to sign of
    /// each host certificate that this helper signed in its last 15 minutes. A bundle of a `sign-publish` that carries
    /// a `host_cert` is signed only when the hash of that certificate's bytes to sign is in the record and its
    /// signature verifies under this call's key, and with no record every such bundle is refused. The app keeps the
    /// record, drops what is older than 15 minutes, and spends it after the request.
    ///
    /// # Errors
    ///
    /// [`Refusal::CertificateRecord`] when a hash of `record` is not 32 bytes. It never becomes a shorter record, which
    /// would refuse a certificate that the helper signed.
    pub fn with_certificate_record<H: AsRef<[u8]>>(
        mut self,
        record: impl IntoIterator<Item = H>,
    ) -> Result<Self, Refusal> {
        self.certificate_record = record
            .into_iter()
            .map(|hash| <[u8; 32]>::try_from(hash.as_ref()).map_err(|_| Refusal::CertificateRecord))
            .collect::<Result<_, _>>()?;
        Ok(self)
    }

    /// The hashes of [`Context::with_certificate_record`], which are none when the caller gave none.
    pub(crate) fn certificate_record(&self) -> &[[u8; 32]] {
        &self.certificate_record
    }

    /// The same call with `store` as where the base of a server's grants documents is asked for. A grants document is
    /// described as what it changes against that base when it follows or replaces it, and in full otherwise. It is
    /// refused when the store fails, or when what it gives is not a grants document of that server at the version it
    /// says. A grants document is also refused unless it is tied to the stored policy ([`Context::with_policy`]),
    /// whether or not a store is given.
    #[must_use]
    pub fn with_bundles(mut self, store: Arc<dyn BundleStore>) -> Self {
        self.bundles = Some(Bundles::new(store));
        self
    }

    /// The same call with `head` as the policy that this machine last signed. A policy document is then described as
    /// what it changes against `head`, and is refused when `head` is not a policy that hashes to its hash, when the
    /// document does not follow it, or when it is for another tenant. Every admin sign is also refused unless this
    /// call's key is an admin key of `head`, because no verifier accepts the signature of another key. The key is
    /// compared by its wire encoding, so the FIDO twin of an admin key is refused. A `tlmaccess-key-check` sign is the
    /// exception, since the owner's new admin key signs it before any policy lists the key.
    #[must_use]
    pub fn with_policy(mut self, head: PolicyHead) -> Self {
        self.policy = Some(head);
        self
    }

    /// The same call with `origin` as how the app came to hold the policy of [`Context::with_policy`], which is what it
    /// stores with that baseline for `follow` (see [`crate::follow::Baseline`]). `forget-first-publish` refuses a
    /// baseline unless `origin` says that `sign-recovery-publish` or `sign-move-publish` stored it, or that
    /// `sign-first-publish` did, which is [`Origin::Signed`] with `before: None`, and no `follow` has matched it since.
    /// A version 1 that this Mac signed with a `before` is refused, because its tenant is held. `sign-recovery-publish`
    /// and `sign-move-publish` refuse a baseline unless `origin` says that it is an unmatched recovery or move
    /// baseline. With no origin all 3 refuse, because the baseline may be one that `follow` took from an anchor, so the
    /// app gives the origin whenever it holds a policy. While `origin` is an unmatched recovery or move baseline, every
    /// other subcommand is refused before stdin is read, whatever the key (signer.md, "The checks"). The origin is read
    /// only with a policy.
    #[must_use]
    pub fn with_baseline_origin(mut self, origin: Origin) -> Self {
        self.baseline_origin = Some(origin);
        self
    }

    /// The origin that [`Context::with_baseline_origin`] set, or `None` when the caller gave none.
    #[must_use]
    pub fn baseline_origin(&self) -> Option<&Origin> {
        self.baseline_origin.as_ref()
    }

    /// The same call with `id` as the tenant that this device is enrolled in. A read or call token is then signed only
    /// for that tenant (readauth.md, "What a call holds a token to"), and a stored policy of another tenant refuses
    /// every token.
    ///
    /// # Errors
    ///
    /// [`Refusal::TenantId`] when `id` is not a UUID of 36 bytes in lower case. It never becomes "no tenant", which
    /// would let every token through.
    pub fn with_tenant(mut self, id: &str) -> Result<Self, Refusal> {
        check_tenant_uuid(id).map_err(|_| Refusal::TenantId)?;
        self.tenant = Some(id.to_owned());
        Ok(self)
    }

    /// The same call with `anchor` as the anchor that this device holds in place of a baseline, which `read-token` took
    /// from the owner (signer.md, "`read-token`", step 6). A device join is then signed only for the anchor's tenant
    /// (pairing.md, "The device join object"), and with no anchor its tenant is shown and not compared.
    #[must_use]
    pub fn with_anchor(mut self, anchor: Anchor) -> Self {
        self.anchor = Some(anchor);
        self
    }

    /// The anchor that [`Context::with_anchor`] set, or `None` when the caller gave none.
    #[must_use]
    pub fn anchor(&self) -> Option<&Anchor> {
        self.anchor.as_ref()
    }

    /// The same call with `ids` as the held tenants: the tenant of every anchor that this device has held and of every
    /// baseline that it has stored, except a version 1 that the helper signed with no baseline before it (signer.md,
    /// "Notation"; `Decoded::policy_tenant` of the `tlmaccess-decode-ffi` crate has the rule). The chain of such a
    /// tenant may hold this device's key, so `sign-first-publish` refuses a policy of one, before any prompt. Order and
    /// repeats do not matter, and an empty list is a device that has held none.
    ///
    /// The app keeps the list. It adds a tenant in the same step as the store that holds it, and never removes one,
    /// whether the anchor lapses, `forget-first-publish` clears the baseline or a later baseline replaces it. It keeps
    /// the list, like its baseline and its anchor, where no other process of the owner's session can write it
    /// (signer.md, "Notation"), because a process that could write it could empty it and let the helper sign a second
    /// version 1 of a held tenant.
    ///
    /// # Errors
    ///
    /// [`Refusal::HeldTenantId`] when an entry is not a UUID of 36 bytes in lower case. It never becomes a shorter list,
    /// which would let a held tenant sign a second first publish.
    pub fn with_held_tenants(
        mut self,
        ids: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<Self, Refusal> {
        self.held_tenants = ids
            .into_iter()
            .map(|id| {
                let id = id.as_ref();
                check_tenant_uuid(id).map_err(|_| Refusal::HeldTenantId)?;
                Ok::<_, Refusal>(id.to_owned())
            })
            .collect::<Result<_, _>>()?;
        Ok(self)
    }

    /// The 1 check of the held tenants ([`Context::with_held_tenants`]), which `sign-first-publish` and a plain
    /// `sign --message-stdin` of a version 1 policy both make (signer.md, "`sign-first-publish`", step 2, and "`sign
    /// --message-stdin`").
    ///
    /// # Errors
    ///
    /// [`PublishFault::HeldTenant`], which names `tenant`, when it is held.
    pub(crate) fn refuse_held_tenant(&self, tenant: &str) -> Result<(), Refusal> {
        if self.held_tenants.contains(tenant) {
            return Err(Refusal::Publish(PublishFault::HeldTenant {
                tenant: quoted_account(tenant),
            }));
        }
        Ok(())
    }

    /// The same call with `answer` as the helper's own `seal-pub` answer, for a helper that answers it (signer.md,
    /// "`seal-pub` and `open-seal`"). `sign-publish` and `sign-host-certs` then sign only a policy that gives this
    /// device's own read key the baseline's `seal_key` or `answer`, `sign-first-publish` only one that gives it `answer`,
    /// a device join is signed only with `answer` as its `seal_key`, and a plain `sign` of a policy is refused. With no
    /// answer, which is a helper that answers `unknown command`, no `seal_key` is held to anything.
    #[must_use]
    pub fn with_seal_pub(mut self, answer: SealKey) -> Self {
        self.seal_pub = Some(answer);
        self
    }

    /// The answer that [`Context::with_seal_pub`] set, or `None` when the caller gave none.
    #[must_use]
    pub fn seal_pub(&self) -> Option<&SealKey> {
        self.seal_pub.as_ref()
    }

    /// Whether `given`, the `seal_key` that a document gives this device's own read key, passes `rule` against the
    /// [`Context::with_seal_pub`] answer. It is the 1 comparison of seal keys that holds a document to the answer. An
    /// absent seal key is a value, so it passes only as an absent kept one, and with no answer every `given` passes.
    pub(crate) fn holds_own_seal_key(&self, given: Option<&SealKey>, rule: SealRule<'_>) -> bool {
        let Some(answer) = &self.seal_pub else {
            return true;
        };
        let is = |other: Option<&SealKey>| match (given, other) {
            (Some(given), Some(other)) => given.point() == other.point(),
            (None, None) => true,
            _ => false,
        };
        is(Some(answer)) || matches!(rule, SealRule::AnswerOrKept(kept) if is(kept))
    }

    /// The same call with `verifier` as the app's second check of a signature (sshsig.md, "The second check"), which
    /// `sign-publish` runs on each signature of a dropped key's record that its own check accepts, before it trusts who
    /// signed the record, and `sign-recovery-publish` and `sign-move-publish` on each signature of the policy that its own
    /// check accepts, before they take the policy as this device's first baseline. With none, a `sign-publish` that
    /// carries such a record and every `sign-recovery-publish` and `sign-move-publish` whose signatures the first check
    /// accepts refuse with `CannotVerify`, because a check that did not run says nothing of a signature.
    #[must_use]
    pub fn with_second_verifier(mut self, verifier: Arc<dyn SecondVerifier>) -> Self {
        self.second_verifier = Some(Verifier::new(verifier));
        self
    }

    /// The check of [`Context::with_second_verifier`], or `None` when the caller gave none.
    pub(crate) fn second_verifier(&self) -> Option<&dyn SecondVerifier> {
        self.second_verifier.as_ref().map(Verifier::check)
    }

    /// The tenant ID that [`Context::with_tenant`] set, or `None` when the caller gave none.
    #[must_use]
    pub fn tenant(&self) -> Option<&str> {
        self.tenant.as_deref()
    }

    /// The same call with no store of grants bases, so that every grants document is described in full. A first publish
    /// has nothing before it for any document to follow.
    pub(crate) fn without_bundles(&self) -> Self {
        Self {
            bundles: None,
            ..self.clone()
        }
    }

    /// The base that the store of [`Context::with_bundles`] holds for `server` (see [`BundleStore::stored`]). It is
    /// `None` when the store has none or the context has no store.
    ///
    /// # Errors
    ///
    /// Whatever the store refuses with.
    pub(crate) fn stored_bundle(&self, server: &str) -> Result<Option<BundleHead>, Refusal> {
        self.bundles
            .as_ref()
            .map_or(Ok(None), |bundles| bundles.stored(server))
    }
}
