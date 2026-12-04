//! Why the decoder will not describe a request. The helper writes the [`Display`](std::fmt::Display) line to stderr
//! and exits non-zero, before any prompt.

use std::fmt;

use crate::batch::FramingFault;
use crate::canonical;
use crate::follow::AnchorFault;
use crate::forget_first_publish::ForgetFault;
use crate::grants;
use crate::key_line::KeyFault;
use crate::policy;
use crate::request::KeyRole;
use crate::revocation;
use crate::sign_host_certs::HostCertsFault;
use crate::sign_publish::{PublishFault, RecoveryCall};
use crate::sign_record::RecordFault;
use crate::text::Quoted;

/// What is wrong with the `--message-stdin` frame (spec/signer.md, "The subcommands").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameFault {
    /// Fewer than the 4 bytes of the length.
    TooShort,
    /// The length points past the end of stdin.
    LengthPastEnd,
    /// Nothing follows the preimage. No signed document is empty.
    EmptyMessage,
}

/// What is wrong with the SSHSIG preimage inside the frame (sshsig.md, "What a signature commits to").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreimageFault {
    /// It does not start with the 6 bytes `SSHSIG`.
    Magic,
    /// A field is cut short or its length points past the end.
    Truncated,
    /// Bytes remain after the hash.
    TrailingBytes,
    /// The namespace is empty or has a character outside letters, digits, `.`, `_` and `-`.
    NamespaceGrammar,
    /// The reserved field is not empty.
    ReservedNotEmpty,
    /// The hash is not the 64 bytes of a sha512 digest.
    DigestLength,
}

/// A text field of a certificate, which the owner is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertField {
    KeyId,
    Principal,
    /// The name or the value of a critical option, or the whole field.
    CriticalOptions,
    /// The name of an extension, or the whole field.
    Extensions,
}

/// What is wrong with the to-be-signed bytes of a certificate (PROTOCOL.certkeys and spec/signer.md).
/// None of them carries text of the input, so a refusal that shows 1 cannot be spoofed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertFault {
    /// A field is cut short or its length points past the end.
    Truncated,
    /// Bytes remain after the signature key, or inside a field that holds a list.
    TrailingBytes,
    /// The bytes do not start with the name of a certificate type that a key line may have.
    UnknownKeyType,
    /// The nonce is not the 32 bytes that every certificate of tilism has.
    NonceLength,
    /// The key that the certificate certifies is not a key that a key line may hold.
    CertifiedKey(KeyFault),
    /// The key that signed the certificate is not a key that a key line may hold.
    SignatureKey(KeyFault),
    /// The type is neither user (1) nor host (2).
    NotUserOrHost,
    /// A key ID or a principal is longer than 128 bytes, or a list of options is longer than 1,024.
    TooLong(CertField),
    /// More than 256 principals.
    TooManyPrincipals,
    /// No principal, which OpenSSH reads as every principal.
    NoPrincipals,
    /// A user certificate's principal outside bundle.md's principal grammar, which no headline could name.
    PrincipalGrammar,
    /// A `source-address` that is not a From list of policydoc.md's grammar, which no headline could name.
    SourceAddressGrammar,
    /// A text that is empty, which the owner could not be shown.
    Empty(CertField),
    /// A text that is not UTF-8, which the owner could not be shown as it is.
    NotUtf8(CertField),
    /// The names of the options or the extensions are not in strictly increasing order.
    NotInOrder(CertField),
    /// `valid_after` is not before `valid_before`.
    Window,
    /// The certificate ends after the year 9999, which includes the end of time that `ssh-keygen -s` writes without
    /// `-V`.
    TimeRange,
    /// A critical option that the decoder does not know, which a host would refuse to honour.
    UnknownCriticalOption,
    /// An extension with data, which no extension of tilism has.
    ExtensionData,
    /// An option or an extension whose data holds an empty string, which Go writes back as no data.
    EmptyValue,
    /// The reserved field is not empty.
    Reserved,
    /// A key ID or a principal with a space at its start or end, which the owner could not see.
    EdgeSpace(CertField),
    /// The signature key is not the key that this call signs with, byte for byte.
    ForeignSigner,
    /// The read key never signs a certificate.
    ReadKey,
    /// A certificate of `sign-host-certs` that is not a host certificate.
    NotHost,
    /// A host certificate that certifies the key that this call signs with, which is never a server's host key.
    HostOwnKey,
    /// A host certificate with a critical option or an extension.
    HostOptions,
    /// A host name with `*` or `?`, which a host would read as a pattern.
    HostWildcard,
    /// A host certificate's name that is neither a server name nor an address, which no server of a policy has.
    HostNameGrammar,
    /// A host certificate whose key ID is none of its names.
    HostKeyIdNotAName,
    /// A host certificate that is valid for longer than the bound that spec/signer.md sets.
    HostTooLong,
    /// A certificate with the key ID of the owner's login certificate whose certified key is not a plain
    /// `ssh-ed25519` key.
    LoginKeyType,
    /// A login certificate that certifies the key that this call signs with.
    LoginOwnKey,
    /// A login certificate with a critical option.
    LoginCriticalOption,
    /// A login certificate with an extension other than `permit-pty`.
    LoginExtension,
    /// A login certificate that is valid for longer than 12 hours.
    LoginTooLong,
    /// A login certificate of a publish that is not a user certificate with the key ID `owner-login`.
    NotOwnerLogin,
    /// A login certificate of a publish that lacks the extension `permit-pty`.
    LoginNoPermitPty,
    /// A certificate that begins more than 5 minutes before the helper's clock or more than 2 minutes after it.
    NotAboutNow,
    /// A login certificate that ends after the policy that is being signed does.
    LoginOutlivesPolicy,
    /// A login certificate whose principals are not exactly the owner's login principals of the policy, or that lists
    /// one twice.
    LoginPrincipals,
}

/// What is wrong with the stored policy or the stored grants document that a document is described against. A baseline
/// that cannot be trusted would describe the wrong change, so the document is never described in full instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredFault {
    /// The hash is not the 32 bytes of a SHA-256 digest.
    HashLength,
    /// The document is longer than a policy or grants document may be, so it is refused before it is hashed.
    TooLarge,
    /// The document does not hash to the stored hash.
    HashMismatch,
    /// The document of a stored policy is not a policy that the reader accepts, for the reason that the fault gives.
    Document(policy::Fault),
    /// The document of a stored bundle is not a grants document that the reader accepts, for the reason that the fault
    /// gives.
    Grants(grants::Fault),
    /// The document is at another version than the stored one says.
    VersionMismatch,
    /// The document of a stored bundle is for another tenant or another server than the one that the app was asked for,
    /// so it is the baseline of another chain.
    Subject,
}

/// Which rule of policydoc.md, "Following the head", a policy document breaks against the stored policy. The spec
/// calls each of them `Chain` or `Expired`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainFault {
    /// The document is for another tenant than the stored policy (rule 1).
    Tenant,
    /// The document is more than 1 version after the stored policy, so it is not the version after the head (rule 2).
    /// What the versions in between changed, and so what the document needs, is not known on this machine.
    Gap,
    /// The document is the next version, and its `previous` is not the hash of the stored one (rule 3).
    Previous,
    /// The document's expiry is not after the helper's clock (rule 4).
    Expired,
    /// No policy is stored, and the document is for another tenant than the one this device is enrolled in. The spec
    /// has no rule for it, because it is the decoder's own: a first document becomes the head, and the head's tenant is
    /// the tenant of every token that the read key then signs with no prompt.
    EnrolledTenant,
    /// No policy is stored, and this device holds an anchor (signer.md, "`read-token`"). Its first baseline comes only
    /// from the anchor, by `follow` (signer.md, "`follow`", step 2), so a policy signed beside the anchor would be a
    /// first baseline that `tilism` chose. `sign-first-publish` refuses it by signer.md's step 2, and a plain `sign`
    /// of a policy for the same reason.
    AnchorHeld,
}

/// Why a device join is refused for what this device holds, whatever the join's own fields say (pairing.md, "The device
/// join object").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinFault {
    /// This device holds a baseline. A new device signs its join before `follow` takes its anchor, and a rerun resends
    /// the stored join and never signs a new one, so a device with a baseline has no join to sign.
    BaselineHeld,
    /// The join is for another tenant than the anchor that this device holds, whose tenant the owner compared with the
    /// inviting device's (signer.md, "`read-token`"). The join's tenant is in its grammar, and so is the anchor's.
    Tenant { join: Quoted, anchor: Quoted },
    /// The helper answers `seal-pub`, and the join's `seal_key` is absent or another key, which the approver would publish
    /// as this device's own and the pair rule would keep from then on (signer.md, "`seal-pub` and `open-seal`").
    SealKeyNotAnswered,
}

impl fmt::Display for JoinFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BaselineHeld => f.write_str(
                "this device holds a policy, and a device signs its join only before follow takes its first policy, because a rerun resends the stored join",
            ),
            Self::Tenant { join, anchor } => write!(
                f,
                "it joins the account {join}, and the anchor that this device holds, which the owner compared, is for the account {anchor}, so the 2 accounts differ"
            ),
            Self::SealKeyNotAnswered => f.write_str(
                "it gives this device no seal key, or one other than the one that this helper holds",
            ),
        }
    }
}

/// Why `read-join-confirm` refuses a join request that framed, its commitment or its head (signer.md,
/// "`read-join-confirm`", steps 2 and 3). The rules of the request's fields are the join request reader's own
/// refusals. No text holds a byte of the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinConfirmFault {
    /// The request's 1 signature does not verify under its `key` in `tlmaccess-join-request`, for sshsig.md's reason.
    Signature(crate::sshsig::Reason),
    /// N does not meet the request's `commit` (pairing.md, "Refusals", `Commit`).
    Commit,
    /// The head's bytes do not hash to the request's `head`.
    HeadHash,
    /// The head is no policy that the reader accepts on its own, for the reason `fault`.
    Head(policy::Fault),
    /// The head's `tenant` or `version` is not the request's.
    HeadScope,
}

impl fmt::Display for JoinConfirmFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature(reason) => write!(
                f,
                "the join request's signature does not verify under its key ({})",
                reason.name()
            ),
            Self::Commit => f.write_str("N does not meet the join request's commit (Commit)"),
            Self::HeadHash => {
                f.write_str("the head that the request carries does not hash to the join request's head")
            }
            Self::Head(fault) => write!(f, "the head that the request carries is refused as {fault}"),
            Self::HeadScope => f.write_str(
                "the head that the request carries is of another tenant or version than the join request",
            ),
        }
    }
}

/// Which policy lacks this device's own key among its admin keys, so that a signature of the admin key could not be
/// accepted by any verifier. The decoder's own rule: the owner would approve a signature that is made for nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnKeyFault {
    /// The stored policy, which every admin signature of a device that holds one is checked against.
    Stored,
    /// The first policy of a tenant, which its own admin keys check, and which nothing stored could vouch for.
    First,
    /// The policy of `call`, which becomes this device's first baseline, and which a key that it does not list by its
    /// encoding could never publish.
    Recovery(RecoveryCall),
}

/// The policy that a document is tied to, which the text of a tie fault names. A plain `sign` ties its document to the
/// policy that this machine signed, and a publish ties each of its documents to the policy of the same request, which no
/// machine has stored yet (signer.md, "The bundle tie").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TiedPolicy {
    /// The stored policy, which is the policy that this machine last signed.
    Stored,
    /// The policy that the request carries.
    Request,
}

impl fmt::Display for TiedPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Stored => "the stored policy",
            Self::Request => "the request's policy",
        })
    }
}

/// The fields that a grants document copies from the policy, which `internal/signer`'s `CheckBundleTie` holds to the
/// policy's (signer.md, "The bundle tie"). A list is compared as a set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TiedField {
    AdminKeys,
    AdminThreshold,
    RecoveryKeys,
    ReadKeys,
    RoutineCa,
    RoutineCaOperator,
    NarrowingKey,
    SyncKeys,
    RoutineSyncHours,
    BreakGlass,
    Expires,
    /// The server's `root_account`.
    RootAccount,
    /// The server's owner account, when the policy has emergency keys.
    BreakGlassAccount,
}

impl TiedField {
    /// The name of the field, as the document spells it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdminKeys => "admin_keys",
            Self::AdminThreshold => "admin_threshold",
            Self::RecoveryKeys => "recovery_keys",
            Self::ReadKeys => "read_keys",
            Self::RoutineCa => "routine_ca",
            Self::RoutineCaOperator => "routine_ca_operator",
            Self::NarrowingKey => "narrowing_key",
            Self::SyncKeys => "sync_keys",
            Self::RoutineSyncHours => "routine_sync_hours",
            Self::BreakGlass => "break_glass",
            Self::Expires => "expires",
            Self::RootAccount => "root_account",
            Self::BreakGlassAccount => "break_glass_account",
        }
    }
}

/// The kinds of entry that a grants document copies from the policy by their ID or name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TiedEntry {
    Delegation,
    Role,
    Agent,
}

impl TiedEntry {
    /// What the entry is called in a refusal.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Delegation => "delegation",
            Self::Role => "role",
            Self::Agent => "agent",
        }
    }
}

/// How an entry of a grants document is not the policy's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryFault {
    /// The policy has no entry of that ID or name. For a role, that is no role of that name in the version that the
    /// server uses.
    Unknown,
    /// The policy's delegation has no `hosts` entry that covers the document's server, so it is not 1 that the compile
    /// copies into this server's document.
    NotOnServer,
    /// The role's account is in no `accounts` entry of the document and in no delegation's `accounts`, so the document
    /// gives nothing that reaches it.
    Unreached,
    /// The field, as the document spells it, is not the policy's.
    Differs(&'static str),
}

/// Why a grants document is not the policy's that it is tied to (signer.md, "The bundle tie"). The helper has no policy
/// of its own to check a document against except the 1 it signed or the 1 of the same request, so a grants document that
/// it cannot tie to that policy is never signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleTieFault {
    /// The document is for another tenant than the policy's.
    Tenant,
    /// The document is for a server that the policy does not have.
    Server,
    /// The document's field is not the policy's.
    Field(TiedField),
    /// A delegation, role or agent of the document is not the policy's. `id` is its ID or name in the document.
    Entry {
        entry: TiedEntry,
        id: Quoted,
        fault: EntryFault,
    },
    /// A bounded line under the CA of the delegation `delegation` has a command that is not among the commands that the
    /// policy gives that delegation, or has none.
    LineCommand { delegation: Quoted },
}

/// Which rule of the clock a grants document breaks. How it stands against the stored grants document of its server is
/// never a refusal: a document that has no base is described in full (signer.md, "Bundles").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleChainFault {
    /// The document's expiry is not after the helper's clock.
    Expired,
}

/// Which field of a description failed its text rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Reason,
    Kind,
    Headline,
    Change,
    DetailLabel,
    DetailValue,
}

/// How a field of a description failed its text rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextFault {
    Empty,
    /// A character outside 0x20 to 0x7E, which a describer should have escaped.
    NotPrintableAscii,
    /// The reason does not start with a lowercase ASCII letter, so it cannot continue "Tilism Access is trying to".
    NotLowercaseStart,
    EndsWithPeriod,
    /// The reason has more than the 120 characters that macOS shows.
    TooLong {
        characters: usize,
    },
    /// A value of a headline is outside the grammar that it is held to (signer.md, "Approval headlines").
    Grammar(crate::names::NameFault),
}

/// What a decoder will not describe. It is never an instruction to sign: the helper signs only a request that decoded.
///
/// Text from the input is held as [`Quoted`], which is clipped and escaped when it is made, so the line a refusal
/// writes cannot be spoofed or grow with the input. The enum is `non_exhaustive` because each later decoder adds the
/// refusals of its own documents; a caller matches it only to choose an exit status, and refuses on every arm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// Stdin is empty.
    EmptyInput,
    /// Stdin is longer than [`crate::STDIN_LIMIT`], which is refused before anything is parsed.
    InputTooLarge,
    /// The bytes to sign of a certificate, the stdin of a plain `sign` or the login certificate of a publish, start with
    /// `SSHSIG`, so no SSHSIG is ever signed without its message check.
    PlainSshsig,
    /// The `--message-stdin` frame is wrong.
    Frame(FrameFault),
    /// The preimage is not an SSHSIG preimage.
    Preimage(PreimageFault),
    /// The preimage names a hash algorithm other than `sha512`.
    HashAlgorithm(Quoted),
    /// The preimage's hash is not the sha512 of the message.
    MessageMismatch,
    /// The namespace is in no row of sshsig.md, so nothing here knows who signs it or what it means.
    UnknownNamespace(Quoted),
    /// The namespace is a known one that this key never signs.
    NotSignedByKey {
        namespace: &'static str,
        role: KeyRole,
    },
    /// The request is of a kind that this version of the decoder does not describe yet.
    NotDescribed(Undescribed),
    /// A plain `sign` was sent bytes that are not a certificate the decoder reads and describes.
    Certificate(CertFault),
    /// The helper's own key, which the caller holds as a key line, is not a key line. Nothing is signed without a key
    /// to compare a certificate's signature key with.
    OwnKey,
    /// The helper's `seal-pub` answer, which the caller gives as the spelling of a `seal_key`, is not 1. It never
    /// becomes "no answer", which would hold no seal key to anything.
    OwnSealKey,
    /// The helper's clock is before 1970 or past what a whole number of seconds in 64 bits holds, so nothing that
    /// depends on the time is signed.
    Clock,
    /// The message is not what its namespace's document is, such as a key check of the wrong length.
    Malformed {
        namespace: &'static str,
        why: &'static str,
    },
    /// A describer read a field that its own schema lacks, or as another type than the schema gives it. That is a bug
    /// in the describer and no property of any message, so it is not [`Refusal::Malformed`].
    SchemaMisuse { namespace: &'static str },
    /// A describer built a description that breaks the text rules, which is a bug in the describer and never a
    /// property of the input alone.
    Description { field: Field, fault: TextFault },
    /// The tenant ID that the caller gave as this device's own is not a UUID of 36 bytes in lower case, so no token
    /// can be held to it.
    TenantId,
    /// A held tenant that the caller gave is not a UUID of 36 bytes in lower case, so the list of held tenants cannot
    /// be trusted. It echoes no input, and it never becomes a shorter list.
    HeldTenantId,
    /// The message is not a policy document that the reader accepts.
    Policy(policy::Fault),
    /// The policy whose account was asked for writes no services object or no coordinator in it, so it names no
    /// account.
    NoCoordinator,
    /// The stored policy that the message would be described against cannot be trusted as a baseline.
    StoredPolicy(StoredFault),
    /// The policy document does not follow the stored policy, or has expired.
    Chain(ChainFault),
    /// The admin key is this device's own, and the policy that would check its signature does not list it.
    OwnKeyNotAdmin(OwnKeyFault),
    /// A plain `sign` of a policy by a helper that answers `seal-pub`, which signs a policy only in a batch, because
    /// the batches are the only path that holds its own device's `seal_key` (signer.md, "`seal-pub` and `open-seal`").
    PolicyOutsideBatch,
    /// The message is not a key list that the reader accepts.
    KeyList(crate::document::Fault),
    /// This machine holds no signed policy. A reader with no head must fetch the policy that the list names and follow
    /// the chain from it to the head before it trusts a key of the list, which the helper cannot do (policydoc.md, "The
    /// rules of the key list"). The helper signs a list only beside the policy it signed.
    KeyListNoPolicy,
    /// The key list is not byte for byte the list of the policy that it is tied to, so its tenant, its version, its
    /// policy hash, or its keys or their order are not the policy's.
    KeyListTie(TiedPolicy),
    /// This machine holds no policy, and the inviting device holds a device invite to its verified head before it signs:
    /// the invite's label is no admin key's and the head has room for 1 more device (pairing.md, "The device invite
    /// object"). That head is also the version that the new device anchors on, which the owner is shown.
    DeviceInviteNoPolicy,
    /// A device join that this device's state refuses (pairing.md, "The device join object"), which answers inside a
    /// [`Refusal::Batch`] with signer.md's `refusing to sign this join`.
    DeviceJoin(JoinFault),
    /// A join request, its commitment or its head that `read-join-confirm` refuses, which answers inside a
    /// [`Refusal::Batch`] with signer.md's `refusing to read a confirmation`.
    JoinConfirm(JoinConfirmFault),
    /// The values that the app gave as the anchor that this device holds are not an anchor that a device token spells.
    Anchor(AnchorFault),
    /// The message is not a revocation record that the reader accepts, or it is a record that the stored policy does not
    /// let its role revoke.
    Revocation(revocation::Fault),
    /// An owner revocation record has a `retire`, and the decoder holds none of the records that it names, so it cannot
    /// show whose access it gives back (revocation.md, "Describing a record").
    RevocationEndsUnseen,
    /// An owner revocation record that no owner device signs, or a request of `sign-record` whose named records are not
    /// the ones that its retire names.
    Record(RecordFault),
    /// The message is not a grants document that the reader accepts. It is a variant of its own, because the grants fault
    /// has no conversion into a refusal that could report it as the policy's.
    Grants(grants::Fault),
    /// This machine holds no signed policy, so nothing can tie the grants document.
    BundleNoPolicy,
    /// The grants document is not the policy's that it is tied to.
    BundleTie(TiedPolicy, BundleTieFault),
    /// The stored grants document that the app gave for the server cannot be trusted as a baseline.
    StoredBundle(StoredFault),
    /// The grants document has expired.
    BundleChain(BundleChainFault),
    /// The app could not read the grants document it stored for the server, so the decoder cannot tell a first document
    /// from a change, and describing it in full would hide the change.
    BundleStore,
    /// The server that [`crate::who_can_log_in`] was asked about is not one that the policy lists, so no one is said to
    /// log in to it.
    UnlistedServer(Quoted),
    /// A batch request that a helper answers `bad <batch> framing`, before any prompt.
    Framing {
        /// The subcommand that was called.
        batch: &'static str,
        fault: FramingFault,
    },
    /// A document of a batch request, a device join, or any `sign` on an unmatched recovery baseline, that a helper
    /// refuses, before any prompt, with the words that signer.md gives the call in front of `cause`, which is what the
    /// document or the request is refused for.
    Batch {
        /// The words that start the helper's stderr, such as `refusing to sign this publish as a pair`.
        answer: &'static str,
        cause: Box<Refusal>,
    },
    /// A rule of `sign-publish` that is no fault of 1 document.
    Publish(PublishFault),
    /// A hash in the certificate record that the caller gave is not the 32 bytes of a SHA-256 digest.
    CertificateRecord,
    /// A request that this helper does not implement: a `sign-host-certs` request of a version other than 2. The helper
    /// exits with status 2 and `unknown command`, which is how a caller learns to fall back (signer.md, "Answers").
    UnknownCommand,
    /// A rule of `sign-host-certs` that is no fault of 1 document.
    HostCerts(HostCertsFault),
    /// A `forget-first-publish` that the baseline does not allow.
    Forget(ForgetFault),
}

/// What a decoder with no describer yet refuses by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undescribed {
    /// A namespace that this key may sign, whose document nothing decodes yet.
    Namespace(&'static str),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // A batch answers in the words that signer.md gives it, which are not these.
            Self::Framing { .. } | Self::Batch { .. } | Self::UnknownCommand => self.write_cause(f),
            _ => {
                f.write_str("refusing to sign: ")?;
                self.write_cause(f)
            }
        }
    }
}

/// What a [`Refusal`] says without the words that name the call, so that another call can give the cause as its own.
pub(crate) struct Cause<'a>(pub(crate) &'a Refusal);

impl fmt::Display for Cause<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.write_cause(f)
    }
}

impl Refusal {
    #[expect(
        clippy::too_many_lines,
        reason = "1 arm per refusal and no catch-all, so that a new refusal has to choose its text"
    )]
    fn write_cause(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => f.write_str("stdin is empty"),
            Self::InputTooLarge => {
                write!(f, "stdin is longer than {} bytes", crate::STDIN_LIMIT)
            }
            Self::PlainSshsig => {
                f.write_str("the bytes to sign of a certificate are an SSHSIG preimage, which only --message-stdin signs")
            }
            Self::Frame(fault) => write!(f, "bad --message-stdin framing: {}", frame_text(*fault)),
            Self::Preimage(fault) => write!(f, "not an SSHSIG preimage: {}", preimage_text(*fault)),
            Self::HashAlgorithm(name) => write!(f, "the hash algorithm {name} is not sha512"),
            Self::MessageMismatch => {
                f.write_str("the message does not match the hash in the preimage")
            }
            Self::UnknownNamespace(namespace) => {
                write!(f, "the namespace {namespace} is not one Tilism Access defines")
            }
            Self::NotSignedByKey { namespace, role } => {
                write!(
                    f,
                    "the {role} key never signs in the namespace \"{namespace}\""
                )
            }
            Self::Certificate(fault) => {
                write!(f, "not a certificate that Tilism Access signs: {fault}")
            }
            Self::OwnKey => f.write_str("the helper's own key is not a valid key line"),
            Self::OwnSealKey => f.write_str(
                "the seal key that the app gives as its seal-pub answer is not a P-256 point in its 1 spelling",
            ),
            Self::Clock => f.write_str("the helper's clock is not a time since 1970"),
            Self::NotDescribed(Undescribed::Namespace(namespace)) => {
                write!(
                    f,
                    "documents in the namespace \"{namespace}\" are not described yet"
                )
            }
            Self::Malformed { namespace, why } => {
                write!(f, "a {namespace} message is malformed: {why}")
            }
            Self::SchemaMisuse { namespace } => write!(
                f,
                "the decoder of {namespace} messages reads a field that its own schema lacks, which is a bug in the decoder and no fault of the message"
            ),
            Self::Description { field, fault } => {
                write!(f, "the description's {field:?} is wrong: {fault:?}")
            }
            Self::TenantId => {
                f.write_str("the tenant ID of this device is not a UUID of 36 bytes in lower case")
            }
            Self::HeldTenantId => {
                f.write_str("a held tenant of this device is not a UUID of 36 bytes in lower case")
            }
            Self::Policy(fault) => write!(f, "the policy document is refused as {fault}"),
            Self::NoCoordinator => f.write_str(
                "the policy document writes no coordinator, so it names no account",
            ),
            Self::StoredPolicy(fault) => write!(f, "the stored policy is refused: {fault}"),
            Self::Chain(fault) => write!(f, "the policy document is refused: {fault}"),
            Self::OwnKeyNotAdmin(fault) => write!(f, "this Mac's key is refused: {fault}"),
            Self::PolicyOutsideBatch => f.write_str(
                "the policy document is refused: this helper answers seal-pub, and it signs a policy only in sign-publish, sign-host-certs or sign-first-publish, which hold this device's seal key",
            ),
            Self::KeyList(fault) => write!(f, "the key list is refused as {fault}"),
            Self::KeyListNoPolicy => f.write_str(
                "the key list is refused: this machine has signed no policy, and a list is signed only beside the policy that it is built from, which this machine cannot fetch and chain",
            ),
            Self::DeviceJoin(fault) => write!(f, "{fault}"),
            Self::JoinConfirm(fault) => write!(f, "{fault}"),
            Self::Anchor(fault) => write!(f, "the anchor that this device holds is refused: {fault}"),
            Self::DeviceInviteNoPolicy => f.write_str(
                "the device invite is refused: this machine holds no policy, and an invite is signed only against the policy whose labels and devices it is held to and whose version the new device anchors on",
            ),
            Self::KeyListTie(policy) => write!(
                f,
                "the key list is refused: it is not the list that {policy} gives, whose tenant, version, policy hash and keys, in order, a list must have"
            ),
            Self::Revocation(fault) => write!(f, "the revocation record is refused as {fault}"),
            Self::RevocationEndsUnseen => f.write_str(
                "the revocation record has a retire, and this helper holds none of the records that it names, so the owner would approve an end of revocation they can't see",
            ),
            Self::Record(fault) => write!(f, "{fault}"),
            Self::Grants(fault) => write!(f, "the grants document is refused as {fault}"),
            Self::BundleNoPolicy => f.write_str(
                "the grants document is refused: this machine has signed no policy, and a grants document is signed only as the compile of the policy that it signed",
            ),
            Self::BundleTie(policy, fault) => {
                write!(f, "the grants document is refused: {}", Worded(fault, *policy))
            }
            Self::StoredBundle(fault) => {
                write!(f, "the stored grants document is refused: {fault}")
            }
            Self::BundleChain(fault) => write!(f, "the grants document is refused: {fault}"),
            Self::BundleStore => f.write_str(
                "the app could not read the grants document that it stored for this server",
            ),
            Self::UnlistedServer(server) => write!(
                f,
                "the policy lists no server {server}, so it says nothing of who logs in to it"
            ),
            Self::Framing { batch, fault } => write!(f, "bad {batch} framing: {fault}"),
            Self::Batch { answer, cause } => write!(f, "{answer}: {}", Cause(cause)),
            Self::Publish(fault) => write!(f, "{fault}"),
            Self::UnknownCommand => f.write_str("unknown command"),
            Self::HostCerts(fault) => write!(f, "{fault}"),
            Self::Forget(fault) => write!(f, "{fault}"),
            Self::CertificateRecord => {
                f.write_str("a hash of the certificate record is not 32 bytes")
            }
        }
    }
}

impl Refusal {
    /// The refusal of a `fault` that a document reader gave for a document of `namespace`, which `wrap` says the role
    /// of.
    ///
    /// This is the 1 rule for a fault of the reader's own use of the schema: it is a bug of the decoder and no fault of
    /// any document, so it is [`Refusal::SchemaMisuse`] for the namespace, as the enrolment documents report it.
    pub(crate) fn of_fault(
        namespace: &'static str,
        fault: crate::document::Fault,
        wrap: impl FnOnce(crate::document::Fault) -> Self,
    ) -> Self {
        if fault.reason() == policy::Reason::Document(canonical::Reason::SchemaMisuse) {
            Self::SchemaMisuse { namespace }
        } else {
            wrap(fault)
        }
    }

    /// The refusal of a `fault` that the policy reader gave for a document, which `wrap` says the role of. A fault of
    /// the reader's own use of the schema is reported for the policy namespace whichever document it came from.
    pub(crate) fn of_policy_fault(fault: policy::Fault, wrap: fn(policy::Fault) -> Self) -> Self {
        Self::of_fault(policy::NAMESPACE, fault, wrap)
    }
}

impl From<policy::Fault> for Refusal {
    fn from(fault: policy::Fault) -> Self {
        Self::of_policy_fault(fault, Self::Policy)
    }
}

impl fmt::Display for StoredFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HashLength => f.write_str("its hash is not 32 bytes"),
            Self::TooLarge => f.write_str("its document is longer than a document may be"),
            Self::HashMismatch => f.write_str("its document does not hash to its hash"),
            Self::Document(fault) => write!(f, "its document is refused as {fault}"),
            Self::Grants(fault) => write!(f, "its document is refused as {fault}"),
            Self::VersionMismatch => f.write_str("its document is not at its version"),
            Self::Subject => f.write_str(
                "its document is for another tenant or server than the one it was asked for",
            ),
        }
    }
}

/// A bundle tie fault as its text says it, for the policy that the document is tied to.
struct Worded<'a>(&'a BundleTieFault, TiedPolicy);

impl fmt::Display for Worded<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(fault, policy) = self;
        match fault {
            BundleTieFault::Tenant => write!(f, "it is for another tenant than {policy}"),
            BundleTieFault::Server => {
                write!(f, "it is for a server that {policy} does not have")
            }
            BundleTieFault::Field(field) => {
                write!(f, "its {} is not that of {policy}", field.name())
            }
            BundleTieFault::Entry { entry, id, fault } => {
                let entry = entry.name();
                match fault {
                    EntryFault::Unknown => {
                        write!(f, "its {entry} {id} is not one that {policy} has")
                    }
                    EntryFault::NotOnServer => write!(
                        f,
                        "its {entry} {id} is not one that {policy} has on this server"
                    ),
                    EntryFault::Unreached => write!(
                        f,
                        "its {entry} {id} has an account that none of its accounts or delegations names"
                    ),
                    EntryFault::Differs(field) => write!(
                        f,
                        "its {entry} {id} has a {field} that is not that of {policy}"
                    ),
                }
            }
            BundleTieFault::LineCommand { delegation } => write!(
                f,
                "a bounded line under its delegation {delegation} has a command that {policy} does not allow that delegation"
            ),
        }
    }
}

impl fmt::Display for BundleChainFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Expired => "it expires at or before the helper's clock",
        })
    }
}

impl fmt::Display for OwnKeyFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Stored => {
                "it is not an admin key of the policy that this Mac last signed, so every verifier would refuse what it signs"
            }
            Self::First => {
                "it is not an admin key of the first policy, so every verifier would refuse the policy that it signs"
            }
            Self::Recovery(call) => {
                return write!(
                    f,
                    "the {call} does not list it among its admin keys by its encoding, so every verifier would refuse the policy that it signs"
                );
            }
        })
    }
}

impl fmt::Display for ChainFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tenant => "it is for another tenant than the stored policy",
            Self::Gap => {
                "it is more than 1 version after the stored policy, and this machine has not seen the versions in between"
            }
            Self::Previous => {
                "it is the next version after the stored policy, and its previous is not the stored policy's hash"
            }
            Self::Expired => "it expires at or before the helper's clock",
            Self::EnrolledTenant => {
                "this machine has signed no policy, and it is for another tenant than the one this device is enrolled in"
            }
            Self::AnchorHeld => {
                "this machine holds an anchor and no policy, and its first policy is the one that follow takes from the anchor"
            }
        })
    }
}

impl std::error::Error for Refusal {}

impl fmt::Display for CertField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::KeyId => "key ID",
            Self::Principal => "principal",
            Self::CriticalOptions => "critical option",
            Self::Extensions => "extension",
        })
    }
}

impl fmt::Display for CertFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("a field is cut short"),
            Self::TrailingBytes => f.write_str("bytes remain after the signature key or a list"),
            Self::UnknownKeyType => f.write_str("it does not start with a certificate type"),
            Self::NonceLength => f.write_str("the nonce is not 32 bytes"),
            Self::CertifiedKey(fault) => write!(f, "the certified key is wrong: {fault}"),
            Self::SignatureKey(fault) => write!(f, "the signature key is wrong: {fault}"),
            Self::NotUserOrHost => f.write_str("the type is neither user nor host"),
            Self::TooLong(CertField::KeyId | CertField::Principal) => {
                f.write_str("a key ID or a principal is longer than 128 bytes")
            }
            Self::TooLong(field) => write!(f, "the {field}s are longer than 1,024 bytes"),
            Self::TooManyPrincipals => f.write_str("there are more than 256 principals"),
            Self::NoPrincipals => f.write_str("there is no principal, which means every principal"),
            Self::PrincipalGrammar => {
                f.write_str("a principal is not an account and a server joined by @")
            }
            Self::SourceAddressGrammar => {
                f.write_str("the source-address is not a list of addresses and prefixes")
            }
            Self::Empty(field) => write!(f, "a {field} is empty"),
            Self::NotUtf8(field) => write!(f, "a {field} is not UTF-8"),
            Self::NotInOrder(field) => {
                write!(f, "the {field} names are not in strictly increasing order")
            }
            Self::Window => f.write_str("it does not end after it starts"),
            Self::TimeRange => f.write_str("it ends after the year 9999"),
            Self::UnknownCriticalOption => {
                f.write_str("it has a critical option that Tilism Access does not know")
            }
            Self::ExtensionData => f.write_str("an extension has data"),
            Self::EmptyValue => {
                f.write_str("an option or an extension has data that holds an empty string")
            }
            Self::Reserved => f.write_str("the reserved field is not empty"),
            Self::EdgeSpace(field) => write!(f, "a {field} starts or ends with a space"),
            Self::ForeignSigner => f.write_str("another key signed it than the key of this call"),
            Self::ReadKey => f.write_str("the read key never signs a certificate"),
            Self::NotHost => f.write_str("a host certificate request holds a certificate that is not a host certificate"),
            Self::HostOwnKey => f.write_str("a host certificate certifies the key of this call"),
            Self::HostOptions => {
                f.write_str("a host certificate has a critical option or an extension")
            }
            Self::HostWildcard => f.write_str("a host name has a * or a ?"),
            Self::HostNameGrammar => f.write_str(
                "a name of a host certificate is neither a lower-case host name nor an address",
            ),
            Self::HostKeyIdNotAName => {
                f.write_str("the key ID of a host certificate is none of its names")
            }
            Self::HostTooLong => f.write_str("a host certificate is valid for more than 3 years"),
            Self::LoginKeyType => {
                f.write_str("the key of a login certificate is not an ssh-ed25519 key")
            }
            Self::LoginOwnKey => f.write_str("a login certificate certifies the key of this call"),
            Self::LoginCriticalOption => f.write_str("a login certificate has a critical option"),
            Self::LoginExtension => {
                f.write_str("a login certificate has an extension other than permit-pty")
            }
            Self::LoginTooLong => {
                f.write_str("a login certificate is valid for more than 12 hours")
            }
            Self::NotOwnerLogin => {
                f.write_str("the login certificate is not a user certificate with the key ID owner-login")
            }
            Self::LoginNoPermitPty => {
                f.write_str("a login certificate does not have the extension permit-pty")
            }
            Self::NotAboutNow => f.write_str(
                "it begins more than 5 minutes before the helper's clock or more than 2 minutes after it",
            ),
            Self::LoginOutlivesPolicy => {
                f.write_str("a login certificate ends after the policy that is being signed")
            }
            Self::LoginPrincipals => f.write_str(
                "the principals of a login certificate are not exactly the owner's login principals of the policy, each once",
            ),
        }
    }
}

fn frame_text(fault: FrameFault) -> &'static str {
    match fault {
        FrameFault::TooShort => "fewer than 4 bytes",
        FrameFault::LengthPastEnd => "the preimage length points past the end of stdin",
        FrameFault::EmptyMessage => "no message after the preimage",
    }
}

fn preimage_text(fault: PreimageFault) -> &'static str {
    match fault {
        PreimageFault::Magic => "it does not start with SSHSIG",
        PreimageFault::Truncated => "a field is cut short",
        PreimageFault::TrailingBytes => "bytes remain after the hash",
        PreimageFault::NamespaceGrammar => {
            "the namespace is empty or has a character outside A-Z, a-z, 0-9, '.', '_' and '-'"
        }
        PreimageFault::ReservedNotEmpty => "the reserved field is not empty",
        PreimageFault::DigestLength => "the hash is not 64 bytes",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::{Fault, Reason};

    /// No document causes a fault of the reader's own use of its schema, so it is the decoder's bug whichever policy
    /// the reader was reading, and the refusal is the one that the enrolment documents give.
    #[test]
    fn a_schema_misuse_of_the_policy_reader_is_a_decoder_bug_for_the_message_and_for_the_stored_policy()
     {
        let misuse = || Fault::new(Reason::Document(canonical::Reason::SchemaMisuse), "misuse");
        let stored = |fault| Refusal::StoredPolicy(StoredFault::Document(fault));
        let bug = Refusal::SchemaMisuse {
            namespace: policy::NAMESPACE,
        };
        assert_eq!(Refusal::from(misuse()), bug);
        assert_eq!(Refusal::of_policy_fault(misuse(), stored), bug);

        let invalid = Fault::invalid("a rule");
        assert_eq!(
            Refusal::from(invalid.clone()),
            Refusal::Policy(invalid.clone())
        );
        assert_eq!(
            Refusal::of_policy_fault(invalid.clone(), stored),
            stored(invalid)
        );
    }
}
