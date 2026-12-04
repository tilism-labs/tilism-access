//! The core of the decode-and-sign library: it decodes the documents a person signs, independently of the Go encoder
//! that produced them, so that what the person sees is what the signature covers.
//!
//! This crate has no FFI and no `unsafe` code. The bindings for Swift and Kotlin live in the separate
//! `tlmaccess-decode-ffi` crate, so that a bug in them cannot change what the decoder accepts.

mod base64;
mod batch;
mod bundles;
pub mod canonical;
pub mod carry;
mod certificate;
mod certificate_describe;
mod certificate_rules;
mod change;
mod closure;
mod console;
mod decoded;
mod description;
mod device_token;
mod document;
mod enrolment;
pub mod follow;
mod forget_first_publish;
pub mod grants;
mod head;
mod headline;
mod host_cert;
mod join_confirm;
mod key_check;
mod key_line;
mod key_wire;
pub mod keylist;
pub mod names;
mod namespaces;
mod open_seal;
mod own_admin_key;
pub mod pairing;
mod pem;
pub mod policy;
mod readauth;
mod readauth_audience;
mod refusal;
mod request;
pub mod revocation;
mod seal_key;
mod show;
mod sign_host_certs;
mod sign_publish;
mod sign_record;
mod signed_entry;
pub mod signin_method;
pub mod signup;
pub mod sshsig;
mod text;
mod texts;
mod utc;
mod who_can_log_in;
mod wire;

pub use batch::{
    BATCH_LIMIT, FramingFault, JOIN_CONFIRM_LIMIT, MOVE_LIMIT, RECORD_LIMIT, RECOVERY_LIMIT,
};
pub use bundles::BundleStore;
pub use decoded::{AgentKey, Decoded, ToSign};
pub use description::{Description, Detail, REASON_LIMIT};
pub use device_token::{DeviceTokenError, DeviceTokenRecord, read_device_token};
pub use forget_first_publish::ForgetFault;
pub use head::{BundleHead, PolicyHead};
pub use headline::{Class, Headline, KeyName, Line, Name};
pub use join_confirm::{
    ConfirmInput, ConfirmVerdict, JOIN_HEAD_HEADLINE, JoinHead, check_join_confirmation, join_head,
};
pub use key_line::{Curve, KeyFault, KeyIdentity, KeyLine, KeyType};
pub use open_seal::{
    AgreementFailed, CannotRun, OPEN_SEAL_LIMIT, OpenSealRefusal, SealAgreement, SealReason,
    Secret32, open_seal,
};
pub use refusal::{
    BundleChainFault, BundleTieFault, CertFault, CertField, ChainFault, EntryFault, Field,
    FrameFault, JoinConfirmFault, JoinFault, OwnKeyFault, PreimageFault, Refusal, StoredFault,
    TextFault, TiedEntry, TiedField, TiedPolicy, Undescribed,
};
pub use request::{Context, KeyRole, Subcommand};
pub use seal_key::SealKey;
pub use sign_host_certs::{FollowOn, FollowOnFault, HostCerts, HostCertsFault, follow_on};
pub use sign_publish::{MoveFault, PublishFault, RecordsFault, RecoveryCall};
pub use sign_record::RecordFault;
pub use text::{Quoted, Text, escape};
pub use who_can_log_in::{LoginLine, LoginSource, Logins, who_can_log_in};

/// The most stdin that [`decode`] reads for 1 call: the largest document the format allows, a policy or grants document
/// of 4 MiB (spec/canonical-form.md "Limits"), plus 64 KiB for the length frame and the SSHSIG preimage. The decoder
/// refuses longer input before it parses anything, so every caller has the same bound. A caller that reads stdin should
/// stop at this many bytes plus 1 rather than buffer the rest.
pub const STDIN_LIMIT: usize = (4 << 20) + (64 << 10);

/// Decodes what a helper call is asked to sign, from the raw bytes of its stdin.
///
/// For `sign-publish` it reads the chunks of a publish (at most [`BATCH_LIMIT`] bytes), holds them to the checks of
/// signer.md's "`sign-publish`", and describes the whole request once, with the documents' bytes to sign in the order of
/// the helper's answer. `sign-first-publish` reads the same chunks for a tenant's first publish, which no stored policy
/// precedes.
///
/// For `sign-host-certs` it reads the request line and the chunks (at most [`BATCH_LIMIT`] bytes), holds them to
/// signer.md's "`sign-host-certs`" steps 1 to 5, and describes the whole request once, with the bytes to sign of each
/// certificate in the order of the helper's answer. For `forget-first-publish` it reads no stdin: it holds the admin key and
/// the stored policy to the hash and to being a first policy that is not published or a recovery baseline, and describes
/// the approval, and nothing is signed.
///
/// For `sign` it first refuses stdin longer than [`STDIN_LIMIT`]. For `sign --message-stdin` it then splits the frame, parses the
/// SSHSIG preimage with nothing left over, requires the algorithm `sha512` and a hash that is the sha512 of the
/// message, refuses an admin key that the stored policy of the context does not list (except for a key check), and then
/// describes the message by its namespace, if the context's key signs in that namespace. For a plain `sign` it refuses
/// stdin that starts with `SSHSIG`, so no SSHSIG is signed without its message check, and otherwise holds the admin key
/// to the stored policy, reads stdin as the to-be-signed bytes of a certificate that the context's admin key signed,
/// with nothing left over, and describes it.
///
/// For `sign-recovery-publish` it reads the pair and the chunk of the policy's signatures after it (at most
/// [`RECOVERY_LIMIT`] bytes), holds the context to no anchor and either no policy or an unmatched recovery baseline,
/// holds the pair to signer.md's "`sign-recovery-publish`" steps 3 and 4 with both checks of the signatures by a
/// recovery key of the policy, and describes the recovery once, with the bytes to sign of the policy and the key list
/// and nothing of the chunk of signatures.
///
/// For `sign-move-publish` it reads the pair, the chunk of the head that the policy follows and the chunk of the
/// policy's signatures (at most [`MOVE_LIMIT`] bytes), holds the context as `sign-recovery-publish` does, holds the pair
/// to signer.md's "`sign-move-publish`" steps 3 and 4: the checks of a recovery publish before its signatures, the head
/// as the policy's head that lacks this device's key, the policy as that head with only the move's change, and both
/// checks of the signatures by OLD alone, the head's admin key whose read key moves. It describes the move once, with the
/// bytes to sign of the policy and the key list and nothing of the other 2 chunks.
///
/// For `sign-record` it reads the preimage, the record and the records that the record's retire names (at most
/// [`RECORD_LIMIT`] bytes), holds them to signer.md's "`sign-record`" steps 1 to 4, and describes the record once, with
/// every entry that a retire in it ends, and the preimage to sign.
///
/// Before any of that, every subcommand but `forget-first-publish`, `sign-recovery-publish`, `sign-move-publish` and
/// `sign-record` is refused while the context's policy is an unmatched recovery baseline, a move baseline included
/// ([`Context::with_baseline_origin`]), before stdin is read. `sign-record` reads its framing first, as signer.md
/// orders its steps, and is refused by the same gate after it.
///
/// # Errors
///
/// Returns a [`Refusal`] for anything it cannot fully decode and describe. The helper must then sign nothing and show
/// no prompt.
pub fn decode(subcommand: Subcommand, context: &Context, stdin: &[u8]) -> Result<Decoded, Refusal> {
    if !matches!(subcommand, Subcommand::SignRecord) {
        hold_unmatched_recovery(&subcommand, context)?;
    }
    match subcommand {
        Subcommand::SignPublish => sign_publish::decode(context, stdin),
        Subcommand::SignFirstPublish => sign_publish::decode_first(context, stdin),
        Subcommand::SignRecoveryPublish => sign_publish::decode_recovery(context, stdin),
        Subcommand::SignMovePublish => sign_publish::decode_move(context, stdin),
        Subcommand::SignHostCerts => sign_host_certs::decode(context, stdin),
        Subcommand::SignRecord => sign_record::decode(context, stdin),
        Subcommand::ForgetFirstPublish { hash } => forget_first_publish::decode(context, &hash),
        Subcommand::Sign { message_stdin } => {
            if stdin.len() > STDIN_LIMIT {
                return Err(Refusal::InputTooLarge);
            }
            if stdin.is_empty() {
                return Err(Refusal::EmptyInput);
            }
            if message_stdin {
                let request = sshsig::open(stdin)?;
                own_admin_key::hold_to_stored(context, Some(request.namespace))?;
                namespaces::describe(context, &request)
            } else {
                sshsig::refuse_preimage(stdin)?;
                own_admin_key::hold_to_stored(context, None)?;
                certificate_describe::describe(context, stdin)
            }
        }
    }
}

/// The words that start the stderr of both forms of `sign` and of `sign-record` on an unmatched recovery baseline,
/// which `tilism` answers with a `follow` (signer.md, "Answers").
const UNCONFIRMED_BASELINE: &str = "refusing to sign: unconfirmed baseline";

/// The 1 refusal of a sign on an unmatched recovery baseline (signer.md, "The checks"): nothing has shown that the
/// chain holds that baseline, so the helper signs nothing on it, whatever the key or the message, until a `follow`
/// matches it. `forget-first-publish` signs nothing and still runs, so that the owner can clear it, and
/// `sign-recovery-publish` and `sign-move-publish` run, because each signs only a policy that replaces it under a new
/// approval and a signature that ties it to the account (signer.md, "The checks"). A batch refuses with its own words
/// in front of the cause, and both forms of `sign` and `sign-record` with [`UNCONFIRMED_BASELINE`] in front of it. A
/// move baseline is held the same way, and its cause names the move publish in place of the recovery publish.
///
/// `decode` calls it before the arm of every subcommand but `sign-record`, which calls it after it has read its
/// framing (signer.md, "`sign-record`", step 3), so that the order of the 2 lives in 2 named places and the words of
/// the refusal in this 1 function.
///
/// The origin is read only beside the policy that it is the origin of, as [`Context::with_baseline_origin`] gives it.
pub(crate) fn hold_unmatched_recovery(
    subcommand: &Subcommand,
    context: &Context,
) -> Result<(), Refusal> {
    let (Some(head), Some(origin)) = (&context.policy, context.baseline_origin()) else {
        return Ok(());
    };
    if !origin.is_unmatched_recovery() {
        return Ok(());
    }
    let baseline = head.version();
    // No catch-all, so that a new origin has to choose the words of its cause.
    let cause = Refusal::Publish(match origin {
        follow::Origin::Move { .. } => PublishFault::UnconfirmedMove { baseline },
        follow::Origin::Recovery { .. }
        | follow::Origin::Followed
        | follow::Origin::Signed { .. } => PublishFault::UnconfirmedRecovery { baseline },
    });
    let answer = match subcommand {
        // A recovery or move publish may replace the baseline, and its own step 2 refuses every other state.
        Subcommand::ForgetFirstPublish { .. }
        | Subcommand::SignRecoveryPublish
        | Subcommand::SignMovePublish => return Ok(()),
        Subcommand::Sign { .. } | Subcommand::SignRecord => UNCONFIRMED_BASELINE,
        Subcommand::SignPublish => batch::SIGN_PUBLISH.refusal,
        Subcommand::SignFirstPublish => batch::SIGN_FIRST_PUBLISH.refusal,
        Subcommand::SignHostCerts => batch::SIGN_HOST_CERTS.refusal,
    };
    Err(Refusal::Batch {
        answer,
        cause: Box::new(cause),
    })
}
