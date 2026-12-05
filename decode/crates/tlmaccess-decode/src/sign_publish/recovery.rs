//! `sign-recovery-publish` (signer.md, "`sign-recovery-publish`"): the pair of the publish that adds this device's key
//! when the owner recovers the account onto it, which gives the helper its first baseline under the owner's approval and
//! a recovery key's signature. The steps, which run before any prompt, are:
//!
//! 1. `batch` frames the pair and the chunk of the policy's signatures, and nothing after them.
//! 2. The key is the admin key, and the device holds no anchor and either no policy or an unmatched recovery baseline
//!    (`hold_replaceable`), which is never opened, because a replacement may be at any version.
//! 3. `pair` holds the policy to version 2 or later, a threshold of 1 and this device's key, and the key list to the
//!    policy. Then both checks of sshsig.md must accept a signature of the list by a recovery key of the policy.
//! 4. The policy's own read key keeps the `seal-pub` answer, the decoder's own rules of a policy with nothing stored
//!    before it hold, which are its expiry and the enrolled tenant, and `describe` words the approval.
//!
//! The policy and the key list are then signed, and the chunk of signatures gets no line. The decoder stores nothing.
//! The app refuses the call while another call that may take a first baseline is open, checks again in 1 step with the
//! store that it holds the same state as at the start, and stores the decoded head as an unmatched recovery baseline.

use super::describe::describe_recovery;
use super::pair::{self, Checked, Recovered};
use super::{PublishFault, RecoveryCall, hold_replaceable, require_signers, run_framed, signed};
use crate::batch::{Recovery, SIGN_RECOVERY_PUBLISH, read_recovery};
use crate::decoded::Decoded;
use crate::key_line::KeyLine;
use crate::policy;
use crate::policy::describe::{Approval, describe_against};
use crate::refusal::Refusal;
use crate::request::Context;
use crate::signed_entry::{Signed, Verdict};

const CALL: RecoveryCall = RecoveryCall::Recovery;

/// Decodes the request `stdin` of `sign-recovery-publish`.
///
/// # Errors
///
/// [`Refusal::Framing`] for a request that is not framed as a recovery publish, and [`Refusal::Batch`] for every other
/// refusal, with the words of `sign-recovery-publish` before the cause.
pub(crate) fn decode(context: &Context, stdin: &[u8]) -> Result<Decoded, Refusal> {
    run_framed(&SIGN_RECOVERY_PUBLISH, context, stdin, read_recovery, check)
}

fn check(context: &Context, request: &Recovery<'_>) -> Result<Decoded, Refusal> {
    let publish = &request.publish;
    require_signers(context, false)?;
    hold_replaceable(context, CALL)?;

    let Recovered {
        policy,
        head,
        key_list,
        helper,
    } = pair::check_recovery(context, publish, CALL)?;
    let trusted: Vec<KeyLine> = policy.doc().recovery_keys().cloned().collect();
    let signers = Signed {
        verifier: context.second_verifier().unwrap_or(&no_verdict),
        namespace: policy::NAMESPACE,
        message: publish.policy.message,
        signatures: &request.signatures,
    }
    .verified(&trusted, 1)
    .map_err(|fault| Refusal::Publish(PublishFault::RecoverySignature(fault)))?;

    pair::hold_seal_key(context, None, policy.doc())?;
    let described = describe_against(
        context,
        &policy,
        publish.policy.message,
        None,
        Approval::Signs,
    )?;
    let pair = Checked {
        policy,
        described,
        key_list,
    };
    let description = describe_recovery(&pair, &helper, &signers)?;
    Ok(signed(
        description,
        publish,
        (head, &pair.policy.doc().tenant),
        pair.described.agent_keys,
        Vec::new(),
    ))
}

/// The second check of a context that holds none: it never ran, so it gives no verdict, and the first check's reason
/// still comes first.
pub(super) fn no_verdict(_: &str, _: &[u8], _: &[u8], _: &KeyLine) -> Verdict {
    Verdict::NoVerdict
}
