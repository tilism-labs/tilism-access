//! What spec/signer.md requires of a host certificate and of the owner's login certificate, as far as the bytes of
//! the certificate and the key that signs it settle. The 1 owner of these rules is this module, so `sign-host-certs`
//! (#384) and the login chunk of `sign-publish` call the same checks as a plain `sign` does.
//!
//! The window that begins about now is [`check_begins_about_now`], for the caller that has a clock. The rules that need a
//! policy (who the principals are) are the caller's, except for the login certificate of a publish, which
//! [`check_publish_login`] holds to the policy that is being signed.

use std::collections::BTreeSet;

use crate::certificate::{CertType, Certificate, CriticalOption};
use crate::key_line::{KeyIdentity, KeyLine, KeyType};
use crate::names::{check_address, check_from_list, check_principal, check_server_name};
use crate::policy::Doc;
use crate::refusal::CertFault;

/// The key ID of the owner's login certificate (spec/signer.md, "sign-publish"). An agent may not be named so
/// (policydoc.md, rule 11), which is what lets this key ID tell the owner's login from an agent's request.
pub(crate) const LOGIN_KEY_ID: &str = "owner-login";
/// The only extension of the owner's login certificate.
const LOGIN_EXTENSION: &str = "permit-pty";
/// The longest that the owner's login certificate is valid, in seconds: 12 hours.
const LOGIN_MAX_SECONDS: u64 = 12 * 3600;
/// The longest that a host certificate is valid, counted from `valid_after` to `valid_before`: 94,608,000 seconds
/// (3 x 365 days). spec/signer.md ("sign-host-certs") has the helper and the CLI each name this bound in 1
/// constant, and the CLI's is `maxCertSeconds` in `internal/client/hosts/cert.go`.
const HOST_MAX_SECONDS: u64 = 94_608_000;

/// Checks a host certificate against the rules of `sign-host-certs` that the bytes settle: no critical option and no
/// extension, no name with `*` or `?`, every name a server name or an address, a key ID that is one of its names, and a
/// life of at most [`HOST_MAX_SECONDS`].
/// The caller has checked that it is a host certificate (`CertType::Host`), and that it begins about now.
pub(crate) fn check_host(certificate: &Certificate) -> Result<(), CertFault> {
    if !certificate.critical_options.is_empty() || !certificate.extensions.is_empty() {
        return Err(CertFault::HostOptions);
    }
    if certificate
        .principals
        .iter()
        .any(|name| name.contains(['*', '?']))
    {
        return Err(CertFault::HostWildcard);
    }
    // The principals row of "The host certificate" takes a server's name, its `names` and its `addrs`, so each is a
    // server name or an address, which is also what lets the headline name every one (signer.md, "Approval headlines").
    if certificate
        .principals
        .iter()
        .any(|name| check_server_name(name).is_err() && check_address(name).is_err())
    {
        return Err(CertFault::HostNameGrammar);
    }
    if !certificate.principals.contains(&certificate.key_id) {
        return Err(CertFault::HostKeyIdNotAName);
    }
    if certificate.lifetime() > HOST_MAX_SECONDS {
        return Err(CertFault::HostTooLong);
    }
    Ok(())
}

/// Checks a certificate of `sign-host-certs` against the whole host certificate profile that the bytes and the key of
/// this call settle (signer.md, "The host certificate"): a host certificate that `own` signed for a key that is not
/// `own`, which begins about `now` and passes [`check_host`]. The ties to a server, which need a policy, are `tilism`'s.
pub(crate) fn check_host_profile(
    certificate: &Certificate,
    own: &KeyLine,
    now: i64,
) -> Result<(), CertFault> {
    if certificate.cert_type != CertType::Host {
        return Err(CertFault::NotHost);
    }
    // The wire form, as for a login certificate: a FIDO twin names the same secret and verifies nowhere.
    if certificate.signature_key.wire() != own.wire() {
        return Err(CertFault::ForeignSigner);
    }
    if certificate.key.identity() == own.identity() {
        return Err(CertFault::HostOwnKey);
    }
    check_begins_about_now(certificate, now)?;
    check_host(certificate)
}

/// How many seconds before the helper's clock a certificate may begin, which is 5 minutes (signer.md, "The owner's
/// certificates").
const BEGINS_BEFORE: i128 = 300;
/// How many seconds after the helper's clock a certificate may begin, which is 2 minutes.
const BEGINS_AFTER: i128 = 120;

/// Checks that `certificate` begins about now: no more than 5 minutes before `now` and no more than 2 minutes after it,
/// the window of a host certificate and of the owner's login certificate alike.
pub(crate) fn check_begins_about_now(certificate: &Certificate, now: i64) -> Result<(), CertFault> {
    let now = i128::from(now);
    let begins = i128::from(certificate.valid_after);
    if (now - BEGINS_BEFORE..=now + BEGINS_AFTER).contains(&begins) {
        Ok(())
    } else {
        Err(CertFault::NotAboutNow)
    }
}

/// Checks the owner's login certificate of a publish against its whole profile (signer.md, "The owner's login
/// certificate"): a user certificate with the key ID [`LOGIN_KEY_ID`] that `own` signed, the rules of
/// [`check_owner_login`], exactly the extension `permit-pty`, a start about `now`, an end no later than the end of the
/// policy `policy` that is being signed, and exactly the owner's login principals of `policy`, each once.
pub(crate) fn check_publish_login(
    certificate: &Certificate,
    own: &KeyLine,
    policy: &Doc,
    now: i64,
) -> Result<(), CertFault> {
    if certificate.cert_type != CertType::User || certificate.key_id != LOGIN_KEY_ID {
        return Err(CertFault::NotOwnerLogin);
    }
    // The wire form, not the identity, as a plain `sign` holds it: a FIDO twin names the same secret and verifies nowhere.
    if certificate.signature_key.wire() != own.wire() {
        return Err(CertFault::ForeignSigner);
    }
    check_owner_login(certificate, own.identity())?;
    if certificate.extensions != [LOGIN_EXTENSION] {
        return Err(CertFault::LoginNoPermitPty);
    }
    check_begins_about_now(certificate, now)?;
    if i128::from(certificate.valid_before) > i128::from(policy.expires) {
        return Err(CertFault::LoginOutlivesPolicy);
    }
    let listed: BTreeSet<&str> = certificate.principals.iter().map(String::as_str).collect();
    let wanted = policy.owner_login_principals();
    if listed.len() != certificate.principals.len()
        || !listed.iter().copied().eq(wanted.iter().map(String::as_str))
    {
        return Err(CertFault::LoginPrincipals);
    }
    Ok(())
}

/// Checks the values of a user certificate that its headline names against their grammars (signer.md, "Approval
/// headlines"): each principal is a principal of bundle.md's "Grammars", and a `source-address` is a From list of
/// policydoc.md's. A value outside its grammar could not be named, so a headline would leave out reach that the
/// certificate gives, and the certificate is refused before any prompt. Every path that signs a user certificate calls
/// this: an agent's through `certificate_describe`, and the owner's login certificate through [`check_owner_login`].
pub(crate) fn check_user_principals(certificate: &Certificate) -> Result<(), CertFault> {
    if certificate
        .principals
        .iter()
        .any(|principal| check_principal(principal).is_err())
    {
        return Err(CertFault::PrincipalGrammar);
    }
    let bad_source = |(option, value): &(CriticalOption, String)| {
        *option == CriticalOption::SourceAddress && check_from_list(value).is_err()
    };
    if certificate.critical_options.iter().any(bad_source) {
        return Err(CertFault::SourceAddressGrammar);
    }
    Ok(())
}

/// Checks a user certificate with the key ID [`LOGIN_KEY_ID`] against the rules for the owner's login certificate that
/// the bytes and the key of this call settle: a plain `ssh-ed25519` key that is not `own`, the grammars of
/// [`check_user_principals`], no critical option, no extension but `permit-pty`, and a life of at most 12 hours. That
/// it begins about now and that its principals are the policy's are the caller's.
pub(crate) fn check_owner_login(
    certificate: &Certificate,
    own: &KeyIdentity,
) -> Result<(), CertFault> {
    if certificate.key.key_type() != KeyType::Ed25519 {
        return Err(CertFault::LoginKeyType);
    }
    if certificate.key.identity() == own {
        return Err(CertFault::LoginOwnKey);
    }
    check_user_principals(certificate)?;
    if !certificate.critical_options.is_empty() {
        return Err(CertFault::LoginCriticalOption);
    }
    if certificate
        .extensions
        .iter()
        .any(|extension| extension != LOGIN_EXTENSION)
    {
        return Err(CertFault::LoginExtension);
    }
    if certificate.lifetime() > LOGIN_MAX_SECONDS {
        return Err(CertFault::LoginTooLong);
    }
    Ok(())
}
