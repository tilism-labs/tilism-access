//! The rules of bundle.md, "Rules a document satisfies on its own", in the order of the reference reader.
//!
//! A rule is a function of the typed document alone and returns the first breach it finds. [`apply`] is the 1 list of
//! the rules that run. The rules on the header, the keys, the host certificate, the threshold and the recovery keys are
//! here, the sync fields and the operator are [`document`](crate::document)'s because the policy document states them
//! in the same words, and [`apply`] lists the modules of the others.

use super::document::Doc;
use super::lookups::Lookups;
use super::{accounts, delegations, roles, root_accounts, vendor};
use crate::document::{
    Claimed, Fault, Reason, SYNC_KEY_TYPES, check_expiry, check_operator, check_sync, check_tenant,
    check_version, require_type, threshold_fits,
};
use crate::names::{check_hash, check_server_name};

type Outcome = Result<(), Fault>;

/// Applies every rule that a reader of the document holds, and returns the first breach.
pub(super) fn apply(doc: &Doc) -> Outcome {
    let lookups = Lookups::of(doc);
    let rules: [&dyn Fn() -> Outcome; 14] = [
        &|| header(doc),
        &|| keys(doc),
        &|| host_cert(doc),
        &|| admin_threshold(doc),
        &|| recovery_keys(doc),
        &|| check_sync(doc.routine_sync_hours, doc.sync_keys.len()),
        &|| check_operator(doc.routine_ca_operator.as_deref()),
        &|| root_accounts::check(doc),
        &|| accounts::check(doc),
        &|| roles::check(doc),
        &|| delegations::check(doc, &lookups),
        &|| accounts::check_delegated(doc, &lookups),
        &|| accounts::check_bounded(doc, &lookups),
        &|| vendor::check(doc, &lookups),
    ];
    rules.iter().try_for_each(|rule| rule())
}

/// The header. The tenant is a tenant ID, the server is a server name, the version is at least 1, the expiry and a
/// `confirm_by` that is there are after 1970, and a `previous` that is there is a hash, in the order of pkg/bundle's
/// `checkHeader`, so that both readers give a document that breaks 2 of them the same reason.
fn header(doc: &Doc) -> Outcome {
    check_tenant(&doc.tenant)?;
    check_server_name(&doc.server).map_err(|fault| Fault::name("the server", fault))?;
    check_version(doc.version)?;
    check_expiry(doc.expires, "the expiry")?;
    check_confirm_by(doc.confirm_by)?;
    if doc
        .previous
        .as_deref()
        .is_some_and(|previous| check_hash(previous).is_err())
    {
        return Err(Fault::invalid("previous is not a hash"));
    }
    Ok(())
}

/// `confirm_by`, when there is 1, is a Unix time after 1970. A 0 on the wire is not canonical and never gets here.
fn check_confirm_by(confirm_by: Option<i64>) -> Outcome {
    confirm_by.map_or(Ok(()), |at| check_expiry(at, "confirm_by"))
}

/// A delegated document has no `confirm_by`, because only the owner confirms a change and a delegate could otherwise arm
/// a revert that the owner never asked for (bundle.md, "Delegated documents"). It is a rule of the namespace and not of
/// the document, so [`apply`] does not run it and a reader of a delegated document does.
pub(crate) fn check_delegated(doc: &Doc) -> Outcome {
    if doc.confirm_by.is_some() {
        return Err(Fault::invalid(
            "a delegated document has no confirm_by, since only the owner confirms a change",
        ));
    }
    Ok(())
}

/// No key appears twice, in 1 field or in 2, and a sync key is `ssh-ed25519`. That every key field is a key line is
/// checked as the document is typed.
fn keys(doc: &Doc) -> Outcome {
    let mut claimed = Claimed::default();
    for key in &doc.admin_keys {
        claimed.claim("an admin key", key)?;
    }
    for key in &doc.read_keys {
        claimed.claim("a read key", key)?;
    }
    for (_, agent) in doc.agents.members() {
        for key in &agent.keys {
            claimed.claim("an agent's key", key)?;
        }
    }
    let single = [
        ("the routine CA key", doc.routine_ca.as_ref()),
        ("the narrowing key", doc.narrowing_key.as_ref()),
    ];
    for (place, key) in single {
        if let Some(key) = key {
            claimed.claim(place, key)?;
        }
    }
    for key in &doc.sync_keys {
        require_type("a sync key", key, &SYNC_KEY_TYPES)?;
        claimed.claim("a sync key", key)?;
    }
    for (_, delegation) in doc.delegations.members() {
        for key in &delegation.keys {
            claimed.claim("a delegate's key", key)?;
        }
    }
    for key in &doc.break_glass {
        claimed.claim("a break-glass key", key)?;
    }
    Ok(())
}

/// `host_cert_keep` and `host_cert` are not both set. That a `host_cert` is exactly 1 host certificate is checked as the
/// document is typed.
fn host_cert(doc: &Doc) -> Outcome {
    if doc.host_cert_keep && doc.host_cert.is_some() {
        return Err(Fault::invalid("host_cert_keep and host_cert are both set"));
    }
    Ok(())
}

/// `admin_threshold` is from 1 to the number of admin keys and at most 15.
fn admin_threshold(doc: &Doc) -> Outcome {
    if !threshold_fits(doc.admin_threshold, doc.admin_keys.len()) {
        return Err(Fault::invalid(
            "the admin threshold is not from 1 to the number of admin keys, and at most 15",
        ));
    }
    Ok(())
}

/// Each recovery key is 1 of the admin keys in the same encoding, so the FIDO twin of an admin key is not 1, and none
/// is listed twice. A recovery key is an admin key by design, so it is no key of a second role for `keys`.
fn recovery_keys(doc: &Doc) -> Outcome {
    for (place, key) in doc.recovery_keys.iter().enumerate() {
        if !doc
            .admin_keys
            .iter()
            .any(|admin| admin.wire() == key.wire())
        {
            return Err(Fault::invalid(
                "a recovery key is not 1 of the admin keys in the same encoding",
            ));
        }
        if doc.recovery_keys[..place]
            .iter()
            .any(|earlier| earlier.wire() == key.wire())
        {
            return Err(Fault::new(Reason::Key, "a recovery key is listed twice"));
        }
    }
    Ok(())
}
