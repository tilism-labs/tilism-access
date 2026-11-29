//! The rules of policydoc.md, "Rules a document satisfies on its own", in the order of the reference reader.
//!
//! A rule is a function of the typed document alone and returns the first breach it finds. [`apply`] is the 1 list of
//! the rules that run. Rules 1 to 3 and 6 are here. Rules 4 and 5 are the grants reader's too, so
//! [`document`](crate::document) owns them, and [`apply`] lists the modules of the others. The key list holds the admin
//! keys and the read keys to the same rules, so `document` owns the parts of rules 2 and 3 that are about those keys,
//! and the rules here call them.

use super::document::Doc;
use super::limits::check_policy_expiry;
use super::lookups::Lookups;
use super::{agents, delegations, grants, hosts, roles, services, vendor};
use crate::document::{
    Claimed, Fault, Reason, SYNC_KEY_TYPES, check_labels, check_operator, check_recovery_cap,
    check_seal_keys, check_sync, check_tenant, check_version, claim_keys, require_type,
    threshold_fits,
};
use crate::names::{check_hash, check_host_name};

type Outcome = Result<(), Fault>;

/// Applies every rule that a reader of the document holds, and returns the first breach.
pub(super) fn apply(doc: &Doc) -> Outcome {
    let lookups = Lookups::of(doc);
    let rules: [&dyn Fn() -> Outcome; 13] = [
        &|| header(doc),
        &|| keys(doc),
        &|| admin_keys(doc),
        &|| check_sync(doc.routine_sync_hours, doc.sync_keys.len()),
        &|| check_operator(doc.routine_ca_operator.as_deref()),
        &|| ca_host(doc),
        &|| hosts::check(doc, &lookups),       // rules 7, 8 and 9
        &|| roles::check(doc),                 // rule 10
        &|| agents::check(doc),                // rule 11
        &|| grants::check(doc, &lookups),      // rule 12
        &|| delegations::check(doc, &lookups), // rule 13
        &|| services::check(doc),              // rule 14
        &|| vendor::check(doc, &lookups),      // rule 15
    ];
    rules.iter().try_for_each(|rule| rule())
}

/// Rule 1. The tenant is a tenant ID, the version is at least 1, the expiry is after 1970 and at most
/// 9999-12-31T23:59:59Z, and a version after 1 has a `previous` that is a hash where version 1 has none.
fn header(doc: &Doc) -> Outcome {
    check_tenant(&doc.tenant)?;
    check_version(doc.version)?;
    check_policy_expiry(doc.expires, "the expiry")?;
    match (doc.version, doc.previous.as_deref()) {
        (1, None) => Ok(()),
        (1, Some(_)) => Err(Fault::invalid(
            "version 1 follows no document, and has a `previous`",
        )),
        (_, Some(previous)) if check_hash(previous).is_ok() => Ok(()),
        (_, _) => Err(Fault::invalid(
            "a version after 1 needs a `previous` that is a hash",
        )),
    }
}

/// Rule 2. No key appears twice, in 1 field or in 2, a read key is `ssh-ed25519` or `ecdsa-sha2-nistp256`, a sync key
/// is `ssh-ed25519`, and a revoked host key is not a FIDO key. That every key field is a key line is checked as the
/// document is typed, and the seal keys are held to their own rules after the keys.
fn keys(doc: &Doc) -> Outcome {
    let mut claimed = Claimed::default();
    claim_keys(&mut claimed, &doc.admin_keys, &doc.read_keys)?;
    let single = [
        ("the routine CA key", doc.routine_ca.as_ref()),
        (
            "the CA host's relay key",
            doc.ca_host.as_ref().map(|host| &host.relay_key),
        ),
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
    for key in &doc.break_glass {
        claimed.claim("a break-glass key", key)?;
    }
    for key in &doc.revoked_host_keys {
        if key.key_type().is_fido() {
            return Err(Fault::new(
                Reason::Key,
                &format!(
                    "a revoked host key may not be a {} key, because no host key is a FIDO key",
                    key.key_type().name()
                ),
            ));
        }
        claimed.claim("a revoked host key", key)?;
    }
    for (_, agent) in doc.agents.members() {
        claimed.claim("an agent's key", &agent.key)?;
    }
    for (_, delegation) in doc.delegations.members() {
        for key in &delegation.keys {
            claimed.claim("a delegate's key", key)?;
        }
    }
    check_seal_keys(&claimed, &doc.read_keys)
}

/// Rule 3. The threshold is from 1 to the number of admin keys and at most 15, the labels, kinds and devices fit
/// together as `check_labels` says, and at most 4 admin keys are recovery keys. The cap comes after the labels so that
/// a label that is no account name stays `Name` when the cap is also broken.
fn admin_keys(doc: &Doc) -> Outcome {
    if !threshold_fits(doc.admin_threshold, doc.admin_keys.len()) {
        return Err(Fault::invalid(
            "the admin threshold is not from 1 to the number of admin keys, and at most 15",
        ));
    }
    check_labels(&doc.admin_keys, &doc.read_keys)?;
    check_recovery_cap(&doc.admin_keys)
}

/// Rule 6. A `ca_host` has a name that is a host name and goes with a `routine_ca`. That it writes both of its fields
/// is checked as the document is typed, because a `CaHost` holds a key line.
fn ca_host(doc: &Doc) -> Outcome {
    let Some(host) = &doc.ca_host else {
        return Ok(());
    };
    check_host_name(&host.name).map_err(|fault| Fault::name("the CA host's name", fault))?;
    if doc.routine_ca.is_none() {
        return Err(Fault::invalid(
            "ca_host names the machine that runs the routine CA, and the document has none",
        ));
    }
    Ok(())
}
