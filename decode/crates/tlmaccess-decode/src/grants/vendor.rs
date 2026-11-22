//! The rule of bundle.md on a vendor-run routine CA.

use super::document::Doc;
use super::lookups::Lookups;
use crate::document::Fault;

/// When the vendor holds the routine CA, whoever holds its key could get root from an account that reaches root and
/// trusts it, so no account that has a routine principal or a bounded line of the routine CA reaches root. Root then
/// comes only from a per-request approval under an admin or delegate CA. A line of the routine CA on any other account
/// is allowed, because it is narrower than a routine principal there. A document whose routine CA the customer holds is
/// not held to the rule.
pub(super) fn check(doc: &Doc, lookups: &Lookups<'_>) -> Result<(), Fault> {
    if !doc.vendor_operated() {
        return Ok(());
    }
    for (name, account) in doc.accounts.members() {
        if account.trusts_routine_ca() && lookups.reach.contains(name) {
            return Err(Fault::invalid(
                "the routine CA is run by the vendor, and an account that trusts it reaches root",
            ));
        }
    }
    Ok(())
}
