//! The places of a grants document that hold an account or a principal, each held to the grammar that `names` owns.
//!
//! bundle.md's reserved names apply wherever an account name stands (the 10 places of its "Grammars"), so a rule calls
//! [`account_name`] there and never `check_account_name` alone, which accepts a reserved name.

use crate::document::Fault;
use crate::names::{check_principal, check_unreserved_account_name};

type Outcome = Result<(), Fault>;

/// Holds `name`, which `what` names in a refusal, to the account grammar and to the reserved names.
pub(super) fn account_name(what: &str, name: &str) -> Outcome {
    check_unreserved_account_name(name).map_err(|fault| Fault::name(what, fault))
}

/// Holds `principal`, which `what` names in a refusal, to `account@host` with a server name for the host and a local part
/// that is not reserved.
pub(super) fn principal(what: &str, principal: &str) -> Outcome {
    check_principal(principal).map_err(|fault| Fault::name(what, fault))
}
