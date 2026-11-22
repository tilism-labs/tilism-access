//! The approvers of a grants document, which are its delegations: keys that sign delegated documents or certificates
//! within a scope until a time.

use super::report::{Kind, Report};
use crate::change::{
    Delta, Shown, by_name, identities, name_keys_by_name, push_named, which_differ,
};
use crate::grants::{Delegation, Doc, Scope};
use crate::show::{fields, joined, key, names, number, targets};
use crate::text::Text;
use crate::utc::signed_moment;

/// What the change sentence calls an approver's key.
const KEY_LABEL: &str = "approver key";

/// Writes a row for each delegation that is added, removed or differs, and names each key that joins or leaves a
/// delegation, since a delegate's key mints certificates or signs documents within the scope.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    let (old, new) = (by_name(&old.delegations), by_name(&new.delegations));
    name_keys_by_name(
        report,
        Kind::Approvers,
        KEY_LABEL,
        &old,
        &new,
        |delegation| delegation.keys.as_slice(),
    );
    push_named(
        report,
        Kind::Approvers,
        "approver",
        Delta::between(&old, &new),
    );
}

impl Shown for Delegation {
    fn show(&self) -> Text {
        let scope = &self.scope;
        fields([
            ("keys", joined(", ", self.keys.iter().map(key))),
            ("quorum", number(self.quorum)),
            ("expires", signed_moment(self.expires)),
            ("hosts", targets(&scope.hosts)),
            ("kinds", names(&scope.kinds)),
            ("accounts", names(&scope.accounts)),
        ])
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let Self {
            keys,
            quorum,
            expires,
            scope,
        } = self;
        let Scope {
            hosts,
            kinds,
            accounts,
        } = scope;
        which_differ([
            ("keys", identities(keys) != identities(&old.keys)),
            ("quorum", *quorum != old.quorum),
            ("expires", *expires != old.expires),
            ("hosts", *hosts != old.scope.hosts),
            ("kinds", *kinds != old.scope.kinds),
            ("accounts", *accounts != old.scope.accounts),
        ])
    }
}
