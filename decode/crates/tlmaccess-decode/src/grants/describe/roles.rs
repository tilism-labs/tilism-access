//! The roles of a grants document. A role is shown as the policy describer shows it, with its commands through
//! `sudo_commands` (`Shown for Role`, which both documents share because they share the role object).

use super::report::{Kind, Report};
use crate::change::{Delta, by_name, push_named};
use crate::grants::Doc;

/// Writes a row for each role that is added, removed or differs.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    let delta = Delta::between(&by_name(&old.roles), &by_name(&new.roles));
    push_named(report, Kind::Roles, "role", delta);
}
