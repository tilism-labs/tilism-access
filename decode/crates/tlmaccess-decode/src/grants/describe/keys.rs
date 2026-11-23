//! The keys of a grants document: the admin keys, their threshold and the recovery keys, the read keys, the break-glass
//! keys, the routine CA and the keys of the coordinator. The comparisons are the policy describer's own (`change`), and
//! every set of keys but the recovery keys is compared by identity.

use super::report::{Kind, Report};
use crate::change::{
    push_identities, push_recovery_keys, push_single, push_sync_hours, push_threshold,
};
use crate::grants::Doc;

/// Writes the rows of the keys, in the order of their kinds.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    push_identities(
        report,
        Kind::AdminKeys,
        "admin key",
        &old.admin_keys,
        &new.admin_keys,
    );
    push_threshold(
        report,
        Kind::Threshold,
        old.admin_threshold,
        new.admin_threshold,
    );
    push_recovery_keys(
        report,
        Kind::RecoveryKeys,
        &old.recovery_keys,
        &new.recovery_keys,
    );
    push_identities(
        report,
        Kind::ReadKeys,
        "read key",
        &old.read_keys,
        &new.read_keys,
    );
    push_identities(
        report,
        Kind::BreakGlass,
        "break-glass key",
        &old.break_glass,
        &new.break_glass,
    );
    push_single(
        report,
        Kind::RoutineCa,
        "routine CA key",
        old.routine_ca.as_ref(),
        new.routine_ca.as_ref(),
    );
    report.name_key_changes(
        Kind::RoutineCa,
        "routine CA key",
        old.routine_ca.as_slice(),
        new.routine_ca.as_slice(),
    );
    push_single(
        report,
        Kind::CoordinatorKeys,
        "narrowing key",
        old.narrowing_key.as_ref(),
        new.narrowing_key.as_ref(),
    );
    push_identities(
        report,
        Kind::CoordinatorKeys,
        "sync key",
        &old.sync_keys,
        &new.sync_keys,
    );
    push_sync_hours(
        report,
        Kind::CoordinatorKeys,
        old.routine_sync_hours,
        new.routine_sync_hours,
    );
}
