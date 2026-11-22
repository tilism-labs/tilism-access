//! The hosts of a policy. The roles that a host replaces are shown with the roles (`roles`).

use super::report::{Kind, Report};
use crate::change::{Delta, Shown, by_name, push_named, which_differ};
use crate::policy::{Doc, Host};
use crate::show::{fields, flag, names, number, optional};
use crate::text::Text;

/// The port that a host with no `port` is reached on.
const DEFAULT_PORT: u64 = 22;

/// Writes a row for each host that is added, removed or differs.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    let delta = Delta::between(&by_name(&old.hosts), &by_name(&new.hosts));
    push_named(report, Kind::Hosts, "host", delta);
}

impl Shown for Host {
    fn show(&self) -> Text {
        fields([
            ("names", names(&self.names)),
            ("addresses", names(&self.addrs)),
            ("port", number(self.port.unwrap_or(DEFAULT_PORT))),
            ("tags", names(&self.tags)),
            ("target", optional(self.target.as_deref())),
            ("root account", optional(self.root_account.as_deref())),
            ("strict", flag(self.strict)),
            ("sudo", flag(self.sudo)),
        ])
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let Self {
            names,
            addrs,
            port,
            tags,
            target,
            strict,
            sudo,
            root_account,
            roles: _,
        } = self;
        which_differ([
            ("names", *names != old.names),
            ("addresses", *addrs != old.addrs),
            ("port", *port != old.port),
            ("tags", *tags != old.tags),
            ("target", *target != old.target),
            ("root account", *root_account != old.root_account),
            ("strict", *strict != old.strict),
            ("sudo", *sudo != old.sudo),
        ])
    }
}
