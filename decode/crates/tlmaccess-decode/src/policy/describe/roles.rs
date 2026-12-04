//! The roles of a policy, which a routine grant names, and the roles of its hosts, which replace them on 1 server.

use std::collections::{BTreeMap, HashSet};

use super::report::{Action, Kind, Report};
use crate::change::{Delta, Shown, push_named, which_differ};
use crate::policy::document::GrantKind;
use crate::policy::{Doc, Role};
use crate::show::{HOST, fields, joined, list, names, sudo_commands};
use crate::text::{Text, escape};

/// The groups that reach root or read what root keeps secret, on any OS family that a host may have (bundle.md, "Rules the
/// format leaves to other tools"). The document does not say what OS a host runs, so a role is judged by the groups of
/// every family together, as the compile judges a host whose family it does not know. It is a copy of the table of
/// `internal/rootgroups`, which is the 1 owner of the list, and the test `the_table_is_the_groups_of_internal_rootgroups`
/// fails when they differ.
const REACH_ROOT: [&str; 21] = [
    "admin",
    "disk",
    "docker",
    "dockerroot",
    "incus",
    "incus-admin",
    "input",
    "kmem",
    "libvirt",
    "libvirt-qemu",
    "libvirtd",
    "lxd",
    "microk8s",
    "operator",
    "root",
    "shadow",
    "snap_microk8s",
    "src",
    "staff",
    "sudo",
    "wheel",
];

/// Where a role is defined: for every server, or for 1 server that replaces it.
pub(super) type Place<'a> = Option<&'a str>;

/// Every role definition of the document, the global roles and the roles of each host.
pub(super) fn definitions(doc: &Doc) -> impl Iterator<Item = (&str, Place<'_>, &Role)> {
    let global = doc.roles.members().map(|(name, role)| (name, None, role));
    let hosts = doc.hosts.members().flat_map(|(host, entry)| {
        entry
            .roles
            .members()
            .map(move |(name, role)| (name, Some(host), role))
    });
    global.chain(hosts)
}

/// How a role is written in a row: its name, and the server that it is for when it is not global, named as [`HOST`]
/// names every server.
fn title(name: &str, place: Place<'_>) -> String {
    place.map_or_else(|| name.to_owned(), |host| format!("{name} on {HOST}{host}"))
}

fn by_title(doc: &Doc) -> BTreeMap<String, &Role> {
    definitions(doc)
        .map(|(name, place, role)| (title(name, place), role))
        .collect()
}

/// Writes a row for each role that is added, removed or differs, and for each role that reaches root when hosts will not
/// accept it.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    push_named(
        report,
        Kind::Roles,
        "role",
        Delta::between(&by_title(old), &by_title(new)),
    );
    flag_root_groups(report, new);
}

/// Under a vendor-run routine CA, a role that a routine grant names and that puts its account in a group that reaches
/// root passes every rule of the reader and is refused when the owner's tool compiles the grants of a host. The row says
/// so before the owner signs, and names the role, the server it is for and the groups.
fn flag_root_groups(report: &mut Report, doc: &Doc) {
    if !doc.vendor_operated() {
        return;
    }
    let granted: HashSet<&str> = doc
        .grants
        .iter()
        .filter(|grant| grant.kind() == GrantKind::Routine)
        .map(|grant| grant.as_name.as_str())
        .collect();
    for (name, place, role) in definitions(doc) {
        let reaching: Vec<&str> = role
            .groups
            .iter()
            .map(String::as_str)
            .filter(|group| REACH_ROOT.contains(group))
            .collect();
        if reaching.is_empty() || !granted.contains(name) {
            continue;
        }
        let title = escape(&title(name, place));
        report.push_noted(
            Kind::Roles,
            Action::Flagged,
            "root-reaching role",
            Text::join([
                title.clone(),
                Text::fixed(" is in the groups "),
                list(reaching),
                Text::fixed(
                    ", which reach root, and a routine grant gives it out while the vendor runs the routine CA, so a host refuses its grants",
                ),
            ]),
            Text::join([Text::fixed("the role "), title]),
        );
    }
}

impl Shown for Role {
    fn show(&self) -> Text {
        let sudo_as = if self.sudo_as.is_empty() {
            Text::fixed("none")
        } else {
            joined(
                ", ",
                self.sudo_as.members().map(|(user, listed)| {
                    Text::join([
                        escape(user),
                        Text::fixed(" may run "),
                        sudo_commands(listed),
                    ])
                }),
            )
        };
        fields([
            ("account", escape(&self.account)),
            ("groups", names(&self.groups)),
            ("sudo", sudo_commands(&self.sudo)),
            ("sudo as", sudo_as),
        ])
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let Self {
            account,
            groups,
            sudo,
            sudo_as,
        } = self;
        which_differ([
            ("account", *account != old.account),
            ("groups", *groups != old.groups),
            ("sudo", *sudo != old.sudo),
            ("sudo as", sudo_as.members().ne(old.sudo_as.members())),
        ])
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::REACH_ROOT;

    /// The quoted names that `internal/rootgroups/rootgroups.go` lists in `families`, which are the groups of every family
    /// together.
    fn go_groups() -> BTreeSet<String> {
        let source = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../internal/rootgroups/rootgroups.go"
        ))
        .expect("rootgroups.go");
        let (_, table) = source
            .split_once("var families = map[Family][]string{")
            .expect("the families table");
        let (table, _) = table.split_once("\n}\n").expect("the end of the table");
        table
            .lines()
            .map(|line| line.split("//").next().unwrap_or_default())
            .flat_map(|code| code.split('"').skip(1).step_by(2))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn the_table_is_the_groups_of_internal_rootgroups() {
        let ours: BTreeSet<String> = REACH_ROOT.iter().map(|group| (*group).to_owned()).collect();
        assert_eq!(ours.len(), REACH_ROOT.len(), "a group is listed twice");
        assert_eq!(ours, go_groups());
    }
}
