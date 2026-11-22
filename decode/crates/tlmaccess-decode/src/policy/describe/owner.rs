//! Whether the owner's own grants move (policydoc.md, "How many signatures a change needs"): the owner's grants compile to
//! admin principals on the servers they cover, so a change in which servers an account is covered on can take over a
//! server and needs the quorum.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::report::{Action, Kind, Report};
use crate::policy::Doc;
use crate::policy::document::GrantKind;
use crate::policy::targets::Target;
use crate::show::{fields, list};
use crate::text::escape;

/// What changes for 1 account's owner grants.
pub(super) struct Move<'a> {
    account: &'a str,
    /// Servers that both documents have and that the account is covered on only in the new one.
    gained: Vec<&'a str>,
    /// Servers that both documents have and that the account is covered on only in the old one.
    lost: Vec<&'a str>,
    /// Servers that only the new document has and that the account is covered on.
    new_servers: Vec<&'a str>,
}

/// The accounts whose owner grants move from `old` to `new`, which is the owner's grants moving when there is any.
///
/// The servers compared are those of both documents, and the servers only `new` has are covered or not. A server only
/// `old` has is not considered, because removing a server takes access away.
pub(super) fn moves<'a>(old: &'a Doc, new: &'a Doc) -> Vec<Move<'a>> {
    let in_old: HashSet<&str> = old.hosts.members().map(|(name, _)| name).collect();
    let (common, added): (Vec<&str>, Vec<&str>) = new
        .hosts
        .members()
        .map(|(name, _)| name)
        .partition(|name| in_old.contains(name));
    let (common, added) = (Servers::new(common), Servers::new(added));
    let (was, now, fresh) = (
        common.coverage(old),
        common.coverage(new),
        added.coverage(new),
    );
    let accounts: BTreeSet<&str> = [&was, &now, &fresh]
        .into_iter()
        .flat_map(Coverage::accounts)
        .collect();
    accounts
        .into_iter()
        .map(|account| Move {
            account,
            gained: common.named(|i| now.has(account, i) && !was.has(account, i)),
            lost: common.named(|i| was.has(account, i) && !now.has(account, i)),
            new_servers: added.named(|i| fresh.has(account, i)),
        })
        .filter(|moved| {
            !(moved.gained.is_empty() && moved.lost.is_empty() && moved.new_servers.is_empty())
        })
        .collect()
}

/// Writes 1 row for each account whose owner grants move.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    for moved in moves(old, new) {
        let mut parts = vec![("account", escape(moved.account))];
        for (label, servers) in [
            ("now covers", &moved.gained),
            ("no longer covers", &moved.lost),
            ("covers the new servers", &moved.new_servers),
        ] {
            if !servers.is_empty() {
                parts.push((label, list(servers.iter().copied())));
            }
        }
        report.push(
            Kind::OwnerGrants,
            Action::Changed,
            "owner grants",
            fields(parts),
        );
    }
}

/// A set of servers by name, numbered in the order they are given.
struct Servers<'a> {
    names: Vec<&'a str>,
    index: HashMap<&'a str, usize>,
}

impl<'a> Servers<'a> {
    fn new(names: Vec<&'a str>) -> Self {
        let index = names
            .iter()
            .enumerate()
            .map(|(number, name)| (*name, number))
            .collect();
        Self { names, index }
    }

    /// The names of the servers whose number `chosen` accepts.
    fn named(&self, chosen: impl Fn(usize) -> bool) -> Vec<&'a str> {
        self.names
            .iter()
            .enumerate()
            .filter(|(number, _)| chosen(*number))
            .map(|(_, name)| *name)
            .collect()
    }

    /// For each account that the owner grants of `doc` name, the servers of this set that those grants cover in `doc`. A
    /// grant covers a server when it is on `*`, on the key of that server, or on a tag that the server carries in `doc`.
    fn coverage(&self, doc: &'a Doc) -> Coverage<'a> {
        let mut by_tag: HashMap<&str, Vec<usize>> = HashMap::new();
        for (name, host) in doc.hosts.members() {
            if let Some(number) = self.index.get(name) {
                for tag in &host.tags {
                    by_tag.entry(tag).or_default().push(*number);
                }
            }
        }
        let mut covered = Coverage::new(self.names.len());
        for grant in doc
            .grants
            .iter()
            .filter(|grant| grant.kind() == GrantKind::Owner)
        {
            let covers = covered.of(&grant.as_name);
            match Target::of(&grant.on) {
                Target::Any => (0..self.names.len()).for_each(|number| covers.insert(number)),
                Target::Tag(tag) => by_tag
                    .get(tag)
                    .into_iter()
                    .flatten()
                    .for_each(|number| covers.insert(*number)),
                Target::Host(host) => {
                    if let Some(number) = self.index.get(host) {
                        covers.insert(*number);
                    }
                }
            }
        }
        covered
    }
}

/// A set of server numbers, 1 bit each, so that the grants of a document at its caps (4,096 grants on 4,096 servers) cost
/// about 16 million cheap bit operations.
#[derive(Clone)]
struct Bits(Vec<u64>);

impl Bits {
    fn empty(servers: usize) -> Self {
        Self(vec![0; servers.div_ceil(64)])
    }

    fn insert(&mut self, number: usize) {
        if let Some(word) = self.0.get_mut(number / 64) {
            *word |= 1 << (number % 64);
        }
    }

    fn contains(&self, number: usize) -> bool {
        self.0
            .get(number / 64)
            .is_some_and(|word| (word >> (number % 64)) & 1 == 1)
    }
}

/// For each account that has an owner grant, the servers that its owner grants cover. An account that covers none of the
/// servers is still there, so that it is an account of the comparison.
struct Coverage<'a> {
    servers: usize,
    by_account: BTreeMap<&'a str, Bits>,
}

impl<'a> Coverage<'a> {
    fn new(servers: usize) -> Self {
        Self {
            servers,
            by_account: BTreeMap::new(),
        }
    }

    fn of(&mut self, account: &'a str) -> &mut Bits {
        let servers = self.servers;
        self.by_account
            .entry(account)
            .or_insert_with(|| Bits::empty(servers))
    }

    fn accounts(&self) -> impl Iterator<Item = &'a str> {
        self.by_account.keys().copied()
    }

    fn has(&self, account: &str, number: usize) -> bool {
        self.by_account
            .get(account)
            .is_some_and(|covered| covered.contains(number))
    }
}
