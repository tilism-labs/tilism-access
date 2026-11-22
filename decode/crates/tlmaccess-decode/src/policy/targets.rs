//! The servers that a grant or a scope of a delegation names (policydoc.md, rules 12 and 13).

use std::collections::HashSet;

use super::document::{Doc, Host};
use crate::document::Fault;

const ANY: &str = "*";
const TAG_PREFIX: &str = "tag:";

/// What an `on` or a scope host names, in the 3 spellings of rule 12: every server, the servers that carry a tag, or the
/// server whose key it is. This is the 1 place that reads the spelling, and `show::target` the 1 place that writes it.
pub(crate) enum Target<'a> {
    Any,
    Tag(&'a str),
    Host(&'a str),
}

impl<'a> Target<'a> {
    pub(crate) fn of(on: &'a str) -> Self {
        if on == ANY {
            Self::Any
        } else if let Some(tag) = on.strip_prefix(TAG_PREFIX) {
            Self::Tag(tag)
        } else {
            Self::Host(on)
        }
    }

    /// Whether this target covers the server whose key in `hosts` is `name` and whose host object is `host`
    /// (policydoc.md, "Which servers a target covers"). A name in the host's `names` or an address is no name for it.
    pub(super) fn covers(&self, name: &str, host: &Host) -> bool {
        match self {
            Self::Any => true,
            Self::Tag(tag) => host.tags.iter().any(|carried| carried == tag),
            Self::Host(key) => *key == name,
        }
    }
}

/// The hosts and the tags of a document, which a place that names servers is held to, so that a typo is refused and
/// does not become an access that covers nothing.
pub(super) struct Targets<'a> {
    hosts: HashSet<&'a str>,
    tags: HashSet<&'a str>,
}

impl<'a> Targets<'a> {
    pub(super) fn of(doc: &'a Doc) -> Self {
        Self {
            hosts: doc.hosts.members().map(|(key, _)| key).collect(),
            tags: doc
                .hosts
                .members()
                .flat_map(|(_, host)| host.tags.iter().map(String::as_str))
                .collect(),
        }
    }

    /// Whether `name` is the key of a host of the document, which neither a host's `names` nor a tag is.
    pub(super) fn has_host(&self, name: &str) -> bool {
        self.hosts.contains(name)
    }

    /// Holds `on`, which the field `place` names, to `*`, the key of a host of the document, or `tag:` and a tag that a
    /// host of the document carries.
    pub(super) fn check(&self, place: &str, on: &str) -> Result<(), Fault> {
        let known = match Target::of(on) {
            Target::Any => true,
            Target::Tag(tag) => self.tags.contains(tag),
            Target::Host(host) => self.has_host(host),
        };
        if known {
            Ok(())
        } else {
            Err(Fault::invalid(&format!(
                "{place} is neither *, a host of the document, nor a tag that a host carries"
            )))
        }
    }
}
