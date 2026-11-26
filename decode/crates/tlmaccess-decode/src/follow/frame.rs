//! Step 1 of `follow`: the framing of the request and its caps (signer.md, "`follow`"; "Notation").
//!
//! Everything here is a length, a count or a namespace read from the armor, and no document is decoded, hashed or
//! verified, so a request that breaks a cap costs no more than the bytes read up to the break.

use super::refusal::FramingFault;
use crate::signed_entry::{self, ChunkFault};
use crate::{grants, policy, wire};

/// The longest request that a helper must accept, which holds 3 entries of the largest policy with 16 signatures each.
/// A caller that reads stdin stops at this many bytes plus 1.
pub const FOLLOW_LIMIT: usize = 16_777_216;

/// The most policy entries in a request, which is the most that `policydoc.md` lets 1 walk of the chain cross.
const POLICY_ENTRIES: usize = 64;
const GRANTS_ENTRIES: usize = 1_024;

/// What the namespace of an entry's signatures says its document is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Policy,
    Grants,
    Delegated,
}

impl Kind {
    fn of(namespace: &str) -> Option<Self> {
        match namespace {
            policy::NAMESPACE => Some(Self::Policy),
            grants::NAMESPACE => Some(Self::Grants),
            grants::DELEGATED_NAMESPACE => Some(Self::Delegated),
            _ => None,
        }
    }
}

/// A signed document of the request: its exact bytes and its signatures, which are as the sender gave them and are
/// trusted for nothing yet.
pub(super) struct Entry<'a> {
    pub(super) kind: Kind,
    pub(super) document: &'a [u8],
    pub(super) signatures: Vec<&'a [u8]>,
}

/// The entries of a request, the policy entries first and then the grants entries, each in the order they came.
#[derive(Default)]
pub(super) struct Entries<'a> {
    pub(super) policy: Vec<Entry<'a>>,
    pub(super) grants: Vec<Entry<'a>>,
}

impl Entries<'_> {
    pub(super) fn is_empty(&self) -> bool {
        self.policy.is_empty() && self.grants.is_empty()
    }
}

/// Splits `stdin` into entries, or says which rule of step 1 it breaks. An empty request has no entries.
pub(super) fn read(stdin: &[u8]) -> Result<Entries<'_>, FramingFault> {
    if stdin.len() > FOLLOW_LIMIT {
        return Err(FramingFault::TooLarge);
    }
    let mut entries = Entries::default();
    let mut rest = stdin;
    while !rest.is_empty() {
        let document = wire::read_string(&mut rest).ok_or(FramingFault::CutShort)?;
        if rest.is_empty() {
            return Err(FramingFault::NoSignatures);
        }
        let chunk = wire::read_string(&mut rest).ok_or(FramingFault::CutShort)?;
        let signatures = signed_entry::signatures(chunk, signed_entry::SIGNATURES)?;
        let kind = signed_entry::kind(&signatures, Kind::of)?;
        let entry = Entry {
            kind,
            document,
            signatures,
        };
        place(&mut entries, entry)?;
    }
    Ok(entries)
}

impl From<ChunkFault> for FramingFault {
    fn from(fault: ChunkFault) -> Self {
        match fault {
            ChunkFault::CutShort => Self::CutShort,
            ChunkFault::Count => Self::SignatureCount,
            ChunkFault::Size => Self::SignatureSize,
            ChunkFault::Namespace => Self::Namespace,
            ChunkFault::Mixed => Self::MixedNamespaces,
        }
    }
}

/// Adds `entry` to its list, holding the order of the kinds and the cap of each.
fn place<'a>(entries: &mut Entries<'a>, entry: Entry<'a>) -> Result<(), FramingFault> {
    match entry.kind {
        Kind::Policy if !entries.grants.is_empty() => Err(FramingFault::PolicyAfterGrants),
        Kind::Policy if entries.policy.len() == POLICY_ENTRIES => {
            Err(FramingFault::TooManyPolicies)
        }
        Kind::Policy => {
            entries.policy.push(entry);
            Ok(())
        }
        Kind::Delegated if entries.grants.is_empty() => Err(FramingFault::DelegatedFirst),
        Kind::Grants | Kind::Delegated if entries.grants.len() == GRANTS_ENTRIES => {
            Err(FramingFault::TooManyGrants)
        }
        Kind::Grants | Kind::Delegated => {
            entries.grants.push(entry);
            Ok(())
        }
    }
}
