//! Reads 1 document from stdin and prints what `tlmaccess-decode` makes of it, so that the differential fuzz of
//! `internal/difffuzz` can set that verdict beside the Go parser's.
//!
//! `tlmaccess-decode-diff KIND < document` prints 1 line and exits 0. The line is `accept`, or `refuse REASON` where
//! `REASON` is the name that the shared corpus gives the reason (`Reason::name`). A command line that names no kind of
//! the list below, or a stdin that cannot be read, prints nothing to stdout and exits 2, so a caller never mistakes a
//! failure to ask for a verdict. A panic exits 101, which the fuzz reports as a finding of its own.
//!
//! The kinds are the documents that both the decoder and the Go parsers read in full: a policy, a grants document, and
//! the owner's and the agent's revocation records.

use std::io::{self, Read};
use std::process::ExitCode;

use tlmaccess_decode::grants::{self, Grants, Reason};
use tlmaccess_decode::policy::{self, Policy};
use tlmaccess_decode::revocation::{Record, Role};

/// A document type, by the name that the command line gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Policy,
    Grants,
    RevokeOwner,
    RevokeAgent,
}

impl Kind {
    const NAMES: &'static str = "policy, grants, revoke-owner or revoke-agent";

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "policy" => Some(Self::Policy),
            "grants" => Some(Self::Grants),
            "revoke-owner" => Some(Self::RevokeOwner),
            "revoke-agent" => Some(Self::RevokeAgent),
            _ => None,
        }
    }
}

/// The verdict line for `document` read as `kind`, in the namespace that the document's signer would use.
fn verdict(kind: Kind, document: &[u8]) -> String {
    // Each reader has its own fault type, so the reason is taken inside the arm.
    let refusal: Option<Reason> = match kind {
        Kind::Policy => Policy::parse(policy::NAMESPACE, document)
            .err()
            .map(|fault| fault.reason()),
        Kind::Grants => Grants::parse(grants::NAMESPACE, document)
            .err()
            .map(|fault| fault.reason()),
        Kind::RevokeOwner => Record::parse(Role::Owner.namespace(), document)
            .err()
            .map(|fault| fault.reason()),
        Kind::RevokeAgent => Record::parse(Role::Agent.namespace(), document)
            .err()
            .map(|fault| fault.reason()),
    };
    refusal.map_or_else(
        || "accept".to_owned(),
        |reason| format!("refuse {}", reason.name()),
    )
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [name] = args.as_slice() else {
        eprintln!("usage: tlmaccess-decode-diff {} < document", Kind::NAMES);
        return ExitCode::from(2);
    };
    let Some(kind) = Kind::from_name(name) else {
        eprintln!("unknown kind {name:?}: want {}", Kind::NAMES);
        return ExitCode::from(2);
    };
    let mut document = Vec::new();
    if let Err(err) = io::stdin().lock().read_to_end(&mut document) {
        eprintln!("reading stdin: {err}");
        return ExitCode::from(2);
    }
    println!("{}", verdict(kind, &document));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{Kind, verdict};

    fn corpus(family: &str, id: &str) -> Vec<u8> {
        let path = format!(
            "{}/../../../testvectors/{family}/msg/{id}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        fs::read(&path).unwrap_or_else(|err| panic!("{path}: {err}"))
    }

    /// Each kind reads in its own namespace, so a document of the corpus that its Go parser accepts is accepted here.
    #[test]
    fn every_kind_accepts_its_own_corpus_document() {
        for (kind, family, id) in [
            (Kind::Policy, "policydoc", "policy-accept-base"),
            (Kind::Grants, "bundle", "grants-accept-base"),
            (
                Kind::RevokeOwner,
                "bundle",
                "revoke-owner-accept-tenant-scope",
            ),
            (Kind::RevokeAgent, "bundle", "revoke-agent-accept"),
        ] {
            assert_eq!(verdict(kind, &corpus(family, id)), "accept", "{id}");
        }
    }

    #[test]
    fn a_refusal_prints_the_name_that_the_corpus_gives_its_reason() {
        assert_eq!(
            verdict(Kind::Grants, &corpus("bundle", "grants-refuse-bad-tenant")),
            "refuse Name"
        );
    }

    #[test]
    fn a_kind_without_a_rust_reader_is_no_kind() {
        assert_eq!(Kind::from_name("revoke-narrowing"), None);
    }
}
