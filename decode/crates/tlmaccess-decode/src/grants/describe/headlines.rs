//! The headlines of a grants document, which the owner reads as a server's access rules (signer.md, "Approval
//! headlines"). A grants document is the compile of the policy at its server, so its change against its base gets a
//! headline of its own only where it is not the compile of a change of the policy there.
//!
//! A login that the document adds against its base is the compile of the policy's change when the policy's compile
//! gives that login, principal, CA and terms alike ([`PolicyDoc::compiled_logins`]), and the baseline's did not, which
//! the policy's own headline tells. It is the document's own widening when the policy's compile does not give it, and a
//! base that was behind the baseline when the baseline's gave it too. So a principal that the document adds to an
//! account that the policy gives some other way still gets its own headline. [`tie::check`](super::tie::check) holds every other field that the compile copies to the policy,
//! so a change of those is the compile of the policy's change unless the base was behind, and the fields that the
//! document then brings up to the policy get 1 headline. The host certificate is the document's own.
//!
//! The headlines compare the documents change by change and never with the policy's headlines, so that the fold of the
//! policy's narrowing changes can't change what a document adds.

use std::collections::BTreeSet;

use super::explain::{Against, NoBase};
use super::report::{Kind, Report};
use super::tie;
use crate::change::ChangeKind;
use crate::grants::{Account, Doc};
use crate::headline::{Class, Headline, Line, Name};
use crate::names::ROUTINE;
use crate::policy::{Doc as PolicyDoc, Signed};
use crate::refusal::Refusal;

/// The field of a headline that is of the whole document, which sorts before every field of it.
const WHOLE: &str = "";
const ACCOUNTS: &str = "accounts";
const HOST_CERT: &str = "host_cert";
const HOST_CERT_KEEP: &str = "host_cert_keep";

/// The policy that a grants document is the compile of, as the approval holds it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Under<'a> {
    /// The approval signs no policy, so the policy is the head that the describer holds and changes nothing.
    Head(&'a PolicyDoc),
    /// The approval signs `next` after `baseline`, or as a tenant's first policy when there is none.
    Change {
        next: &'a PolicyDoc,
        baseline: Option<&'a PolicyDoc>,
    },
}

impl<'a> Under<'a> {
    fn next(self) -> &'a PolicyDoc {
        match self {
            Self::Head(policy) | Self::Change { next: policy, .. } => policy,
        }
    }

    fn before(self) -> Option<&'a PolicyDoc> {
        match self {
            Self::Head(policy) => Some(policy),
            Self::Change { baseline, .. } => baseline,
        }
    }
}

/// The headlines of `doc` as it stands `against` its base, whose comparison is `report`, under the policy of `under`.
///
/// # Errors
///
/// [`Refusal::Description`] for a name of a document outside its grammar, which its reader refused already.
pub(crate) fn headlines(
    doc: &Doc,
    against: Against<'_>,
    report: &Report,
    under: Under<'_>,
) -> Result<Vec<Headline>, Refusal> {
    let server = Line::name(&Name::server(&doc.server)?);
    let whole = |line| Headline::new(WHOLE, server.clone(), 0, None, line);
    let mut out = Vec::new();
    let base = match against {
        Against::InFull(why) => {
            out.push(whole(in_full(&server, why)));
            None
        }
        Against::Compared { base, .. } => {
            let nouns = copied(base, doc, report);
            if !nouns.is_empty() && behind(base, under) {
                out.push(whole(Line::join([
                    Line::fixed("Bring the access rules of server "),
                    server.clone(),
                    Line::fixed(" up to your policy, which changes "),
                    Line::sentence_list(nouns.into_iter().map(Line::fixed).collect()),
                ])));
            }
            Some(base)
        }
    };
    accounts(doc, base, &server, &Given::of(under, &doc.server), &mut out)?;
    out.extend(host_cert(doc, base, &server));
    Ok(out)
}

/// The nouns of the kinds of change against `base` of the fields that the compile copies from the policy, which are
/// every kind but the accounts, the ways into root that they open and the host certificate, with the root and
/// break-glass accounts, which the kind of the ways into root holds.
fn copied(base: &Doc, doc: &Doc, report: &Report) -> Vec<&'static str> {
    let mut nouns: Vec<&str> = report
        .changed_kinds()
        .into_iter()
        .filter(|kind| {
            !matches!(
                kind,
                Kind::Accounts | Kind::RootAccess | Kind::HostCertificate
            )
        })
        .map(ChangeKind::noun)
        .collect();
    if base.root_account != doc.root_account || base.break_glass_account != doc.break_glass_account
    {
        nouns.push("the root and break-glass accounts");
    }
    nouns
}

/// Whether a change of the copied fields against `base` is more than the compile of the policy's change, because `base`
/// was behind. An approval that signs no policy changes none of its fields, so every such change is. One that signs the
/// policy after a baseline takes a base that ties to the baseline as its compile, and a tenant's first policy has no
/// baseline that a base could be behind.
fn behind(base: &Doc, under: Under<'_>) -> bool {
    match under {
        Under::Head(_) => true,
        Under::Change { baseline, .. } => {
            baseline.is_some_and(|baseline| tie::check(base, baseline).is_err())
        }
    }
}

/// Pushes the headlines of the logins of each account that `doc` adds against `base` and that are not the compile of
/// the policy's change, and of those that it takes away.
///
/// # Errors
///
/// [`Refusal::Description`] for a name of a document outside its grammar, which its reader refused already.
fn accounts(
    doc: &Doc,
    base: Option<&Doc>,
    server: &Line,
    given: &Given<'_>,
    out: &mut Vec<Headline>,
) -> Result<(), Refusal> {
    let names: BTreeSet<&str> = doc
        .accounts
        .members()
        .chain(base.into_iter().flat_map(|base| base.accounts.members()))
        .map(|(name, _)| name)
        .collect();
    for name in names {
        let now = doc.accounts.get(name).map_or_else(BTreeSet::new, logins);
        let was = base
            .and_then(|base| base.accounts.get(name))
            .map_or_else(BTreeSet::new, logins);
        let told = Told {
            account: Line::name(&Name::account(name)?),
            server,
        };
        let (mut own, mut behind) = (Vec::new(), Vec::new());
        for login in now.difference(&was) {
            match given.gives(name, login) {
                (false, _) => own.push(login),
                // In full, a login that the policy gives is the compile, which the headline in full covers.
                (true, true) if base.is_some() => behind.push(login),
                _ => {}
            }
        }
        // A login that the baseline's compile gave and the policy's does not is the policy's own narrowing.
        let taken: Vec<&Login<'_>> = was
            .difference(&now)
            .filter(|login| given.gives(name, login) != (false, true))
            .collect();
        if !own.is_empty() {
            out.push(told.headline(
                Class::Widens,
                "Let ",
                &own,
                " log in to ",
                ", which no grant of your policy gives",
            )?);
        }
        if !behind.is_empty() {
            out.push(told.headline(
                Class::Widens,
                "Let ",
                &behind,
                " log in to ",
                ", which your policy gives and the stored access rules lacked",
            )?);
        }
        if !taken.is_empty() {
            out.push(told.headline(Class::Narrows, "Stop ", &taken, " logging in to ", "")?);
        }
    }
    Ok(())
}

/// The headlines of the host certificate: 1 that `doc` adds against `base`, or that certifies another key, and a change
/// of whether the host keeps serving the certificate it has, which no step of signer.md's classes judges, so it widens
/// by step 4.
fn host_cert(doc: &Doc, base: Option<&Doc>, server: &Line) -> Vec<Headline> {
    let mut out = Vec::new();
    if let Some(cert) = &doc.host_cert {
        let certified = base
            .and_then(|base| base.host_cert.as_ref())
            .is_some_and(|was| was.key.identity() == cert.key.identity());
        if !certified {
            let line = Line::join([
                Line::fixed("Vouch for the host key of server "),
                server.clone(),
                Line::fixed(" ("),
                Line::fingerprint(&cert.key),
                Line::fixed(")"),
            ]);
            out.push(Headline::new(
                HOST_CERT,
                server.clone(),
                0,
                Some(Class::Widens),
                line,
            ));
        }
    }
    if base.map_or(doc.host_cert_keep, |base| {
        base.host_cert_keep != doc.host_cert_keep
    }) {
        let line = Line::join([
            Line::fixed(if doc.host_cert_keep {
                "Let server "
            } else {
                "Stop server "
            }),
            server.clone(),
            Line::fixed(if doc.host_cert_keep {
                " keep serving the host certificate it has"
            } else {
                " serving the host certificate it has"
            }),
        ]);
        out.push(Headline::new(HOST_CERT_KEEP, server.clone(), 0, None, line));
    }
    out
}

/// The headline of a document that has no base, which the owner reads in full.
fn in_full(server: &Line, why: NoBase) -> Line {
    Line::join([
        Line::fixed("Apply the access rules of server "),
        server.clone(),
        Line::fixed(match why {
            NoBase::Unstored => " in full, because none for it are stored here",
            NoBase::Unrelated { .. } | NoBase::Owner { .. } => {
                " in full, because the stored ones are not what these follow or replace"
            }
        }),
    ])
}

/// The logins that the compile of the policy and of the baseline give on the document's server.
struct Given<'p> {
    server: &'p str,
    next: BTreeSet<(&'p str, Signed<'p>)>,
    before: Option<BTreeSet<(&'p str, Signed<'p>)>>,
}

impl<'p> Given<'p> {
    fn of(under: Under<'p>, server: &'p str) -> Self {
        Self {
            server,
            next: under.next().compiled_logins(server),
            before: under.before().map(|before| before.compiled_logins(server)),
        }
    }

    /// Whether the policy's compile gives `login` to `account`, and whether the baseline's did. A login whose principal
    /// is not `<account>@<server>`, or that a delegate added, is no compile's.
    fn gives(&self, account: &str, login: &Login<'_>) -> (bool, bool) {
        let Some(signed) = login.compiled(account, self.server) else {
            return (false, false);
        };
        let key = (account, signed);
        (
            self.next.contains(&key),
            self.before
                .as_ref()
                .is_some_and(|before| before.contains(&key)),
        )
    }
}

/// 1 way to log in to an account of a grants document, compared whole, so that a bounded line whose `command` or `from`
/// changed is 1 that goes and 1 that comes.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Login<'a> {
    Admin(&'a str),
    Routine(&'a str),
    Bounded {
        ca: &'a str,
        principal: &'a str,
        command: Option<&'a str>,
        from: Option<&'a str>,
    },
    Delegated {
        id: &'a str,
        principal: &'a str,
    },
}

fn logins(account: &Account) -> BTreeSet<Login<'_>> {
    let admin = account.admin_principals.iter().map(|p| Login::Admin(p));
    let routine = account.routine_principals.iter().map(|p| Login::Routine(p));
    let bounded = account.bounded.iter().map(|line| Login::Bounded {
        ca: &line.ca,
        principal: &line.principal,
        command: line.command.as_deref(),
        from: line.from.as_deref(),
    });
    let delegated = account.delegated.members().flat_map(|(id, principals)| {
        principals
            .iter()
            .map(move |principal| Login::Delegated { id, principal })
    });
    admin
        .chain(routine)
        .chain(bounded)
        .chain(delegated)
        .collect()
}

impl<'a> Login<'a> {
    /// What signs the login, as the compile of a policy would write it for `account` on `server`, or `None` for a login
    /// that no compile writes: one whose principal is not `<account>@<server>`, and one that a delegate added.
    fn compiled(&self, account: &str, server: &str) -> Option<Signed<'a>> {
        let (principal, signed) = match *self {
            Self::Admin(principal) => (principal, Signed::Admin),
            Self::Routine(principal) => (principal, Signed::Routine),
            Self::Bounded {
                ca,
                principal,
                command,
                from,
            } => (principal, Signed::Bounded { ca, command, from }),
            Self::Delegated { .. } => return None,
        };
        let (named, at) = principal.rsplit_once('@')?;
        (named == account && at == server).then_some(signed)
    }

    /// The login as a headline names it: its principal and the key that signs its certificate, with a bounded line's
    /// addresses and whether it forces a command, which a headline names in fixed words.
    fn line(&self) -> Result<Line, Refusal> {
        let principal = |value: &str| Name::principal(value).map(|name| Line::name(&name));
        Ok(match self {
            Self::Admin(value) => Line::join([
                principal(value)?,
                Line::fixed(" with an admin key's certificate"),
            ]),
            Self::Routine(value) => Line::join([
                principal(value)?,
                Line::fixed(" with the routine CA's certificate"),
            ]),
            Self::Bounded {
                ca,
                principal: value,
                command,
                from,
            } => Line::join([
                principal(value)?,
                Line::fixed(" with "),
                signer(ca)?,
                Line::fixed(" certificate ("),
                line_from(*from)?,
                Line::fixed(if command.is_some() {
                    ", with a forced command)"
                } else {
                    ", with any command)"
                }),
            ]),
            Self::Delegated {
                id,
                principal: value,
            } => Line::join([
                principal(value)?,
                Line::fixed(", which delegation "),
                Line::name(&Name::delegation(id)?),
                Line::fixed(" added"),
            ]),
        })
    }
}

/// Where a bounded line accepts a login from. Its grammar holds its characters and not its addresses, so that a host's
/// sshd decides what the text means (bundle.md, "The bounded line object"): a `from` that is also a From list reads as
/// one, each prefix of length 0 as "any address", and any other as the text that its grammar holds.
fn line_from(from: Option<&str>) -> Result<Line, Refusal> {
    match from {
        Some(text) if Name::from_list(text).is_err() => Ok(Line::join([
            Line::fixed("from "),
            Line::name(&Name::line_from(text)?),
        ])),
        _ => Line::from_addresses(from),
    }
}

/// The CA of a bounded line, as the owner of its certificates: the routine CA's, or a delegation's.
fn signer(ca: &str) -> Result<Line, Refusal> {
    if ca == ROUTINE {
        return Ok(Line::fixed("the routine CA's"));
    }
    Ok(Line::join([
        Line::fixed("delegation "),
        Line::name(&Name::delegation(ca)?),
        Line::fixed("'s"),
    ]))
}

/// The account and the server that the headlines of 1 account name.
struct Told<'s> {
    account: Line,
    server: &'s Line,
}

impl Told<'_> {
    fn headline(
        &self,
        class: Class,
        verb: &'static str,
        logins: &[&Login<'_>],
        middle: &'static str,
        end: &'static str,
    ) -> Result<Headline, Refusal> {
        let logins = logins
            .iter()
            .map(|login| login.line())
            .collect::<Result<Vec<_>, _>>()?;
        let line = Line::join([
            Line::fixed(verb),
            Line::sentence_list(logins),
            Line::fixed(middle),
            self.account.clone(),
            Line::fixed(" on "),
            self.server.clone(),
            Line::fixed(end),
        ]);
        Ok(Headline::new(
            ACCOUNTS,
            self.account.clone(),
            0,
            Some(class),
            line,
        ))
    }
}
