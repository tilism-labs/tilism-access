//! The services of a policy: where the coordinator, the routine CA and the console are, and what pins the first 2
//! services' certificates.

use std::collections::BTreeMap;

use super::report::{Action, Kind, Report};
use crate::change::{Delta, Shown, push_named, push_single, which_differ};
use crate::pem;
use crate::policy::{Doc, Service};
use crate::show::{fields, none, optional};
use crate::text::{Text, escape};

/// The services of a document by what they are: the coordinator and the routine CA, when the document has them.
fn by_role(doc: &Doc) -> BTreeMap<String, &Service> {
    let Some(services) = &doc.services else {
        return BTreeMap::new();
    };
    [
        ("coordinator", &services.coordinator),
        ("routine CA", &services.ca),
    ]
    .into_iter()
    .filter_map(|(role, service)| service.as_ref().map(|service| (role.to_owned(), service)))
    .collect()
}

/// Writes a row for each service that is added, removed or differs, and for a console URL that differs.
pub(super) fn compare(report: &mut Report, old: &Doc, new: &Doc) {
    let delta = Delta::between(&by_role(old), &by_role(new));
    push_named(report, Kind::Services, "service", delta);
    console(report, old, new);
}

/// Whether the console moves from `old` to `new`: their `console_url`s differ, an absent one included, so that naming a
/// first console is a move. It is the 1 test of a move, which the move's sentences, its warning and its need of the
/// threshold and a recovery key's signature (policydoc.md, "How many signatures a change needs" and "Recovery keys")
/// all ask, so that what the owner is warned of and what the change needs can't disagree.
pub(super) fn console_moves(old: &Doc, new: &Doc) -> bool {
    old.console_url() != new.console_url()
}

/// What a move of the console to an address costs the owner, which every sentence of such a move ends with (design
/// 9b18c6c, "Moving the console"). A passkey is bound to the console's origin, and a sign-in provider sends the owner back only to an
/// address that the coordination service registered with it. The words hold whatever mode the tenant runs in, because
/// no document names the mode, and they are the describer's (signer.md, "Approval headlines").
const MOVE_WARNING: &str = "Passkeys work only at the address where they were made, so every passkey must be added again at the new address. If you sign in with Google, GitHub or Apple, that sign-in works at the new address only once your coordination service has registered it with them.";

/// What a move that drops `console_url` costs the owner, in place of [`MOVE_WARNING`], because there is no new address to
/// add a passkey at or to register with a provider. Go's
/// `policy.ConsoleRemovedWarning` says the same 2 sentences.
const REMOVED_WARNING: &str = "Your account no longer names a Console, so every session in the Console ends. Passkeys work only at the address where they were made, so every passkey must be added again once your account names a Console again.";

/// `sentence`, which says that the console moves to `now`, followed by the warning of what the move costs: the removal's
/// when `now` is `None`, and the move's otherwise.
pub(super) fn warned(sentence: Text, now: Option<&str>) -> Text {
    let warning = if now.is_some() {
        MOVE_WARNING
    } else {
        REMOVED_WARNING
    };
    Text::join([sentence, Text::fixed(" "), Text::fixed(warning)])
}

/// The console URL, which has no pin and so is shown as its URL alone.
struct Console<'a>(&'a str);

/// Writes the row of a console URL that differs, and tells the change sentence that the console moves, from the old URL to
/// the new one, because a co-signer has to see what another device did (policydoc.md, "Fields that are read before
/// they are written"), and what the move costs the owner. When `old` has a recovery key, the sentence says that the
/// move needs a recovery key's signature, because a move is against the recovery keys ("Recovery keys") and a thief who
/// holds the threshold of owner devices must not hide it.
fn console(report: &mut Report, old: &Doc, new: &Doc) {
    if !console_moves(old, new) {
        return;
    }
    let (was, now) = (old.console_url(), new.console_url());
    push_single(
        report,
        Kind::Services,
        "console URL",
        was.map(Console).as_ref(),
        now.map(Console).as_ref(),
    );
    let needs = if old.recovery_keys().next().is_some() {
        ", which needs a recovery key's signature."
    } else {
        "."
    };
    let sentence = Text::join([
        Text::fixed("The console moves from "),
        optional(was),
        Text::fixed(" to "),
        optional(now),
        Text::fixed(needs),
    ]);
    report.tell(Kind::Services, Action::Changed, warned(sentence, now));
}

impl Shown for Console<'_> {
    fn show(&self) -> Text {
        escape(self.0)
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        which_differ([("url", self.0 != old.0)])
    }
}

/// A service's root as what it certifies: the DER bytes of its 1 certificate. A PEM text of a certificate has many
/// spellings (the width of its lines is free), and the DER is the 1 thing they share, so the roots of 2 services are
/// compared by it and a root that is wrapped again is no change.
///
/// A parsed document holds a root only on a `ca-sha256` pin, and rule 14 reads it with `pem::certificate_der`, so every
/// root here reads as a certificate and `None` means that the service has no root.
fn certified(root: Option<&str>) -> Option<Vec<u8>> {
    root.and_then(pem::certificate_der)
}

impl Shown for Service {
    fn show(&self) -> Text {
        fields([
            ("url", optional(self.url.as_deref())),
            ("pin", optional(self.pin.as_deref())),
            (
                "root",
                if self.root.is_some() {
                    Text::fixed("present")
                } else {
                    none()
                },
            ),
        ])
    }

    fn differing(&self, old: &Self) -> Vec<&'static str> {
        let Self { url, pin, root } = self;
        which_differ([
            ("url", *url != old.url),
            ("pin", *pin != old.pin),
            (
                "root",
                certified(root.as_deref()) != certified(old.root.as_deref()),
            ),
        ])
    }
}
