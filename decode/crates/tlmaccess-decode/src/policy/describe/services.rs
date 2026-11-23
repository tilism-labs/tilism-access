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

/// The console URL, which has no pin and so is shown as its URL alone.
struct Console<'a>(&'a str);

/// Writes the row of a console URL that differs, and tells the change sentence that the console moves, from the old URL to
/// the new one, because no v0.2 device writes the field and a co-signer has to see what another device did (policydoc.md,
/// "Fields that are read before they are written"). When `old` has a recovery key, the sentence says that the move needs
/// a recovery key's signature, because a move is against the recovery keys ("Recovery keys") and a thief who holds the
/// threshold of owner devices must not hide it.
fn console(report: &mut Report, old: &Doc, new: &Doc) {
    let (was, now) = (old.console_url(), new.console_url());
    if was == now {
        return;
    }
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
    report.tell(
        Kind::Services,
        Action::Changed,
        Text::join([
            Text::fixed("The console moves from "),
            optional(was),
            Text::fixed(" to "),
            optional(now),
            Text::fixed(needs),
        ]),
    );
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
