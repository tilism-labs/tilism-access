//! Rule 14 of policydoc.md, "Rules a document satisfies on its own", and the services object it holds.
//!
//! A service that has any of its 3 fields has a URL in its 1 spelling and a pin, and a `ca-sha256:` pin comes with a
//! root that is exactly 1 PEM `CERTIFICATE` block whose DER form hashes to the pin, while any other pin comes with no
//! root. That the root is self-signed, is a CA and may sign certificates is not checked: policydoc.md lets the owner's
//! signer skip it.

use super::document::{Doc, Service};
use crate::document::Fault;
use crate::names::{PinKind, check_pin, check_service_url};
use crate::pem;

/// Holds the coordinator and the routine CA, when the document has them, to the rules of a service.
pub(super) fn check(doc: &Doc) -> Result<(), Fault> {
    let Some(services) = &doc.services else {
        return Ok(());
    };
    [
        ("the coordinator", &services.coordinator),
        ("the routine CA", &services.ca),
    ]
    .into_iter()
    .filter_map(|(who, service)| service.as_ref().map(|service| (who, service)))
    .try_for_each(|(who, service)| check_service(who, service))
}

fn check_service(who: &str, service: &Service) -> Result<(), Fault> {
    let broken = |why: &str| Fault::invalid(&format!("{who}: {why}"));
    let url = service
        .url
        .as_deref()
        .ok_or_else(|| broken("it has no URL"))?;
    check_service_url(url).map_err(|fault| broken(&format!("the URL is {fault}")))?;
    let pin = service
        .pin
        .as_deref()
        .ok_or_else(|| broken("it has no pin"))?;
    let kind = check_pin(pin).map_err(|fault| broken(&format!("the pin is {fault}")))?;
    match (kind, service.root.as_deref()) {
        (PinKind::Leaf, None) => Ok(()),
        (PinKind::Leaf, Some(_)) => Err(broken("a root comes only with a ca-sha256 pin")),
        (PinKind::Ca, None) => Err(broken("a ca-sha256 pin comes with a root")),
        (PinKind::Ca, Some(root)) => {
            let der = pem::certificate_der(root)
                .ok_or_else(|| broken("the root is not exactly 1 PEM CERTIFICATE block"))?;
            if pin == PinKind::Ca.pin_of(&der) {
                Ok(())
            } else {
                Err(broken("the root does not hash to the pin"))
            }
        }
    }
}
