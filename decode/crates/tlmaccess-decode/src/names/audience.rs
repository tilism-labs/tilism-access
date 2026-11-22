//! The audience of a read or call token (readauth.md, "The audience"): the tenant, the coordination service and its pin.

use super::{NameFault, check_pin, check_service_url, check_tenant_uuid};

/// The longest audience, in bytes.
const MAX_AUDIENCE: usize = 224;

/// The 3 fields of an audience, each checked against its grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Audience<'a> {
    /// A UUID of 36 bytes in lower case.
    pub tenant: &'a str,
    /// The origin of the coordination service, in its 1 spelling.
    pub service: &'a str,
    /// The pin of the service.
    pub pin: &'a str,
}

/// Checks an audience: at most 224 bytes in 3 fields joined by single spaces, a tenant that is a UUID of 36 bytes in
/// lower case, a service URL in its 1 spelling (the origin that a signer writes) and a pin. No byte of the UUID's
/// version or variant is checked.
///
/// # Errors
///
/// [`NameFault::Audience`].
pub fn check_audience(audience: &str) -> Result<Audience<'_>, NameFault> {
    parse(audience).ok_or(NameFault::Audience)
}

fn parse(audience: &str) -> Option<Audience<'_>> {
    if audience.len() > MAX_AUDIENCE {
        return None;
    }
    let mut fields = audience.split(' ');
    let (Some(tenant), Some(service), Some(pin), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return None;
    };
    check_tenant_uuid(tenant).ok()?;
    check_service_url(service).ok()?;
    check_pin(pin).ok()?;
    Some(Audience {
        tenant,
        service,
        pin,
    })
}
