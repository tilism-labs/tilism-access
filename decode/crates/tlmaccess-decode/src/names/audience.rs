//! The audience of a read or call token (readauth.md, "The audience"): the tenant, the coordination service and its pin.
//! A sign-up audience (signin.md, "The sign-up claims object") is the same without the tenant.

use super::{NameFault, check_pin, check_service_url, check_tenant_uuid};

/// The longest audience, in bytes.
const MAX_AUDIENCE: usize = 224;

/// The longest sign-up audience, in bytes: the longest audience less a tenant of 36 bytes and its space, so that every
/// service that a token can name, a sign-up can name too.
const MAX_SIGNUP_AUDIENCE: usize = 187;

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

/// The 2 fields of a sign-up audience, each checked against its grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignupAudience<'a> {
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

/// Checks a sign-up audience: at most 187 bytes, a service URL and a pin joined by 1 space, in the spellings of
/// [`check_audience`].
///
/// # Errors
///
/// [`NameFault::SignupAudience`].
pub fn check_signup_audience(audience: &str) -> Result<SignupAudience<'_>, NameFault> {
    (audience.len() <= MAX_SIGNUP_AUDIENCE)
        .then(|| service_and_pin(audience))
        .flatten()
        .map(|(service, pin)| SignupAudience { service, pin })
        .ok_or(NameFault::SignupAudience)
}

fn parse(audience: &str) -> Option<Audience<'_>> {
    if audience.len() > MAX_AUDIENCE {
        return None;
    }
    let (tenant, rest) = audience.split_once(' ')?;
    check_tenant_uuid(tenant).ok()?;
    let (service, pin) = service_and_pin(rest)?;
    Some(Audience {
        tenant,
        service,
        pin,
    })
}

/// The service URL and the pin that end every audience, joined by 1 space. Neither grammar holds a space, so a text of
/// more than 2 fields fails one of them.
fn service_and_pin(fields: &str) -> Option<(&str, &str)> {
    let (service, pin) = fields.split_once(' ')?;
    check_service_url(service).ok()?;
    check_pin(pin).ok()?;
    Some((service, pin))
}
