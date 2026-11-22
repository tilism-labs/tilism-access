//! The URL of a service (policydoc.md, "The services object"): the origin in its 1 spelling.

use std::net::IpAddr;

use super::address::parse_address;
use super::host::{has_numeric_last_label, is_label};
use super::{NameFault, ok_if};

const SCHEME: &str = "https://";
/// The port that `https` implies, which is never written.
const DEFAULT_PORT: u16 = 443;
/// The longest DNS name, in bytes.
const MAX_DNS_NAME: usize = 253;
/// The most that a URL can hold: the scheme, a DNS name or a bracketed IPv6 address, a colon and 5 digits.
const MAX_URL: usize = SCHEME.len() + MAX_DNS_NAME + 1 + 5;

/// Checks the origin of a service: `https://`, a host, and a port when it is not 443. The host is a lower-case DNS name
/// or an IP address in the spelling of [`super::check_address`], with an IPv6 address in square brackets. There is no
/// user information, path (not even `/`), query or fragment, and a port is 1 to 65535 with no leading zero.
///
/// # Errors
///
/// [`NameFault::ServiceUrl`].
pub fn check_service_url(url: &str) -> Result<(), NameFault> {
    ok_if(is_service_url(url), NameFault::ServiceUrl)
}

fn is_service_url(url: &str) -> bool {
    if url.len() > MAX_URL {
        return false;
    }
    let Some(authority) = url.strip_prefix(SCHEME) else {
        return false;
    };
    let (host_ok, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((address, after)) = bracketed.split_once(']') else {
            return false;
        };
        let port = match after.strip_prefix(':') {
            Some(port) => Some(port),
            None if after.is_empty() => None,
            None => return false,
        };
        (matches!(parse_address(address), Some(IpAddr::V6(_))), port)
    } else {
        // The first colon ends the host, so an IPv6 address with no brackets has an empty host.
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        (parse_address(host).is_some() || is_dns_name(host), port)
    };
    host_ok && port.is_none_or(is_explicit_port)
}

/// Whether `name` is a lower-case DNS name whose last label is not numeric (see [`has_numeric_last_label`]), so that no
/// resolver can read the name as an IPv4 address in another notation (`0300.0.0.1`, `0x7f000001`).
fn is_dns_name(name: &str) -> bool {
    name.len() <= MAX_DNS_NAME
        && name.split('.').all(|label| is_label(label, false))
        && !has_numeric_last_label(name)
}

/// Whether `port` is a decimal number from 1 to 65535 with no leading zero, other than the default port.
fn is_explicit_port(port: &str) -> bool {
    port.bytes().all(|byte| byte.is_ascii_digit())
        && !port.starts_with('0')
        && port.parse::<u16>().is_ok_and(|port| port != DEFAULT_PORT)
}
