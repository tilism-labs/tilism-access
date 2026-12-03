//! The documents that an owner's admin key signs to enrol something with the coordinator: the host key document, the
//! agent invite, the device invite, the key handle document, and the device join and the join request, which a new
//! device's admin key signs. Each is a canonical JSON object, read with [`crate::document`]. The submodules hold the
//! schema, the rules and the description of 1 document each, `invite` the rules that the 2 invites share, and
//! `new_device` those that the device join and the join request share.
//!
//! The rules here are those of the decoder alone (names, keys and the header of a key file). What compares a document
//! with a clock or a held document belongs to the reader that has that state, which the signing helper does not. The 1
//! comparison with the stored policy is the device invite's, which pairing.md has the inviting device make before it
//! signs.

pub(crate) mod agent_invite;
pub(crate) mod device_invite;
pub(crate) mod device_join;
mod handle_file;
pub(crate) mod host_key;
mod invite;
pub(crate) mod join_request;
pub(crate) mod key_handle;
mod new_device;

#[cfg(test)]
mod tests {
    use crate::canonical::check_schema;

    use super::*;

    #[test]
    fn the_schemas_have_plain_names_in_utf16_order_and_no_cap_of_0() {
        for (name, fields) in [
            ("host key", &host_key::FIELDS[..]),
            ("agent invite", &agent_invite::FIELDS[..]),
            ("device invite", &device_invite::FIELDS[..]),
            ("device join", &device_join::FIELDS[..]),
            ("join request", &join_request::FIELDS[..]),
            ("key handle", &key_handle::FIELDS[..]),
        ] {
            if let Err(rule) = check_schema(fields) {
                panic!("the {name} schema, field {rule}");
            }
        }
    }
}
