//! The 3 documents that the owner's admin key signs to enrol something with the coordinator: the host key document, the
//! agent invite and the key handle document. Each is a flat canonical JSON object, read with [`crate::document`]. The
//! submodules hold the schema, the rules and the description of 1 document each.
//!
//! The rules here are those of the decoder alone (names, keys and the header of a key file). What compares a document
//! with a clock, a policy or a held document belongs to the reader that has that state, which the signing helper does
//! not.

pub(crate) mod agent_invite;
mod handle_file;
pub(crate) mod host_key;
pub(crate) mod key_handle;

#[cfg(test)]
mod tests {
    use crate::canonical::check_schema;

    use super::*;

    #[test]
    fn the_schemas_have_plain_names_in_utf16_order_and_no_cap_of_0() {
        for (name, fields) in [
            ("host key", &host_key::FIELDS[..]),
            ("agent invite", &agent_invite::FIELDS[..]),
            ("key handle", &key_handle::FIELDS[..]),
        ] {
            if let Err(rule) = check_schema(fields) {
                panic!("the {name} schema, field {rule}");
            }
        }
    }
}
