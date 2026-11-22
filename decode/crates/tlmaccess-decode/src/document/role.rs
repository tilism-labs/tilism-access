//! The role object, which the policy document and the grants document write with the same fields (policydoc.md and
//! bundle.md, "The role object"). What each document requires of a role's names differs, so those rules are in the
//! modules of the documents.

use super::Entries;
use super::typed::{Typed, string_lists, strings};
use crate::canonical::{Field, Object, Schema};

const STR: Schema = Schema::Str;
const S32: Schema = Schema::list_at_most(&STR, 32);
const S128: Schema = Schema::list_at_most(&STR, 128);

/// The fields of a role in UTF-16 order, with the caps of both documents.
pub(crate) const FIELDS: [Field; 4] = [
    Field::required("account", STR),
    Field::optional("groups", S32),
    Field::optional("sudo", S128),
    Field::optional("sudo_as", Schema::map_at_most(&S128, 16)),
];

/// What an account on a server may do.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Role {
    /// The account the server creates for the role.
    pub account: String,
    /// The groups the account joins.
    pub groups: Vec<String>,
    /// The exact commands the account may run as root.
    pub sudo: Vec<String>,
    /// The exact commands the account may run as another user, by run-as user.
    pub sudo_as: Entries<Vec<String>>,
}

pub(crate) fn read(object: &Object) -> Typed<Role> {
    Ok(Role {
        account: object.string("account")?.to_owned(),
        groups: strings(object.list("groups")?)?,
        sudo: strings(object.list("sudo")?)?,
        sudo_as: string_lists(object.map("sudo_as")?)?,
    })
}
