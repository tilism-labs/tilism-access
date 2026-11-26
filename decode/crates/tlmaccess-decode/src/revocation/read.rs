//! Types a record that the canonical reader has read and holds it to every rule of revocation.md that reads the record
//! alone, in the order of `pkg/bundle`'s `validateRevocation`: the tenant, the role, the scope, the counts, who may
//! clear and retire, each entry, each reference and each retire.
//!
//! A fault that a name grammar or the key-line reader gives becomes a [`Fault`] through the constructors of `document`,
//! so no rule picks a reason of its own for it.

use super::document::{Entry, HeldRole, Namespace, Record, Reference, Shape};
use super::schema::MOST_ENTRIES;
use crate::canonical::{self, Object};
use crate::document::{Fault, Reason, Typed, check_tenant, key_line, objects, strings};
use crate::names::{
    check_cert_id, check_delegated_role_id, check_hash, check_line_command, check_principal,
    check_revocation_scope,
};

/// Types the record object that was read for a signature in `namespace`.
pub(super) fn record(object: &Object, namespace: Namespace) -> Typed<Record<HeldRole>> {
    let tenant = object.string("tenant")?;
    check_tenant(tenant)?;
    let role = role(namespace, object.string("role")?)?;
    let scope = check_revocation_scope(object.string("scope")?)
        .map_err(|fault| Fault::name("the scope", fault))?;
    let add = object.list("add")?;
    let clear = object.list("clear")?;
    let retire = object.list("retire")?;
    check_counts(add.len() + clear.len() + retire.len())?;
    if role != HeldRole::Owner && !(clear.is_empty() && retire.is_empty()) {
        return Err(Fault::invalid(
            "only an owner record may clear an entry or retire a record",
        ));
    }
    let add = objects(add, entry)?;
    let clear = objects(clear, reference)?;
    let retire = strings(retire)?;
    if retire.iter().any(|id| check_hash(id).is_err()) {
        return Err(Fault::invalid(
            "a retire is not a record ID, which is sha256: and 64 lower-case hexadecimal digits",
        ));
    }
    Ok(Record {
        role,
        tenant: tenant.to_owned(),
        scope,
        ts: object.uint("ts")?,
        add,
        clear,
        retire,
    })
}

/// The role that a record signed in `namespace` writes as `written` (revocation.md:22): the namespace's own role, or for
/// the delegated namespace `delegated:` and an ID, which is not compared with any delegation here.
fn role(namespace: Namespace, written: &str) -> Typed<HeldRole> {
    let fixed = match namespace {
        Namespace::Owner => HeldRole::Owner,
        Namespace::Narrowing => HeldRole::Narrowing,
        Namespace::Agent => HeldRole::Agent,
        Namespace::Delegated => {
            let id = written.strip_prefix(namespace.role_name()).ok_or_else(|| {
                Fault::new(
                    Reason::Name,
                    "a delegated record's role is not delegated:<id>",
                )
            })?;
            check_delegated_role_id(id)
                .map_err(|fault| Fault::name("a delegated role's ID", fault))?;
            return Ok(HeldRole::Delegated(id.to_owned()));
        }
    };
    if written == namespace.role_name() {
        Ok(fixed)
    } else {
        Err(Fault::invalid(
            "the role is not the role of the namespace that signs the record",
        ))
    }
}

/// The 3 lists hold at least 1 element between them and at most [`MOST_ENTRIES`], which each list's own cap cannot
/// say, since each may hold that many.
fn check_counts(total: usize) -> Typed<()> {
    match total {
        0 => Err(Fault::invalid(
            "a record with no entry to add, no clear and no retire",
        )),
        count if count > MOST_ENTRIES => Err(Fault::new(
            Reason::Document(canonical::Reason::Limit),
            "the lists add, clear and retire hold more than 1,000 elements in all",
        )),
        _ => Ok(()),
    }
}

/// A reference holds a record ID and a position that an entry can have. It is not checked against any record.
fn reference(object: &Object) -> Typed<Reference> {
    let record = object.string("record")?;
    let index = object.uint("index")?;
    if check_hash(record).is_err() {
        return Err(Fault::invalid("a reference's record is not a record ID"));
    }
    if !usize::try_from(index).is_ok_and(|index| index < MOST_ENTRIES) {
        return Err(Fault::invalid(
            "a reference's index is past the 1,000 entries that a record may hold",
        ));
    }
    Ok(Reference {
        record: record.to_owned(),
        index,
    })
}

/// The fields of 1 entry as the canonical reader gives them, where `""` and 0 are an absent field.
struct Parts<'a> {
    ca: &'a str,
    command: &'a str,
    id: &'a str,
    key: &'a str,
    not_after: i64,
    principal: &'a str,
    serial: u64,
}

fn entry(object: &Object) -> Typed<Entry> {
    let parts = Parts {
        ca: object.string("ca")?,
        command: object.string("command")?,
        id: object.string("id")?,
        key: object.string("key")?,
        not_after: object.int("not_after")?,
        principal: object.string("principal")?,
        serial: object.uint("serial")?,
    };
    let shape = if parts.key.is_empty() {
        parts.certificate_shape()?
    } else {
        parts.key_shape()?
    };
    let of = object.optional_object("of")?.map(reference).transpose()?;
    Ok(Entry { shape, of })
}

impl Parts<'_> {
    /// How many of a serial, an ID and a principal the entry names.
    fn named(&self) -> usize {
        [
            self.serial != 0,
            !self.id.is_empty(),
            !self.principal.is_empty(),
        ]
        .into_iter()
        .filter(|present| *present)
        .count()
    }

    /// The key shape: a key and nothing else but `of`.
    fn key_shape(&self) -> Typed<Shape> {
        let others = [
            !self.ca.is_empty(),
            self.named() > 0,
            !self.command.is_empty(),
            self.not_after != 0,
        ];
        if others.into_iter().any(|present| present) {
            return Err(Fault::invalid(
                "an entry with a key holds nothing else, except of",
            ));
        }
        Ok(Shape::Key(key_line(self.key, "an entry's key")?))
    }

    /// The 4 shapes under a CA: the shape first, then the grammar of each field that the shape has.
    fn certificate_shape(&self) -> Typed<Shape> {
        if self.ca.is_empty() {
            return Err(Fault::invalid("an entry names neither a key nor a CA"));
        }
        if self.named() != 1 {
            return Err(Fault::invalid(
                "an entry under a CA names exactly 1 of a serial, an ID and a principal",
            ));
        }
        if !self.command.is_empty() && self.principal.is_empty() {
            return Err(Fault::invalid(
                "a command needs the principal that it is forced for",
            ));
        }
        if self.not_after != 0 && !self.principal.is_empty() {
            return Err(Fault::invalid(
                "not_after is for a serial or an ID, and a principal or a line has none",
            ));
        }
        // The reader gives 0 for an absent `not_after`, and a typed `u64` cannot hold a negative one.
        let not_after = u64::try_from(self.not_after)
            .map_err(|_| Fault::invalid("not_after is before 1970"))?;
        let not_after = Some(not_after).filter(|time| *time != 0);
        let ca = key_line(self.ca, "an entry's CA")?;
        if self.serial != 0 {
            return Ok(Shape::Serial {
                ca,
                serial: self.serial,
                not_after,
            });
        }
        if !self.id.is_empty() {
            check_cert_id(self.id).map_err(|fault| Fault::name("an entry's ID", fault))?;
            return Ok(Shape::Id {
                ca,
                id: self.id.to_owned(),
                not_after,
            });
        }
        check_principal(self.principal)
            .map_err(|fault| Fault::name("an entry's principal", fault))?;
        let principal = self.principal.to_owned();
        if self.command.is_empty() {
            return Ok(Shape::Principal { ca, principal });
        }
        check_line_command(self.command)
            .map_err(|fault| Fault::name("an entry's command", fault))?;
        Ok(Shape::Line {
            ca,
            principal,
            command: self.command.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The smallest element of the 3 lists is a retire of 74 bytes with its quotes and comma, so no record under the 64 KiB
    /// cap holds the 1,001 that this refuses, and a record cannot reach it. The count is the backup of that cap, as
    /// revocation.md asks of the sum, and it is tested on the counts.
    #[test]
    fn the_3_lists_hold_from_1_to_1000_elements_in_all() {
        assert!(check_counts(1).is_ok());
        assert!(check_counts(MOST_ENTRIES).is_ok());
        assert_eq!(check_counts(0).unwrap_err().reason(), Reason::Invalid);
        assert_eq!(
            check_counts(MOST_ENTRIES + 1).unwrap_err().reason(),
            Reason::Document(canonical::Reason::Limit)
        );
    }
}
