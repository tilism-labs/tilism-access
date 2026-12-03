//! What every describer of a flat canonical JSON message shares: reading the message under its schema, naming a fault
//! of the message, and building the [`Decoded`] that signs the preimage. The enrolment documents and the read and call
//! tokens are read here, so 1 rule decides what is a fault of the message and what is a bug of the describer. A
//! describer answers with a [`Refusal`]; the readers of the policy and grants documents answer with a
//! [`Fault`](super::Fault), which carries the reason codes of the shared corpus.

use crate::canonical::{self, Field, Limits, Object, Reason};
use crate::decoded::{Decoded, ToSign};
use crate::description::Description;
use crate::key_line::KeyLine;
use crate::names::NameFault;
use crate::refusal::Refusal;
use crate::sshsig::Request;

/// A message that [`canonical::read`] has accepted under the schema of 1 namespace, with the name of the namespace so
/// that every refusal says which document it is about.
pub(crate) struct Document {
    namespace: &'static str,
    object: Object,
}

impl Document {
    /// Reads `message`, which `limits` bounds before anything is parsed, as an object of `fields`.
    pub(crate) fn read(
        namespace: &'static str,
        message: &[u8],
        limits: &Limits,
        fields: &'static [Field],
    ) -> Result<Self, Refusal> {
        let object =
            canonical::read(message, limits, fields).map_err(|error| fault(namespace, &error))?;
        Ok(Self { namespace, object })
    }

    pub(crate) fn refuse(&self, why: &'static str) -> Refusal {
        Refusal::Malformed {
            namespace: self.namespace,
            why,
        }
    }

    /// The string of the required field `name`.
    pub(crate) fn string(&self, name: &str) -> Result<&str, Refusal> {
        self.object
            .string(name)
            .map_err(|error| fault(self.namespace, &error))
    }

    /// The integer of the required field `name`, which may be negative.
    pub(crate) fn int(&self, name: &str) -> Result<i64, Refusal> {
        self.object
            .int(name)
            .map_err(|error| fault(self.namespace, &error))
    }

    /// The unsigned integer of the required field `name`.
    pub(crate) fn uint(&self, name: &str) -> Result<u64, Refusal> {
        self.object
            .uint(name)
            .map_err(|error| fault(self.namespace, &error))
    }

    /// The string of the field `field`, held to the grammar `check`, with `why` as the refusal of a string outside it.
    pub(crate) fn name(
        &self,
        field: &str,
        check: fn(&str) -> Result<(), NameFault>,
        why: &'static str,
    ) -> Result<&str, Refusal> {
        let value = self.string(field)?;
        check(value).map_err(|_| self.refuse(why))?;
        Ok(value)
    }

    /// The key line of the field `field`, with `why` as the refusal of text that is not exactly 1 public key in its 1
    /// spelling.
    pub(crate) fn key_line(&self, field: &str, why: &'static str) -> Result<KeyLine, Refusal> {
        KeyLine::parse(self.string(field)?).map_err(|_| self.refuse(why))
    }

    /// The key lines of the array of strings in the field `field`, in the document's order, parsed by the reader that the
    /// policy uses, with `why` as the refusal of an element that is not exactly 1 public key in its 1 spelling.
    pub(crate) fn key_lines(
        &self,
        field: &str,
        why: &'static str,
    ) -> Result<Vec<KeyLine>, Refusal> {
        let values = self
            .object
            .list(field)
            .map_err(|error| fault(self.namespace, &error))?;
        super::typed::key_lines(values, field).map_err(|_| self.refuse(why))
    }

    /// Each object of the array in the field `field`, in the document's order, typed by `read`. A read that the schema
    /// does not allow is a bug of the describer, as for every other accessor.
    pub(crate) fn objects<'a, T>(
        &'a self,
        field: &str,
        read: impl Fn(&'a Object) -> Result<T, canonical::Error>,
    ) -> Result<Vec<T>, Refusal> {
        let fault = |error: canonical::Error| fault(self.namespace, &error);
        self.object
            .list(field)
            .map_err(fault)?
            .iter()
            .map(|value| read(value.as_object()?))
            .collect::<Result<_, _>>()
            .map_err(fault)
    }
}

/// The refusal of a failed read of a message of `namespace`. A document that breaks a rule is malformed, and a read that
/// the schema does not allow is a bug of the describer, which no document causes.
fn fault(namespace: &'static str, error: &canonical::Error) -> Refusal {
    match error.reason() {
        Reason::SchemaMisuse => Refusal::SchemaMisuse { namespace },
        reason => Refusal::Malformed {
            namespace,
            why: reason.text(),
        },
    }
}

/// What the helper signs for a decoded message of `namespace`: the preimage and nothing else, described by
/// `description`.
pub(crate) fn decoded(
    namespace: &'static str,
    request: &Request<'_>,
    description: Description,
) -> Decoded {
    Decoded::single(
        description,
        ToSign::new(Some(namespace), request.preimage.to_vec()),
    )
}

#[cfg(test)]
mod tests {
    use crate::canonical::Schema;

    use super::*;

    #[test]
    fn a_read_that_the_schema_forbids_is_a_describer_bug_and_not_a_malformed_document() {
        static FIELDS: [Field; 2] = [
            Field::required("host", Schema::Str),
            Field::required("ts", Schema::Int),
        ];
        let limits = Limits {
            max_bytes: 64,
            max_depth: 1,
            max_key: 8,
            max_string: 16,
            max_entries: 2,
            max_values: 3,
            max_held: 1 << 10,
        };
        let document = Document::read("test", br#"{"host":"s2","ts":-1}"#, &limits, &FIELDS)
            .expect("a document that the schema accepts");
        let want = Refusal::SchemaMisuse { namespace: "test" };
        assert_eq!(document.string("zone").unwrap_err(), want, "no such field");
        assert_eq!(
            document.uint("ts").unwrap_err(),
            want,
            "an int read as a uint"
        );
        assert_eq!(
            document.int("host").unwrap_err(),
            want,
            "a string read as an int"
        );
    }
}
