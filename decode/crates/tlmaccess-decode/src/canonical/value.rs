//! What the reader builds: a tree of typed values, and typed access to the fields of an object.

use super::error::{Error, Reason};
use super::schema::{Field, Schema};

/// 1 value of a document, of the type its schema named.
#[derive(Clone, Debug)]
pub enum Value {
    /// A string, valid UTF-8 with its escapes resolved.
    Str(String),
    /// A boolean.
    Bool(bool),
    /// A signed integer within 2^53 - 1.
    Int(i64),
    /// An unsigned integer, from a number or from a decimal string.
    Uint(u64),
    /// The elements of an array, in order.
    List(Vec<Value>),
    /// The members of an object with arbitrary keys, in the key order of RFC 8785 with no key twice.
    Map(Vec<(String, Value)>),
    /// An object with fixed keys.
    Object(Object),
}

/// The refusal of every typed accessor that is used wrongly. It is [`Reason::SchemaMisuse`] and never a reason of the
/// document, because the reader has already checked the document against the schema, so only a decoder can cause it.
fn misuse(detail: &'static str) -> Error {
    Error::without_offset(Reason::SchemaMisuse, detail)
}

fn wrong_type() -> Error {
    misuse("the value is not of the type that was asked for")
}

impl Value {
    /// The string, or `SchemaMisuse` for any other value.
    ///
    /// # Errors
    /// `SchemaMisuse` when the value is not a string. The same holds for every `as_` accessor, which reads the type
    /// that its name gives.
    pub fn as_str(&self) -> Result<&str, Error> {
        match self {
            Self::Str(s) => Ok(s),
            _ => Err(wrong_type()),
        }
    }

    /// The boolean.
    ///
    /// # Errors
    /// `SchemaMisuse` when the value is not a boolean.
    pub fn as_bool(&self) -> Result<bool, Error> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(wrong_type()),
        }
    }

    /// The signed integer.
    ///
    /// # Errors
    /// `SchemaMisuse` when the value is not a signed integer.
    pub fn as_int(&self) -> Result<i64, Error> {
        match self {
            Self::Int(n) => Ok(*n),
            _ => Err(wrong_type()),
        }
    }

    /// The unsigned integer, whether it travelled as a number or as a decimal string.
    ///
    /// # Errors
    /// `SchemaMisuse` when the value is not an unsigned integer.
    pub fn as_uint(&self) -> Result<u64, Error> {
        match self {
            Self::Uint(n) => Ok(*n),
            _ => Err(wrong_type()),
        }
    }

    /// The elements of an array.
    ///
    /// # Errors
    /// `SchemaMisuse` when the value is not an array.
    pub fn as_list(&self) -> Result<&[Value], Error> {
        match self {
            Self::List(items) => Ok(items),
            _ => Err(wrong_type()),
        }
    }

    /// The members of an object with arbitrary keys, in key order.
    ///
    /// # Errors
    /// `SchemaMisuse` when the value is not such an object.
    pub fn as_map(&self) -> Result<&[(String, Value)], Error> {
        match self {
            Self::Map(members) => Ok(members),
            _ => Err(wrong_type()),
        }
    }

    /// The object with fixed keys.
    ///
    /// # Errors
    /// `SchemaMisuse` when the value is not such an object.
    pub fn as_object(&self) -> Result<&Object, Error> {
        match self {
            Self::Object(object) => Ok(object),
            _ => Err(wrong_type()),
        }
    }

    /// Whether this is the value that a writer leaves out of an optional field.
    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::Str(s) => s.is_empty(),
            Self::Bool(b) => !b,
            Self::Int(n) => *n == 0,
            Self::Uint(n) => *n == 0,
            Self::List(items) => items.is_empty(),
            Self::Map(members) => members.is_empty(),
            Self::Object(object) => object.is_empty(),
        }
    }
}

/// An object with fixed keys, read by its schema. Every required field is present, and every key is one of the schema's.
///
/// An optional field that the document left out reads as its empty value, because the format gives a field that is
/// left out and a field that is written empty the same meaning and allows only the first.
#[derive(Clone, Debug)]
pub struct Object {
    fields: &'static [Field],
    /// 1 slot per field, in the order of `fields`. A slot is `None` for an optional field that was left out.
    values: Vec<Option<Value>>,
}

/// Whether `a` and `b` hold the same members in the same order, which is the same canonical text, since the reader builds
/// exactly 1 value for each text.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Str(a), Value::Str(b)) => a == b,
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::Int(a), Value::Int(b)) => a == b,
        (Value::Uint(a), Value::Uint(b)) => a == b,
        (Value::List(a), Value::List(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (Value::Map(a), Value::Map(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|((a_key, a), (b_key, b))| a_key == b_key && same(a, b))
        }
        (Value::Object(a), Value::Object(b)) => a.equals_but(b, &[]),
        _ => false,
    }
}

impl Object {
    pub(super) fn new(fields: &'static [Field], values: Vec<Option<Value>>) -> Self {
        Self { fields, values }
    }

    /// Whether `self` and `other` hold the same value in every field except the ones named in `except`. Objects of
    /// other schemas are never equal. It reads every field that the schema has, so a field that a later version of the
    /// format adds is compared without a change here.
    #[must_use]
    pub fn equals_but(&self, other: &Self, except: &[&str]) -> bool {
        self.fields
            .iter()
            .map(|field| field.name)
            .eq(other.fields.iter().map(|field| field.name))
            && self.fields.iter().zip(&self.values).zip(&other.values).all(
                |((field, mine), theirs)| {
                    except.contains(&field.name)
                        || match (mine, theirs) {
                            (Some(mine), Some(theirs)) => same(mine, theirs),
                            (None, None) => true,
                            _ => false,
                        }
                },
            )
    }

    /// An optional object is empty when its members are all strings, numbers or booleans and each is empty or absent.
    /// An object with an array or an object member is never empty, so a writer may write it as `{}`.
    fn is_empty(&self) -> bool {
        self.fields.iter().all(|f| f.schema.is_scalar())
            && self.values.iter().flatten().all(Value::is_empty)
    }

    /// The field called `name` and its value, or `None` when it is optional and was left out.
    fn lookup(&self, name: &str) -> Result<(&Field, Option<&Value>), Error> {
        let (index, field) = self
            .fields
            .iter()
            .enumerate()
            .find(|(_, f)| f.name == name)
            .ok_or_else(|| misuse("the schema has no field of that name"))?;
        Ok((field, self.values.get(index).and_then(Option::as_ref)))
    }

    /// Reads the field `name` when its schema satisfies `is`, with `take` for a value that is there and `empty` for
    /// an optional field that is not.
    fn read<'a, T>(
        &'a self,
        name: &str,
        is: fn(&Schema) -> bool,
        take: fn(&'a Value) -> Result<T, Error>,
        empty: T,
    ) -> Result<T, Error> {
        let (field, value) = self.lookup(name)?;
        if !is(&field.schema) {
            return Err(wrong_type());
        }
        match value {
            Some(value) => take(value),
            None if field.optional => Ok(empty),
            None => Err(misuse("a required field has no value")),
        }
    }

    /// The string in the field `name`, which is `""` for an optional field that was left out.
    ///
    /// # Errors
    /// `SchemaMisuse` when the schema has no such field or the field is not a string. Both are mistakes of the
    /// decoder's own, since the reader has already checked the document against the schema, so a decoder must never
    /// report them as a fault of the document. The same holds for every typed accessor of an object.
    pub fn string(&self, name: &str) -> Result<&str, Error> {
        self.read(name, |s| matches!(s, Schema::Str), Value::as_str, "")
    }

    /// The boolean in the field `name`, which is `false` for an optional field that was left out.
    ///
    /// # Errors
    /// `SchemaMisuse`, as for [`Object::string`].
    pub fn boolean(&self, name: &str) -> Result<bool, Error> {
        self.read(name, |s| matches!(s, Schema::Bool), Value::as_bool, false)
    }

    /// The signed integer in the field `name`, which is 0 for an optional field that was left out.
    ///
    /// # Errors
    /// `SchemaMisuse`, as for [`Object::string`].
    pub fn int(&self, name: &str) -> Result<i64, Error> {
        self.read(name, |s| matches!(s, Schema::Int), Value::as_int, 0)
    }

    /// The unsigned integer in the field `name`, whether the schema writes it as a number or as a decimal string. It
    /// is 0 for an optional field that was left out.
    ///
    /// # Errors
    /// `SchemaMisuse`, as for [`Object::string`].
    pub fn uint(&self, name: &str) -> Result<u64, Error> {
        self.read(
            name,
            |s| matches!(s, Schema::Uint | Schema::Decimal),
            Value::as_uint,
            0,
        )
    }

    /// The elements of the array in the field `name`, which is empty for an optional field that was left out.
    ///
    /// # Errors
    /// `SchemaMisuse`, as for [`Object::string`].
    pub fn list(&self, name: &str) -> Result<&[Value], Error> {
        self.read(
            name,
            |s| matches!(s, Schema::List { .. }),
            Value::as_list,
            &[],
        )
    }

    /// The members of the object with arbitrary keys in the field `name`, in key order. It is empty for an optional
    /// field that was left out.
    ///
    /// # Errors
    /// `SchemaMisuse`, as for [`Object::string`].
    pub fn map(&self, name: &str) -> Result<&[(String, Value)], Error> {
        self.read(
            name,
            |s| matches!(s, Schema::Map { .. }),
            Value::as_map,
            &[],
        )
    }

    /// The object with fixed keys in the required field `name`.
    ///
    /// # Errors
    /// `SchemaMisuse`, as for [`Object::string`], and also for an optional field, which [`Object::optional_object`]
    /// reads. That refusal holds whether or not the document wrote the field, so the mistake shows on every document.
    pub fn object(&self, name: &str) -> Result<&Object, Error> {
        match self.object_field(name)? {
            (field, _) if field.optional => Err(misuse("optional_object reads an optional field")),
            (_, Some(object)) => Ok(object),
            (_, None) => Err(misuse("a required field has no value")),
        }
    }

    /// The object with fixed keys in the field `name`, or `None` for an optional field that was left out.
    ///
    /// # Errors
    /// `SchemaMisuse`, as for [`Object::string`].
    pub fn optional_object(&self, name: &str) -> Result<Option<&Object>, Error> {
        self.object_field(name).map(|(_, object)| object)
    }

    /// The field `name`, whose schema must be an object with fixed keys, and its object when it has one.
    fn object_field(&self, name: &str) -> Result<(&Field, Option<&Object>), Error> {
        let (field, value) = self.lookup(name)?;
        if !matches!(field.schema, Schema::Object(_)) {
            return Err(wrong_type());
        }
        Ok((field, value.map(Value::as_object).transpose()?))
    }
}
