//! The reader: 1 pass over the bytes of a document that builds the typed tree its schema describes.
//!
//! The pass accepts 1 spelling of each value, so there is no separate canonical check to get out of step with the
//! parse. A key that the schema lacks is refused before its value is read, so the reader never builds what it will not
//! keep, and each cap is checked when the reader reaches the thing it counts.
//!
//! # Held memory
//!
//! The reader charges each allocation that grows with the document against [`Limits::max_held`] before it makes the
//! allocation, and refuses the document that would pass the bound. The bound: the bytes the reader allocates over a
//! whole read, the buffers a growing array leaves behind included, are at most the bytes charged, plus the
//! unescaped copy of 1 string or key (at most `max_string` bytes) that is made before it is charged. No other
//! uncharged copy outlives the scan of a key or string: a key of an object with arbitrary keys is charged as soon as it
//! is read, and the key of an object with fixed keys is dropped once its field is found, before the value is read. A
//! charge is the bytes asked for plus 16 for each allocation, because an allocator takes more than it is asked for.
//! The charges are:
//!
//! - an object: its slots, 1 for each field of its schema, whatever the document writes,
//! - a string or key that is kept: its capacity, which is more than its length when it had escapes,
//! - an array or a map, when it grows: the new capacity times the size of an element. Capacity doubles from 4, and the
//!   first element's allocation is charged too.
//!
//! The figure is the reader's own. A value takes more here than in the reference decoder, and that decoder charges the
//! Go runtime's size classes, so the two refuse a document at different sizes of memory, which canonical-form.md
//! leaves outside the contract. [`Limits::GRANTS`] and [`Limits::REVOCATION`] hold the bound of this reader, which the
//! largest legal document of each kind passes with room to spare.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::mem::size_of;

use super::error::{Error, Reason};
use super::limits::Limits;
use super::scan::{self, MAX_DIGITS, MAX_SAFE_INT};
use super::schema::{Field, Schema};
use super::value::{Object, Value};

/// What an allocator takes beyond the bytes it is asked for, charged once for each allocation.
const ALLOC_OVERHEAD: usize = 16;

/// The capacity that an array or a map gets for its first element. It doubles from there.
const FIRST_CAPACITY: usize = 4;

/// The bytes charged for 1 allocation of `n` bytes, and nothing for an allocation of none.
const fn heap(n: usize) -> usize {
    if n == 0 {
        0
    } else {
        n.saturating_add(ALLOC_OVERHEAD)
    }
}

pub(super) struct Reader<'d> {
    data: &'d [u8],
    pos: usize,
    limits: Limits,
    depth: usize,
    values: usize,
    held: usize,
}

impl<'d> Reader<'d> {
    pub(super) const fn new(data: &'d [u8], limits: Limits) -> Self {
        Self {
            data,
            pos: 0,
            limits,
            depth: 0,
            values: 0,
            held: 0,
        }
    }

    /// Reads the document, which is 1 object of the type `fields`, and refuses anything after it.
    pub(super) fn document(mut self, fields: &'static [Field]) -> Result<Object, Error> {
        let first = self.begin_value()?;
        let object = self.object(first, fields)?;
        if self.pos != self.data.len() {
            return Err(self.err(Reason::NotCanonical, "data after the document"));
        }
        Ok(object)
    }

    fn err(&self, reason: Reason, detail: &'static str) -> Error {
        Error::new(reason, self.pos, detail)
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn rest(&self) -> &'d [u8] {
        self.data.get(self.pos..).unwrap_or_default()
    }

    /// Adds `bytes` to what the reader holds, and refuses the document that passes the bound.
    fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        self.held = self.held.saturating_add(bytes);
        if self.held > self.limits.max_held {
            return Err(self.err(
                Reason::Limit,
                "reading would hold more memory than the bound",
            ));
        }
        Ok(())
    }

    /// Pushes onto `items`, growing it by doubling from 4 and charging the new array before it is allocated.
    fn push<T>(&mut self, items: &mut Vec<T>, item: T) -> Result<(), Error> {
        if items.len() == items.capacity() {
            let capacity = items.capacity().saturating_mul(2).max(FIRST_CAPACITY);
            self.charge(heap(capacity.saturating_mul(size_of::<T>())))?;
            items
                .try_reserve_exact(capacity - items.len())
                .map_err(|_| self.err(Reason::Limit, "the memory for an array is not available"))?;
        }
        items.push(item);
        Ok(())
    }

    /// Counts the value that starts at the cursor, and returns its first byte.
    fn begin_value(&mut self) -> Result<u8, Error> {
        self.values += 1;
        if self.values > self.limits.max_values {
            return Err(self.err(Reason::Limit, "more values than the document may hold"));
        }
        self.peek()
            .ok_or_else(|| self.err(Reason::NotCanonical, "the document ends before a value"))
    }

    /// The refusal for a value whose first byte `c` is not the start of the type the field has. A byte that starts no
    /// JSON value is a syntax refusal, and a byte that starts one is the wrong type, `null` included.
    fn mismatch(&self, c: u8) -> Error {
        match c {
            b'"' | b'{' | b'[' | b'-' | b'0'..=b'9' | b't' | b'f' => self.err(
                Reason::FieldType,
                "a value of another type than the field has",
            ),
            b'n' => self.err(Reason::FieldType, "null, which no field uses"),
            _ => self.err(Reason::NotCanonical, "a byte that starts no value"),
        }
    }

    /// Reads the value at the cursor, whose first byte is `c`, as the type `schema` describes.
    fn value(&mut self, schema: &Schema) -> Result<Value, Error> {
        let c = self.begin_value()?;
        match *schema {
            Schema::Str => {
                if c != b'"' {
                    return Err(self.mismatch(c));
                }
                self.string().map(Value::Str)
            }
            Schema::Bool => self.boolean(c).map(Value::Bool),
            Schema::Int => {
                if c != b'-' && !c.is_ascii_digit() {
                    return Err(self.mismatch(c));
                }
                self.signed().map(Value::Int)
            }
            Schema::Uint => {
                if !c.is_ascii_digit() {
                    return Err(self.mismatch(c));
                }
                self.integer().map(|(_, magnitude)| Value::Uint(magnitude))
            }
            Schema::Decimal => {
                if c != b'"' {
                    return Err(self.mismatch(c));
                }
                self.decimal().map(Value::Uint)
            }
            Schema::Object(fields) => self.object(c, fields).map(Value::Object),
            Schema::List { elem, max } => self.list(c, elem, max).map(Value::List),
            Schema::Map { elem, max } => self.map(c, elem, max).map(Value::Map),
        }
    }

    fn boolean(&mut self, c: u8) -> Result<bool, Error> {
        let (word, value): (&[u8], bool) = match c {
            b't' => (b"true", true),
            b'f' => (b"false", false),
            _ => return Err(self.mismatch(c)),
        };
        if !self.rest().starts_with(word) {
            return Err(self.err(Reason::NotCanonical, "a word that is not true or false"));
        }
        self.pos += word.len();
        Ok(value)
    }

    /// Reads a number in the 1 plain form RFC 8785 gives an integer within 2^53 - 1: digits with no leading zero, a
    /// minus sign only on a non-zero number, and no fraction, exponent or plus sign. It returns whether there was a
    /// minus sign, and the magnitude. A byte after the digits that is not a delimiter is refused by the container
    /// that reads the delimiter, which is where a fraction or an exponent is found.
    fn integer(&mut self) -> Result<(bool, u64), Error> {
        let negative = self.peek() == Some(b'-');
        let sign = usize::from(negative);
        let body = self.rest().get(sign..).unwrap_or_default();
        let count = body
            .iter()
            .take(MAX_DIGITS + 1)
            .take_while(|d| d.is_ascii_digit())
            .count();
        let digits = body.get(..count).unwrap_or_default();
        match digits.first() {
            None => return Err(self.err(Reason::NotCanonical, "a minus sign with no digits")),
            Some(b'0') if count > 1 => {
                return Err(self.err(Reason::NotCanonical, "a number with a leading zero"));
            }
            Some(b'0') if negative => {
                return Err(self.err(Reason::NotCanonical, "-0, which is written 0"));
            }
            Some(_) => {}
        }
        // At most 17 digits are read, which are under 10^17, so the sum cannot overflow a u64.
        let magnitude = digits
            .iter()
            .fold(0u64, |sum, d| sum * 10 + u64::from(d - b'0'));
        if magnitude > MAX_SAFE_INT {
            return Err(self.err(Reason::NotCanonical, "a number past 2^53 - 1"));
        }
        self.pos += sign + count;
        Ok((negative, magnitude))
    }

    fn signed(&mut self) -> Result<i64, Error> {
        let (negative, magnitude) = self.integer()?;
        let value = i64::try_from(magnitude)
            .map_err(|_| self.err(Reason::NotCanonical, "a number past 2^53 - 1"))?;
        Ok(if negative { -value } else { value })
    }

    /// Reads a string that holds a `u64` in decimal.
    fn decimal(&mut self) -> Result<u64, Error> {
        let start = self.pos;
        let (text, end) = scan::string(self.data, start, self.limits.max_string)?;
        let value = scan::decimal(&text).ok_or_else(|| {
            Error::new(
                Reason::NotCanonical,
                start,
                "a decimal string that is not plain digits from 0 to 2^64 - 1",
            )
        })?;
        self.pos = end;
        Ok(value)
    }

    /// Keeps `text` as an owned string and charges what it holds, which is its capacity: a text built from escapes
    /// grows by doubling, so it can hold nearly twice its length.
    fn keep(&mut self, text: Cow<'_, str>) -> Result<String, Error> {
        let text = text.into_owned();
        self.charge(heap(text.capacity()))?;
        Ok(text)
    }

    /// Reads a string value that is kept, and charges for it.
    fn string(&mut self) -> Result<String, Error> {
        let (text, end) = scan::string(self.data, self.pos, self.limits.max_string)?;
        self.pos = end;
        self.keep(text)
    }

    /// Reads an object key and the colon after it.
    fn key(&mut self) -> Result<Cow<'d, str>, Error> {
        if self.peek() != Some(b'"') {
            return Err(self.err(Reason::NotCanonical, "an object key is expected"));
        }
        let (key, end) = scan::string(self.data, self.pos, self.limits.max_key)?;
        self.pos = end;
        if self.peek() != Some(b':') {
            return Err(self.err(Reason::NotCanonical, "a colon is expected after a key"));
        }
        self.pos += 1;
        Ok(key)
    }

    /// Opens an object or array, whose bracket is at the cursor.
    fn enter(&mut self) -> Result<(), Error> {
        self.depth += 1;
        if self.depth > self.limits.max_depth {
            return Err(self.err(
                Reason::Limit,
                "objects and arrays nested deeper than the document may be",
            ));
        }
        self.pos += 1;
        Ok(())
    }

    /// Closes the object or array when `end` is next, and reports whether it did. It is how an empty one is read, so a
    /// first entry is never read after a comma.
    fn close_if(&mut self, end: u8) -> bool {
        if self.peek() != Some(end) {
            return false;
        }
        self.depth -= 1;
        self.pos += 1;
        true
    }

    /// Moves past the comma after an entry and reports `false`, or past the end of the container and reports `true`. Any
    /// other byte is refused, which leaves no room for whitespace or a trailing comma.
    fn next(&mut self, end: u8) -> Result<bool, Error> {
        if self.close_if(end) {
            return Ok(true);
        }
        match self.peek() {
            Some(b',') => {
                self.pos += 1;
                Ok(false)
            }
            Some(_) => Err(self.err(
                Reason::NotCanonical,
                "a byte where a comma or the end of the container belongs",
            )),
            None => Err(self.err(
                Reason::NotCanonical,
                "the document ends inside an object or array",
            )),
        }
    }

    /// The most entries that a container with the cap `max` of its own may have.
    fn entry_cap(&self, max: Option<usize>) -> usize {
        max.map_or(self.limits.max_entries, |max| {
            max.min(self.limits.max_entries)
        })
    }

    /// Reads an object with the fixed keys of `fields`, whose first byte is `c`. Keys must come in the order of
    /// RFC 8785, so a key that is not after the last one is either that key again or out of order, and a required
    /// field that sorts before the key just read and has not been seen is absent.
    fn object(&mut self, c: u8, fields: &'static [Field]) -> Result<Object, Error> {
        if c != b'{' {
            return Err(self.mismatch(c));
        }
        self.enter()?;
        self.charge(heap(
            fields.len().saturating_mul(size_of::<Option<Value>>()),
        ))?;
        let mut values: Vec<Option<Value>> =
            std::iter::repeat_with(|| None).take(fields.len()).collect();
        let mut last: Option<&str> = None;
        if !self.close_if(b'}') {
            loop {
                let key = self.key()?;
                let Some((index, field)) = fields.iter().enumerate().find(|(_, f)| f.name == key)
                else {
                    return Err(self.err(Reason::UnknownField, "a key that the type does not have"));
                };
                match last.map(|last| scan::compare_utf16(last, &key)) {
                    Some(Ordering::Equal) => {
                        return Err(self.err(Reason::DuplicateKey, "a key written twice"));
                    }
                    Some(Ordering::Greater) => {
                        return Err(self.err(Reason::NotCanonical, "a key out of UTF-16 order"));
                    }
                    Some(Ordering::Less) | None => {}
                }
                self.check_missing(fields, &values, Some(&*key))?;
                // The key is not kept, so it must not stay alive, uncharged, while its value is read.
                drop(key);
                let at = self.pos;
                let value = self.value(&field.schema)?;
                if field.optional && value.is_empty() {
                    return Err(Error::new(
                        Reason::NotCanonical,
                        at,
                        "an optional field written with its empty value",
                    ));
                }
                if let Some(slot) = values.get_mut(index) {
                    *slot = Some(value);
                }
                last = Some(field.name);
                if self.next(b'}')? {
                    break;
                }
            }
        }
        self.check_missing(fields, &values, None)?;
        Ok(Object::new(fields, values))
    }

    /// Refuses a required field that has no value although the document has passed its place: the fields that sort
    /// before `before`, or every field when the object has ended.
    fn check_missing(
        &self,
        fields: &[Field],
        values: &[Option<Value>],
        before: Option<&str>,
    ) -> Result<(), Error> {
        let missing = fields.iter().zip(values).any(|(field, value)| {
            let passed =
                before.is_none_or(|key| scan::compare_utf16(field.name, key) == Ordering::Less);
            passed && !field.optional && value.is_none()
        });
        if missing {
            Err(self.err(Reason::MissingField, "a required field is absent"))
        } else {
            Ok(())
        }
    }

    /// Reads an array whose first byte is `c`.
    fn list(&mut self, c: u8, elem: &Schema, max: Option<usize>) -> Result<Vec<Value>, Error> {
        if c != b'[' {
            return Err(self.mismatch(c));
        }
        self.enter()?;
        let mut items = Vec::new();
        if self.close_if(b']') {
            return Ok(items);
        }
        let limit = self.entry_cap(max);
        loop {
            if items.len() >= limit {
                return Err(self.err(Reason::Limit, "an array with more entries than its cap"));
            }
            let item = self.value(elem)?;
            self.push(&mut items, item)?;
            if self.next(b']')? {
                return Ok(items);
            }
        }
    }

    /// Reads an object of arbitrary keys whose first byte is `c`, in key order with no key twice.
    fn map(
        &mut self,
        c: u8,
        elem: &Schema,
        max: Option<usize>,
    ) -> Result<Vec<(String, Value)>, Error> {
        if c != b'{' {
            return Err(self.mismatch(c));
        }
        self.enter()?;
        let mut members: Vec<(String, Value)> = Vec::new();
        if self.close_if(b'}') {
            return Ok(members);
        }
        let limit = self.entry_cap(max);
        loop {
            if members.len() >= limit {
                return Err(self.err(Reason::Limit, "an object with more entries than its cap"));
            }
            let key = self.key()?;
            let key = self.keep(key)?;
            match members
                .last()
                .map(|(last, _)| scan::compare_utf16(last, &key))
            {
                Some(Ordering::Equal) => {
                    return Err(self.err(Reason::DuplicateKey, "a key written twice"));
                }
                Some(Ordering::Greater) => {
                    return Err(self.err(Reason::NotCanonical, "a key out of UTF-16 order"));
                }
                Some(Ordering::Less) | None => {}
            }
            let value = self.value(elem)?;
            self.push(&mut members, (key, value))?;
            if self.next(b'}')? {
                return Ok(members);
            }
        }
    }
}
