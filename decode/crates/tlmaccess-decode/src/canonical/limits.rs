//! The caps of canonical-form.md, "Limits".

/// The caps on what 1 document may cost to read. The reader checks each one when it reaches the thing the cap counts,
/// so an input over a cap costs no more than the bytes read up to that point.
///
/// Every field is public so that a document with its own caps, such as a sync proof, can write them out. A cap of 0
/// allows nothing, so a caller that forgets one refuses every document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The size of the whole document in bytes.
    pub max_bytes: usize,
    /// How many objects and arrays may be open at once. The reader recurses once per level, so this also bounds its
    /// stack.
    pub max_depth: usize,
    /// The bytes of an object key as written, escapes included.
    pub max_key: usize,
    /// The bytes of a string value as written, escapes included.
    pub max_string: usize,
    /// The most members of 1 object with arbitrary keys or 1 array, unless the field has a smaller cap of its own.
    pub max_entries: usize,
    /// The most values (strings, numbers, booleans, objects and arrays) in the whole document.
    pub max_values: usize,
    /// The most bytes the reader may charge for what it builds, by the table in the reader's source.
    pub max_held: usize,
}

impl Limits {
    /// The caps of a grants document and of a policy document.
    ///
    /// Every cap but `max_held` is the reference decoder's. No building block of either document costs this reader
    /// more than 35/12 times what the reference decoder charges for it, and the costliest is a list of 4 policy grants
    /// that write only their 3 required fields: 1,680 bytes here for 4 objects of 9 slots and an array of 4 values,
    /// against 576 for 1 array of 4 structs of 128 bytes. A document costs the sum of its blocks, so 3 times the
    /// reference's 32 MiB is a bound that every document the reference accepts passes, and `tests/largest.rs` fails
    /// when a block passes that ratio. A hostile document can make the reader hold 96 MiB, plus the document, and no
    /// more.
    pub const GRANTS: Self = Self {
        max_bytes: 4 << 20,
        max_depth: 8,
        max_key: 64,
        max_string: 8 << 10,
        max_entries: 4096,
        max_values: 512_000,
        max_held: 96 << 20,
    };

    /// The caps of a key list (policydoc.md, "The key list object"), which are the reference decoder's: 72 KiB, a depth of
    /// 3 for the list, an array of keys and a key, strings of twice the longest key line so that every character of
    /// one may be escaped, and the 134 values of 16 admin keys and 16 read keys that write all their fields.
    ///
    /// The memory bound is the reference's 128 KiB. The largest legal list has the most values and the longest strings
    /// that a list may have, so it is the costliest list, and `tests/largest.rs` decodes it within 3/4 of the bound.
    pub const KEY_LIST: Self = Self {
        max_bytes: 72 << 10,
        max_depth: 3,
        max_key: 16,
        max_string: 2048,
        max_entries: 16,
        max_values: 134,
        max_held: 128 << 10,
    };

    /// The caps of a revocation record.
    pub const REVOCATION: Self = Self {
        max_bytes: 64 << 10,
        max_depth: 6,
        max_key: 64,
        max_string: 8 << 10,
        max_entries: 1000,
        max_values: 20_000,
        max_held: 4 << 20,
    };
}
