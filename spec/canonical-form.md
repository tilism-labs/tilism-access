# Canonical form

Every signed document in this specification is canonical JSON. This file says exactly which bytes are accepted. The grants document, the revocation record and the policy document all go through the same reader, so each of them refers here instead of repeating these rules.

A document is the exact byte string that was signed. A reader MUST verify the signature over those bytes first and decode them second. It MUST NOT re-encode a document before it verifies the signature, and a signature over a reformatted copy of a document is not a signature over the document. [vector: bundle/grants-refuse-not-canonical]

The form is the one in RFC 8785 (the JSON Canonicalization Scheme), restricted to what these documents use. A reader accepts 1 spelling of each value and nothing else. A document that a reader can decode and a writer would not have written byte for byte is refused with `NotCanonical`. This closes the gap between what was signed and what was read, since 2 spellings of 1 document would otherwise have 2 hashes.

## The reading rules

A document is a single JSON object, in UTF-8, with nothing before or after it. Every rule below applies to every value inside the document as well.

A reader MUST refuse bytes that are not JSON, whitespace anywhere outside a string, and anything after the closing brace of the document. [vector: bundle/grants-refuse-not-canonical]

### Objects

The keys of an object are written in ascending order of their UTF-16 code units, which is the order RFC 8785 gives. For keys that are plain ASCII this is the same as byte order. For a key with characters outside the Basic Multilingual Plane, a code point above U+FFFF sorts by its high surrogate, so it sorts before a code point from U+E000 to U+FFFF. An implementation that sorts by code point or by UTF-8 byte order gets this case wrong.

A reader MUST refuse an object whose keys are out of order with `NotCanonical`. (no vector: the corpus has no case with keys out of order, and none for the UTF-16 order; internal/canon's decoder tests cover both)

A reader MUST refuse an object that writes a key twice with `DuplicateKey`. [vector: bundle/grants-refuse-duplicate-key]

A reader MUST refuse a key that the object's type does not have, with `UnknownField`. A key that differs from a known one only in letter case is unknown. The reader refuses the key before it looks at the value. [vector: bundle/grants-refuse-unknown-field]

A reader MUST refuse an object that lacks a required field with `MissingField`. [vector: bundle/grants-refuse-missing-field]

Some objects have no fixed keys: the accounts of a grants document are an example, where each key is an account name. These are called maps in this specification. Their keys follow the same ordering rule, and a repeated key is `DuplicateKey`. A map is written as `{}` when it is empty and the field is required.

### Optional fields

A field is either required or optional. An optional field is left out when it is empty, and its empty value is the empty string, the number 0, `false`, an empty array or an empty map. An optional object whose members are all strings, numbers or booleans is empty when every member has its empty value. A writer MUST NOT write an optional field with its empty value, and a reader MUST refuse a document that does. The rule gives each document exactly 1 spelling: a field that is left out and a field that is written empty mean the same thing, so only the first is allowed. (no vector: the corpus has no case that writes an optional field empty; internal/canon's decoder tests cover it)

A required field is always written, even with its empty value. A required array is written `[]` and a required map `{}`. A reader MUST NOT treat a required field that is written empty as missing. Rules of the document may still refuse the value, as the rule on a version of 0 does. [vector: bundle/grants-refuse-version-0]

No field takes `null`. A reader MUST refuse `null` for any field, with `FieldType`. (no vector: the corpus has no null case; internal/canon's decoder tests cover it)

### Types

Each field has one JSON type. The value of the wrong type MUST be refused with `FieldType`: a string where a number belongs, a number where a string belongs, an object where an array belongs, and so on. [vector: bundle/grants-refuse-wrong-type]

A reader MUST give `NotCanonical` for a value whose first byte starts no JSON value, such as `x` or `+`. A bare word that starts with `t`, `f` or `n` starts like a JSON literal, so in a field that is not a boolean it is `FieldType`, whatever follows the first byte. In a boolean field, a word that starts with `t` or `f` and is not `true` or `false` is `NotCanonical`, and a word that starts with `n` is `FieldType`. (no vector: the corpus has no case for a malformed token; internal/canon's decoder tests cover it)

### Numbers

An integer is written in the plain form RFC 8785 gives integers within the range of an IEEE 754 double that are exact. A reader accepts only these:

- decimal digits with no leading zero, except for `0` itself,
- a minus sign only in front of a non-zero number, and only for a field that may be negative,
- no fraction, no exponent and no plus sign,
- at most 16 digits, and a magnitude of at most 2^53 - 1 (9007199254740991).

A reader MUST refuse any other spelling of a number, including `-0`, `1.0`, `1e3`, `01` and a number of 17 digits, with `NotCanonical`. (no vector: the corpus has no case for a number spelling; internal/canon's decoder tests cover it)

A field that holds an unsigned integer is refused with `FieldType` when its value starts with a minus sign, because the sign cannot start an unsigned value. (no vector: the corpus has no negative-number case; internal/canon's decoder tests cover it)

An integer that can pass 2^53 - 1 travels as a decimal string instead of a number, so that every implementation reads the same value. A field of this kind is marked "decimal string" in its table. The string holds digits only, with no sign and no leading zero except for `"0"`, and the value MUST fit in 64 bits unsigned. A reader MUST refuse any other spelling with `NotCanonical`. (no vector: only a revocation entry's serial is a decimal string, and the corpus has no case with one)

### Strings

A string is valid UTF-8 between double quotes. The reader MUST refuse bytes that are not valid UTF-8, which includes a surrogate code point written in UTF-8, with `NotCanonical`. (no vector: the corpus has no case for invalid UTF-8; internal/canon's decoder tests cover it)

The only escapes a writer produces are these:

| Character | Written as |
|---|---|
| quotation mark | `\"` |
| backslash | `\\` |
| backspace, U+0008 | `\b` |
| horizontal tab, U+0009 | `\t` |
| line feed, U+000A | `\n` |
| form feed, U+000C | `\f` |
| carriage return, U+000D | `\r` |
| any other character below U+0020 | `\u00` and 2 lower-case hexadecimal digits |

Every other character is written as itself, including U+007F, U+2028, U+2029 and the characters above U+FFFF. A solidus is written `/`. A reader MUST refuse every other escape with `NotCanonical`: `\/`, a `\u` escape of a character at or above U+0020, an upper-case hexadecimal digit, a `\u` escape of a character that has a short form, and a surrogate written as an escape. It MUST also refuse an unescaped control character below U+0020 inside a string. (no vector: the corpus has no case for an escape spelling; internal/canon's decoder tests cover it)

## Limits

Each kind of document has caps that keep the work of reading it finite. The caps hold for signed documents too, because a service that holds a signing key can be hostile. A reader checks each cap when it reaches the thing the cap counts, so an input over a cap costs no more than the bytes read up to that point. A document over a cap is refused with `Limit`. [vector: bundle/grants-refuse-over-a-cap]

| Cap | Meaning | Grants document and policy document | Revocation record |
|---|---|---|---|
| bytes | the size of the whole document | 4 MiB (4,194,304) | 64 KiB (65,536) |
| depth | objects and arrays open at once | 8 | 6 |
| key length | bytes of an object key as written, escapes included | 64 | 64 |
| string length | bytes of a string value as written, escapes included | 8 KiB (8,192) | 8 KiB (8,192) |
| entries | the most members of 1 object or array, unless the field has a smaller cap of its own | 4,096 | 1,000 |
| values | strings, numbers, booleans, objects and arrays in the whole document | 512,000 | 20,000 |
| held memory | what the reference decoder charges for what it builds | 32 MiB | 4 MiB |

A field's own cap is written in its table as "at most N". A cap on the elements of the inner lists of a list or map is written "each at most N". The caps on size, depth, key length, string length, entries and values are part of the format. A reader MUST enforce each of them. [vector: bundle/grants-refuse-over-a-cap]

The held-memory cap is the one cap that depends on the reader. The reference decoder charges each allocation it makes at the size that the reference implementation's runtime takes for it, and refuses the document when the charges pass the figure in the table. Another implementation has its own allocator, so it cannot reproduce that figure. It MUST instead bound the memory it spends on 1 document, so that a document that is within every other cap cannot exhaust it, and it MUST refuse a document past its bound with `Limit`. The corpus holds no case that only the memory cap refuses, and a document that is within the other caps and that the reference refuses on memory alone is outside the contract. (no vector: the memory cap is specific to the allocator of the reference decoder, so no corpus case can fix it)

The reference reader may also decode a document and encode it again, and then compare the result with the input. This catches a spelling the reading rules let through by mistake. It adds no rule, and a reader that applies the reading rules above exactly needs no such step.

## Refusals

Every refusal below is the reason code of a corpus case, and the sentinel name without its `Err` prefix. A document that breaks 1 rule gets that rule's refusal. When a document breaks several, which refusal a reader reports first is not part of the contract.

| Reason | When a reader gives it |
|---|---|
| `NotCanonical` | The bytes are not the canonical form of what they say, or are not JSON at all. This covers whitespace, a key out of order, an escape or a number written another way, invalid UTF-8, an optional field written with its empty value and data after the document. |
| `DuplicateKey` | An object writes 1 key twice. |
| `UnknownField` | An object has a key that its type does not have, including a known name in another letter case. |
| `MissingField` | An object lacks a field that every document of its type carries. |
| `FieldType` | A value has the wrong JSON type for its field, `null` included. |
| `Limit` | A document is over a cap of the table above, or over the memory bound. |

## Evolving the format

A reader refuses a key that its type does not have (`UnknownField`). A change that a reader would read differently is never a new reading of the old bytes. The file that owns a document says how it evolves.

## Security considerations

A reader of a canonical document assumes that whoever hands it the bytes is hostile: a signer, a coordinator that relays what others signed, or a network that changes it. The caps assume that a service that holds a signing key can be hostile too ("Limits"). This file says nothing about who may sign, which the file that owns each document says.

Verifying the signature over the exact bytes before any decode leaves no gap between what was signed and what was read. The 1 spelling of each value, the refusal of a key written twice and the refusal of a key that the type does not have leave each document 1 hash and 1 reading. The caps, each checked when the reader reaches the thing it counts, bound what an input costs before the reader refuses it.

What remains open is the held-memory cap, which each implementation sets for itself. A document that is within every other cap and that 1 reader refuses on memory alone is outside the contract, so 2 conforming readers can differ on it. Which refusal a reader reports first for a document that breaks several rules is not part of the contract either, so a reason code is no evidence of which rule a document broke first.
