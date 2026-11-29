# The activity log chain

A coordinator keeps an append-only activity log for each tenant, and chains its rows by hash so that an edit to a row that a later head covers can be detected. This file specifies the row and its hash, which is what an auditor and an owner's device recompute, and the signed head that commits to a run of rows. The read that serves rows and heads, and the checks a device makes of them, are not specified yet. They build on these formats without changing them.

## The row

A row is a JSON object in the canonical form of `canonical-form.md`, with the limits of the table below in place of that file's default caps. Its hash is the SHA-256 of those exact bytes, and the hash is not a member of the row. A row is at most 131,072 bytes.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `actor` | string | required | 1 to 256 bytes of UTF-8 | Who acted, as the coordinator records it, such as an agent's name, `owner`, `operator`, `console`, a host's name, the key ID of a login's certificate, or `delegation/` and a delegation ID. A reader decides nothing from it. |
| `clear` | object | optional | the members its `kind` defines below | The cleartext members of the event that a reader may check, which the hash covers. Absent when the kind defines none, and never an empty object. |
| `detail` | string | required | standard base64 with padding, at most 98,304 bytes | The sealed detail exactly as the coordinator stores it, which only the coordinator can open. The hash covers the sealed bytes, so verifying a row needs no key and still works after the tenant's data key is deleted. |
| `id` | string | required | 36 characters: lower-case hexadecimal in the 8-4-4-4-12 form of a UUID | The row's ID. The sealed detail is bound to it. |
| `kind` | string | required | 1 to 64 bytes of lower-case letters, digits, `.` and `_` | What happened, such as `policy.published`. |
| `prev_hash` | string | required | 64 lower-case hexadecimal digits | The hash of the row before it, or 64 zeros for the tenant's first row. |
| `seq` | integer | required | 1 to 2^53-1 | The row's place in the tenant's chain, starting at 1. |
| `tenant` | string | required | 36 characters: lower-case hexadecimal in the 8-4-4-4-12 form of a UUID | The tenant ID of the tenant whose log holds the row (README.md, "Terms"). A row can be written before the tenant has a policy. |
| `ts` | integer | required | 0 to 2^53-1 | When the coordinator wrote the row, in UTC microseconds since the Unix epoch. |

A reader that recomputes the chain checks each row in `seq` order:

1. The row's bytes are the canonical form of a row within the limits above. Otherwise the chain is refused.
2. Its `seq` is 1 more than the row before it, and the first row of the run has the `seq` the reader starts from. Otherwise the chain is refused.
3. Its `prev_hash` is the hash of the row before it, or, for the first row of the run, the hash the reader starts from. Otherwise the chain is refused.
4. Its `ts` is not below the `ts` of the row before it. Otherwise the chain is refused.

A coordinator MUST write rows that pass these steps, and a reader MUST refuse a run of rows that fails one. (no vector: the corpus holds no activity log; the coordinator's audit tests cover the chain)

Retention drops rows from the oldest end only, so the rows that remain still form 1 run, and the `prev_hash` of the first remaining row is where a reader starts. What a reader does when the rows it last checked have been dropped is specified with the reads. (no vector: the corpus holds no activity log)

## The cleartext members of each kind

Only a kind listed here has a `clear` object, and a coordinator MUST NOT write `clear` on a row of any other kind. (no vector: the corpus holds no activity log)

A kind's members are all required. A reader MUST refuse a row of a kind listed here whose `clear` holds another member, misses one, or breaks a member's limits. A reader that does not know a row's kind still checks the row by the steps above, and decides nothing from its `clear`. (no vector: the corpus holds no activity log)

### `cert.issued`

A routine certificate that the routine CA issued through the coordinator, written in the transaction that records the issuance. The `actor` is the agent's name. The members let a device match a host's login report (`hostreport.md`, "The login object") to the issuance, and `cert` lets it fetch and check the certificate itself, whose principals, forced command and source address are what the policy allowed.

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `ca` | string | a fingerprint | The fingerprint of the CA key that signed the certificate. |
| `cert` | string | 64 lower-case hexadecimal digits | The SHA-256 of the certificate's wire bytes, signature included. |
| `cert_fp` | string | a fingerprint | The fingerprint of the key that the certificate certifies, which is the agent's key. It is not a fingerprint of the certificate. |
| `key_id` | string | 1 to 128 bytes of printable ASCII | The key ID of the certificate. |
| `serial` | string | a decimal string, from 0 to 2^64-1 | The certificate's serial. |
| `valid_after` | string | a decimal string, from 0 to 2^64-1 | The certificate's `valid_after`, in Unix seconds. |
| `valid_before` | string | a decimal string, from 0 to 2^64-1, above `valid_after` | The certificate's `valid_before`, in Unix seconds. |

A fingerprint is spelled as `hostreport.md` spells one: `SHA256:` and the unpadded base64 of 32 bytes, 50 bytes in all. A decimal string has no sign and no leading zero, except the string `0`, because the 3 numbers of a certificate can pass 2^53-1 (`canonical-form.md`). (no vector: the corpus holds no activity log)

## Examples

The first row of a tenant, with an issuance. These are its bytes:

```
{"actor":"agent-m","clear":{"ca":"SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M","cert":"5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e","cert_fp":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","key_id":"agent-m","serial":"42","valid_after":"1700000000","valid_before":"1700003600"},"detail":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","id":"0b6f3c1e-2a4d-4e8f-9b1a-7c3d5e6f8a9b","kind":"cert.issued","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","seq":1,"tenant":"00000000-0000-4000-8000-00000000000a","ts":1700000000123456}
```

Its hash, which the next row names as its `prev_hash`, is `fea4895d0b1926cbee5e8f5553adebfb4b9322e9030ac8288d9cbbe8f7154c77`.

A row of another kind, whose actor holds a backslash, the short escapes `\b`, `\f`, `\r` and `\t`, a slash and the byte 0x7f, which canonical form writes as itself. Its `detail` is the 3 bytes 0x7f, 0x80 and 0x2f. Written with `\x7f` standing for that 1 byte, its bytes are:

```
{"actor":"back\\slash \b\f\r\t / \x7f end","detail":"f4Av","id":"0d9e3a5c-7b61-4f0a-8c2d-5e1f9a3b7c42","kind":"revoke","prev_hash":"abababababababababababababababababababababababababababababababab","seq":8,"tenant":"00000000-0000-4000-8000-00000000000b","ts":1794830400987654}
```

Its hash is `4e10c235fe35879d2da0f6520198105f3c74d175f6d4ef06e463afca38a2f03c`. The coordinator's own tests hold the same row to the same hash.

## The signed head

A head commits to every row of a tenant's chain up to 1 row. Its payload is a JSON object in the canonical form of `canonical-form.md`, and the signature is an SSHSIG over the payload in the namespace `tlmaccess-audit-head` (`sshsig.md`), made with the tenant's audit-head key. The coordinator serves the current and earlier audit-head keys in `GetCoordinatorKeysResponse.audit_head_keys` (`proto.md`). A head names the key that made its signature beside the payload, outside the signed bytes, so the key can rotate between 2 heads, and the signature binds it, because it verifies only under that key.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `hash` | string | required | 64 lower-case hexadecimal digits | The hash of the row that the head ends at. |
| `seq` | integer | required | 1 to 2^53-1 | That row's `seq`. |
| `tenant` | string | required | 36 characters, the form of a row's `tenant` | That row's `tenant`. |
| `ts` | integer | required | 0 to 2^53-1 | That row's `ts`, in UTC microseconds. |

A coordinator MUST make each head from a row of the chain, with that row's own `hash`, `seq`, `tenant` and `ts`. A reader MUST verify a head's signature under an audit-head key of the tenant in `tlmaccess-audit-head` before it reads the payload, and MUST refuse a head whose payload is not the canonical form of this object. A head commits only to rows up to its `seq`. (no vector: the corpus holds no activity log; the coordinator's audit tests cover the head)

The payload of a head at the first example row above is:

```
{"hash":"fea4895d0b1926cbee5e8f5553adebfb4b9322e9030ac8288d9cbbe8f7154c77","seq":1,"tenant":"00000000-0000-4000-8000-00000000000a","ts":1700000000123456}
```

## Evolving the format

The members of the row are fixed for the life of a chain, and a change to them is a new chain with a new genesis. A new kind with `clear` members is added by a new entry under "The cleartext members of each kind", and a reader that doesn't know the kind still checks the row, because the hash covers the bytes as written. A kind's members never change once a coordinator has written a row of that kind, and new members are a new kind. The head's payload is fixed once a coordinator has exported a head, and a change to it is a new namespace.

## Security considerations

The chain detects an edit, an insertion or a deletion inside the rows that a later head covers, once a head is held outside the coordinator. It does not detect an edit made before the next head is signed, and it says nothing about events the coordinator never wrote, which is why the planned device check matches each login a host signed against a logged issuance rather than trusting the log to be complete. A split view of the log, in which the coordinator shows different devices different chains, is equivalent to omission, so a reader treats it as a coordinator that leaves rows out. The members of `cert.issued` are the coordinator's claims, and `cert` is what turns them into something a device can check, by fetching the certificate and verifying it under the CA and the policy. The sealed `detail` is opaque to every reader but the coordinator, so nothing a device decides can rest on it. The `clear` members are visible to anyone who holds the rows: `key_id` is the agent's name, which the row's `actor` already gives, and the fingerprints and the hash are of public material.
