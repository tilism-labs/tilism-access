# The sync proof

A sync proof tells a host that the coordinator has nothing newer for it than the head the host runs. A host that gets no proof for a while treats its sync as stopped, and the grants document says how long that may last. This file describes the document that the proof is, and the checks that a host makes on it. How the proof travels is in proto.md, and the digest that it carries is in revocation.md.

The words in capitals that mark a requirement are used as README.md describes. The proof is canonical JSON, so the rules of canonical-form.md apply to its bytes and its fields, and this file does not repeat them.

## Signer and namespace

A proof is signed with a detached SSHSIG (sshsig.md) in the namespace `tlmaccess-sync`, by 1 of the `sync_keys` of the applied grants document (bundle.md). The namespace is what makes the object a sync proof, so the document has no field that says so. A verifier MUST accept a proof only under the `sync_keys` of the applied grants document, and a key of another role, such as an admin key, MUST NOT verify one. (no vector: the keys that a verifier trusts for a namespace come from the applied grants document, which a corpus case cannot hold) The namespace check of sshsig.md is what refuses a proof that is signed in another namespace.

A host keeps the bytes of the proof exactly as it received them, verifies the signature over those bytes, and parses the proof only after the signature has verified, as canonical-form.md says of every document. A host MUST NOT re-encode a proof, and it MUST refuse bytes that are not in the canonical form, with `NotCanonical`. [vector: bundle/sync-refuse-not-canonical]

## The document

A proof is a JSON object of at most 1,024 bytes, with keys of at most 12 bytes and strings of at most 224 bytes as written. A reader MUST refuse a proof over any of these with `Limit`. [vector: bundle/sync-refuse-aud-over-cap] (no vector: the corpus has no case over the 1,024 bytes of the whole document) (no vector: a key over 12 bytes is also a key that the table lacks, so no case breaks the key cap alone) The proof and its armored ed25519 signature, which is 310 bytes, travel as at most 1,784 base64 bytes together, which is the base64 length of 1,024 plus that of 310 (proto.md).

### The sync proof object

Every field is required. The keys are written in the order of the table, which is ascending, as canonical-form.md requires.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `aud` | string | required | 1 to 224 bytes as written | The audience of the proof, written as the audience of a read token is (readauth.md, The audience): the tenant, the coordination service and its pin. The decoder does not read its parts. A host compares it, byte for byte, with the audience that it writes itself. |
| `head_hash` | string | required | a hash | The hash of the grants document that is the head, as bundle.md gives it for `previous`. |
| `head_version` | unsigned integer | required | an integer from 1 to 2^53-1 | The version of that grants document. |
| `host` | string | required | server name (bundle.md), at most 64 bytes | The server that the proof is for. |
| `nonce` | string | required | exactly 64 lower-case hexadecimal digits | The `nonce` of the `Fetch` call that the proof answers (proto.md). |
| `records` | string | required | `sha256:` and 64 lower-case hexadecimal digits | The coordinator's digest of the host's records, in the spelling of the records digest in revocation.md. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the coordinator signed. |

There is no field for the namespace. The SSHSIG signature already covers it, and a second copy in the document would be a second check of 1 fact. A proof that has a key `ns`, or any key that the table does not list, MUST be refused with `UnknownField`. [vector: bundle/sync-refuse-ns-field] A proof that lacks a field MUST be refused with `MissingField`. [vector: bundle/sync-refuse-missing-field] A field of the wrong JSON type, including a number written as a string, MUST be refused with `FieldType`. [vector: bundle/sync-refuse-wrong-type]

The decoder holds each field to its grammar and reads nothing of the host's state, and it gives these refusals.

- An `aud` that is empty MUST be refused with `Invalid`. [vector: bundle/sync-refuse-empty-aud]
- A `head_hash` that is not `sha256:` followed by 64 lower-case hexadecimal digits MUST be refused with `Invalid`. [vector: bundle/sync-refuse-head-hash-without-prefix]
- A `head_version` of 0 MUST be refused with `Invalid`. [vector: bundle/sync-refuse-head-version-0]
- A `host` that is not a server name (bundle.md) MUST be refused with `Name`. [vector: bundle/sync-refuse-host-that-is-no-host-name]
- A `nonce` that is not 64 lower-case hexadecimal digits MUST be refused with `Invalid`. [vector: bundle/sync-refuse-nonce-of-63-digits]
- A `records` that is not `sha256:` followed by 64 lower-case hexadecimal digits MUST be refused with `Invalid`. [vector: bundle/sync-refuse-records-in-upper-case]

The grammar of `aud` belongs to readauth.md, which is also where the cap of 224 bytes comes from, and a proof whose `aud` is no audience parses and fails check 1 of "What a host checks". A proof that breaks none of the rules above parses. [vector: bundle/sync-accept]

### Example

This is the proof of the corpus. It answers a host `s2` that runs the head with version 2, and its records digest is the digest of no records at all, the SHA-256 of 8 zero bytes. The tenant and the service are those of the worked example of readauth.md.

```json
{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","head_hash":"sha256:0000000000000000000000000000000000000000000000000000000000000000","head_version":2,"host":"s2","nonce":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","records":"sha256:af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc","ts":1700000000}
```

## What a host checks

A host accepts a proof as a sync only if the signature has verified and every check below holds. Each check compares a field with the host's own state, so no corpus case can show it. A proof that fails the signature or the parse is refused, and a proof that parses and fails a check below MUST NOT count as a sync. (no vector: needs host state)

1. The `aud` MUST equal, byte for byte, the audience that the host writes for its tenant and its coordination service. (no vector: needs host state)
2. The `nonce` MUST be 1 of the host's last 2 report nonces. [vector: revocation/stale-old-nonce]
3. The `host` MUST be this server. (no vector: needs host state)
4. The `head_hash` MUST be the hash of the grants document that the host has applied, and the `head_version` MUST be the version of that document. A proof for another head is not a sync, and the host logs it as withheld. (no vector: needs host state)
5. The `records` MUST equal the digest of the host's own verified records, as revocation.md computes it. (no vector: needs host state)
6. The `ts` MUST be within 10 minutes of the host's clock, before or after. (no vector: needs host state)

A proof that passes counts as a sync, and "When a host counts as synced" says for how long. It cannot widen access, and a stolen sync key can only hold off the drop that a stopped sync causes. The drop itself, which leaves out the routine CA's lines once a host no longer counts as synced, is v0.2 (#658). A blocked sync also holds the host's time mark at the last proof's `ts` plus 10 minutes (revocation.md, "Expiry and the clock"), so the lapse of a delegation, the document's `expires` and the expiry of records stop advancing on the host, and the `expiry-time` that sshd reads on a delegate's line is the only clock that still ends access. A delegation that lapses during the block can still apply delegated documents in its scope, which can remove access, and the principals that they add carry an `expiry-time` that sshd already refuses. The owner's narrowing and revocation records still reach the host by push (push.md), which takes no proof. (no vector: a host-only rule that needs a clock)

## When a host counts as synced

Check 12 of hostdelegate.md and the drop that a stopped sync causes from v0.2 (#658) both read this 1 definition. It reads 2 marks that the host keeps in its own state, beside its time mark, and both survive a restart. (no vector: needs host state)

- `last_verified_sync` is the highest `ts` among the proofs that passed "What a host checks". A proof verified later can carry an earlier `ts`, because the host accepts any `ts` within 10 minutes of its clock, and such a proof leaves the mark where it is. A host that has verified no proof has none.
- `first_sync_apply` is the host's clock, in Unix seconds, when the host first applied a grants document that sets `routine_sync_hours`. A later document never moves it, so no document resets the window. A proof that passes with a `ts` below it lowers it to that `ts`, and nothing else moves it. A clock far ahead at the first apply would otherwise leave the host not synced, by condition 2 below, until real time passed that clock, however many proofs passed after the clock was set right, and the owner would lose routine access to the host with no way to restore it. Lowering it starts no window earlier than the proof, because the window starts at the later of the 2 marks, and `last_verified_sync` is then at least that proof's `ts`.

The window starts at the later of the 2 marks and ends `routine_sync_hours` × 3,600 seconds after its start, by the `routine_sync_hours` of the grants document that the host has applied. A host that has verified no proof has a window that starts at `first_sync_apply`, so it is synced only inside that first window. A host is synced when 1 of these holds, and otherwise it is not. (no vector: a host-only rule that needs a clock)

1. The grants document that the host has applied sets no `routine_sync_hours`.
2. The host's clock is not below its time mark (revocation.md, "Expiry and the clock") or its `first_sync_apply`, and it is before the window's end. A clock that is equal to the end or later is not before it, so from the end on the host is not synced.

The window reads the host's clock and not its time mark, because a host with sync keys raises the mark no further than the last proof's `ts` plus 10 minutes, so the mark would never reach the window's end. A clock below the mark counts as not synced, so that a clock set back cannot hold off the drop, and the rule fails closed as check 2 of hostdelegate.md does. A clock below `first_sync_apply` counts the same way, because a clock far ahead at the first apply would otherwise start the first window that far ahead and keep a host that never verified a proof synced for as long as the clock was ahead, whether or not the time mark rose with that clock. The start that `last_verified_sync` gives needs no such comparison, because a proof's `ts` is within 10 minutes of the host's clock ("What a host checks"), and comparing the clock with the coordinator's `ts` would count a host whose clock runs a few seconds behind the coordinator's as not synced after each proof. Without `first_sync_apply`, a host that has just enrolled would count as not synced, and the drop would remove its routine access before its first sync could run. (no vector: a host-only rule that needs a clock)

## Refusals

The names are those of the refusals of the other documents, and no refusal is specific to the proof. The first 5 are the decoder's, described in canonical-form.md.

| Reason | When a reader gives it |
|---|---|
| `NotCanonical` | The bytes are not the canonical form of what they say. [vector: bundle/sync-refuse-not-canonical] |
| `UnknownField` | The proof has a key that the table above lacks, such as `ns`. [vector: bundle/sync-refuse-ns-field] |
| `MissingField` | The proof lacks a field. [vector: bundle/sync-refuse-missing-field] |
| `FieldType` | A field has the wrong JSON type. [vector: bundle/sync-refuse-wrong-type] |
| `Limit` | The proof, or its `aud`, is over a cap. [vector: bundle/sync-refuse-aud-over-cap] |
| `Name` | The `host` is not a server name. [vector: bundle/sync-refuse-host-that-is-no-host-name] |
| `Invalid` | The `aud` is empty, or a hash, the nonce or the digest is not in its spelling, or the `head_version` is 0. [vector: bundle/sync-refuse-head-version-0] |

## Security considerations

A proof assumes a hostile network and a hostile coordinator. The coordinator holds the sync keys, and a thief of a sync key has the same power. The signature and the namespace tie a proof to a sync key of the applied grants document, so a key of another role cannot make one. Checks 1 to 6 of "What a host checks" tie a signed proof to this tenant and service, to a recent report of this host, to this server, to the head and the records that the host holds, and to a time within 10 minutes of its clock, so a proof cannot be moved to another host, another head or a time more than 10 minutes from the host's clock. A proof that passes counts as a sync, and it cannot widen access.

What remains open is withholding. A proof says only what the coordinator says, that it has nothing newer for the host, so a holder of a sync key can sign a proof for the head and the records that the host already holds, whatever the coordinator keeps back from it. The owner's device judges the host's signed digest by the records that the device has seen, in a list or by posting them (revocation.md, "The owner's check of a host's digest"). It shows a record that the coordinator keeps back from the host as withholding once a list lacks the record, and a record that the coordinator keeps listing to the owner only after 405 seconds, as a host that stayed behind, which an honest burst of records also gives. A host held at a document older than the one that adds the record's signer shows only as a server that has not confirmed. A record that no device of the owner has seen and that the coordinator keeps back from both stays unseen. That holder can hold off the drop that a stopped sync causes for as long as the host verifies its proofs, and the window of "When a host counts as synced" bounds only a host whose applied grants document sets `routine_sync_hours`. In the other direction, a coordinator that signs no proof blocks the host's sync, and the host's time mark then stops 10 minutes after the last proof's `ts`, so the lapse of a delegation, the document's `expires` and the expiry of records stop advancing on that host ("What a host checks"), and the owner's narrowing and revocation records still reach it by push (push.md), which takes no proof.
