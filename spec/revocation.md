# Revocation records

A revocation record takes access away. A host applies 2 kinds of signed object, and this file describes the second: the grants document, which says who may log in, is in bundle.md, and a revocation record says that some of what the grants document allows is revoked. A record is signed on its own by a role that is allowed to revoke. The host keeps every record that passes its checks as a member of a set, and it renders the grants document minus every entry of the set that is still active. A revocation never changes or re-signs the grants document, records do not depend on one another, and a record that arrives bad, or that is withheld, cannot hold back any other. A stored copy that no longer loads holds the host at its previous generation until a copy that loads replaces it ("Stored copies that do not load").

The words in capitals that mark a requirement are used as README.md describes. The record is canonical JSON, so the rules of canonical-form.md apply to its bytes and its fields, and this file does not repeat them. The key lines, host names and other grammars that a record uses are the ones the grants document uses, and each is restated here where the record depends on it.

The corpus holds 11 cases of records, 5 that parse and 6 that are refused for what the bytes say. It holds none for the checks that need the applied grants document, a clock or a store, which are admission, the caps, clears, retires, expiry, rendering and the digest. A statement about those checks says so in its reference, and the Go package's own tests cover them.

## Roles, namespaces and signers

Every record is signed with a detached SSHSIG (sshsig.md) in a namespace that names the signer's role. The verifier fixes which keys may have signed from the namespace and the applied grants document before it parses anything, so the role of the signer never depends on what the record says about itself.

| Role string | Namespace | Signers | Keys come from |
|---|---|---|---|
| `owner` | `tlmaccess-revoke-owner` | admin keys, 1 or a quorum | `admin_keys` of the applied grants document |
| `narrowing` | `tlmaccess-revoke-narrowing` | the narrowing key | `narrowing_key` |
| `agent` | `tlmaccess-revoke-agent` | 1 of the owner's read keys, with no touch | `read_keys` |
| `delegated:<id>` | `tlmaccess-revoke-delegated` | 1 of the delegate's keys | `keys` of delegation `<id>`, which must have the `cert` kind |

No v0.1 tool signs a delegated record, because the delegated approver is v0.2 ("The ApproverService schema" in proto.md), and a v0.1 host verifies one by these rules when it is handed one.

A record in the namespace of the owner, the narrowing key or an agent whose `role` is not the role of that namespace MUST be refused with `Invalid`. [vector: bundle/revoke-owner-refuse-role-of-another-namespace] A record in the delegated namespace MUST have a `role` that is `delegated:` followed by a delegation ID, which is 1 lower-case letter and then up to 31 lower-case letters, digits, underscores or hyphens, and any other role there, such as `owner`, MUST be refused with `Name`. (no vector: the corpus has no delegated record with a bad role) The decoder does not compare that ID with any delegation. Admission does, as the rules below say. [vector: bundle/revoke-delegated-accept]

The role name `people` is reserved for a role with its own key in the policy, which no namespace names yet, so the rule above refuses it today: a record whose `role` is `people` MUST be refused with `Invalid` in the owner, narrowing and agent namespaces, and with `Name` in the delegated one. Its rules need a design pass, and this file gives none. (no vector: the corpus has no record with that role; pkg/bundle's decoder tests cover it)

A verified message in a namespace that has no object type MUST be refused. [vector: bundle/grants-refuse-unknown-namespace] The sync proof namespace, `tlmaccess-sync`, has an object type, which syncproof.md specifies.

## The record

A record is a JSON object of at most 64 KiB, with at most 6 levels of nesting, at most 20,000 values, and keys of at most 64 bytes and strings of at most 8 KiB as written. (no vector: the corpus has no record over a cap; pkg/bundle's tests hold the byte cap and the entries cap of a record)

### The revocation record object

| Field | Type | Presence | Limits | Meaning and what absent means |
|---|---|---|---|---|
| `tenant` | string | required | tenant ID | The tenant ID of the tenant the record is for (README.md, "Terms"). Admission compares it with the tenant of the applied grants document, so a record cannot be replayed into another tenant. |
| `role` | string | required | one of the role strings above | The role that signed, checked against the namespace. |
| `scope` | string | required | `tenant` or `server:<name>`, where `<name>` has the host name grammar with no upper-case letter | Where the record applies. `tenant` applies on every server of the tenant, including servers enrolled later. `server:<name>` applies on that server only. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | A Unix time in seconds. It is for status and audit, and no rule reads it. |
| `add` | array of entry objects | optional | at most 1,000 elements | The entries that revoke access. Absent means the record adds nothing, which only an owner record may do. |
| `clear` | array of reference objects | optional | at most 1,000 elements, owner only | The entries of earlier records that stop counting. Absent means the record clears nothing. |
| `retire` | array of strings | optional | at most 1,000 elements, owner only, each a record ID | Records that the host drops, entries and all. Absent means the record retires nothing. |

The host name grammar is dot-separated labels of letters, digits and hyphens, each label of 1 to 63 bytes and none starting or ending with a hyphen, at most 64 bytes in all, and its last label is not all digits and does not start with `0x` or `0X`. A `server:` name outside it MUST be refused with `Name`, and so MUST a `tenant` that is not a tenant ID (README.md, "Terms") and a `scope` that is neither `tenant` nor `server:` followed by a host name. A `server:` name and the host part of a principal also have no upper-case letter, as bundle.md's principal grammar says, because a host matches them byte for byte and every server of a policy is named in lower case, so `server:Web1` would apply on no server and could still be read as `server:web1`. A reader MUST refuse either with `Name`. [vector: bundle/revoke-owner-refuse-bad-scope] (no vector for the upper-case rule: the corpus has no such record; internal/names' tests cover it) (no vector for the last-label rule: internal/names' tests cover it)

The 3 optional lists together hold at most 1,000 elements, and a record with none of them MUST be refused with `Invalid`. [vector: bundle/revoke-owner-refuse-no-entries] A record whose lists hold more than 1,000 elements in all MUST be refused with `Limit`. (no vector: the 3 lists are each capped at 1,000 by the decoder, which the corpus case for an over-long array in a grants document exercises, and no case holds a record that is over only in the sum)

A record of any role but the owner that has `clear` or `retire` MUST be refused with `Invalid`. [vector: bundle/revoke-narrowing-refuse-clear] Each element of `retire` MUST be `sha256:` followed by 64 lower-case hexadecimal digits, and one that is not MUST be refused with `Invalid`. (no vector: no case has a malformed retire element)

A list of narrowing entries is packed into records by 1 rule, so that 2 implementations build the same records, and so the same record IDs, from the same list. The entries keep the order of the list and none is sorted, dropped or repeated. A record takes entries in turn until the next one would bring it past 65,536 bytes of canonical form, measured on the whole record with its `tenant`, `role`, `scope` and `ts`, and that entry starts the next record. The cap of 1,000 elements cannot bind first, because the smallest legal entry is about 90 bytes, so 1,000 of them pass 65,536. Every record has the same `tenant`, `scope` and `ts`. An empty list MUST be refused with `Invalid`, an entry that is not a legal entry MUST be refused with the refusal its own rules give, which is `Invalid` for an entry of none of the 5 shapes, and an entry that does not fit a record on its own MUST be refused with `Limit`. Any of these packs nothing. (no vector: the corpus holds records, not the lists that produce them, and the Go package's own tests cover the packing)

### The revocation entry object

An entry says what one record revokes. Exactly 1 of 5 shapes is legal, and the shape is decided by which of `key`, `ca`, `serial`, `id`, `principal` and `command` are present.

| Field | Type | Presence | Limits | Meaning and what absent means |
|---|---|---|---|---|
| `key` | string | optional | a key line | A public key to revoke. Present only in the key shape. |
| `ca` | string | optional | a key line | The CA whose certificates or lines the entry revokes. Present in every shape except the key shape. A CA is matched by the encoding of its key. |
| `serial` | string | optional | a decimal string from 1 to 2^64-1, with no sign and no leading zero | The serial of a certificate under `ca`. It is written as a string because a serial can pass 2^53-1. Absent means the entry is not a serial entry, and a serial of 0 cannot be written. |
| `id` | string | optional | 1 to 128 printable ASCII characters, none of them a space or `#` | The key ID of a certificate under `ca`. A KRL's text form ends a line at `#` and trims the space around an ID, so either would revoke another ID than the one named. |
| `principal` | string | optional | `account@host`, where the account matches `[a-z_][a-z0-9_+-]{0,40}`, is not reserved and the host is a server name (bundle.md) | A principal, under `ca`, to remove from every line of that CA. |
| `command` | string | optional | printable ASCII with no double quote and no backslash, not empty | With `principal`, the forced command that selects 1 kind of line. |
| `not_after` | integer | optional | an integer from 1 to 2^53-1 | A Unix time in seconds no earlier than the certificate's own expiry, which is the certificate's expiry when the writer knows it. Only a serial or an ID entry may carry it. Absent means the entry stays until an owner clears it. |
| `of` | object | optional | a reference object | Where this entry was first added, when it consolidates an earlier entry under a new key. Absent means the entry is an original. |

The reserved account names are `toor`, `tlmaccess-probe`, `tilism-access`, `_tilism-access`, `sync`, `shutdown`, `halt` and `operator`, and a principal whose account part is one of them MUST be refused with `Name`. (no vector: no case has a reserved principal) A principal, a certificate ID or a forced command outside its grammar MUST be refused with `Name`. (no vector: no case has a malformed principal, ID or command)

The 5 shapes are these.

| Shape | Fields present | What it revokes |
|---|---|---|
| key | `key` alone, and optionally `of` | The key and its FIDO twin, wherever the host uses them. The twin rule is below. |
| serial | `ca`, `serial`, optionally `not_after` and `of` | The certificate of that serial under the CA. |
| ID | `ca`, `id`, optionally `not_after` and `of` | Every certificate of that key ID under the CA. |
| principal | `ca`, `principal`, optionally `of` | Every line of the CA that names the principal, on every account, so renaming an account cannot escape it. |
| line | `ca`, `principal`, `command`, optionally `of` | Every line of the CA that gives the principal that forced command, whatever its other options. |

An entry that fits none of the shapes MUST be refused with `Invalid`. That covers an entry with a `key` and anything but `of`, an entry with neither `key` nor `ca`, an entry under a CA with none or more than 1 of `serial`, `id` and `principal`, a `command` without a `principal`, and a `not_after` on a principal or line entry. [vector: bundle/revoke-owner-refuse-entry-that-is-a-key-and-a-ca] A `not_after` that is negative MUST be refused with `Invalid`. (no vector: no case has a negative expiry) A `key` or `ca` that is not exactly 1 public key MUST be refused with `Key`. [vector: bundle/revoke-owner-refuse-key-that-is-not-a-key]

A key line is exactly 1 OpenSSH public key in `authorized_keys` text form, at most 1,024 bytes with its comment, with no options and no text after it. It has exactly 1 spelling: the key type, 1 space and the base64 of the key, and optionally 1 more space and a comment. The base64 uses the standard alphabet with padding, and it is the text that encoding the decoded bytes writes, so the unused trailing bits of its last character are zero. The comment is not empty, and it neither starts nor ends with a space. The line has no space before the key type or after the last field, no run of 2 spaces and no tab. It is not a certificate. Its type is `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `sk-ecdsa-sha2-nistp256@openssh.com`, or `ssh-rsa` of at least 2,048 bits. Its text is printable ASCII with no double quote and no comma. An `ssh-rsa` key writes its public exponent and its modulus as minimal integers. The cases that break the spelling are listed under key lines in bundle.md. [vector: bundle/revoke-owner-accept-every-entry-shape] [vector: bundle/revoke-owner-refuse-key-that-is-not-a-key]

A reference object appears inside `of` and as each element of `clear`.

### The entry reference object

| Field | Type | Presence | Limits | Meaning and what absent means |
|---|---|---|---|---|
| `record` | string | required | `sha256:` and 64 lower-case hexadecimal digits | The ID of the record that holds the entry. |
| `index` | unsigned integer | required | an integer from 0 to 999 | The position of the entry in that record's `add` array, counting from 0. |

A reference whose `record` is not an ID, or whose `index` is 1,000 or more, MUST be refused with `Invalid`. (no vector: no case has a malformed reference) A reference is checked for its form and not for whether the record or the entry exists, because the target of a clear may arrive after the clear. [vector: bundle/revoke-owner-accept-every-entry-shape]

### Example

This is the narrowing record of the corpus. It revokes the certificate with serial 1201 under the routine CA of the server `s2`, and the certificate expires at time 2,000,000,000.

```json
{"add":[{"ca":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdgsfYmcMZD3a+tGTeqmB9mlCbVJUpQZEBHCDDDSGrC k5","not_after":2000000000,"serial":"1201"}],"role":"narrowing","scope":"server:s2","tenant":"0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74","ts":1700000000}
```

## The record ID

The ID of a record is the text `sha256:` followed by the 64 lower-case hexadecimal digits of the SHA-256 of the record's canonical bytes, which are the bytes that were signed. The ID covers the object and not its signatures, so 2 copies of 1 record can carry different signatures and have 1 ID. A host MUST compute an ID from the exact bytes it verified, and MUST treat a stored copy whose bytes hash to another ID as unloadable. (no vector: a host-only rule over stored copies)

There is no sequence number and no chain. A record that repeats a record an owner cleared is the same record and the same ID, so a revocation that should count again needs a different `ts` to be a new record. (no vector: a property of how IDs are built, which no corpus case isolates)

## Admission

A host admits a record after the signature has verified and the bytes have parsed. Admission needs the applied grants document, the records the host already holds and the host's time high-water mark, and it fails with the first of the following checks that a record does not pass.

1. The record MUST be for this host. Its `tenant` MUST equal the tenant of the applied grants document, and its `scope` MUST be `tenant` or `server:` followed by this host's server name. A record for another tenant or server is refused with `Scope` and is not kept at all. (no vector: admission needs the applied grants document, which the corpus does not hold)
2. The record's role MUST have keys in the applied grants document. A narrowing record needs a `narrowing_key`, and a delegated record needs a delegation of that ID whose scope has the `cert` kind. Otherwise it is refused with `Scope`. (no vector: admission needs the applied grants document)
3. Every entry MUST be one the role may revoke, as the next section says. An entry that is not is refused with `Scope`, except in an owner record, as the owner exception below says. (no vector: admission needs the applied grants document)
4. The record MUST carry signatures from enough of the role's keys. Only distinct keys of the role's key set, as the applied grants document has it, count. A record with too few is refused with `Quorum`, except in an owner record. (no vector: admission needs the applied grants document)
5. The record MUST NOT take its role past its cap on entries in force, which the limits section sets. A record that does is refused with `Cap`. (no vector: admission needs the records held and a clock)

A record that is refused has no effect on what the host renders. The host still counts a refused record in the digest of the sync proof, so a refusal cannot stall a sync, and it remembers the verdict. A refused record is not lost. On every newly applied grants document the host MUST admit again each record it refused with `Scope` or `Quorum` whose refusal that document could change, so that a record that arrived before the agent, delegation or key it needs takes effect when that document applies, and an active record MUST NOT be demoted. The refusal could change when the document, compared with the one that last refused the record, gives the record's role another key set, a delegation that is added or removed included, or says otherwise of what the role's rule in the next section reads of the record's entries: whether a CA is the routine CA for the narrowing key, whether it is the delegation's own CA for a delegate, and for a read key whether a key is an agent's, whether an ID is an agent's name and whether that ID's CA is the routine CA or a delegation's. Every such record is judged, with no bound, and no other is, so a flood of refused records that a role's key holder signs costs a host 1 read of each under a document that leaves that role and what its rule reads as they were, and an agent change judges again only the read keys' records that name that agent. The host judges them after the records that arrived in the same run are judged and rendered, so a flood cannot delay a new record. Where a document's judgment is unfinished when the next one applies, in a run that applies 2 documents or after a run whose judgment failed, it is finished while that document is still applied, so the run's records are judged under it and rendered with the next document before the judgment goes on. A new record that the earlier document refuses with `Scope` or `Quorum` keeps that document's basis, so the next document's judgment judges it again when the next document changes that basis. The one case left is a crash between a document's render and its record: the next run finishes the earlier judgment before it reads its inbox, so a flood that the earlier document makes candidates by changing its role's keys or the routine CA delays that run's records. That delay ends on its own, because the judgment keeps its progress and goes on in ID order after the last batch that it judged. Each judgment keeps its own verdict. A record that a document refuses with `Cap` is not judged again, since a role's key holder could otherwise fill the store with records that every document makes the host judge. A refusal with `Quorum` counts the record's signatures from the role's key set, which a later document can change, so it is judged again as a refusal with `Scope` is: a later document that gives the role the key of any signature that the kept copy carries admits it, whether that key verified when the host kept the record, such as a key that moves into the delegation that the record names, or no role held it then. The host verifies again, under the document that judges the record and with both verifiers, each signature that the copy carries by a key of the record's namespace in that document that is not already one of its signers, and a signature that does not verify counts for nothing and refuses nothing. The stored signers stay the ones that verified when the host kept the record, so the digest counts the record by them until the host keeps a better copy, and a host never reports a record in its digest that a coordinator counting only its stored signers leaves out. A record that no key of its namespace's roles signed is still not kept (step 2 of "What a host verifies, in order"), and a flood refused with `Quorum` costs nothing under a document that leaves the role's key set as it was. The host judges such a record under the newly applied document and never under the document before it, since a key that was an agent's there may be an admin key now. It admits the record under the first newly applied document where its role's rules hold, so an agent that comes back with a key that an agent record revoked while the key was no agent's stays revoked. A crash or a failed write leaves the rest of a document's records for the next run, which judges them under the same document while it is applied, in ID order after the last batch that it judged. A document that applies forward before then finishes that judgment first, while the earlier document is still applied. A record that a judgment which fails again, or a crash between the 2 records, leaves unreached is judged under the newer document when the newer one could change its refusal, and the host's status gets a danger line that names the earlier document. Only a document that applies forward is newly applied, and a revert is not, so a record refused while the reverted document ran, or still waiting for its judgment when the revert landed, waits for the next document that applies forward. A document is newly applied once it is live, before the login probe judges it, so a record admitted under a widening that the probe then refuses stays active after the revert. That only revokes more, and render never lets such a record revoke an admin key or a break-glass key. A record of the owner is not admitted again, because its verdict follows from each document anyway, as the owner exception says. (no vector: a host-only rule that needs a sequence of documents, which internal/host/apply's TestAnAgentRecordRefusedWithScopeIsAdmittedUnderTheFirstDocumentWhoseAgentHoldsTheKey, TestReadmissionJudgesOnlyTheRecordsWhoseRefusalTheDocumentCouldChange, TestAReadmissionJudgesEachCandidateOnceUnderTheDocumentThatItWaitsFor and TestReadmitCountsOnlyTheCarriedSignaturesThatVerifyUnderTheDocument hold)

The same bytes can be signed in more than 1 namespace, and they parse in at most 1 of them, because a record's role must match its namespace, so 1 ID can have a copy that parses and copies kept as inert. A copy that parses MUST rank above every inert copy of its ID, within a round and against a copy that the host holds, so an inert copy never replaces a parsed one, and an inert copy is never kept while a copy of its ID parses, in its round or held, even when the host keeps no copy of that ID, such as for a record that is spent or is for another server. An inert copy that a held copy outranks or ties is `Stale` and is not kept, whatever the held copy's verdict, because the inert copy has no role whose refusal it could share. Otherwise a signer could stop a record revoking by sending its bytes again in its own namespace. Among copies that both parse or are both inert, the copy with more signatures from the role's keys by the current document wins. On a tie, a copy that the host holds stays, and between 2 copies of 1 round the one whose namespace is lower bytewise wins, and then the one whose room is lower bytewise, the room being the role that its namespace and signers select ("What is stored"), so that 2 inert copies of a delegate that name different delegations do not fall to round order, so what the host keeps does not depend on how often or in what order copies are sent. A better copy of a held record that the host kept active takes the held copy's verdict. A copy of a record that the host held and refused gets `HeldRefused` when it is no better. (no vector: host-only rules over held records)

The cap on entries in force depends on what the host held when a record came, so 2 hosts that receive the same records in another order can refuse different ones. A host that admits several records at once can make its verdicts independent of the order of the batch by deciding them in ascending order of record ID, each counting toward the next, which is what the Go implementation does.

### The owner exception

An owner record that at least 1 admin key signed is never refused for its entries or for too few signatures. The host keeps it with the verdict that it is not supported, which this file calls refused. A record that is not supported has no clear and no retire that acts, its entries that touch admin access are skipped when rendering, and its other entries still revoke, because dropping a revocation would widen access. An owner record that no admin key signed is refused with `Quorum`, or with `Scope` when the first problem is an entry the owner cannot revoke. (no vector: admission needs the applied grants document)

An owner record is supported when every entry is one the owner may revoke by the grants document and the record has at least as many signatures as its most demanding entry needs. This verdict follows from the record and the grants document alone, so the host and the coordinator compute the same one in any arrival order. The host computes it again against each new grants document and never from the document the record arrived under. (no vector: a host-only rule that needs the applied document)

### Admission by the policy

The coordinator and the routine CA hold no host's grants document, so they judge a record by the tenant's policy head. They read from it the keys of each role and `admin_threshold`, and apply checks 2 to 4 and the owner exception with those keys in place of the applied grants document's. The record's `tenant` MUST be the head's, or it is refused with `Scope`. The head says nothing of a server's accounts, so no principal reaches admin access by it. Neither judges check 5, which needs the records held and a clock, so a host can still refuse a record that they accept. The routine CA judges by the head it reads, as the last paragraph of this section says. The coordinator keeps a verdict for each record under the tenant's policy heads. It admits a record under the first head where its role's rules hold, MUST NOT demote an admitted record when a later head drops its signer or narrows its delegation, and judges a record again only as "Admission" says for a host, which means only a record refused with `Scope` or `Quorum` whose refusal the new head could change. A coordinator MUST NOT revoke less than a host does, so when it judges whether an agent is revoked on a server, it also counts each record refused with `Scope` or `Quorum` that the server's applied grants document admits, and that verdict belongs to that document and MUST NOT be stored. A record that a host admitted under an earlier applied grants document, and that the head and the current applied grants document both refuse, for example after a rotation, stays in force on that host, which never demotes it, and is not counted by the coordinator. The host still refuses the login it revokes, so only the coordinator's advisory view of the agent differs. (no vector: the check needs a policy head; pkg/policydoc's tests compare its verdicts with a host's under the same keys, and the coordinator's verdicts need a sequence of heads and the records held, which the coordinator's own tests cover in access-coordinator #136 and #131)

The coordinator judges a record for 1 server under that server's stored grants head and not by the policy head, with checks 1 to 4 and the owner exception as that server's host applies them (proto.md, `PostRecords`). The routine CA admits a record of either scope. For an ask on a host, it counts the records that check 1 would admit on that host, and applies their clears, retires and expiry as "What the active entries take away" says. A clear of an entry on a principal that a host treats as admin therefore acts at the CA with 1 signature, while that host still needs `admin_threshold` and enforces it. (no vector: the CA applies the records; pkg/policydoc's tests run the host's rules over a record for 1 server)

The routine CA reads the records by full passes of `GetRecords` (proto.md) and admits each under the head that it judges by, so a record whose signer has left the head stops counting at the CA, as on a host that the head enrols. It reads a pass before it judges an ask when its set is of another head or more than 30 seconds old, and judges only by a set read under that head in the last 120 seconds. After a failed pass no new pass starts for 5 seconds, and meanwhile the old set judges while it is under 120 seconds old. A pass whose record IDs do not ascend, or that passes the host total of "What is stored", fails and leaves the set that the CA had. Expiry at the CA reads a high-water mark of the time that never falls, which each ask raises to the CA's clock but not past 10 minutes after the ask's `ts`, even for the repost of a stored certificate. The ceiling keeps an ask whose `ts` is far behind the clock from raising the mark to that clock. It does not guard against a clock that runs fast, because check 5 accepts a `ts` that matches that clock, and an agent that signs one raises the mark to it. The CA cannot tell an admin principal, so it does not refuse an owner record with 1 signature that adds an entry on one, and that record's clears and retires of routine entries act at the CA while the host keeps the record as refused. Its signer could clear those entries alone on every host, so this widens nothing. (no vector: the CA reads the records; internal/ca's tests cover each rule)

## What each role may revoke

The roles differ in which entries they may add and in how many signatures an entry needs. A signature counts only when its key is one of the role's keys in the applied grants document, and each distinct key counts once.

An entry touches admin access when its CA is an admin key, or when its principal is an admin principal of any account, or when the account part of its principal is the root account or the break-glass account of the grants document.

| Role | May add | Signatures needed |
|---|---|---|
| `owner` | A key entry, except a key that is an admin key or a break-glass key. Any certificate entry under the routine CA, an admin key or a key of a delegation that signs certificates. Never a line entry under an admin key, because an admin key has no bounded lines. | `admin_threshold` for an entry that touches admin access, and 1 for every other entry. A record needs the most that any of its entries needs. |
| `narrowing` | Serial, ID, principal and line entries under the routine CA only. A serial entry carries `not_after`. | 1 |
| `agent` | A key entry that equals a key of any agent in the grants document, and an ID entry whose `id` is the name of an agent, under the routine CA or a delegation's CA. | 1 |
| `delegated:<id>` | Serial and ID entries under a CA that is a key of delegation `<id>`, and nothing else. | 1 |

The owner MUST NOT revoke an admin key or a break-glass key with a record, because those leave only through a grants document that meets the quorum. (no vector: admission needs the applied grants document) An owner entry under a CA that the applied grants document does not hold removes no line while that is so, because the host trusts no certificate of that CA, and it acts again under a document that holds the CA ("What the active entries take away"). Under the owner exception its record is kept unsupported. (no vector: admission needs the applied grants document) A narrowing serial entry without `not_after` MUST be refused with `Scope`. (no vector: admission needs the applied grants document) A read key MUST be able to revoke only the entries in the table, so that a read key cannot reach an admin certificate whatever an agent is called. (no vector: admission needs the applied grants document) An agent record whose entry names a key or a name that no agent of the grants document has is refused with `Scope` and kept, and admission judges it again under each newly applied document, as the Admission section says. (no vector: a host-only rule that needs a sequence of documents)

Entries are held to the document at each use. A host MUST compute how many signatures an entry needs from the grants document it runs now, and never from the one the record arrived under, so a document that raises `admin_threshold` also raises what ends an entry that is already held. (no vector: a host-only rule that needs a sequence of documents)

## Clears

Only an owner record has `clear`. Each element names 1 entry by a reference object. A clear ends the entry it names, wherever that entry applies, so a clear of a tenant-scoped entry acts on every server that holds it. It also ends every entry whose `of` names the cleared entry, so clearing an original ends its consolidated copies. (no vector: a host-only rule over held records)

A clear acts only when its record is a supported owner record that is not retired, and its signatures are at least what the target entry needs, which is `admin_threshold` for an entry that touches admin access and 1 otherwise. A clear that has too few signatures does nothing and stays held. (no vector: a host-only rule over held records)

A clear may arrive before its target. The host keeps it, and it takes effect when the target arrives, if the signature count suffices. A clear of an entry that never arrives touches nothing. (no vector: a host-only rule over held records)

A clear names an entry and not a value, so a later revocation of the same certificate is a new entry and stays in force. Restoring access is always an explicit owner action, and a stale grants document cannot undo a revocation, because a grants document carries none.

## Retires

Only an owner record has `retire`. Each element names a record by ID. A retire that acts takes its target out of the host's set, so that the target's entries and the target's clears stop counting, and the host MAY drop the target's bytes. (no vector: a host-only rule over held records) The coordinator keeps the bytes and serves the target again if the retire stops acting, and both sides reconcile through the digest. A retire of an ID that arrives later applies when it arrives.

A retire acts while its own record is in the host's set, is supported, and has signatures that meet the price of the target. The price is the largest number of signatures that any entry of the target needs by the current document, and at least 1. A target that holds clears also needs at least as many signatures as the target itself has, and for each clear it holds, `admin_threshold` when the entry that clear names needs more than 1 signature, or when that entry is not held or the index is past its record's entries. This is because retiring a record that holds clears brings back what the clears ended, and it changes what the quorum decided. (no vector: a host-only rule over held records)

A record that holds a retire MUST NOT be retired, so that an owner cannot cut away the retire that removed something else. (no vector: a host-only rule over held records) A retire ends only the entries of its target, never their `of` copies in other records.

The host recomputes which retires act on every newly applied grants document, and a retire whose signatures no longer meet the price stops acting. (no vector: a host-only rule that needs a sequence of documents)

## Expiry and the clock

An entry stops counting when its `not_after` is present and the host's time high-water mark is more than 7 days, which is 604,800 seconds, after it. The comparison is strict, so an entry whose mark is exactly 7 days after `not_after` still counts. (no vector: the rule needs a clock)

The host keeps a high-water mark of the time it has seen, in its own state, and it MUST NOT let the mark decrease. Every rule in this file that reads the time reads the mark and not the wall clock, so moving the clock back revives nothing. The week of grace covers a wrong host clock and a certificate expiry that was signed in advance. A host whose applied document has sync keys MUST NOT raise the mark past the `ts` of the latest sync proof it verified plus 10 minutes, so that a clock that runs fast once cannot spend every record for good, and so that its reports stay within the coordinator's bound on `time_mark` (hostreport.md, "What the coordinator checks", rule 2). Such a host that has verified no proof yet does not raise the mark at all. (no vector: the rule needs a clock)

An entry with no `not_after` stays until an owner clears it. A writer that revokes a login certificate whose expiry it can't prove, such as one that a coordinator left out of a listing, writes its own clock plus 90,000 seconds. No login certificate outlives that, because each lifetime is at most 86,400 seconds (policydoc.md), which leaves 3,600 seconds for a start that a CA set ahead of the writer's clock, and the week of grace above covers a clock that is wrong by more. A writer MUST NOT write a `not_after` earlier than the certificate's expiry, because the entry would stop counting while the certificate still logs in. (no vector: a rule of the writer, which needs a clock) The record's ID stays in the host's set while the record is live, whether or not its entries still count.

A record is spent when it has at least 1 `add` entry, every entry carries `not_after`, each is more than 7 days past the mark, and it holds no clear and no retire. A record that holds a clear or a retire is never spent, because dropping it would bring back what it ended. A spent record leaves the host's set and the coordinator's set, and the host and the coordinator both MUST use the one mark that the host put in the report that carried the proof's nonce, so that they drop the same records. (no vector: the rule needs a clock)

A host MAY decline to keep a record that is already spent, when it arrives, by the mark of the last report the host sent. It answers such a record as accepted, raises no danger line, and leaves it out of its set. The record revokes nothing, and the coordinator drops it by that same mark, so the 2 digests still agree. A record that is spent only by a later mark is kept until a report carries that mark. (no vector: the rule needs a clock)

The coordinator MAY delete a record from its store only once the record is spent for every host that the tenant's stored policy head lists, each by that host's mark. A host that the head does not list counts for nothing (hostreport.md, "What the coordinator checks", rule 8), and when the head lists no host the coordinator deletes no record, so that a record for a certificate that is still valid never goes while no host can judge it. (no vector: needs coordinator state)

## Consolidation

Any role may consolidate its own active entries into a new record. Each consolidated entry says the same as the original and carries `of` naming where the original was first added. This is for key rotation. After the narrowing key rotates, the coordinator copies the old key's active entries into records signed by the new key, so servers enrolled later receive them too. It copies no entry under a CA that the new head does not hold as its `routine_ca`, because a server under that head trusts no certificate of that CA, so the entry revokes nothing there. A server that still trusts the old CA does so only under a document it applied earlier, and it holds the original record. A forged `of` makes an entry easier for the owner to clear and saves no cap room, so it gives an attacker nothing, and a duplicate entry is harmless. Storage shrinks only by expiry and retire, and consolidation never shrinks it.

## Limits

A role has a cap on its entries in force on 1 server, and the host and the coordinator also bound what they store. The owner has no cap on entries in force, because refusing a lost-device revocation would be worse than a large revocation list. What a host and a coordinator store still bounds the owner's records, so an owner record past its room is refused with `Cap`, whether or not it meets `admin_threshold` ("What is stored").

### Entries in force

An entry is in force when it is in a record that is not retired, it has not expired, and no acting clear ends it. A host MUST refuse with `Cap` a record that would take its role past the cap for entries in force, counting the held records, except the records of a role other than the owner that the host refused, the records admitted before it in the same batch, and the record itself. (no vector: admission needs the records held and a clock)

| Role | Cap on entries in force per server |
|---|---|
| `narrowing` | 20,000 |
| `agent` | 5,000, for all read keys together |
| `delegated:<id>` | 5,000 for each delegation |
| `owner` | none |

Duplicates count. An entry counts once with its original, and not twice, only when its `of` names an entry of a held record of the same role and the 2 entries say exactly the same thing in every field but `of`, expiry included, so a forged `of` saves no room. A copy of a copy pays from its second link on. The cap is a verdict on the record and it depends on arrival order. The host keeps a record it refused for its cap and counts it in the digest, and it asks again when a new document applies.

### What is stored

Each role has a room per server for the records the host keeps. The rooms are the records of each non-owner role, the owner records that meet `admin_threshold`, and the owner records that do not, which 1 stolen admin key can sign. The 2 owner rooms are held to the narrowing key's numbers, so the quorum can always clear and retire a flood from 1 key. A record's room is fixed by the admin keys that signed it when it was first kept. The entries counted are every `add` and `clear` entry raw, whatever the verdict, and an entry that copies a held entry of the same content through `of` is free once for each original.

| Check | Where it applies | Entries | Records | Bytes |
|---|---|---|---|---|
| Stored room | The coordinator, at upload | 2 times the role's cap | 2 times the role's cap | 32 MiB |
| Safety net room | The host | 4 times the role's cap | 4 times the role's cap | 64 MiB |
| Server total | The coordinator | none | 200,000 | 192 MiB |
| Host total | The host | none | 250,000 | 256 MiB |

For the owner, the cap in this table is the narrowing key's, 20,000. The totals count every record held for the server, whatever the signer's current trust, that is neither spent nor retired. A record of an agent, and an owner record that meets `admin_threshold`, are outside both totals, so a flood from other roles cannot block an agent revocation or the quorum. The coordinator's total also leaves out owner records with no `add`, which only free room. A record that would pass the stored room or a total is refused with `Cap` at upload, and a record that would pass the host's safety net or total is not kept and raises a danger line in the host's status. (no vector: the checks need the records held)

The host keeps every record that verifies up to these numbers and never evicts one, so its set does not depend on arrival order. A record that a host posts from its own outbox is accepted whatever the coordinator's stored room and server total, because the host already holds it and both digests must cover it, and it is refused only past the host's own safety net or total, which the host would not keep (proto.md, `PostRecords`).

A record kept as inert counts as 1 record and its bytes in the room that its namespace and the keys that signed it select, as any record of that namespace and those signers would, and in the host total unless that room is outside it. It counts no entries, because an inert record is never rendered and its entries are unknown, and the entry numbers bound what a host renders. An honest coordinator refuses such a record at upload, so only a signer that sends one past the coordinator fills its own room with it. (no vector: the checks need the records held)

## What the active entries take away

The host renders the applied grants document minus every active entry. The entries that count are those in the host's set whose record is not retired and not refused, whose `not_after` has not passed by the mark, and that no acting clear ends. Records that the host refused for a non-owner reason are left out of rendering, and an owner record that is not supported contributes its entries but no clear or retire.

Before an entry takes effect, the host asks the document it runs now 2 more questions. An entry that names a key that is an admin key or a break-glass key now MUST be skipped whoever signed the record, and an entry under a CA that is an admin key now, or for a principal that touches admin access now, MUST be skipped unless it is not a key entry and its record is an owner record with at least `admin_threshold` signatures. A skipped entry stays in its record, applies again if the document stops saying so, and is shown to the owner as a danger line. (no vector: rendering needs the applied document)

The set of things revoked is defined as follows. Each thing is listed once, however many entries name it, and an entry's `not_after` and `of` are not part of its identity.

- Every key entry revokes its key in 2 forms. The first is the key as written, and the second is its FIDO twin. A plain `ssh-ed25519` key has the twin `sk-ssh-ed25519@openssh.com` on the same point with the application `ssh:`. A plain `ecdsa-sha2-nistp256` key has the twin `sk-ecdsa-sha2-nistp256@openssh.com` on the same curve and point with the application `ssh:`. Each FIDO key has the plain key on its point as its twin. A key of any other type has no twin. (no vector: rendering needs the applied document)
- A key entry also revokes every key of the grants document that has the same secret, written as the document writes it. The secret of an Ed25519 or sk-Ed25519 key is its point, the secret of an ECDSA or sk-ECDSA key is its curve and point, and the secret of any other key is its whole encoding. This covers a FIDO key whose application string is not `ssh:`. (no vector: rendering needs the applied document)
- A serial entry revokes the certificate of that serial under the CA, and an ID entry revokes the certificates with that key ID under the CA. Both go in the key revocation list.
- A principal entry removes the principal from the lines that the CA's trust writes, and a line entry removes the bounded lines of that CA that give the principal that command.

The active entries take an agent, which is what a reader that judges whether an agent is revoked reads, when one is a key entry on any of the agent's `keys` in the grants document or an ID entry under the routine CA whose `id` is the agent's name. An ID entry under a delegation's CA revokes only that delegation's certificates for the agent, and it takes no agent. (no vector: the match needs the applied document; pkg/bundle's TestRevokedTakesTheAgentByItsKeyOrItsRoutineID holds a row for each kind)

The host removes what the entries revoke from the lines it writes as follows. (no vector: rendering needs the applied document)

- A principal entry under the routine CA removes the principal from every account's `routine_principals`, from every `delegated` list, and from every bounded line of the routine CA that names it.
- A principal entry under an admin key removes the principal from every account's `admin_principals`, for every admin key.
- A principal entry under a key of a delegation removes the principal from that delegation's `delegated` lists and from every bounded line of that delegation that names it, because both are by delegation and not by key.
- A line entry removes the bounded lines of the entry's CA that have that principal and that command.
- A revoked key leaves `admin_keys`, `break_glass` and the keys of every delegation, matched by its secret, so its FIDO twin leaves with it. A routine CA that is revoked takes every routine principal, delegated principal and bounded line of the routine CA with it, and a delegation left with no key loses its own lines and delegated principals.
- An entry under a CA that the grants document does not hold removes no line, and removes lines again if the document holds that CA again, because a rotation never ends an entry.

A record that the host cannot render becomes inert, fails closed and raises a danger line in the host's status. A key that the key revocation list cannot hold is also removed from every line the host writes. A certificate ID always can be written, because its grammar refuses what the list's text form reads as syntax. Every other record still applies. (no vector: a behaviour of the renderer, which is not covered by the corpus)

Revert, rollback and repair of a generation act on the grants document and the rendered files only, and they MUST NOT drop a kept record, because that would widen access. (no vector: a host-only rule)

For the key revocation list, 2 hosts with the same records MUST produce the same lists in the same order. Keys are ordered by the bytes of their wire encoding with duplicates removed. Serials are ordered by the wire encoding of the CA and then by serial. IDs, principals and lines are ordered by the wire encoding of the CA and then by the ID, the principal and the command, comparing strings byte by byte. (no vector: rendering needs the applied document)

## Stored copies that do not load

A stored record is its bytes and the keys whose signatures verified when the copy was kept. A stored record whose bytes cannot be read, or do not hash to its ID, is quarantined. The digest leaves a quarantined record out, so the host's proof differs from the coordinator's and the coordinator serves the record again. Rendering MUST NOT go on without it, because that could widen access, so the host keeps its previous generation until a copy that parses replaces the quarantined one, whatever its signature count. Admission leaves a quarantined record out of its counts, and an incoming record that a quarantined record holds up is deferred and never refused. (no vector: a host-only rule over stored copies)

A stored record whose bytes hash to its ID and do not parse is kept as inert, with a danger line, and is left out of the digest. Rendering goes on without it. (no vector: a host-only rule over stored copies)

## The records digest

The sync proof carries a digest of the host's set of records, and the coordinator computes the same value from the document and mark the host reports. The digest is the text `sha256:` followed by the 64 lower-case hexadecimal digits of a SHA-256 over these bytes, in order.

1. The IDs of the set sorted in ascending order as raw 32-byte values, each ID written as its 32 raw bytes and not as text, with no separator.
2. The number of IDs in the set, as an unsigned integer of 8 bytes in big-endian order.

The empty set is therefore the SHA-256 of 8 zero bytes. A set that holds the same ID twice MUST be refused with `DuplicateID`. (no vector: the corpus holds no digest cases)

The set holds every record that is stored for the host, with these conditions.

- It is for the tenant of the host's applied grants document, and its scope is `tenant` or `server:` followed by this host's name.
- Its bytes load and hash to its ID, and they parse in the namespace they were verified in.
- At least 1 key of its role in the applied grants document signed it. A record signed only by a key that has left the document leaves the digest, because the digest counts a record only by signers that the applied document holds, so that the coordinator computes the same set. A narrowing, agent or delegated record of that kind stays in force on a host that holds it. An owner record whose every signer left is not supported, so its clears and retires stop acting and its entries that touch admin access are skipped ("The owner exception"). After the narrowing key rotates, the coordinator consolidates that key's entries under the new key ("Consolidation"). It consolidates no record of another role, so the entries of one whose every signer left reach no host that did not already hold it, unless their role consolidates them under a key that it still holds.
- It is not spent by the mark.
- It is not retired by a retire that acts.

The verdict of the host's rules does not matter. A record that was refused, an owner record that is not supported, and a clear that arrived before its target are all in the set. The set does not depend on arrival order or on the host's verdict for the role's cap. A record that is for another server or tenant is not kept at all. A record that verifies and does not parse has no readable tenant or scope, so it is kept as inert and left out, and the coordinator refuses such a record at upload. (no vector: the corpus holds no digest cases)

A host that withholds or loses a revocation produces a digest that differs, so no sync verifies, and from v0.2 (#658) the stopped-sync drop fires after `routine_sync_hours` of the grants document (syncproof.md, "What a host checks"). The digest cannot catch a coordinator that withholds a record which reaches the host only through it, because the coordinator computes the digest from the records that it holds and signs the proof with its own sync key. A record that the owner pushes to the host (push.md) stays in the host's set, so a coordinator that withholds it makes the digests differ. A host reports the digest and the count of its set in its status.

## What a host verifies, in order

For each record that arrives, a host does the following in this order. A step that fails ends the work on that record, and a host MUST NOT parse a record before its signature has been checked. (no vector: the order of checks is not observable from a signed message)

1. It reads the object from its inbox, at most 64 KiB for a record, with at most 16 signatures, and it refuses 2 signatures from the same key before it hashes anything. (no vector: the framing around the object and its signatures is a host input, and the corpus holds signed messages only)
2. It selects the role and the key set from the namespace and the applied grants document, and verifies the signatures under those keys with the rules of sshsig.md. A signature by a key outside the set is ignored, as sshsig.md's rules for a list of signatures say, so a stray signature cannot refuse a record that keys of the set signed. A record that no key of the set signed well is refused and counted, and is not parsed. [vector: sshsig/refusal-untrusted-key-hash-sha384]
3. It parses the verified bytes in the type that the namespace selects, with the rules of canonical-form.md and of this file. [vector: bundle/revoke-owner-accept-every-entry-shape]
4. It admits the record, as the admission section says.
5. It keeps the record and its verdict in its set, and it keeps the copy with the most signatures when it has 2.
6. It renders the grants document minus the active entries, and it reports its records digest.

A host that cannot admit a record because the grants document it needs has not applied yet refuses the record and keeps it, and admits it again when a document that could change the refusal applies, as "Admission" says. (no vector: a host-only rule that needs a sequence of documents)

## Describing a record

A describer that shows the owner a record before a key signs it MUST name what each clear and each retire ends, and never only a record ID or a hash, because ending a revocation gives access back. For a clear, that's the entry that the reference names, and the description says that the clear also ends every entry that consolidates it ("Clears"). For a retire, it's every entry of the target record. Each entry is named by its fields, which are the key's fingerprint, or the CA with the serial, the ID, or the principal with the command for a line entry, and by its role, its scope and the words that its revocation ends. (no vector: what a describer shows, which no corpus case holds)

The describer takes each record that a clear or a retire names from its caller, which is the request of `sign-record` for a helper (signer.md), and holds it only when the SHA-256 of its bytes is the named ID ("The record ID"), so the caller can't swap in another record. When it doesn't hold a named record, or a reference's `index` is past the end of that record's `add`, the describer MUST refuse to show an approval for the record, because the owner would approve an end of revocation they can't see. (no vector: what a describer shows, which no corpus case holds)

## Refusals

A refusal names a reason, which is the corpus's `reason` code, the sentinel name without the `Err` prefix. The first 6 rows are the shared decoder's, described in canonical-form.md, and the other rows are specific to documents and records.

| Reason | When a host gives it |
|---|---|
| `NotCanonical` | The bytes of a record are not the canonical form of what they say, as canonical-form.md describes. [vector: bundle/grants-refuse-not-canonical] |
| `DuplicateKey` | An object of a record writes one key twice. [vector: bundle/grants-refuse-duplicate-key] |
| `UnknownField` | A record or an entry has a key that no field has, including a known name in another case. [vector: bundle/grants-refuse-unknown-field] |
| `MissingField` | A record lacks `tenant`, `role`, `scope` or `ts`, or a reference lacks `record` or `index`. [vector: bundle/grants-refuse-missing-field] |
| `FieldType` | A field has the wrong JSON type, and `null` is never a field's absent value. [vector: bundle/grants-refuse-wrong-type] |
| `Limit` | A record is over a size, depth, length or count cap, or its lists hold more than 1,000 elements in all. [vector: bundle/grants-refuse-over-a-cap] |
| `UnknownNamespace` | The namespace a message was verified in has no object type. A stored copy whose namespace is not a record's namespace gives it too. [vector: bundle/grants-refuse-unknown-namespace] |
| `Name` | A tenant, a scope, a role in the delegated namespace that is not `delegated:` followed by a delegation ID, a principal, a reserved account, a certificate ID or a forced command is outside its grammar. [vector: bundle/revoke-owner-refuse-bad-scope] |
| `Key` | A `key` or `ca` is not exactly 1 public key of an accepted type. [vector: bundle/revoke-owner-refuse-key-that-is-not-a-key] |
| `Invalid` | A record has no entries, has a `role` that does not match its owner, narrowing or agent namespace, has `clear` or `retire` outside an owner record, holds an entry of no legal shape, or holds a malformed reference or ID. [vector: bundle/revoke-owner-refuse-no-entries] |
| `Unsupported` | A caller asks the package to read an object of a kind that no namespace selects, or to make a record of a kind that is not a revocation. A message that has been verified never gives it, because its namespace selects the kind. (no vector: a corpus case is a signed message, whose kind is its namespace) |
| `Scope` | A record is for another tenant or server, is signed by no key of the role it names, or names what its role may not revoke. (no vector: admission needs the applied grants document) |
| `Quorum` | A record of a role other than the owner has no signature from its role's keys, or an owner record has none from an admin key. (no vector: admission needs the applied grants document) |
| `Cap` | A record would take its role past its cap on entries in force, or past a stored room, a safety net room or a total. (no vector: the checks need the records held) |
| `DuplicateID` | A set that the digest reads holds 1 ID twice. (no vector: the corpus holds no digest cases) |
| `Unloadable` | A stored record does not load, or its bytes are not what it was stored as, and the host must keep its previous generation. (no vector: a host-only rule over stored copies) |
| `HeldRefused` | The host already holds a copy of the record that it refused, and the candidate copy is no better. (no vector: a host-only rule over held records) |
| `IDMismatch` | A stored record's ID is not the hash of its bytes. (no vector: a host-only rule over stored copies) |
