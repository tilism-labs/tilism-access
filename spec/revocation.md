# Revocation records

A revocation record takes access away. A host applies 2 kinds of signed object, and this file describes the second: the grants document, which says who may log in, is in bundle.md, and a revocation record says that some of what the grants document allows is revoked. A record is signed on its own by a role that is allowed to revoke. The host keeps every record that passes its checks as a member of a set, and it renders the grants document minus every entry of the set that is still active. A revocation never changes or re-signs the grants document, records do not depend on one another, and a record that arrives bad, or that is withheld, cannot hold back any other. A stored copy that no longer loads holds the host at its previous generation until a copy that loads replaces it ("Stored copies that do not load").

The words in capitals that mark a requirement are used as README.md describes. The record is canonical JSON, so the rules of canonical-form.md apply to its bytes and its fields, and this file does not repeat them. The key lines, host names and other grammars that a record uses are the ones the grants document uses, and this file names the section of bundle.md that defines each.

The corpus holds 11 cases of records, 5 that parse and 6 that are refused for what the bytes say. It holds none for the checks that need the applied grants document, a clock or a store, which are admission, the caps, retires, expiry, rendering and the digest. A statement about those checks says so in its reference, and the reference implementation's own tests cover them.

## Roles, namespaces and signers

Every record is signed with a detached SSHSIG (sshsig.md) in a namespace that names the signer's role. The verifier fixes which keys may have signed from the namespace and the applied grants document before it parses anything, so the role of the signer never depends on what the record says about itself.

| Role string | Namespace | Signers | Keys come from |
|---|---|---|---|
| `owner` | `tlmaccess-revoke-owner` | admin keys, 1 or a quorum | `admin_keys` of the applied grants document |
| `narrowing` | `tlmaccess-revoke-narrowing` | the narrowing key | `narrowing_key` |
| `agent` | `tlmaccess-revoke-agent` | 1 of the owner's read keys, with no touch | `read_keys` |
| `delegated:<id>` | `tlmaccess-revoke-delegated` | 1 of the delegate's keys | `keys` of delegation `<id>`, which has the `cert` kind ("Admission", step 2) |

No v0.1 tool signs a delegated record, because the delegated approver is v0.2 ("The ApproverService schema" in proto.md), and a v0.1 host verifies one by these rules when it is handed one.

A record in the namespace of the owner, the narrowing key or an agent whose `role` is not the role of that namespace MUST be refused with `Invalid`. [vector: bundle/revoke-owner-refuse-role-of-another-namespace] A record in the delegated namespace MUST have a `role` that is `delegated:` followed by a delegation ID, which is 1 lower-case letter and then up to 31 lower-case letters, digits, underscores or hyphens, and any other role there, such as `owner`, MUST be refused with `Name`. (no vector: the corpus has no delegated record with a bad role) The decoder does not compare that ID with any delegation. Admission does, as "Admission" says. [vector: bundle/revoke-delegated-accept]

The role name `people` is reserved for a role with its own key in the policy, which no namespace names yet, so the rules above refuse it today. A record whose `role` is `people` MUST be refused with `Invalid` in the owner, narrowing and agent namespaces, and with `Name` in the delegated one. Its rules need a design pass, and this file gives none. (no vector: the corpus has no record with that role; pkg/bundle's decoder tests cover it)

A verified message in a namespace that has no object type MUST be refused. [vector: bundle/grants-refuse-unknown-namespace] The sync proof namespace, `tlmaccess-sync`, has an object type, which syncproof.md specifies.

## The record

A record is a JSON object of at most 64 KiB, with at most 6 levels of nesting, at most 20,000 values, and keys of at most 64 bytes and strings of at most 8 KiB as written. (no vector: the corpus has no record over a cap; pkg/bundle's tests hold the byte cap and the entries cap of a record)

### The revocation record object

| Field | Type | Presence | Limits | Meaning and what absent means |
|---|---|---|---|---|
| `tenant` | string | required | tenant ID | The tenant ID of the tenant the record is for (README.md, "Terms"). Admission compares it with the tenant of the applied grants document, so a record cannot be replayed into another tenant. |
| `role` | string | required | one of the role strings above | The role that signed, checked against the namespace. |
| `scope` | string | required | `tenant` or `server:<name>`, where `<name>` is a server name (bundle.md, "Grammars") | Where the record applies. `tenant` applies on every server of the tenant, including servers enrolled later. `server:<name>` applies on that server only. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | A Unix time in seconds. It is for status and audit, and no rule reads it. |
| `add` | array of entry objects | optional | at most 1,000 elements | The entries that revoke access. Absent means the record adds nothing, which only an owner record may do. |
| `clear` | array of reference objects | optional | at most 1,000 elements, owner only | A field of v0.1, which named entries of earlier records that stopped counting. A clear ends nothing from v0.2, and no v0.2 writer writes the field ("Evolving the format"). Absent means the record holds no clear. |
| `retire` | array of strings | optional | at most 1,000 elements, owner only, each a record ID | Records that the host drops, entries and all. Absent means the record retires nothing. |

A `tenant` that is not a tenant ID (README.md, "Terms") MUST be refused with `Name`, and so MUST a `scope` that is neither `tenant` nor `server:` followed by a server name. A server name has no upper-case letter, because a host matches it byte for byte and every server of a policy is named in lower case, so `server:Web1` would apply on no server and could still be read as `server:web1`. [vector: bundle/revoke-owner-refuse-bad-scope] (no vector for the upper-case rule: the corpus has no such record; internal/names' tests cover it) (no vector for the last-label rule of a host name: internal/names' tests cover it)

The 3 optional lists together hold at most 1,000 elements, and a record with none of them MUST be refused with `Invalid`. [vector: bundle/revoke-owner-refuse-no-entries] A record whose lists hold more than 1,000 elements in all MUST be refused with `Limit`. (no vector: the 3 lists are each capped at 1,000 by the decoder, which the corpus case for an over-long array in a grants document exercises, and no case holds a record that is over only in the sum)

A record of any role but the owner that has `clear` or `retire` MUST be refused with `Invalid`. [vector: bundle/revoke-narrowing-refuse-clear] Each element of `retire` MUST be a hash (bundle.md, "Grammars"), and one that is not MUST be refused with `Invalid`. (no vector: no case has a malformed retire element)

### Packing a list of narrowing entries

A list of narrowing entries is packed into records by 1 rule, so that 2 implementations build the same records, and so the same record IDs, from the same list.

1. The entries keep the order of the list, and none is sorted, dropped or repeated.
2. A record takes entries in turn until the next one would bring it past 65,536 bytes of canonical form, measured on the whole record with its `tenant`, `role`, `scope` and `ts`, and that entry starts the next record.
3. Every record has the same `tenant`, `scope` and `ts`.

An empty list MUST be refused with `Invalid`, an entry that is not a legal entry MUST be refused with the refusal its own rules give, which is `Invalid` for an entry of none of the 5 shapes, and an entry that does not fit a record on its own MUST be refused with `Limit`. Any of these packs nothing. (no vector: the corpus holds records, not the lists that produce them, and the reference implementation's own tests cover the packing) The cap of 1,000 elements cannot bind first, because the smallest legal entry is about 90 bytes, so 1,000 of them pass 65,536.

### The revocation entry object

An entry says what one record revokes. Exactly 1 of 5 shapes is legal, and the shape is decided by which of `key`, `ca`, `serial`, `id`, `principal` and `command` are present.

| Field | Type | Presence | Limits | Meaning and what absent means |
|---|---|---|---|---|
| `key` | string | optional | a key line | A public key to revoke. Present only in the key shape. |
| `ca` | string | optional | a key line | The CA whose certificates or lines the entry revokes. Present in every shape except the key shape. A CA is matched by the encoding of its key. |
| `serial` | string | optional | a decimal string from 1 to 2^64-1, with no sign and no leading zero | The serial of a certificate under `ca`. It is written as a string because a serial can pass 2^53-1. Absent means the entry is not a serial entry, and a serial of 0 cannot be written. |
| `id` | string | optional | 1 to 128 printable ASCII characters, none of them a space or `#` | The key ID of a certificate under `ca`. A KRL's text form ends a line at `#` and trims the space around an ID, so either would revoke another ID than the one named. |
| `principal` | string | optional | a principal (bundle.md, "Grammars") | A principal, under `ca`, to remove from every line of that CA. |
| `command` | string | optional | a bounded line's command (bundle.md, "Grammars"), not empty | With `principal`, the forced command that selects 1 kind of line. |
| `not_after` | integer | optional | an integer from 1 to 2^53-1 | A Unix time in seconds no earlier than the certificate's own expiry, which is the certificate's expiry when the writer knows it. Only a serial or an ID entry may carry it. Absent means the entry stays until an owner retires its record. |
| `of` | object | optional | a reference object | A field of v0.1, which named where a copy of an entry under a new key was first added. It changes nothing about the entry from v0.2, and no v0.2 writer writes it ("Evolving the format"). Absent means the entry holds no such reference. |

A principal whose local part is a reserved name (bundle.md, "Grammars") MUST be refused with `Name`. (no vector: no case has a reserved principal) A principal, a certificate ID or a forced command outside its grammar MUST be refused with `Name`. (no vector: no case has a malformed principal, ID or command)

The 5 shapes are these.

| Shape | Fields present | What it revokes |
|---|---|---|
| key | `key` alone, and optionally `of` | The key and its FIDO twin, wherever the host uses them. The twin rule is in "What the active entries take away". |
| serial | `ca`, `serial`, optionally `not_after` and `of` | The certificate of that serial under the CA. |
| ID | `ca`, `id`, optionally `not_after` and `of` | Every certificate of that key ID under the CA. |
| principal | `ca`, `principal`, optionally `of` | Every line of the CA that names the principal, on every account, so renaming an account cannot escape it. |
| line | `ca`, `principal`, `command`, optionally `of` | Every line of the CA that gives the principal that forced command, whatever its other options. |

An entry that fits none of the shapes MUST be refused with `Invalid`. That covers an entry with a `key` and anything but `of`, an entry with neither `key` nor `ca`, an entry under a CA with none or more than 1 of `serial`, `id` and `principal`, a `command` without a `principal`, and a `not_after` on a principal or line entry. [vector: bundle/revoke-owner-refuse-entry-that-is-a-key-and-a-ca] A `not_after` that is negative MUST be refused with `Invalid`. (no vector: no case has a negative expiry)

A `key` and a `ca` each hold a key line, which bundle.md defines in "Key lines", together with the cases that break its 1 spelling. [vector: bundle/revoke-owner-accept-every-entry-shape] A `key` or `ca` that is not a key line MUST be refused with `Key`. [vector: bundle/revoke-owner-refuse-key-that-is-not-a-key]

A reference object appears inside `of` and as each element of `clear`.

### The entry reference object

| Field | Type | Presence | Limits | Meaning and what absent means |
|---|---|---|---|---|
| `record` | string | required | a hash (bundle.md, "Grammars") | The ID of the record that holds the entry. |
| `index` | unsigned integer | required | an integer from 0 to 999 | The position of the entry in that record's `add` array, counting from 0. |

A reference whose `record` is not a hash, or whose `index` is 1,000 or more, MUST be refused with `Invalid`. (no vector: no case has a malformed reference) A reference is checked for its form and not for whether the record or the entry exists. [vector: bundle/revoke-owner-accept-every-entry-shape]

### Example

This is the narrowing record of the corpus. It revokes the certificate with serial 1201 under the routine CA of the server `s2`, and the certificate expires at time 2,000,000,000.

```json
{"add":[{"ca":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdgsfYmcMZD3a+tGTeqmB9mlCbVJUpQZEBHCDDDSGrC k5","not_after":2000000000,"serial":"1201"}],"role":"narrowing","scope":"server:s2","tenant":"0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74","ts":1700000000}
```

## The record ID

The ID of a record is the text `sha256:` followed by the 64 lower-case hexadecimal digits of the SHA-256 of the record's canonical bytes, which are the bytes that were signed. The ID covers the object and not its signatures, so 2 copies of 1 record can carry different signatures and have 1 ID. A host MUST compute an ID from the exact bytes it verified, and MUST treat a stored copy whose bytes hash to another ID as unloadable. (no vector: a host-only rule over stored copies)

There is no sequence number and no chain. A record that repeats a record an owner retired is the same record and the same ID, so the retire ends it again, and a revocation that should count again needs a different `ts` to be a new record with an ID that no retire names. (no vector: a property of how IDs are built, which no corpus case isolates)

## Admission

A host admits a record after the signature has verified and the bytes have parsed ("What a host verifies, in order"). Admission reads the applied grants document, the records the host already holds and the host's time high-water mark. It takes these steps in order, and the first step that a record fails gives its refusal.

1. The record MUST be for this host. Its `tenant` MUST equal the tenant of the applied grants document, and its `scope` MUST be `tenant` or `server:` followed by this host's server name. Otherwise `Scope`, and the host does not keep the record at all. (no vector: admission needs the applied grants document, which the corpus does not hold)
2. The record's role MUST have keys in the applied grants document. A narrowing record needs a `narrowing_key`, and a delegated record needs a delegation of that ID whose scope has the `cert` kind. Otherwise `Scope`. (no vector: admission needs the applied grants document)
3. Every entry MUST be one the role may revoke ("What each role may revoke"). Otherwise `Scope`, except in an owner record ("The owner exception"). (no vector: admission needs the applied grants document)
4. The record MUST carry signatures from enough of the role's keys. Only distinct keys of the role's key set, as the applied grants document has it, count. Otherwise `Quorum`, except in an owner record ("The owner exception"). (no vector: admission needs the applied grants document)
5. The record MUST NOT take its role past its cap on entries in force ("Entries in force"). Otherwise `Cap`. (no vector: admission needs the records held and a clock)

A record that is refused has no effect on what the host renders. The host still counts a refused record in the digest of the sync proof, so a refusal cannot stall a sync, and it remembers the verdict. A refused record is not lost, because the host judges it again ("Judging a refused record again").

### Copies of 1 record

The same bytes can be signed in more than 1 namespace, and they parse in at most 1 of them, because a record whose role is not its namespace's is refused. So 1 ID can have a copy that parses and copies kept as inert. The room of a copy is the role that its namespace and signers select ("What is stored"). When the host holds a copy of an ID, or gets 2 copies of 1 ID in a round, it ranks them by these rules in order, and the first rule that separates 2 copies decides.

1. A copy that parses MUST rank above every inert copy of its ID, within a round and against a copy that the host holds. (no vector: host-only rules over held records) So an inert copy never replaces a parsed one, and an inert copy is never kept while a copy of its ID parses, in its round or held, even when the host keeps no copy of that ID, such as for a record that is spent or is for another server. Otherwise a signer could stop a record revoking by sending its bytes again in its own namespace.
2. Among copies that both parse or are both inert, the copy with more signatures from the role's keys by the current document ranks higher.
3. On a tie, a copy that the host holds stays.
4. Between 2 copies of 1 round, the copy whose namespace is lower bytewise ranks higher, and then the copy whose room is lower bytewise, so that 2 inert copies of a delegate that name different delegations do not fall to round order.

So what the host keeps does not depend on how often or in what order copies are sent. An inert copy that a held copy outranks or ties is `Stale` and is not kept, whatever the held copy's verdict, because the inert copy has no role whose refusal it could share. A better copy of a held record that the host kept active takes the held copy's verdict. A copy of a record that the host held and refused gets `HeldRefused` when it is no better. (no vector: host-only rules over held records)

### Judging a refused record again

On every newly applied grants document the host MUST judge again each record that it refused with `Scope` or `Quorum` whose refusal that document could change, so that a record that arrived before the agent, delegation or key that it needs takes effect when that document applies, and it MUST NOT demote an active record. (no vector: a host-only rule that needs a sequence of documents, which internal/host/apply's TestAnAgentRecordRefusedWithScopeIsAdmittedUnderTheFirstDocumentWhoseAgentHoldsTheKey, TestReadmissionJudgesOnlyTheRecordsWhoseRefusalTheDocumentCouldChange, TestAReadmissionJudgesEachCandidateOnceUnderTheDocumentThatItWaitsFor and TestReadmitCountsOnlyTheCarriedSignaturesThatVerifyUnderTheDocument hold)

A document could change a refusal when, compared with the document that last refused the record, it does either of these.

- It gives the record's role another key set, a delegation that is added or removed included.
- It says otherwise of what the role's rule in "What each role may revoke" reads of the record's entries. For the narrowing key that is whether a CA is the routine CA. For a delegate it is whether a CA is the delegation's own. For a read key it is whether a key is an agent's, whether an ID is an agent's name, and whether that ID's CA is the routine CA or a delegation's.

The judgment follows these rules.

1. **What is judged.** Every record whose refusal the document could change is judged, with no bound, and no other is. A record that a document refuses with `Cap` is not judged again, since a role's key holder could otherwise fill the store with records that every document makes the host judge. A record of the owner is not judged again, because its verdict follows from each document anyway ("The owner exception"). A record that no key of its namespace's roles signed is not kept (step 2 of "What a host verifies, in order"), so it is never judged.
2. **Which document judges.** The host judges a record under the newly applied document and never under the document before it, since a key that was an agent's there may be an admin key now. Only a document that applies forward is newly applied, and a revert is not, so a record refused while the reverted document ran, or still waiting for its judgment when the revert landed, waits for the next document that applies forward. A document is newly applied once it is live, before the login probe judges it, so a record admitted under a widening that the probe then refuses stays active after the revert. That only revokes more, and render never lets such a record revoke an admin key or a break-glass key.
3. **Which signatures count.** A refusal with `Quorum` counts the record's signatures from the role's key set, which a later document can change, so it is judged again as a refusal with `Scope` is. A later document that gives the role the key of any signature that the kept copy carries admits the record, whether that key verified when the host kept the record, such as a key that moves into the delegation that the record names, or no role held it then. The host verifies again, under the document that judges the record and with both verifiers, each signature that the copy carries by a key of the record's namespace in that document that is not already one of its signers. A signature that does not verify counts for nothing and refuses nothing. The stored signers stay the ones that verified when the host kept the record, so the digest counts the record by them until the host keeps a better copy, and a host never reports a record in its digest that a coordinator counting only its stored signers leaves out.
4. **The verdict.** The host admits the record under the first newly applied document where its role's rules hold, so an agent that comes back with a key that an agent record revoked while the key was no agent's stays revoked. Each judgment keeps its own verdict.
5. **When.** The host judges the candidates after the records that arrived in the same run are judged and rendered, so a flood cannot delay a new record. Where a document's judgment is unfinished when the next one applies, in a run that applies 2 documents or after a run whose judgment failed, it is finished while that document is still applied, so the run's records are judged under it and rendered with the next document before the judgment goes on. A new record that the earlier document refuses with `Scope` or `Quorum` keeps that document's basis, so the next document's judgment judges it again when the next document changes that basis.
6. **After a crash or a failed write.** A crash or a failed write leaves the rest of a document's records for the next run, which judges them under the same document while it is applied, in ID order after the last batch that it judged. A document that applies forward before then finishes that judgment first, while the earlier document is still applied. A flood can delay new records in 1 case, a crash between a document's render and its record. The next run then finishes the earlier judgment before it reads its inbox, so a flood that the earlier document makes candidates by changing its role's keys or the routine CA delays that run's records. That delay ends on its own, because the judgment keeps its progress. A record that a judgment which fails again, or a crash between the 2 records, leaves unreached is judged under the newer document when the newer one could change its refusal, and the host's status gets a danger line that names the earlier document.

So a flood of refused records that a role's key holder signs costs a host 1 read of each under a document that leaves that role and what its rule reads as they were, an agent change judges again only the read keys' records that name that agent, and a flood refused with `Quorum` costs nothing under a document that leaves the role's key set as it was.

### Order within a batch

The cap on entries in force depends on what the host held when a record came, so 2 hosts that receive the same records in another order can refuse different ones. A host that admits several records at once can make its verdicts independent of the order of the batch by deciding them in ascending order of record ID, each counting toward the next.

### The owner exception

An owner record that at least 1 admin key signed is never refused for its entries or for too few signatures. The host keeps it with the verdict that it is not supported, which this file calls refused. A record that is not supported has no retire that acts, its entries that touch admin access are skipped when rendering, and its other entries still revoke, because dropping a revocation would widen access. An owner record that no admin key signed is refused with `Quorum`, or with `Scope` when the first problem is an entry the owner cannot revoke. (no vector: admission needs the applied grants document)

An owner record is supported when every entry is one the owner may revoke by the grants document and the record has at least as many signatures as its most demanding entry needs. This verdict follows from the record and the grants document alone, so the host and the coordinator compute the same one in any arrival order. The host computes it again against each new grants document and never from the document the record arrived under. (no vector: a host-only rule that needs the applied document)

### Admission by the policy

The coordinator and the routine CA hold no host's grants document, so they judge a record by the tenant's policy head. They read from it the keys of each role and `admin_threshold`, and apply steps 2 to 4 of "Admission" and the owner exception with those keys in place of the applied grants document's. The record's `tenant` MUST be the head's, or it is refused with `Scope`. The head says nothing of a server's accounts, so no principal reaches admin access by it. Neither judges step 5, which needs the records held and a clock, so a host can still refuse a record that they accept. (no vector: the check needs a policy head; pkg/policydoc's tests compare its verdicts with a host's under the same keys)

The coordinator keeps a verdict for each record under the tenant's policy heads. It admits a record under the first head where its role's rules hold, MUST NOT demote an admitted record when a later head drops its signer or narrows its delegation, and judges a record again only as "Judging a refused record again" says for a host, which means only a record refused with `Scope` or `Quorum` whose refusal the new head could change. A coordinator MUST NOT revoke less than a host does, so when it judges whether an agent is revoked on a server, it also counts each record refused with `Scope` or `Quorum` that the server's applied grants document admits, and that verdict belongs to that document and MUST NOT be stored. A record that a host admitted under an earlier applied grants document, and that the head and the current applied grants document both refuse, for example after a rotation, stays in force on that host, which never demotes it, and is not counted by the coordinator. The host still refuses the login it revokes, so only the coordinator's advisory view of the agent differs. (no vector: the coordinator's verdicts need a sequence of heads and the records held, which the coordinator's own tests cover in access-coordinator #136 and #131)

The coordinator judges a record for 1 server under that server's stored grants head and not by the policy head, with steps 1 to 4 of "Admission" and the owner exception as that server's host applies them (proto.md, `PostRecords`). (no vector: pkg/policydoc's tests run the host's rules over a record for 1 server)

The routine CA admits a record of either scope. For an ask on a host, it counts the records that step 1 of "Admission" would admit on that host, and applies their retires and expiry as "What the active entries take away" says. A retire of a record that holds an entry on a principal that a host treats as admin therefore acts at the CA with 1 signature, while that host still needs `admin_threshold` and enforces it. The CA cannot tell an admin principal, so it does not refuse an owner record with 1 signature that adds an entry on one, and that record's retires of records whose entries each need 1 signature act at the CA while the host keeps the record as refused. Its signer could retire those records alone on every host, so this widens nothing. (no vector: the CA applies the records; internal/ca's tests cover each rule)

The routine CA reads the records by full passes of `GetRecords` (proto.md) and admits each under the head that it judges by, so a record whose signer has left the head stops counting at the CA, as on a host that the head enrols. It keeps its set of records by these rules. (no vector: the CA reads the records; internal/ca's tests cover each rule)

1. Before it judges an ask, it reads a pass when its set is of another head or more than 30 seconds old.
2. It judges only by a set read under that head in the last 120 seconds.
3. After a failed pass no new pass starts for 5 seconds, and meanwhile the old set judges while it is under 120 seconds old.
4. A pass whose record IDs do not ascend, or that passes the host total of "What is stored", fails and leaves the set that the CA had.

Expiry at the CA reads a high-water mark of the time that never falls, which each ask raises to the CA's clock but not past 10 minutes after the ask's `ts`, even for the repost of a stored certificate. The ceiling keeps an ask whose `ts` is far behind the clock from raising the mark to that clock. It does not guard against a clock that runs fast, because step 5 of "Admission" accepts a `ts` that matches that clock, and an agent that signs one raises the mark to it. (no vector: the CA reads the records; internal/ca's tests cover each rule)

## What each role may revoke

The roles differ in which entries they may add and in how many signatures an entry needs. A signature counts only when its key is one of the role's keys in the applied grants document, and each distinct key counts once.

An entry touches admin access when its CA is an admin key, or when its principal is an admin principal of any account, or when the account part of its principal is the root account or the break-glass account of the grants document.

| Role | May add | Signatures needed |
|---|---|---|
| `owner` | A key entry, except a key that is an admin key or a break-glass key. Any certificate entry under the routine CA, an admin key or a key of a delegation that signs certificates. Never a line entry under an admin key, because an admin key has no bounded lines. | `admin_threshold` for an entry that touches admin access, and 1 for every other entry. A record needs the most that any of its entries needs. |
| `narrowing` | Serial, ID, principal and line entries under the routine CA only. A serial entry carries `not_after`. | 1 |
| `agent` | A key entry that equals a key of any agent in the grants document, and an ID entry whose `id` is the name of an agent, under the routine CA or a delegation's CA. | 1 |
| `delegated:<id>` | Serial and ID entries under a CA that is a key of delegation `<id>`, and nothing else. | 1 |

The owner MUST NOT revoke an admin key or a break-glass key with a record, because those leave only through a grants document that meets the quorum. (no vector: admission needs the applied grants document) An owner entry under a CA that the applied grants document does not hold removes no line while that is so, because the host trusts no certificate of that CA, and it acts again under a document that holds the CA ("What the active entries take away"). Under the owner exception its record is kept unsupported. A narrowing serial entry without `not_after` MUST be refused with `Scope`. (no vector: admission needs the applied grants document) A read key MUST be able to revoke only the entries in the table, so that a read key cannot reach an admin certificate whatever an agent is called. (no vector: admission needs the applied grants document) An agent record whose entry names a key or a name that no agent of the grants document has is refused with `Scope` and kept, and the host judges it again under each newly applied document that could change that refusal ("Judging a refused record again").

Entries are held to the document at each use. A host MUST compute how many signatures an entry needs from the grants document it runs now, and never from the one the record arrived under, so a document that raises `admin_threshold` also raises what ends an entry that is already held. (no vector: a host-only rule that needs a sequence of documents)

## Retires

A retire is how a revocation ends. Only an owner record has `retire` ("The revocation record object"). Each element names a record by ID. A retire that acts takes its target out of the host's set, so that the target's entries stop counting, and the host MAY drop the target's bytes. (no vector: a host-only rule over held records) The coordinator keeps the bytes and serves the target again if the retire stops acting, and both sides reconcile through the digest. A retire of an ID that arrives later applies when it arrives.

A retire acts while all of these hold. (no vector: a host-only rule over held records)

1. Its own record is in the host's set and is supported ("The owner exception").
2. Its record's signatures meet the price of the target. The price is the largest number of signatures that any entry of the target needs by the current document ("What each role may revoke"), and at least 1. So ending a revocation on admin access needs the quorum that adding it needed.
3. The target holds no retire. A record that holds a retire MUST NOT be retired, so that an owner cannot cut away the retire that removed something else. (no vector: a host-only rule over held records)

The host recomputes which retires act on every newly applied grants document, and a retire whose signatures no longer meet the price stops acting. (no vector: a host-only rule that needs a sequence of documents)

A retire names a record and not a value, so a later revocation of the same certificate, in a record with another ID, stays in force. Restoring access is always an explicit owner action. To end some entries of a record and keep the rest, the owner retires the record and signs a new record that holds the entries to keep. A stale grants document cannot undo a revocation, because a grants document carries none.

## Expiry and the clock

An entry stops counting when its `not_after` is present and the host's time high-water mark is more than 7 days, which is 604,800 seconds, after it. The comparison is strict, so an entry whose mark is exactly 7 days after `not_after` still counts. (no vector: the rule needs a clock)

The host keeps a high-water mark of the time it has seen, in its own state, and it MUST NOT let the mark decrease. Every rule in this file that reads the time reads the mark and not the wall clock, so moving the clock back revives nothing. The week of grace covers a wrong host clock and a certificate expiry that was signed in advance. A host whose applied document has sync keys MUST NOT raise the mark past the `ts` of the latest sync proof it verified plus 10 minutes, so that a clock that runs fast once cannot spend every record for good, and so that its reports stay within the coordinator's bound on `time_mark` (hostreport.md, "What the coordinator checks", rule 2). Such a host that has verified no proof yet does not raise the mark at all. (no vector: the rule needs a clock)

An entry with no `not_after` stays until an owner retires its record. A writer that revokes a login certificate whose expiry it can't prove, such as one that a coordinator left out of a listing, writes its own clock plus 90,000 seconds. No login certificate outlives that, because each lifetime is at most 86,400 seconds (policydoc.md), which leaves 3,600 seconds for a start that a CA set ahead of the writer's clock, and the week of grace above covers a clock that is wrong by more. A writer MUST NOT write a `not_after` earlier than the certificate's expiry, because the entry would stop counting while the certificate still logs in. (no vector: a rule of the writer, which needs a clock) The record's ID stays in the host's set while the record is live, whether or not its entries still count.

A record is spent when all of these hold. (no vector: the rule needs a clock)

1. It has at least 1 `add` entry.
2. Every entry carries `not_after`, and each is more than 7 days past the mark.
3. It holds no retire and no clear. A record that holds a retire is never spent, because dropping it would bring back what it ended, and a record that holds a clear is never spent, so that every version keeps the same records digest ("Evolving the format").

A spent record leaves the host's set and the coordinator's set, and the host and the coordinator both MUST use the one mark that the host put in the report that carried the proof's nonce, so that they drop the same records. (no vector: the rule needs a clock)

A host MAY decline to keep a record that is already spent, when it arrives, by the mark of the last report the host sent. It answers such a record as accepted, raises no danger line, and leaves it out of its set. The record revokes nothing, and the coordinator drops it by that same mark, so the 2 digests still agree. A record that is spent only by a later mark is kept until a report carries that mark. (no vector: the rule needs a clock)

The coordinator MAY delete a record from its store only once the record is spent for every host that the tenant's stored policy head lists, each by that host's mark. A host that the head does not list counts for nothing (hostreport.md, "What the coordinator checks", rule 8), and when the head lists no host the coordinator deletes no record, so that a record for a certificate that is still valid never goes while no host can judge it. (no vector: needs coordinator state)

## Removing a key that signs records

A host counts a record in its digest, and a host that does not hold it yet keeps it, only while a key of the record's role in the applied grants document signed it ("The records digest", and step 2 of "What a host verifies, in order"). An owner record is supported, and each of its retires acts, only while it has as many signatures by admin keys of the applied grants document as its entries and the retire's target need ("The owner exception", "Retires"). The routine CA counts by the policy head in the same way ("Admission by the policy"). So a change that drops a key that signs records changes what that key's records do, and the owner decides which of them go on.

A change from `head` to `next` drops a key that signs records when `head` lists a key in `admin_keys`, `read_keys` or `narrowing_key` that `next` does not list in the same field in the same encoding. A rewrite of a key as its FIDO twin drops the key, because a verifier trusts a key by its exact encoding (sshsig.md, "Verifying 1 signature", step 4), so `next` counts none of the signatures that the old encoding made.

A key dropped from a delegation's `keys` has no step in v0.2. A delegation of 1 key needs none, because the delegate's entries are under that key, which leaves with it, and an entry under a key that the grants document does not hold removes no line ("What the active entries take away"). A delegation of more keys is the exception: a record that the dropped key signed can hold an entry under a key that stays, and that entry reaches no server enrolled after the change.

### The 2 cases

A record that a dropped key signed keeps full support under `next` when keys of its role in `next` signed it, at least 1 and as many as its most demanding entry and the price of each target of its retires need by `next` ("Retires", step 2). Otherwise it is in 1 of these 2 cases, and its entries and retires lapse as its case says.

1. **No signer left.** No key of its role in `next` signed it. It reaches no server enrolled under `next`, and it stops counting at the routine CA. A host that holds it keeps its entries in force, except that an owner record of this case is not supported there once `next` applies, so its entries that touch admin access are skipped and its retires stop acting. Every entry and retire of it lapses. A record of 1 server already reaches that server, so for it the lapse matters on a host of that server that loses its store and on a server of that name enrolled later.
2. **Below its need.** Keys of its role in `next` signed it, but fewer than its entries or the price of a target of its retires need. Only an owner record can be in this case, and only when `next` has an `admin_threshold` above 1, because every other need is 1 signature. It still reaches every server, where once `next` applies its entries that touch admin access are skipped when it has fewer signatures than they need, and each retire whose price it no longer meets stops acting, every retire when the record is not supported ("The owner exception"). Those lapse, the target of a retire that stops acting counts again, and its other entries still act.

### What the owner's tool does

The owner's tool carries a dropped key's records only when `head` and `next` both have an `admin_threshold` of 1, which every v0.1 account has. Every entry and retire then needs 1 signature, so a record that 1 admin key signs carries each of them, and every listed record is of case 1. Above 1 the tool carries nothing, because 1 signature would promote revocations that a thief signed short of the quorum, and the owner re-issues what they want in owner records with the quorum's signatures. [vector: signer/sign-publish-refuse-carry-record-pair-at-threshold-2]

1. It reads the tenant's records from the coordinator (`ListRecords`, proto.md) and takes each one that carries a signature by a dropped key that verifies in the namespace of that key's role (sshsig.md) and that is in 1 of the 2 cases by `next`. It skips a record that is spent by the device's clock ("Expiry and the clock"), and it skips a record on each server where a retire acting under `head` ended it ("Retires"), and on each server that only `next` holds that the scope of a retire naming it covers, when that retire acted under `head`, or is one of a listed record and meets conditions 1 and 3 of "Retires" there by `next`'s grants document with its own signer counted, whether or not its record keeps a signer under `next`, because the owner or the dropped key has already ended those, and a carried retire names the original and not its carried copy, so a record that such a retire ended on every server of its scope is skipped. It reads `ListRecords` in 1 streaming pass, page after page in ascending ID order with each page at most 524,288 bytes (proto.md, the paging rule of "The `OwnerService` service"), and keeps of each page only what this step, the description and the request need, so that a flooded room need not fit in its memory at once. A record that a retire of a listed record names can come before that retire, because an ID is a hash and the coordinator gives the owner no read of 1 record by its ID, so when the pass went past such a record the tool lists once more for those records alone. (no vector: a rule of the owner's tool, which the client's tests are to cover) Every device that signs the change takes this step for its own description.
2. At an `admin_threshold` of 1, it carries each entry and retire of those records that meets both of these conditions. It judges them on each server by that server's grants documents, which hold the admin principals that the policy does not ("Admission by the policy"). It judges a server that `head` holds when it has that server's grants document of `head` whose run passes step 6 of `follow` (signer.md, "`follow`"), and, when the helper takes the records in `sign-publish`, sends the helper that document as a base, which such a helper keeps (signer.md, "The dropped keys' records"). The tool checks step 6 itself: the run's first document is an owner document of the tenant that at least `head`'s `admin_threshold` of `head`'s admin keys signed, and each later document of the run is held to the one before it as `bundle.md`, "Version, chain and hash", holds a walk over documents applied in the past. (no vector: a rule of the owner's tool, which the client's tests are to cover) It judges a server that only `next` holds when the change carries its bundle. Any other server, such as one whose host key the coordinator does not hold yet, or, when the helper takes the records in `sign-publish`, one whose base does not fit 1 call of `follow`, is out of the carry, as a server that only `head` holds is, so the tool and the helper judge the same servers. [vector: signer/sign-publish-accept-carry-listed-record-entry-and-retire-pairs] [vector: signer/sign-publish-refuse-carry-tenant-pair-base-missing] When the records go through `sign-record` instead, which checks no carry, the tool judges by the documents that it holds whose run passes step 6. (no vector: a rule of the owner's tool, which the client's tests are to cover)
   1. It acted under `head` on each server of its record's scope that `head` and `next` both hold. An entry acted when its record's role may revoke it there and render did not skip it ("What each role may revoke", "What the active entries take away"), judged by the grants document alone and entry by entry. A host refuses a whole record of a role other than the owner for 1 entry outside that role, and a host never demotes a record that it admitted ("Judging a refused record again"), so the carry can make act an entry of a record that a host refused for another entry, which the role could have revoked alone. An entry past its `not_after` and the 7 days of grace by the device's clock ("Expiry and the clock") is not carried, and the helper does not judge expiry, so a skew between their clocks can't refuse an honest pair. The tool judges by the grants document alone because the tool can't see a host's `Cap` verdicts. So a carried entry that a host refused with `Cap` acts there for the first time, and when the dropped key is the narrowing key the description says that the carry can make entries act that a host refused for its cap. The same holds for an entry of a record that a host refused with `Scope` for another of its entries, and when the dropped key is a read key or the narrowing key the description says that the carry can make act a revocation of that role that never took effect. A retire acted when the 3 conditions of "Retires" held. On each server of its record's scope that `next` holds, render would also not skip an entry by `next`'s grants document, judged with its original role, so a change that makes a principal an admin principal, or adds a server where it is one, does not move an entry of the narrowing key onto admin access. [vector: signer/sign-publish-refuse-carry-entry-on-principal-bundle-makes-admin] A server that only `next` holds is judged by that test and condition 2 alone, since nothing acted there under `head`. So the carry makes no revocation act under `next` that render skipped. A later version that makes a carried entry's principal an admin principal, or adds a server where it is one, makes the entry act there while the `admin_threshold` is 1, as any owner entry does, because the entry is the owner's from then on. A retire whose target the coordinator does not serve is not carried, because the coordinator deletes only a spent record ("What is stored"), and the description lists it as such and never headlines it.
   2. The owner's row of "What each role may revoke" admits it by `next` on each server of its scope that `next` holds. That leaves out, for example, an entry under a CA that `next` does not hold as `routine_ca`, which revokes nothing under `next`.
3. It describes the change as the last paragraph of this section says, and of each entry and retire that it does not carry it says which condition of step 2 fails, or that a threshold is above 1, and of a record that step 1 skips on a server that only `next` holds it names the retire that skips it there, which stays so when the owner drops that retire in step 4.
4. The owner keeps every carried entry and retire by default, so an owner with nothing to decide approves the change as it is. The description offers to drop them all in 1 step, because a key is often dropped after it was stolen, and a thief's revocations, such as one of the routine CA, would otherwise go on under the owner's signature. It also lets the owner drop single ones. The tool MUST NOT sign again an entry or a retire that step 2 does not carry or that the owner dropped. (no vector: a rule of the owner's tool, which the client's tests are to cover)
5. It signs each kept entry again with the same fields except `of`, and each kept retire with the same target, in new owner records of the scope of the record that held it, or of each server where step 1 takes it and step 2 judges it when step 1 or step 2 leaves a server of that scope out, except that a server that only `head` holds does not narrow a record of tenant scope, which no longer reaches it under `next`. So a carried record never reaches a server that no one judged and never acts again where a retire ended it. [vector: signer/sign-publish-accept-carry-server-pair-for-listed-entry-with-of] Step 2 carries nothing of a record whose scope has no server that it judges. Such a narrowed record's entries then stop on every server enrolled later as well, which the description headlines. (no vector: a rule of the owner's tool, which the client's tests are to cover) Each new record has as its `ts` the device's clock when it signs, and not the `ts` of a listed record, so that no carried record has a listed record's ID ("The record ID"). (no vector: a rule of the owner's tool, which the client's tests are to cover) It packs a scope's kept entries and its kept retires into records of their own, each group in as few records as the limits of "The record" allow, so no carried entry is in a record that holds a retire, which can't be retired ("Retires", step 3). [vector: signer/sign-publish-accept-carry-listed-record-entry-and-retire-pairs] [vector: signer/sign-publish-refuse-carry-pair-holds-add-and-retire]
6. Each record holds 1 signature, by an admin key that signs the change and is in both `head` and `next`. It verifies under both, so the coordinator takes it before the publish and a server enrolled under `next` counts it. (no vector: a rule of the owner's tool, which the client's tests are to cover)
7. The tool MUST post the records (`PostRecords`, proto.md) before it publishes `next`, so that no server enrolled under `next` misses them. A retry of the change posts the records that it signed before and signs no new ones, so that a retry adds no copies. When the coordinator refuses a record, the tool stops before the publish and shows the headlines of what that record carried, and the owner can publish with those records dropped, so that no publish lets lapse what its approval showed as kept. (no vector: a rule of the owner's tool, which the client's tests are to cover)

Step 6 has no key when every admin key that signs the change is one that it drops or adds, as when the owner replaces their only device ("Following the head", check 5, policydoc.md). A record posted before the publish would then have no signer that `next` holds, because the coordinator verifies an owner's upload under the head's keys (proto.md, `PostRecords`) and counts a stored copy only by the keys that verified then ("The records digest"). So each record holds 1 signature by the change's signer that `next` holds, and the device that completes the change posts it right after the publish, in the same run. Until then a server enrolled under `next` lacks it, and a post that fails leaves its entries and retires to their case, which the tool reports for the owner to re-issue. (no vector: a rule of the owner's tool, which the client's tests are to cover)

A helper that takes the dropped keys' records in `sign-publish` signs them under the change's 1 approval (signer.md, "The dropped keys' records"), which covers each change at an `admin_threshold` of 1 that the helper's signature completes, a rotation of the narrowing key included. A helper without that kind of chunk, a request past the helper's floor of 16,777,216 bytes after the pair (signer.md, "The batches"), and a publish whose host certificates `sign-host-certs` signed each cost 1 approval for each record (signer.md, "Answers" and "A publish that `sign-host-certs` approved"). A FIDO key signs 1 object for each touch, so it costs 1 more touch for each record.

When the change's `sign-publish` request, with the dropped keys' records, passes the helper's floor of 16,777,216 bytes after the pair, the description of the change says so in a headline before any other line, and recommends that the owner drop the carried entries and retires in the 1 step of step 4 and re-issue what they want of them in owner records of their own. Neither the tool nor the helper cuts anything from the carry by itself, so a thief who floods a dropped key's records can't use the floor to make the owner's revocations lapse. The narrowing key's records and their carried copies are left out of that size, and the headline recommends dropping only the other keys' carried entries and retires, because the honest carry of the narrowing key is the coordinator's own volume, which passes the floor as the paragraph on its rotation below says. The owner's tool shows this headline before it asks a helper, because a helper may refuse a request past its floor before any prompt (signer.md, "The batches"). (no vector: what a describer shows, which no corpus case holds)

A dropped key that leaked can add no entry or retire to the records that the owner signs again, because the owner's signature covers all that they hold. A coordinator MUST NOT sign narrowing records that copy a dropped key's entries, because the owner decides which of them go on. (no vector: a rule of the coordinator's narrowing key, which the coordinator's tests are to cover)

When the owner's tool retires a record that it signed by these steps, the retire MUST also name each original record whose entries that record carries, that holds no retire and that the coordinator still serves, so that 1 retire ends both on a host that still holds the original. An original that holds a retire can't be retired ("Retires", step 3), so its entries stay in force on a host that holds it, as they did before the change, and a record of carried retires can't be retired either. Any device finds the originals by content: each record of the owner, narrowing or agent role that the coordinator serves, that no key of its role in the current policy signed, whose scope is the carried record's or the tenant, and at least 1 of whose entries is one of the carried record's with the same fields except `of`. An original's entries can be split across several carried records, or partly left out, so 1 shared entry is enough. A record that is no original, such as an older owner record of a key dropped before with an entry in common, can match too, and the retire then ends its other entries on a host that holds it, which the describer shows before the owner approves. The describer shows the original's entries that the retire also ends there ("Describing a record"). (no vector: a rule of the owner's tool, which the client's tests are to cover)

A rotation of the narrowing key is the largest case that the owner sees. Its records are all of case 1, and the coordinator holds up to 40,000 of their entries for each server ("What is stored"), which the coordinator signed and the owner never read. The carried records count in the owner room of records that meet `admin_threshold`, which holds as many entries, so a full carry can fill that room at the coordinator, and the owner's later records in it are then refused with `Cap`. A `sign-publish` request holds those entries twice, in the listed records and in the carried ones, and 40,000 entries take about 5 MB, because a narrowing entry names its CA by the key line and takes about 125 bytes. So a full carry for 2 servers or more passes the helper's floor and costs 1 approval for each record. The description says when the carried entries for 1 server alone reach 40,000, the size of that room, because the owner's later records there are then refused with `Cap`. It counts only the carried entries, because a helper can't see how full the room already is.

A description of a change that drops a key that signs records MUST list each record that its caller supplies as a dropped key's and that is in 1 of the 2 cases by `next`, with its case, every entry that still counts by the describer's clock, the 7 days of grace of "Expiry and the clock" included, and every retire. It names an entry as "Describing a record" does, and a retire by the entries that it ends when the caller supplies the target, held by its hash ("The record ID"), and by the target's ID otherwise. It MUST say what each case does to what lapses, which entries and retires the owner's records sign again, and which of the rest acted under `head`, which the owner can re-issue with the quorum, so that every device that signs the change sees what it lets lapse. Before any other line of the change but the floor's headline above and the count headline below, it MUST headline each entry that acted under `head` and that lapses by its case, in the form "<who> regains <what> on <servers> when this publishes", naming the principal, the certificate or the key and the servers or the scope where its revocation stops, because each one gives access back and must never be 1 line among many. Several headlines are joined in 1 line by `; `, in the order of the records as the caller supplies them, which for a helper is the order of the request's entries, and entry by entry within a record, so that every device shows the same text. When there are more than 16 headlines of entries that lapse, those of the form "may regain" below included, 1 count headline leads them on a line of its own, after the floor's headline if there is one, in the form "<N> revocations that only <fingerprint> signed stop when this publishes, giving back access to <M> principals, certificates or keys on <servers>", so that a flood of them shows its size first. The headlines still follow it in their joined line, in the same order and before any other line of the change, so that each entry is still headlined. <N> counts the headlines, those of the form "may regain" below included, which warns of more than lapses and never of less, <M> counts the principals, certificates and keys that they name, each once, and <servers> names each server or scope that they name, once, in the order of first naming. <fingerprint> is the fingerprint of the dropped key that signed the headlined records, or the fingerprint of each such dropped key, joined by ` or ` in the order in which the headlined records first carry their signatures, and the count headline leaves out "only" when a headlined record is of case 2, which keys of `next` also signed. A headline holds no line separator, because every field that it names is printable ASCII, by the grammars of `bundle.md` and the table of "The revocation entry object", so the joined line stays 1 line. When step 5 narrows a record of tenant scope to the servers that it judged, the headline of each of its entries names the servers that step 2 left out, if any, and every server enrolled later, and so does the line of each of its retires that stops acting. A retire that acted under `head` and stops acting gets its own line, "<who> loses <what> again on <servers>", and no headline. An entry or a retire that never acted under `head` is listed as such and never headlined. The describer judges what acted as step 2 of "What the owner's tool does" does, by the grants documents that its caller supplies, and on a server whose document of `head` it lacks, or that step 2 leaves out and `next` holds, it headlines an entry as "<who> may regain <what> on <servers>" and never offers it for re-issue there, so that it never leaves out a headline and never offers a thief's entry as one that acted. Every device's describer shows these lines the same way, the Mac and the iPhone included. It MUST show a supplied record only when a signature by a dropped key over the record's bytes verifies in the namespace of that key's role, so that a caller can't show a revocation that the dropped key never signed. When its caller supplies no record, the description says that the dropped key's revocations, if it signed any, can stop reaching servers enrolled after the change and stop acting on admin access and in their retires. (no vector: what a describer shows, which no corpus case holds)

## Limits

A role has a cap on its entries in force on 1 server, and the host and the coordinator also bound what they store. The owner has no cap on entries in force, because refusing a lost-device revocation would be worse than a large revocation list. What a host and a coordinator store still bounds the owner's records, so an owner record past its room is refused with `Cap`, whether or not it meets `admin_threshold` ("What is stored").

### Entries in force

An entry is in force when it is in a record that is not retired and it has not expired. A host MUST refuse with `Cap` a record that would take its role past the cap for entries in force, counting the held records, except the records of a role other than the owner that the host refused, the records admitted before it in the same batch, and the record itself. (no vector: admission needs the records held and a clock)

| Role | Cap on entries in force per server |
|---|---|
| `narrowing` | 20,000 |
| `agent` | 5,000, for all read keys together |
| `delegated:<id>` | 5,000 for each delegation |
| `owner` | none |

Duplicates count, and so does an entry that holds `of`, as any other entry does. The cap is a verdict on the record and it depends on arrival order. The host keeps a record it refused for its cap and counts it in the digest, and it does not judge it again ("Judging a refused record again").

### What is stored

Each role has a room per server for the records the host keeps. The rooms are the records of each non-owner role, the owner records that meet `admin_threshold`, and the owner records that do not, which 1 stolen admin key can sign. The 2 owner rooms are held to the narrowing key's numbers, so the quorum can always retire a flood from 1 key. A record's room is fixed by the admin keys that signed it when it was first kept. The entries counted are every element of `add` and of `clear`, raw, whatever the verdict.

| Check | Where it applies | Entries | Records | Bytes |
|---|---|---|---|---|
| Stored room | The coordinator, at upload | 2 times the role's cap | 2 times the role's cap | 32 MiB |
| Safety net room | The host | 4 times the role's cap | 4 times the role's cap | 64 MiB |
| Server total | The coordinator | none | 200,000 | 192 MiB |
| Host total | The host | none | 250,000 | 256 MiB |

For the owner, the cap in this table is the narrowing key's, 20,000. The totals count every record held for the server, whatever the signer's current trust, that is neither spent nor retired. A record of an agent, and an owner record that meets `admin_threshold`, are outside both totals, so a flood from other roles cannot block an agent revocation or the quorum. The coordinator's total also leaves out owner records with no `add`, which only free room. A record that would pass the stored room or a total is refused with `Cap` at upload, and a record that would pass the host's safety net or total is not kept and raises a danger line in the host's status. (no vector: the checks need the records held)

The host keeps every record that verifies up to these numbers and never evicts one, so its set does not depend on arrival order. A record that a host posts from its own outbox is accepted whatever the coordinator's stored room and server total, because the host already holds it and both digests cover it, and it is refused only past the host's own safety net or total, which the host would not keep (proto.md, `PostRecords`).

A record kept as inert counts as 1 record and its bytes in the room that its namespace and the keys that signed it select, as any record of that namespace and those signers would, and in the host total unless that room is outside it. It counts no entries, because an inert record is never rendered and its entries are unknown, and the entry numbers bound what a host renders. An honest coordinator refuses such a record at upload, so only a signer that sends one past the coordinator fills its own room with it. (no vector: the checks need the records held)

## What the active entries take away

The host renders the applied grants document minus every active entry. The entries that count are those in the host's set whose record is not retired and not refused, and whose `not_after` has not passed by the mark. Records that the host refused for a non-owner reason are left out of rendering, and an owner record that is not supported contributes its entries but no retire.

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
- At least 1 key of its role in the applied grants document signed it. A record signed only by a key that has left the document leaves the digest, because the digest counts a record only by signers that the applied document holds, so that the coordinator computes the same set. A narrowing, agent or delegated record of that kind stays in force on a host that holds it. An owner record whose every signer left is not supported, so its retires stop acting and its entries that touch admin access are skipped ("The owner exception"). The entries of a record whose every signer left reach no host that did not already hold it, unless the owner signs them again ("Removing a key that signs records", case 1).
- It is not spent by the mark.
- It is not retired by a retire that acts.

The verdict of the host's rules does not matter. A record that was refused and an owner record that is not supported are both in the set. The set does not depend on arrival order or on the host's verdict for the role's cap. A record that is for another server or tenant is not kept at all. A record that verifies and does not parse has no readable tenant or scope, so it is kept as inert and left out, and the coordinator refuses such a record at upload. (no vector: the corpus holds no digest cases)

A host that withholds or loses a revocation produces a digest that differs, so no sync verifies, and from v0.2 (#658) the stopped-sync drop fires once the host no longer counts as synced (syncproof.md, "When a host counts as synced"). The digest cannot catch a coordinator that withholds a record which reaches the host only through it, because the coordinator computes the digest from the records that it holds and signs the proof with its own sync key. A record that the owner pushes to the host (push.md) stays in the host's set, so a coordinator that withholds it makes the digests differ. A host reports the digest and the count of its set in its status.

## What a host verifies, in order

For each record that arrives, a host takes these steps in this order. A step that fails ends the work on that record, and a host MUST NOT parse a record before its signature has been checked. (no vector: the order of checks is not observable from a signed message)

1. It reads the object from its inbox, at most 64 KiB for a record, with at most 16 signatures, and it refuses 2 signatures from the same key before it hashes anything. (no vector: the framing around the object and its signatures is a host input, and the corpus holds signed messages only)
2. It selects the role and the key set from the namespace and the applied grants document, and verifies the signatures under those keys with the rules of sshsig.md. A signature by a key outside the set is ignored, as sshsig.md's rules for a list of signatures say, so a stray signature cannot refuse a record that keys of the set signed. A record that no key of the set signed well is refused with the reason that sshsig.md gives, and it is neither parsed nor kept. [vector: sshsig/refusal-untrusted-key-hash-sha384]
3. It parses the verified bytes in the type that the namespace selects, with the rules of canonical-form.md and of this file. A record whose bytes do not parse is kept as inert ("Stored copies that do not load"). [vector: bundle/revoke-owner-accept-every-entry-shape]
4. It admits the record ("Admission").
5. It keeps the record and its verdict in its set, and it keeps the better copy when it has 2 ("Copies of 1 record").
6. It renders the grants document minus the active entries, and it reports its records digest.

A host that cannot admit a record because the grants document it needs has not applied yet refuses the record and keeps it, and judges it again when a document that could change the refusal applies ("Judging a refused record again"). (no vector: a host-only rule that needs a sequence of documents)

## Describing a record

A describer that shows the owner a record before a key signs it MUST name what each retire ends, and never only a record ID or a hash, because ending a revocation gives access back. That is every entry of the target record, each named by its fields, which are the key's fingerprint, or the CA with the serial, the ID, or the principal with the command for a line entry, and by its role, its scope and the words that its revocation ends. (no vector: what a describer shows, which no corpus case holds)

The describer takes each record that a retire names from its caller, which is the request of `sign-record` or `sign-publish` for a helper (signer.md), and holds it only when the SHA-256 of its bytes is the named ID ("The record ID"), so the caller can't swap in another record. When it doesn't hold a named record, the describer MUST refuse to show an approval for the record, because the owner would approve an end of revocation they can't see. (no vector: what a describer shows, which no corpus case holds)

A describer MUST refuse to show an approval for a record that holds `clear` or an entry with `of`, so that no owner device signs a field that has no effect from v0.2 ("Evolving the format"). (no vector: what a describer shows, which no corpus case holds)

## Evolving the format

A reader refuses an unknown field, so a new field of a record ships to every reader before any writer writes it, and a change that a reader would read differently is a new namespace. `clear` and `of` are the 1 exception, because v0.2 gives these 2 fields of v0.1 no effect.

A reader MUST accept `clear` and `of`, with the form and the refusals that "The record" gives them, because hosts and coordinators hold v0.1 records that carry them, and a stored record that stopped parsing would be kept as inert and stop revoking ("Stored copies that do not load"). [vector: bundle/revoke-owner-accept-every-entry-shape] [vector: bundle/revoke-narrowing-refuse-clear] A clear ends no entry, and an entry that holds `of` revokes and counts as it would without it. (no vector: a host-only rule over held records) From v0.2 a writer MUST NOT write either field, and the describer rule of "Describing a record" keeps an owner device from signing one. (no vector: a rule of a writer, which the client's and the coordinator's tests are to cover)

The new reading of old bytes keeps in force every revocation that v0.1 kept, except in the 2 ways that the list below names. The cap effect lasts until the `of` copies expire or the owner retires the old key's records, and the retire price needs a record that holds a clear, which no v0.1 tool wrote. That is why it needs no new namespace, and sshsig.md names it as the 1 exception to its rule that a namespace keeps 1 meaning ("Evolving the format"). These are its effects on records that v0.1 wrote.

- An entry that a v0.1 clear ended counts again, and an owner who wants it gone retires its record ("Retires").
- A retire of a record that holds a clear acts at the price of the target's entries, without the higher price that v0.1 asked of it. So such a target can stop counting with fewer signatures than v0.1 needed.
- A record that holds a clear is still never spent ("Expiry and the clock"), so the records digest of a v0.1 host and a v0.2 coordinator stay the same set.
- A v0.1 host that has not upgraded still applies its clears, and still asks more of a retire whose target holds a clear. So it revokes less than a v0.2 coordinator and routine CA, which only refuse more, and a retire that acts from v0.2 and not on that host leaves its target in that host's digest and not in the coordinator's, which stops that host's syncs until it upgrades.
- A host that held a narrowing record across a v0.1 rotation of the narrowing key also holds the coordinator's copy of each entry, under `of`. It counts both toward the narrowing cap, so it can refuse a new narrowing record with `Cap` sooner than v0.1 did, until the copies expire or the owner retires the old key's records.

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
| `Key` | A `key` or `ca` is not a key line. [vector: bundle/revoke-owner-refuse-key-that-is-not-a-key] |
| `Invalid` | A record has no entries, has a `role` that does not match its owner, narrowing or agent namespace, has `clear` or `retire` outside an owner record, holds an entry of no legal shape, or holds a malformed reference or ID. [vector: bundle/revoke-owner-refuse-no-entries] |
| `Unsupported` | A caller asks the package to read an object of a kind that no namespace selects, or to make a record of a kind that is not a revocation. A message that has been verified never gives it, because its namespace selects the kind. (no vector: a corpus case is a signed message, whose kind is its namespace) |
| `Scope` | A record is for another tenant or server, is signed by no key of the role it names, or names what its role may not revoke. (no vector: admission needs the applied grants document) |
| `Quorum` | A record of a role other than the owner has no signature from its role's keys, or an owner record has none from an admin key. (no vector: admission needs the applied grants document) |
| `Cap` | A record would take its role past its cap on entries in force, or past a stored room, a safety net room or a total. (no vector: the checks need the records held) |
| `DuplicateID` | A set that the digest reads holds 1 ID twice. (no vector: the corpus holds no digest cases) |
| `Unloadable` | A stored record does not load, or its bytes are not what it was stored as, so the host keeps its previous generation. (no vector: a host-only rule over stored copies) |
| `HeldRefused` | The host already holds a copy of the record that it refused, and the candidate copy is no better. (no vector: a host-only rule over held records) |
| `IDMismatch` | A stored record's ID is not the hash of its bytes. (no vector: a host-only rule over stored copies) |

The verification of a signature also gives the refusals of sshsig.md, among them `UntrustedKey` for a record that no key of its namespace's key set signed.

## Security considerations

This file assumes an attacker who holds 1 key of a role that signs records, such as a stolen owner device, the narrowing key or a read key, a hostile coordinator, a hostile delegate, and an attacker on the network who can drop, reorder and replay records.

- The namespace and the applied grants document fix the signer's role before a byte is parsed, and a record whose role is not its namespace's is refused. So a key of 1 role can't sign as another, and the same bytes sent in another namespace never rank above the copy that parses.
- Each role may add only the entries of its row in "What each role may revoke". Render skips an entry that names an admin key or a break-glass key whoever signed it, and an entry on admin access unless the owner's quorum signed it. So a read key, the narrowing key or a delegate can take away only routine and delegated access, and no key short of the quorum can lock the owner out of admin access.
- The ID is the hash of the signed bytes, and a host keeps every record that verifies up to its rooms and never evicts one. So a replay is the same record, arrival order changes no set, and a record that arrives bad holds back no other.
- A host never demotes an admitted record, judges a refused one again under each document that could change its refusal, and holds rendering at its previous generation while a stored copy does not load. So a revert, a rotation or a lost file never widens access.
- A host keeps its time mark from falling and, with sync keys, from passing the last proof by more than 10 minutes. So moving a clock revives no entry, and a fast clock spends no record for good.
- The digest of the host's set is in every sync proof. So a host that withholds or loses a record stops verifying syncs.
- A retire that ends a revocation needs what its target's entries need, and a describer names every entry that it ends. So a stolen owner device short of the quorum can't give back admin access, and no owner device ends a revocation that the owner can't see.
- A change that drops a key that signs records lists to every device that signs it each of that key's records that loses support, with its case, its entries and its retires. When both documents have an `admin_threshold` of 1, the owner's tool signs again, with 1 admin key that signs the change, each entry and retire that acted under `head`, unless the owner drops it, and above 1 it signs none. So no revocation lapses and no retire stops acting unseen, the carry makes no revocation act under `next` that render skipped, and the owner drops a stolen key's revocations, such as one of the routine CA, in 1 step.

These remain open. The digest can't catch a coordinator that withholds a record which reaches the host only through it, and only the owner's push or the owner comparing the host's digest with their own records shows it. A role's key holder can fill that role's rooms, and the owner's quorum then retires the flood. A coordinator that withholds a dropped key's records from `ListRecords` keeps the owner from keeping them, so they act as their case says, as they would if the owner dropped them, and a `tilism` that an attacker controls can leave a listed record out of the request, which the helper then never shows. Above an `admin_threshold` of 1, every entry and retire of a dropped key's record that loses support lapses unless the owner re-issues it with the quorum. When no signer of the change is in both documents, a carried record reaches a server enrolled under `next` only once the owner's tool posts it after the publish. A key dropped from a delegation of more than 1 key leaves its records out of servers enrolled later, and v0.2 has no step that keeps them.
