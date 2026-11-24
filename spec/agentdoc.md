# The agent's documents

An agent signs 2 documents with its own key. The request asks the owner to approve a certificate, and the ask tells the CA to issue the certificate that was approved. A new agent is added with 2 more. The owner signs the invite, which lets 1 new key join, and the new agent signs the join, which brings its key, with the invite's key as well as its own. This file describes the 4 documents, how a reader verifies them, and the rules that readers apply to them. It also describes the seal, which is no signed document and carries each owner device's reveal nonce to that device, and the join token, which the owner carries to the new agent. The pairing code that the owner types to approve the agent is pairing.md's. pairing.md's device invite, which adds a new owner device, is built on the invite, the join, the seal and the join token of this file, and the rules of this file that it cites hold for it. How the documents travel is in proto.md, as the payload of a `Signed` message, or of an `Entry` for the join, which has 2 signatures.

The words in capitals that mark a requirement are used as README.md describes. A document is canonical JSON, so the rules of canonical-form.md apply to its bytes and its fields, and this file does not repeat them. The corpus has no family for these documents, so every requirement below ends with a reason and no vector.

## Signer and namespace

An agent signs a request and an ask with a detached SSHSIG (sshsig.md) by the key in the `key` of its agent object in the policy document (policydoc.md). The namespace is the kind of the document. The invite and the join have other signers, which their sections give.

| Namespace | Document | Read by |
|---|---|---|
| `tlmaccess-agent-request` | the request | the coordinator, which stores it, and then the owner's tool and, from v0.2, a delegate |
| `tlmaccess-cert-ask` | the ask | the CA |
| `tlmaccess-agent-invite` | the invite | the coordinator, which stores it, and then the owner's device |
| `tlmaccess-agent-join` | the join | the coordinator, which stores it, and then the owner's device |

### Verifying a document

A reader verifies a request, an ask or an invite by the steps below. The join has 2 signatures and its own steps ("The rules of the join"). The inputs are the bytes and the signature exactly as the reader received them, the policy that the reader has verified, and the values that it expects, which it knows from the call or from its own state. The section of each document names the key that step 2 uses and the values that step 5 compares. A reader MUST accept a document only when every step passes, MUST run step 1 before step 2, and MUST NOT read the document before step 2 has passed. (no vector: the corpus holds no agent document) A document that fails more than 1 of steps 3 to 5 may be refused with the refusal of any of them.

1. **Size.** The bytes are at most the cap of the document's kind, which its section gives. Otherwise `Limit`. The check comes before the signature, because verification hashes the whole message.
2. **Signature.** The signature verifies over the bytes as received, in the namespace of the document's kind, under the key that the document's section names, taken from the reader's verified policy and never from the document. Otherwise the reason that sshsig.md gives, such as `UntrustedKey` for a key that the section does not name, `Namespace` or `BadSignature`. The namespace check is what refuses a request that is presented as an ask, so a certificate is never issued for a request that nobody approved.
3. **Form.** The verified bytes are in canonical form and decode as the document's object. Otherwise `NotCanonical` or another refusal of canonical-form.md. The reader keeps the bytes as it received them, and verifies over those bytes. [vector: bundle/grants-refuse-not-canonical]
4. **Fields.** Each field meets the rules of the document's section. Otherwise the refusal that the rule names.
5. **Scope.** The document's `tenant`, and for a request and an ask its `agent`, are the ones that the reader expects. Otherwise `Scope`, because the key of one agent would otherwise sign a document that names another and inherit that agent's grants. The tenant that a reader expects is the tenant ID that it holds (README.md, "Terms").

For a request and an ask, the key of step 2 is the `key` of the agent object, in the verified policy, of the agent that the reader expects. The reader picks that agent from the call or from its own state, and never from the `agent` field, which it has not read at step 2. The CA answers every refusal of an ask's signature or decoding as `UntrustedKey` (proto.md, "CAService refusals").

The decoder reads the document alone. What compares it with the policy, the clock or a store is the reader's, and each section lists it.

## The request

The request is the agent's statement of what it asks and why. It is a document of its own and not the call that carries it. The call token authenticates the call to the coordinator for 5 minutes (readauth.md), and the request is what the owner's tool or a delegate verifies later from storage, under the agent's key in its own copy of the policy, and checks every field against.

### The request object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `account` | string | required | account name grammar | The account on `host` that the certificate logs in to. |
| `agent` | string | required | agent name grammar: an account name other than `owner` and `owner-login` (policydoc.md rule 11) | The agent that asks, which is the name of its agent object in the policy. |
| `ci_token` | string | optional | 1 to 256 bytes of ASCII letters, digits, `-`, `_` and `.` | The job token of the CI system that the agent runs in, for a check that the owner's approver makes against that system. Absent means the agent has none, and the field is never written empty. |
| `command` | string | optional | policydoc.md's Command grammar, 1 to 200 bytes | The command that the certificate is forced to. Absent means the certificate forces none. |
| `host` | string | required | policydoc.md's lower-case host name, at most 64 bytes | The server that the certificate is for. |
| `id` | string | required | 32 lower-case hexadecimal digits | 16 random bytes that the agent chose, which name the request. |
| `reason` | string | required | 1 to 500 bytes of printable text | Why the agent asks, in its own words, for the owner to read. |
| `tenant` | string | required | a UUID of 36 bytes, in the spelling of readauth.md's audience | The tenant that the agent belongs to, so that a coordinator that serves 2 tenants cannot give the document of one to the other. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the agent signed. |
| `ttl_s` | unsigned integer | required | an integer from 60 to 86,400 | The lifetime of the certificate, in seconds, which is policydoc.md's range for a lifetime. |

The document is at most 2,048 bytes, and a reader MUST refuse one over it with `Limit`. (no vector: the corpus holds no agent document) The largest legal request has every text at its cap written with every character escaped, and every number at its cap, and it is 1,982 bytes.

### The rules of the request

- A `tenant`, an `agent`, a `host`, an `account` or a `command` outside its grammar MUST be refused with `Name`. (no vector: the corpus holds no agent document) An `id` that is not 32 lower-case hexadecimal digits, a `ttl_s` outside 60 to 86,400, a `reason` that is not 1 to 500 bytes of printable text, and a `ci_token` that is not 1 to 256 bytes of ASCII letters, digits, `-`, `_` and `.` MUST be refused with `Invalid`. (no vector: the corpus holds no agent document)
- The `ci_token` is signed with the rest of the request, so a reader that verified the request has the token that the agent wrote. A token is a secret for as long as its CI system honours it, so a reader MUST NOT write it to a log or to the text of an error, and a refusal of a bad token MUST name the rule and MUST NOT repeat the token. (no vector: needs a reader's log; pkg/agentdoc's refusal table holds the refusal that does not repeat the token) A longer token, such as a signed JWT, does not fit the limit above and needs a change of the format.
- The coordinator verifies a request by "Verifying a document", and the tenant and the agent that it expects at step 5 are those of the call. The caller is the agent whose key made the call token.
- The coordinator MUST refuse a request whose `ts` is outside the clock window ("The clock window") with `Window`. (no vector: needs a clock)
- The coordinator MUST keep each `id` that it has accepted for the tenant until the request's `ts` is more than 330 seconds behind its clock, even after the request is deleted, which is the 300 seconds of the window and the 30 seconds of skew, so that a deleted request cannot be stored again while it can still pass the window. (no vector: needs coordinator state) It MUST answer a retry of the same bytes with success and store nothing new, so that a response that was lost costs the agent nothing. (no vector: needs coordinator state) The answer MUST carry the request's current state, which is `approved`, `denied` or `expired` for a request that is no longer pending, and never `pending` for one of those, so that the agent is not told to wait for a decision that has been made. (no vector: needs coordinator state) It MUST refuse a request that has a kept `id` and other bytes with `Invalid`. (no vector: needs coordinator state)
- The coordinator MUST refuse a request when the agent already has 10 pending ones with `Cap`, and it MUST check the count in the same step that stores the request, so that a stolen agent key cannot flood the owner's queue by racing. (no vector: needs coordinator state)
- The coordinator MUST NOT refuse a request because no grant covers it, because the owner may approve anything that the owner's own keys can sign. (no vector: needs coordinator state)
- A reader of a stored request is an owner's device or, from v0.2, a delegate. It MUST verify the request by "Verifying a document", under the key that the policy it has verified gives the agent that it expects, before it trusts any field. (no vector: needs the reader's policy) The coordinator's copy of a request is never evidence of it.
- A reader of a stored request MUST refuse one whose `ts` is outside the window of a stored request ("The clock window") with `Window`, because the coordinator's own check is not evidence to a reader that does not trust it. (no vector: needs the reader's clock) It MUST keep the `id` of every request that it has approved until that request's `ts` is more than 15 minutes behind its clock, because the request can be accepted until then, so that a request that it has approved is not approved again. (no vector: needs the reader's store) A denial needs no kept `id`, because it can only move a request toward no.
- A reader that shows a request to a person MUST render the fields of its approval screen from the decoded document, MUST show the `reason` as quoted text of the agent and never as a line of the screen, because printable text can still imitate the screen's own fields, and MUST show the `command` in full, with no cut and no folding of spaces. (no vector: needs the reader's screen)

### Example

```json
{"account":"deploy","agent":"agent-m","host":"s2","id":"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","reason":"rotate the logs of s2","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000000,"ttl_s":3600}
```

## The ask

The ask is what the agent sends the CA, once its request is approved, to get the certificate. It is 1 step, because the CA only makes outbound connections and a challenge would cost 2 round trips through the coordinator. The agent signs the ask, and the CA verifies it before it issues anything.

### The ask object

The ask has the fields of the request except `reason` and `ci_token`, with the same meaning and the same limits. It names the request's parameters and nothing else, because the CA judges them against the policy itself and the approval is not the CA's to read.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `account` | string | required | account name grammar | The account on `host` that the certificate logs in to. |
| `agent` | string | required | agent name grammar: an account name other than `owner` and `owner-login` (policydoc.md rule 11) | The agent that asks. |
| `command` | string | optional | policydoc.md's Command grammar, 1 to 200 bytes | The command that the certificate is forced to. Absent means the certificate forces none. |
| `host` | string | required | policydoc.md's lower-case host name, at most 64 bytes | The server that the certificate is for. |
| `id` | string | required | 32 lower-case hexadecimal digits | 16 random bytes that the agent chose. A new `id` is a new certificate. |
| `tenant` | string | required | a UUID of 36 bytes, in the spelling of readauth.md's audience | The tenant that the agent belongs to. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the agent signed. |
| `ttl_s` | unsigned integer | required | an integer from 60 to 86,400 | The lifetime of the certificate, in seconds. |

The document is at most 1,024 bytes, and a reader MUST refuse one over it with `Limit`. (no vector: the corpus holds no agent document) The largest legal ask is 700 bytes.

### The rules of the ask

- The grammar rules of the request apply to the fields of the ask, with the same refusals.
- The CA verifies an ask by "Verifying a document", and the tenant and the agent that it expects at step 5 are those that the call names.
- The CA MUST refuse an ask whose `ts` is outside the clock window ("The clock window") with `Window`. (no vector: needs a clock)
- The CA MUST keep each `id` that it has spent for as long as an ask with that `id` can still pass the window, which is until the ask's `ts` is more than 300 seconds behind its clock. (no vector: needs the CA's store and a clock) An ask can be signed up to 30 seconds ahead, so that is 330 seconds after the CA spends the `id`.
- The CA MUST answer a retry of the same bytes with the certificate that it already issued for the `id`, so that a response that was lost costs the agent nothing, unless the stored certificate no longer passes under the current head. The CA then refuses the retry as it would refuse a new ask, by checks 1 to 3, 6 and 7 of proto.md's "CAService refusals", so a revocation is `Revoked`, a narrowing is `Scope` and another change, such as a changed `from`, is `Invalid`. A retry skips the window check. (no vector: needs the CA's store) It MUST refuse an ask that has a spent `id` and other bytes with `Invalid`, and it MUST NOT issue a second certificate for 1 `id`. (no vector: needs the CA's store)
- The CA judges the parameters of the ask against the policy that it holds. That judgment is the CA's own, and this file does not describe it.

### Example

```json
{"account":"deploy","agent":"agent-m","command":"/usr/bin/uptime","host":"s2","id":"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000000,"ttl_s":3600}
```

## The invite

The invite is the owner's statement that the holder of a join token may bring 1 new agent key to the coordinator. The owner's tool makes a fresh `ssh-ed25519` key, the invite key, and puts its private half, the invite secret, in the join token and nowhere else. It draws 1 reveal nonce for each owner device that the seal goes to, writes the commitment to each in the invite's `commits` (pairing.md, "The invite flows"), signs the invite with an admin key of its policy, and seals each nonce to its device ("The seal"). The invite key signs only a join, and the coordinator accepts it for nothing but `JoinInvite` and `GetInvite` (proto.md).

### The invite object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `agent` | string | required | agent name grammar: an account name other than `owner` and `owner-login` (policydoc.md rule 11) | The name that the owner gives the agent, which the owner's publish gives its agent object. |
| `commits` | array of commit entry objects | required | 1 to 16, in ascending byte order of `device`, with no `device` twice | 1 entry for each entry of the invite's seal, in the seal's order, with the commitment to that device's reveal nonce. |
| `expires` | unsigned integer | required | an integer from `ts` + 1 to `ts` + 3,600, and at most 2^53-1 | The Unix time in seconds at which the invite stops working. |
| `invite_id` | string | required | 32 lower-case hexadecimal digits | 16 random bytes that the owner's tool chose, which name the invite. |
| `invite_key` | string | required | exactly 1 `ssh-ed25519` public key, in the spelling of bundle.md's section on key lines | The public half of the invite key. |
| `tenant` | string | required | a UUID of 36 bytes, in the spelling of readauth.md's audience | The tenant of the owner, so that a coordinator that serves 2 tenants cannot give the invite of one to the other. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the owner signed. |

The document is at most 4,096 bytes, and a reader MUST refuse one over it with `Limit`. (no vector: the corpus holds no agent document) The largest legal invite has the key line at the 1,024 bytes of a key line, 16 entries in `commits` with each `device` at 32 bytes, every other text at its cap and `expires` at its cap, and it is 3,192 bytes.

### The commit entry object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `commit` | string | required | 64 lower-case hexadecimal digits | The commitment of pairing.md's "The commitment" to the device's reveal nonce, with the flow `agent-invite`, which is `device-invite` in a device invite (pairing.md), the invite's `tenant` and `invite_id`, and an empty `extra`. |
| `device` | string | required | account name grammar | The `device` of the seal entry that carries the nonce. |

### The rules of the invite

- A reader verifies an invite by "Verifying a document". The key of step 2 is any 1 of the admin keys of the reader's verified policy, so a coordinator cannot make an invite of its own, and the value of step 5 is the tenant. The signature MUST be a detached SSHSIG in `tlmaccess-agent-invite`, and a reader refuses a signature by any other key with `UntrustedKey` and one in another namespace with `Namespace`. (no vector: the corpus holds no agent document) An invite asks for 1 signature and not `admin_threshold`, because it only names a key that the owner has still to publish: the agent exists when the owner's publish, which is signed to the threshold, adds the key to the policy.
- An owner's device that reads an invite from the coordinator MUST verify it under the admin keys of its own verified policy, so that it never takes the invite key or a commitment from the coordinator's word, and it verifies a join only against an invite that it verified so. (no vector: needs the owner's device)
- An agent holds no admin key when it joins, so it verifies no signature of the invite. It authenticates the invite's bytes by the `invite_hash` of its join token instead ("The agent's wait", step 1), and MAY decode bytes that hash to it before any signature is verified, which is the rule of policydoc.md for bytes whose hash a reader already trusts. (no vector: needs the agent's token) This is the 1 exception to step 2 of "Verifying a document".
- A `tenant`, an `agent` or a commit entry's `device` outside its grammar MUST be refused with `Name`. (no vector: the corpus holds no agent document) An `invite_id` that is not 32 lower-case hexadecimal digits, an `expires` that is not 1 to 3,600 seconds after `ts`, a `commit` that is not 64 lower-case hexadecimal digits, and `commits` that are empty, out of order or with a `device` twice MUST be refused with `Invalid`, and 17 entries or more with `Limit`. (no vector: the corpus holds no agent document) An `invite_key` that is not exactly 1 public key in its one spelling, or is not `ssh-ed25519`, MUST be refused with `Key`. (no vector: the corpus holds no agent document) The 3,600 seconds are the life of the server token, so a join token that is never used stops working within an hour whatever the owner's tool wrote.
- A device whose own read key has no `seal_key` in its verified head MUST NOT make an invite, and tells the owner that the device needs a seal key first. (no vector: needs the owner's device) The device keeps no copy of any E ("The rules of the seal"), so without a seal key the device that the owner is using could not approve its own invite, and the owner would have to finish on another device without being told.
- The device that makes an invite MUST write in `commits` 1 entry for each entry of the seal that it sends with the invite, with the same `device`, in the same order, each over the nonce that it seals to that device. (no vector: needs the owner's device)
- From v0.2 an invite without `commits` is refused with `MissingField`, which the decoder gives.
- The coordinator MUST refuse an invite whose `ts` is outside the clock window ("The clock window") with `Window`. (no vector: needs a clock)
- The coordinator MUST keep each `invite_id` for the tenant until the later of the invite's `expires` and 330 seconds after its `ts`, even after the invite is cancelled or approved, so that an invite that ended cannot be stored again. (no vector: needs coordinator state) The 330 are the 300 of the window and the 30 of skew, as the CA's rule for an ask's `id` keeps them, and they matter when `expires` is the earlier, because the bytes of a cancelled invite would otherwise pass the window again. It MUST answer a retry of the same bytes with success and the invite's current state, and store nothing new, and it MUST refuse an invite that has a kept `invite_id` and other bytes with `Invalid`. (no vector: needs coordinator state)
- The coordinator MUST accept a join only while the invite is `open`, so an invite is single use, and it MUST move the invite to `joined` in the step that stores the join, so that 2 concurrent joins cannot both be stored. (no vector: needs coordinator state) A join of other bytes than the stored join, for an invite that is no longer `open`, is refused with `Stale`, and a retry of the stored bytes answers with the state `joined` and stores nothing new, as proto.md says.
- The coordinator MUST move a `joined` invite to `cancelled`, in the step that refuses the call with `Stale`, when a join for it has other bytes than the stored join and a signature by the invite key that verifies over those bytes. (no vector: needs coordinator state) A second use of the join token shows that the token leaked, and the first join may be the attacker's, so the invite ends. `GetInvite` then answers `cancelled`, which tells the real agent that its join did not stand, and not `joined`, which it could not tell from a lost answer. The stored join stays, and the owner's device MUST NOT approve a join of a `cancelled` invite. (no vector: needs the owner's device)

### Example

This example is the invite of pairing.md's worked example of an agent invite, with 2 entries in `commits`.

```json
{"agent":"agent-m","commits":[{"commit":"730456d9225e77c25cfa995b15656a65376464cc23e42b054c17decef88820bb","device":"laptop"},{"commit":"9d8604c83d6528dadb18d0a7fe116db6cbde5d3ef6a7c4966dda32872f81041e","device":"phone"}],"expires":1700000900,"invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","invite_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000000}
```

## The join

The join is what the new agent says to bring its key to an open invite. It carries 2 detached SSHSIGs over the same bytes, in `tlmaccess-agent-join`. The invite key's shows that the agent holds the join token, and the signature by `agent_key` shows that it holds the key that it names. The join is the one document of this file whose reader takes a key from the document, and that is why its verifier checks the first signature before it reads the second key.

### The join object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `agent_key` | string | required | exactly 1 public key, of any type that a key line may have, in the spelling of bundle.md's section on key lines, with no comment | The new public key of the agent. The joiner chooses it, and the owner's device may show text beside the code, so a comment is refused. |
| `invite_id` | string | required | 32 lower-case hexadecimal digits | The `invite_id` of the invite that the join is for. |
| `tenant` | string | required | a UUID of 36 bytes, in the spelling of readauth.md's audience | The tenant of the invite. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the agent signed. |

The document is at most 2,048 bytes, and a reader MUST refuse one over it with `Limit`. (no vector: the corpus holds no agent document) The largest legal join has the key line at the 1,024 bytes of a key line, which with no comment only an RSA key of 5,912 bits reaches, and it is 1,157 bytes.

### The rules of the join

A verifier of a join, which is the coordinator or the owner's device, takes as inputs the bytes and the signatures exactly as it received them, and an invite that it stored and verified ("The rules of the invite"). It MUST accept a join only when every step below passes, MUST run step 1 before step 2, MUST NOT read the join before step 2 has passed, and MUST run step 4 before step 5. (no vector: the corpus holds no agent document)

1. **Size.** The bytes are at most 2,048. Otherwise `Limit`.
2. **The invite key's signature.** A signature by the invite key verifies over the bytes in `tlmaccess-agent-join`. The verifier takes the invite key from the invite, and never from the join, which carries none. Otherwise the reason that sshsig.md gives.
3. **Form and fields.** The bytes that step 2 verified are in canonical form, and each field meets the rules below. Otherwise the refusal of canonical-form.md, or the one that the rule names.
4. **Scope.** The join's `tenant` and `invite_id` are the invite's. Otherwise `Scope`.
5. **Both signatures.** Over the same bytes that step 2 verified, signatures in `tlmaccess-agent-join` by 2 distinct keys verify, which are the invite key and the `agent_key` that step 3 read. A signature by a key that is neither is not counted, and the signatures are in either order. A join with only 1 of the 2 is refused with `Quorum`, and so is one whose `agent_key` is the invite key, which is refused with `DuplicateSigner` instead when both signatures are by that key, because a join that the token alone could sign would prove nothing about the agent. A signature in another namespace is refused with `Namespace`.

The rules of the fields:

- A `tenant` outside its grammar MUST be refused with `Name`, an `invite_id` that is not 32 lower-case hexadecimal digits with `Invalid`, and an `agent_key` that is not exactly 1 public key in its one spelling, or that has a comment, with `Key`. (no vector: the corpus holds no agent document)

The rules of the coordinator:

- The coordinator MUST verify the join by the steps above before it stores the join, and MUST store the join with both signatures, so that the owner's device can verify them again. (no vector: needs coordinator state) It MUST refuse a join whose `ts` is outside the clock window ("The clock window") with `Window`, and MUST NOT accept one after the invite's `expires`. (no vector: needs coordinator state and a clock)

### Example

```json
{"agent_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJBz8g7VLfCGYsRWPew5e59PHeU5aXZSom0cXvU6lR24","invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000100}
```

### Approving a join

An owner's device approves a join by the steps below, which are the approver's side of pairing.md's invite flows. Every owner device that has an entry in the invite's seal can approve, the device that made the invite included. Its inputs are the invite, the join and the reveals that `GetInvite` returns, its own verified policy, its clock, its seal key and its pins, the name that the owner gives for the agent, and the code that the owner types. It MUST NOT sign the publish of step 9 unless steps 1 to 8 have passed. (no vector: needs the owner's device)

1. **The invite.** The device verifies the invite under the admin keys of its own verified policy ("The rules of the invite").
2. **1 open invite for the name.** Approving names the agent: the owner gives the device the agent's name, and the device MUST refuse to approve when the tenant holds more than 1 open invite for that name, an open invite being one in `INVITE_STATE_OPEN` or `INVITE_STATE_JOINED`, which it reads from `ListInvites`. (no vector: needs the owner's device) Any device can approve any invite, so without the rule a coordinator could serve invite j where the owner means invite i, and the device would ask for the code of j's agent. With it, the coordinator has to hide invite i as well, and the pairing code still binds the key that the device approves to the agent that shows the code.
3. **The join.** The device MUST verify both signatures of the stored join document against the invite of step 1 ("The rules of the join") before it asks the owner for the pairing code. (no vector: needs the owner's device)
4. **The time.** The device MUST NOT reveal, or ask for the code, once `expires` has passed on its own clock. (no vector: needs the owner's device and a clock)
5. **Its nonce.** The device opens its own entry of the seal ("Opening a seal"), which gives it its reveal nonce E. No device holds E by any other path.
6. **The pin.** The device pins the join of step 3 by pairing.md's rule of the pin. A pin of this invite for another join is refused with `Pinned`.
7. **Reveal.** The device sends E with `RevealInvite` (proto.md). When the first of the invite's reveals is another device's, the agent shows that device's code, so the device tells the owner to approve on the device that the reveal names, and stops without cancelling.
8. **The code.** The device computes the code of pairing.md with the flow `agent-invite`, its own `device`, the `agent_key` of the join of step 3 and E, and reads what the owner types by pairing.md's "Reading a typed code" and "The rules of every flow", which keep the code off its screen and end the run on the 3rd well-formed code that differs, with `Mismatch`. The device then MUST refuse to approve the join and MUST cancel the invite with `CancelInvite`. (no vector: needs the owner's device)
9. **The approval.** The approval is the owner's publish that adds `agent_key` to the policy as the key of the agent that the invite names. No separate approval document exists, and the namespace `tlmaccess-agent-invite-approval` is reserved and never signed (sshsig.md), so that it can't be given another meaning. The coordinator moves the invite to `approved` when its stored policy head holds the key, as proto.md's invite states say.

A coordinator that swaps the key in the stored join changes the code that the device computes at step 8, and a join that an attacker made first has a code that the agent does not show, so each ends in a mismatch.

### The agent's wait

After its join is stored, the agent waits for a reveal by the steps below, which are the joiner's side of pairing.md's invite flows. Its inputs are its join token, its own join and key, its clock and what `GetInvite` returns. It MUST NOT show a code that these steps did not compute. (no vector: needs the agent's state)

1. **The invite.** The agent takes the invite's bytes from `GetInvite`, refuses bytes over 4,096 with `Limit`, and refuses bytes whose SHA-256 is not the token's `invite_hash` with `Chain`. It then decodes them and refuses an invite whose `tenant` or `invite_id` is not the token's with `Scope`. It reads `commits` and `expires` from those bytes.
2. **The end.** The wait ends at `expires` plus 30 seconds on the agent's clock, or when `GetInvite` refuses the invite key, which the coordinator does after `expires` on its own clock. The agent then says that the join did not complete and shows no code. A state of `INVITE_STATE_CANCELLED` ends it the same way.
3. **The reveal.** The agent takes the first reveal whose nonce meets the commitment, in `commits`, of the device that the reveal names, by pairing.md's rule of the reveal that a joiner takes. A reveal before it that does not meet one is refused with `Commit`, and the agent stops with no code.
4. **The code.** The agent computes the code with the flow `agent-invite`, the `device` of that reveal, its own `agent_key` and the reveal's nonce, and shows it with that device's name, as "type this on laptop".

### The pairing code

The code that the agent shows and the owner types is pairing.md's, with the flow `agent-invite`. pairing.md's worked example of an agent invite uses the invite and the join examples of this file.

The v0.1 code is retired. It was the first 5 bytes of SHA-256 over the 25 bytes of `tlmaccess-pairing-code-v1`, the invite secret and the wire encoding of `agent_key`, with no framing, in the same base32. A v0.2 device MUST NOT compute or accept it, because a holder of a leaked join token who learns the agent's code can grind a key with the same code offline (access#884). (no vector: needs the owner's device) Its label stays reserved (sshsig.md).

## The seal

Sealing and opening are v0.2 (access#265). The format, its checks and the coordinator's storage of a seal are built, and no v0.1 device seals anything or opens a seal.

Every owner device of the policy head can approve a join, so each needs its own reveal nonce, E, whose commitment is in the invite's `commits` (pairing.md, "The invite flows"). The device that makes the invite draws 1 E for each device of its head and seals it to that device: the seal has 1 entry for each read key of the head that has a `seal_key` (policydoc.md), and each entry is that device's E encrypted to that key with HPKE (RFC 9180). The coordinator stores the seal with the invite and serves it with the invite (proto.md), and it can open no entry. The seal is canonical JSON with a closed field set, carried beside the invite and not inside it. It is not signed, because every opener checks the E that it opens against its device's `commit` in the invite that an admin key signed, so a signature would cost a touch and stop nothing more.

### The seal object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `invite_id` | string | required | 32 lower-case hexadecimal digits | The invite whose nonces the seal holds. |
| `recipients` | array of seal entry objects | required | 1 to 16, in ascending byte order of `device`, with no `device` twice | 1 entry for each read key of the head that has a `seal_key`. |
| `tenant` | string | required | a UUID of 36 bytes, in the spelling of readauth.md's audience | The invite's tenant. |
| `version` | unsigned integer | required | an integer from 1 to 2^53-1 | The version of the policy head whose read keys gave the recipients. |

The seal is at most 8,192 bytes, and a reader MUST refuse one over it with `Limit`. (no vector: the corpus holds no agent document) The largest legal seal has 16 entries with each `device` at 32 bytes, and `version` at its cap, and it is 5,050 bytes.

### The seal entry object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `device` | string | required | account name grammar | The `device` of the read key that the entry is sealed to. |
| `key` | string | required | 88 bytes, the standard padded base64 of an uncompressed P-256 point of 65 bytes, as policydoc.md spells a `seal_key` | That read key's `seal_key`, so that a device whose seal key changed sees that the entry is not for its key. |
| `sealed` | string | required | 152 bytes, the standard padded base64 of 113 bytes | HPKE's encapsulated key, which is a P-256 point of 65 bytes, then the ciphertext of the device's 32-byte E and its 16-byte tag. |

### The construction

Each entry is 1 HPKE seal in base mode of the 32 bytes of the device's E to the entry's `key`, with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, which are the suite ids 0x0010, 0x0001 and 0x0003. The `info` is the 24 ASCII bytes `tlmaccess-invite-seal-v1`, which sshsig.md lists so that no namespace takes it. A later suite is a new label, so the seal has no suite field. The KEM is P-256 because a TPM and the Secure Enclave hold P-256 keys and no X25519 ones, so a device can open a seal with a key that never leaves its hardware. Base mode is enough because the check of E against the signed `commit` already says that only the device that made the invite could have sealed it, and no post-quantum KEM is needed because an E is worthless after its invite's `expires`, at most 3,600 seconds after its `ts`.

The associated data of an entry is the canonical JSON of an object with 6 fields: `device`, which is the entry's own, `invite_id`, `tenant` and `version`, which are the seal's, `invite_key`, which is the verified invite's, and `recipients`, an array that holds an object of `device` and `key` for each entry of the seal, in the seal's order. So an entry opens only for its own device, invite, invite key, tenant and head version, and only beside the list of recipients that it was sealed with. A coordinator that drops the entry of a device that the head has removed since changes the associated data of every other entry, so it cannot hide that the removed device was sealed to.

### The rules of the seal

- A `tenant` or a `device` outside its grammar MUST be refused with `Name`. (no vector: the corpus holds no agent document) An `invite_id` that is not 32 lower-case hexadecimal digits, a `version` of 0, a seal with no recipients, recipients out of order or with a `device` twice, and a `sealed` that is not the standard padded base64 of 113 bytes MUST be refused with `Invalid`, and a seal of 17 recipients or more with `Limit`. (no vector: the corpus holds no agent document) A `key` that is not the standard padded base64 of an uncompressed point of P-256, or that is the point at infinity, MUST be refused with `Key`, as policydoc.md refuses a `seal_key`. (no vector: the corpus holds no agent document)
- The device that makes an invite MUST draw a fresh E for every read key of its own verified head that has a `seal_key`, its own included, MUST seal each to its key with the `version` of that head, so that it never seals to a key on the coordinator's word, and sends the seal in `CreateInviteRequest.seal`. (no vector: needs the owner's device) A retry of that call MUST send the bytes of the first seal and never seal again, because a seal draws fresh randomness and the coordinator refuses other seal bytes for an invite that it holds. (no vector: needs the owner's device) Once it has sealed them, it MUST keep no copy of any E, its own included, so that each E is reachable only through its entry and a device that reveals has always passed the pin. (no vector: needs the owner's device)
- The coordinator's checks of a seal are those of `CreateInvite` in proto.md. It never judges the recipients, because every opener does.

### Opening a seal

Every owner device that approves, the device that made the invite included, opens the seal by the steps below, after it has verified the invite and the join ("Approving a join", steps 1 and 3) and before it pins or reveals. Its inputs are the seal, the verified invite, its own verified head, its own `device` and its private seal key. Only a program that holds the private half of a seal key opens an entry. When a helper holds it, the helper does step 5 alone by signer.md's `open-seal`, and `tilism` does every other step against its own head. It MUST take E only from a seal that passes every step. (no vector: needs the owner's device; pkg/agentdoc's refusal table holds the refusals)

1. **Form.** The seal decodes and meets the rules of the seal above. Otherwise the refusal that the rule names.
2. **Scope.** The seal's `tenant` and `invite_id` are the verified invite's. Otherwise `Scope`.
3. **Recipients.** The recipients, compared as pairs of `device` and `key`, are exactly the pairs of `device` and `seal_key` of its head's read keys that have a `seal_key`. Otherwise `Chain`: a pair of the head that the seal lacks is a device that the seal leaves out, and a pair of the seal that the head lacks is a device that the head has removed, which was sealed to. When the seal's `version` is above its head's, the device fetches the newer head and tries again.
4. **Its own entry.** The seal has an entry for its own `device` under its own seal key, and the invite's `commits` has an entry for its own `device`. Otherwise `Scope`.
5. **Open.** The entry opens under its seal key, by the construction above. Otherwise `Seal`.
6. **The commitment.** The `commit` of pairing.md over the 32 bytes that the entry opened to, with the flow of the invite, `agent-invite` for an agent invite and `device-invite` for a device invite (pairing.md), the invite's `tenant` and `invite_id` and an empty `extra`, is its own entry's `commit` in the invite. Otherwise `Seal`.

None of the refusals of steps 2 to 4 cancels the invite, because a device added since the invite, a device whose seal key changed and a head that is behind each end there without an attack, and the device names the next step: approve on a device that the seal names, or cancel and invite again from this one. After `Seal`, the device MUST NOT reveal or ask for the pairing code and MUST cancel the invite, because neither is a typo: only a sealer that changed the seal, or a bug, makes one. (no vector: needs the owner's device; pkg/agentdoc's refusal table holds the refusals) A device MUST hold an opened E in memory for the command only, and MUST NOT write it. (no vector: needs the owner's device)

### Example

This is the open vector, which another implementation opens to check its suite, its label, its associated data and the commitment of step 6. The invite is the v0.2 invite of pairing.md's worked example, which has the `invite_id`, `invite_key` and `tenant` of the invite example above. The head is at version 7 and has 2 read keys with a seal key, `laptop`'s, whose private scalar is 32 bytes that are each `02`, and `phone`'s, whose scalar is 32 bytes that are each `03`. `laptop`'s entry opens to 32 bytes that are each `11`, and `phone`'s to 32 bytes that are each `22`, which meet the 2 entries of that invite's `commits`. The ephemeral scalars of the 2 entries are 32 bytes that are each `0a` and 32 bytes that are each `0b`, so that a sealer can check that it makes these bytes. (no vector: the corpus holds no agent document; a test in pkg/agentdoc is to open each entry)

```json
{"invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","recipients":[{"device":"laptop","key":"BFUPRxAD89+Xw99QaseX9nIfsaH7e49vg9IkSYplyI4kE2CT1wEuUJpzcVy9CwCjzA/0tcAbP/oZarH7MnA2uOY=","sealed":"BJ00aqvhRm21AGdJrlJR91kSojNrUCJUDynx29yY6jI2LBKWtwJ7tZIU1ZcXe3zJDsxyrr6icpsWGAu6ich8h1e5+cEiVxU7PT2twUXM0pKlO3FOeCepRG4am7cPFCAzkNkJpDQ8VQyAvJBnF4urJZ4="},{"device":"phone","key":"BFkat3HrvP1tnLkJTRBlKK3Rpp1EwsH2J/CJ7Fi5xhrfn05qvw0EXAxpOjxorXyXynK+ZN70om/s0mPdmKkngPA=","sealed":"BCCcMXtjeTXdPaHFT2NJXfsx+X0pPfCFcQMgWVyarLg/3eTGn8F6DHTCDMaSZi8EmJK6N6S6R9LHDNipmYY5H5t95/qwmyCqkDH+60lKUVs1IY8C1sb/gw8X+JMRfdR4vcmNgt+4oNidV9Xc6G4/RKo="}],"tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","version":7}
```

## The join token

The join token is the text that the owner carries by hand from the owner's device to the machine that is to join as an agent. It holds the invite secret, so it is a bearer secret until the invite's `expires`, and the account, the anchor and the invite's hash, which the agent trusts because they came by that hand and not through the coordinator. Only tilism writes and reads it, so it has no namespace and is signed by nobody.

The token is 10 words separated by 1 space, in this order:

```
tlmaccess-join-v2 AGENT TENANT URL PIN INVITE_ID INVITE_HASH SECRET VERSION HASH
```

| Word | Spelling | Meaning |
|---|---|---|
| `tlmaccess-join-v2` | the text itself | The format and its version. |
| `AGENT` | account name grammar | The `agent` of the invite, which the machine shows and nothing trusts. |
| `TENANT` | a tenant ID (README.md, "Terms") | The owner's tenant. |
| `URL` | a service URL, as policydoc.md's services object spells one | The coordinator's origin. |
| `PIN` | a pin, as policydoc.md's services object spells one | The pin of the coordinator's certificate. The inviting device writes a `ca-sha256:` pin when it holds one for the coordinator, and a leaf pin only when it holds no other, so that the token outlives the coordinator's next leaf. The token carries no root, so a `ca-sha256:` pin takes its root from the coordinator's handshake (policydoc.md, "Checking a pin", step 3). |
| `INVITE_ID` | 32 lower-case hexadecimal digits | The invite's `invite_id`. |
| `INVITE_HASH` | 64 lower-case hexadecimal digits | The SHA-256 of the invite's document bytes, which are the bytes that the admin key signed and not the SSHSIG blob. |
| `SECRET` | 64 lower-case hexadecimal digits | The invite secret: the 32 bytes that RFC 8032 calls the private key of Ed25519, whose public key is the invite's `invite_key`. |
| `VERSION` | a decimal integer from 1 to 2^53-1 with no leading zero | The version of the policy head that the inviting device had verified, which is the agent's anchor (policydoc.md). |
| `HASH` | policydoc.md's Hash | The hash of that head. |

A reader of a token MUST read it by these steps and no others, and MUST NOT repeat any part of the text in a refusal, because the text holds the secret. (no vector: needs the agent's input; the client's tests hold the token)

1. Text over 1,024 bytes is refused before it is split.
2. The text is split at runs of white space, which is every character with Unicode's White_Space property, and leading and trailing white space is dropped.
3. A first word that starts with `tlmaccess-join-` and is not `tlmaccess-join-v2` is a token of another version, which the reader refuses by saying so. `tlmaccess-join-v1`, the v0.1 token that has no `INVITE_HASH`, is refused this way.
4. Any other text that is not 10 words, each in its spelling above, is not a join token. A word in another spelling of the same value, such as an upper-case digit of `SECRET`, a `VERSION` with a leading zero or a `URL` with a trailing `/`, is refused.

The token's life is the invite's, at most 3,600 seconds.

The token of the worked example of pairing.md, for a coordinator at `https://coordinator.example.test` whose certificate has the pin `sha256:` and 64 `a`, and an anchor at the example head of pairing.md's sign-in example, is this 1 line.

```
tlmaccess-join-v2 agent-m 0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.test sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f c1c1d219cf90f047584e73d64972ac013fa66d395950607ecc22efabe065bdfa 0101010101010101010101010101010101010101010101010101010101010101 7 sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658
```

## The clock window

A coordinator checks the `ts` of a request, of an invite and of a join, and the CA checks the `ts` of an ask, by 1 rule. The checker reads its clock in whole Unix seconds, dropping any fraction, and compares in signed seconds, so a clock before 1970 moves the window with it. A `ts` more than 300 seconds before that time, or more than 30 seconds after it, is refused with `Window`, and a `ts` exactly 300 seconds behind or exactly 30 seconds ahead is accepted. (no vector: needs a clock; pkg/agentdoc's CheckWindow holds the comparison for both checkers) The window is short on the behind side because a signed document that is held back is a certificate that an attacker can still ask for, and its ahead side only covers the skew between 2 honest clocks.

The window is the one that proto.md gives `Narrow`, and hostreport.md's 10 minutes in either direction is another rule, for host reports. It is not the life of a stored request, which is 15 minutes because an owner reads the request later than the coordinator receives it.

A reader of a stored request reads its own clock as the checker above does, and refuses a `ts` more than 900 seconds before it, or more than 30 seconds after it, with `Window`. A `ts` exactly 900 seconds behind or exactly 30 seconds ahead is accepted. This is the window of a stored request. (no vector: needs a clock; pkg/agentdoc's CheckStoredWindow holds the comparison for the owner's device and a delegate)

## Refusals

The names are those of the refusals of the other documents, and `Window` and `Seal` are this file's own. `Stale` is the refusal that proto.md gives a join for an invite that is no longer open. `Commit`, `Mismatch` and `Pinned` are pairing.md's. The first 5 are the decoder's, described in canonical-form.md. A signature that fails is refused with sshsig.md's reason, which this table does not repeat.

| Reason | When a reader gives it |
|---|---|
| `NotCanonical` | The bytes are not the canonical form of what they say. [vector: bundle/grants-refuse-not-canonical] |
| `UnknownField` | The document has a key that the tables above lack. (no vector: the corpus holds no agent document) |
| `MissingField` | The document lacks a required field, such as an invite without `commits`. (no vector: the corpus holds no agent document) |
| `FieldType` | A field has the wrong JSON type. [vector: bundle/grants-refuse-wrong-type] |
| `Limit` | The document or the seal is over its cap, the seal has more than 16 recipients, or the invite has more than 16 entries in `commits`. (no vector: the corpus holds no agent document) |
| `Name` | A `tenant`, an `agent`, a `host`, an `account`, a `command`, a seal entry's `device` or a commit entry's `device` is not in the grammar of its name. (no vector: the corpus holds no agent document) |
| `Key` | An `invite_key` or an `agent_key` is not exactly 1 public key in its one spelling, an `agent_key` has a comment, an `invite_key` is not `ssh-ed25519`, or a seal entry's `key` is not a P-256 point in its one spelling. (no vector: the corpus holds no agent document) |
| `Invalid` | An `id` or an `invite_id` is not 32 lower-case hexadecimal digits, a `ttl_s` is outside its range, an `expires` is not 1 to 3,600 seconds after its `ts`, a `reason` is not printable text of 1 to 500 bytes, a request has an `id` that the coordinator keeps for other bytes, an invite has an `invite_id` that the coordinator keeps for other bytes, an ask has a spent `id` and other bytes than the ask that spent it, an invite's `commits` are empty, out of order or have a `device` twice, a `commit` is not 64 lower-case hexadecimal digits, or a seal has a `version` of 0, no recipients, recipients out of order or with a `device` twice, or a `sealed` that is not the base64 of 113 bytes. (no vector: the corpus holds no agent document) |
| `Window` | The `ts` is more than 300 seconds behind the clock of the coordinator or the CA, or more than 30 seconds ahead of it, or the `ts` of a stored request is more than 15 minutes behind its reader's clock or more than 30 seconds ahead of it. (no vector: needs a clock) |
| `Scope` | The `tenant` or the `agent` of a document is not the tenant and the agent of the call, or that its reader expects, the `tenant` or `invite_id` of a join, a seal or an invite that an agent reads is not the invite's or the token's, or a seal or an invite's `commits` has no entry for the opener's device under the opener's seal key. (no vector: needs the reader's state) |
| `Chain` | The recipients of a seal are not the read keys with a seal key of the opener's head, or the bytes of an invite that an agent reads do not hash to its token's `invite_hash`. (no vector: needs the reader's policy or token) |
| `Seal` | A seal entry does not open under the opener's seal key, or the nonce that it opens to does not meet the opener's `commit` in the invite. (no vector: needs the reader's key; pkg/agentdoc's refusal table holds it) |
| `NoAgent` | A reader that tries every agent of its verified policy finds none whose key signed the stored request, or the request names another tenant or agent than the one whose key signed it. (no vector: needs the reader's policy; pkg/agentdoc's VerifyByAnyAgent gives it) |
| `Stale` | A join has other bytes than the stored join, and its invite is no longer `open`. (no vector: needs coordinator state) |
| `Cap` | The agent already has 10 pending requests. (no vector: needs coordinator state) |

## Evolving the documents

A reader refuses a field that its table lacks (canonical-form.md), so a new field of any document of this file reaches readers before any writer sends it. A change that an older reader would read differently is a new namespace for a signed document, or a new label for a hash or the seal, or a new version word for the join token, and never a new reading of the old bytes. The labels carry their version for that reason.

v0.2 makes `commits` a required field of the invite, retires the v0.1 pairing code and replaces the token `tlmaccess-join-v1` with `tlmaccess-join-v2`. A v0.1 reader refuses a v0.2 invite with `UnknownField`, and a v0.2 reader refuses a v0.1 invite with `MissingField` and a v1 token by its version, so no bytes are read 2 ways. The coordinator and the owner's devices read `commits` before any device writes it. No invite is migrated, because an invite lives at most 3,600 seconds and no v0.1 device seals anything. The seal keeps its label `tlmaccess-invite-seal-v1`, because the opener's check of step 6 refuses every entry that a v0.1 rule would have read, and no v0.1 seal exists.

## Security considerations

The documents assume a hostile coordinator, which stores and relays every one of them and can withhold, replay, reorder or swap what it serves, a hostile network, a stolen agent key and a leaked join token. Each reader verifies each document under keys from its own verified policy, from an invite that it verified, or by a hash that came by hand, so the coordinator can forge none of them. The `tenant` and `agent` checks of step 5 keep a document of one tenant or agent from standing for another. The clock window and the kept `id` of a request, an ask and an invite stop a held or replayed document from being stored, or a certificate from being issued, twice. The cap of 10 pending requests bounds what a stolen agent key can put in the owner's queue, and the owner's approval and the CA's own judgment bound what it can get.

A leaked join token lets its holder join before the agent. The pairing code defends the owner's approval against that join, and pairing.md gives the argument: the coordinator, or the token's holder, has to fix its join before any owner device reveals, so it gets 1 guess at a 40-bit code per approver, and a code seen afterwards, in a transcript for example, gives it nothing. The rule of 1 open invite for a name stops a coordinator that serves one invite in place of another unless it hides both.

The seal protects each device's nonce from the coordinator, which stores the seal and can open no entry. The associated data binds each entry to its device, the invite, the invite key, the tenant, the head version and the list of recipients, and each opener holds the recipients to its own head and the nonce to the signed `commit`, so a coordinator can neither move an entry to another invite nor change what it opens to. The join token is a bearer secret for its invite's life, and its `invite_hash` and anchor are what let the agent trust the invite and the policy that the coordinator serves.

The rule that a device with no `seal_key` makes no invite rests on v0.2's seal keys, which are access#265's work: the owner's tool that writes a `seal_key` for each read key and the device's store for its private half. That work has to land before the rule is built, because until then no device has a seal key and the rule would stop every invite.

What stays open is the following. A coordinator can withhold any document, which stops a request, an ask, a join or an approval and grants nothing. The human channel of pairing.md stays open: a person who types a code from anywhere but the agent's screen defeats the code. A `ci_token` is a secret that every reader of a verified request holds.
