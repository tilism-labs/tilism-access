# The agent's documents

An agent signs 2 documents with its own key. The request asks the owner to approve a certificate, and the ask tells the CA to issue the certificate that was approved. A new agent is added with 2 more. The owner signs the invite, which lets 1 new key join, and the new agent signs the join, which brings its key, with the invite's key as well as its own. This file describes the 4 documents, how a reader verifies them, and the rules that readers apply to them, and the sealed invite secret, which is no signed document and carries the invite's secret to every owner device. How they travel is in proto.md, as the payload of a `Signed` message, or of an `Entry` for the join, which has 2 signatures.

The words in capitals that mark a requirement are used as README.md describes. A document is canonical JSON, so the rules of canonical-form.md apply to its bytes and its fields, and this file does not repeat them. The corpus has no family for these documents, so every requirement below ends with a reason and no vector, and pkg/agentdoc's tests hold the rules.

## Signer and namespace

An agent signs a request and an ask with a detached SSHSIG (sshsig.md) by the key in the `key` of its agent object in the policy document (policydoc.md). The namespace is the kind of the document. The invite and the join have other signers, which their sections give.

| Namespace | Document | Read by |
|---|---|---|
| `tlmaccess-agent-request` | the request | the coordinator, which stores it, and then the owner's tool and, from v0.2, a delegate |
| `tlmaccess-cert-ask` | the ask | the CA |
| `tlmaccess-agent-invite` | the invite | the coordinator, which stores it, and then the owner's device |
| `tlmaccess-agent-join` | the join | the coordinator, which stores it, and then the owner's device |

A verifier of a request or an ask MUST take the key from the agent object of the policy that it has verified, and never from the document, which carries none. It MUST accept a document only if the signature verifies under that key in the namespace of the document's kind, so it refuses a request that is presented as an ask with the namespace check of sshsig.md, and a certificate is never issued for a request that nobody approved. (no vector: the corpus holds no agent document)

A verifier MUST check the size before it verifies, because verification hashes the whole message, and it MUST NOT read the document before the signature has verified. A reader keeps the bytes exactly as it received them and verifies over those bytes, and it MUST refuse bytes that are not in the canonical form, with `NotCanonical`. A signature that fails is refused with the reason sshsig.md gives it, such as `UntrustedKey` for another agent's key, `Namespace` or `BadSignature`. The CA answers every refusal of an ask's signature or decoding as `UntrustedKey` (proto.md, "CAService refusals"). [vector: bundle/grants-refuse-not-canonical]

So a reader picks the key from the agent that it expects, which it knows from the call or from its own state and not from the `agent` field, which it has not read yet. After the signature verifies it compares the document's `tenant` and `agent` with the tenant and the agent that it expects, and refuses a difference with `Scope`, because the key of one agent would otherwise sign a document that names another and inherit that agent's grants. The tenant that it expects is the tenant ID that it holds (README.md, "Terms"). `VerifyRequest` and `VerifyAsk` in pkg/agentdoc take the expected key, tenant and agent and make the comparison, so that no reader can skip it. (no vector: the corpus holds no agent document)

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

The document is at most 2,048 bytes, and a reader MUST refuse one over it with `Limit`. The largest legal request has every text at its cap written with every character escaped, and every number at its cap, and it is 1,982 bytes. (no vector: the corpus holds no agent document)

### The rules of the request

- A `tenant`, an `agent`, a `host`, an `account` or a `command` outside its grammar MUST be refused with `Name`. An `id` that is not 32 lower-case hexadecimal digits, a `ttl_s` outside 60 to 86,400, a `reason` that is not 1 to 500 bytes of printable text, and a `ci_token` that is not 1 to 256 bytes of ASCII letters, digits, `-`, `_` and `.` MUST be refused with `Invalid`. (no vector: the corpus holds no agent document)
- The `ci_token` is signed with the rest of the request, so a reader that verified the request has the token that the agent wrote. A token is a secret for as long as its CI system honours it, so a reader MUST NOT write it to a log or to the text of an error, and a refusal of a bad token names the rule and never repeats the token. A longer token, such as a signed JWT, does not fit the limit above and needs a change of the format. (no vector: needs a reader's log; pkg/agentdoc's refusal table holds the refusal that does not repeat the token)
- The coordinator MUST refuse a request whose `tenant` or `agent` is not the tenant and the agent of the call with `Scope`. The caller is the agent whose key made the call token. (no vector: needs coordinator state)
- The coordinator MUST refuse a request whose `ts` is more than 300 seconds behind its clock or more than 30 seconds ahead of it with `Window`, as the clock window below says. (no vector: needs a clock)
- The coordinator MUST keep each `id` that it has accepted for the tenant until the request's `ts` is more than 330 seconds behind its clock, even after the request is deleted, which is the 300 seconds of the window and the 30 seconds of skew, so that a deleted request cannot be stored again while it can still pass the window. It MUST answer a retry of the same bytes with success and store nothing new, so that a response that was lost costs the agent nothing. The answer carries the request's current state, which is `approved`, `denied` or `expired` for a request that is no longer pending, and never `pending` for one of those, so that the agent is not told to wait for a decision that has been made. It MUST refuse a request that has a kept `id` and other bytes with `Invalid`. (no vector: needs coordinator state)
- The coordinator MUST refuse a request when the agent already has 10 pending ones with `Cap`, and it MUST check the count in the same step that stores the request, so that a stolen agent key cannot flood the owner's queue by racing. (no vector: needs coordinator state)
- The coordinator MUST NOT refuse a request because no grant covers it, because the owner may approve anything that the owner's own keys can sign.
- A reader of a stored request, which is an owner's device or, from v0.2, a delegate, MUST refuse one whose `ts` is more than 15 minutes behind its own clock, or more than 30 seconds ahead of it, with `Window`, which is the life of a request and the skew that the coordinator allows, because the coordinator's own check is not evidence to a reader that does not trust it, and MUST keep the `id` of every request that it has approved until that request's `ts` is more than 15 minutes behind its clock, because the request can be accepted until then, so that a request that it has approved is not approved again. A denial needs no kept `id`, because it can only move a request toward no. (no vector: needs the reader's clock and store)
- A reader of a stored request MUST verify it under the key that the policy it has verified gives the agent that it expects, and then compare `tenant` and `agent` with the ones that it expects, with `Scope`, before it trusts any field, as the section on the signer says. The coordinator's copy of a request is never evidence of it. (no vector: needs the reader's policy)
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

The document is at most 1,024 bytes, and a reader MUST refuse one over it with `Limit`. The largest legal ask is 700 bytes. (no vector: the corpus holds no agent document)

### The rules of the ask

- The grammar rules of the request apply to the fields of the ask, with the same refusals. (no vector: the corpus holds no agent document)
- The CA MUST refuse an ask whose `tenant` or `agent` is not the tenant and the agent that the call names with `Scope`. (no vector: needs the CA's state)
- The CA MUST refuse an ask whose `ts` is more than 300 seconds behind its clock or more than 30 seconds ahead of it with `Window`. (no vector: needs a clock)
- The CA MUST keep each `id` that it has spent for as long as an ask with that `id` can still pass the window, which is until the ask's `ts` is more than 300 seconds behind its clock. An ask can be signed up to 30 seconds ahead, so that is 330 seconds after the CA spends the `id`. (no vector: needs the CA's store and a clock)
- The CA MUST answer a retry of the same bytes with the certificate that it already issued for the `id`, so that a response that was lost costs the agent nothing, unless the stored certificate no longer passes under the current head. The CA then refuses the retry as it would refuse a new ask, by checks 1 to 3, 6 and 7 of proto.md's "CAService refusals", so a revocation is `Revoked`, a narrowing is `Scope` and another change, such as a changed `from`, is `Invalid`. A retry skips the window check. It MUST refuse an ask that has a spent `id` and other bytes with `Invalid`, and it MUST NOT issue a second certificate for 1 `id`. (no vector: needs the CA's store)
- The CA judges the parameters of the ask against the policy that it holds. That judgment is the CA's own, and this file does not describe it. (no vector: needs the CA's policy)

### Example

```json
{"account":"deploy","agent":"agent-m","command":"/usr/bin/uptime","host":"s2","id":"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000000,"ttl_s":3600}
```

## The invite

The invite is the owner's statement that the holder of a join token may bring 1 new agent key to the coordinator. The owner's tool makes a fresh `ssh-ed25519` key, the invite key, signs the invite with an admin key of its policy, and puts the private half of the invite key in the join token, in the memory of the run that made the invite and in the seal to the owner's devices (the sealed invite secret, below), and nowhere else. The invite key signs only a join, and the coordinator accepts it for nothing but `JoinInvite` and `GetInvite` (proto.md).

### The invite object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `agent` | string | required | agent name grammar: an account name other than `owner` and `owner-login` (policydoc.md rule 11) | The name that the owner gives the agent, which the owner's publish gives its agent object. |
| `expires` | unsigned integer | required | an integer from `ts` + 1 to `ts` + 3,600, and at most 2^53-1 | The Unix time in seconds at which the invite stops working. |
| `invite_id` | string | required | 32 lower-case hexadecimal digits | 16 random bytes that the owner's tool chose, which name the invite. |
| `invite_key` | string | required | exactly 1 `ssh-ed25519` public key, in the spelling of bundle.md's section on key lines | The public half of the invite key. |
| `tenant` | string | required | a UUID of 36 bytes, in the spelling of readauth.md's audience | The tenant of the owner, so that a coordinator that serves 2 tenants cannot give the invite of one to the other. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the owner signed. |

The document is at most 2,048 bytes, and a reader MUST refuse one over it with `Limit`. The largest legal invite has the key line at the 1,024 bytes of a key line, every other text at its cap and `expires` at its cap, and it is 1,228 bytes. (no vector: the corpus holds no agent document)

### The rules of the invite

- The signature MUST be a detached SSHSIG in `tlmaccess-agent-invite` by 1 of the admin keys of the owner's applied policy, so a coordinator cannot make an invite of its own, and a reader refuses a signature by any other key with `UntrustedKey` and one in another namespace with `Namespace`. It asks for 1 signature and not `admin_threshold`, because an invite only names a key that the owner has still to publish: the agent exists when the owner's publish, which is signed to the threshold, adds the key to the policy. A reader MUST refuse an invite whose `tenant` is not the tenant that it expects with `Scope`, and MUST NOT read the invite before the signature has verified. `VerifyInvite` in pkg/agentdoc does these. From v0.2 (access#265), every owner device of the head approves an invite, whichever device made it, because the pairing code needs the invite secret and the device that made the invite seals that secret to the others (the sealed invite secret, below). In v0.1 only the device that made the invite holds the secret, so only it can approve the join. An owner's device that reads an invite from the coordinator MUST run `VerifyInvite` under the admin keys of its own verified policy, so that it never takes the invite key from the coordinator's word, and `VerifyJoin` accepts only what `VerifyInvite` returned. (no vector: the corpus holds no agent document)
- A `tenant` or an `agent` outside its grammar MUST be refused with `Name`. An `invite_id` that is not 32 lower-case hexadecimal digits, and an `expires` that is not 1 to 3,600 seconds after `ts`, MUST be refused with `Invalid`. An `invite_key` that is not exactly 1 public key in its one spelling, or is not `ssh-ed25519`, MUST be refused with `Key`. The 3,600 seconds are the life of the server token, so a join token that is never used stops working within an hour whatever the owner's tool wrote. (no vector: the corpus holds no agent document)
- The coordinator MUST refuse an invite whose `ts` is more than 300 seconds behind its clock or more than 30 seconds ahead of it with `Window`. (no vector: needs a clock)
- The coordinator MUST keep each `invite_id` for the tenant until the later of the invite's `expires` and 330 seconds after its `ts`, even after the invite is cancelled or approved, so that an invite that ended cannot be stored again. The 330 are the 300 of the window and the 30 of skew, as the CA's rule for an ask's `id` keeps them, and they matter when `expires` is the earlier, because the bytes of a cancelled invite would otherwise pass the window again. It MUST answer a retry of the same bytes with success and the invite's current state, and store nothing new, and it MUST refuse an invite that has a kept `invite_id` and other bytes with `Invalid`. (no vector: needs coordinator state)
- The coordinator MUST accept a join only while the invite is `open`, so an invite is single use, and it MUST move the invite to `joined` in the step that stores the join, so that 2 concurrent joins cannot both be stored. A join of other bytes than the stored join, for an invite that is no longer `open`, is refused with `Stale`, and a retry of the stored bytes answers with the state `joined` and stores nothing new, as proto.md says. (no vector: needs coordinator state)
- The coordinator MUST move a `joined` invite to `cancelled`, in the step that refuses the call with `Stale`, when a join for it has other bytes than the stored join and a signature by the invite key that verifies over those bytes. A second use of the join token shows that the token leaked, and the first join may be the attacker's, so the invite ends. `GetInvite` then answers `cancelled`, which tells the real agent that its join did not stand, and not `joined`, which it could not tell from a lost answer. The stored join stays, and the owner's device MUST NOT approve a join of a `cancelled` invite. (no vector: needs coordinator state)

### Example

```json
{"agent":"agent-m","expires":1700000900,"invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","invite_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000000}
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

The document is at most 2,048 bytes, and a reader MUST refuse one over it with `Limit`. The largest legal join has the key line at the 1,024 bytes of a key line, which with no comment only an RSA key of 5,912 bits reaches, and it is 1,157 bytes. (no vector: the corpus holds no agent document)

### The rules of the join

- A verifier MUST refuse a join unless both signatures verify, by 2 distinct keys. The first is the invite key, which the verifier takes from the invite that it stored and that it verified, and never from the join, which carries none. The second is `agent_key`. A signature by a key that is neither is not counted, a join with only 1 of the 2 is refused with `Quorum`, and so is one whose `agent_key` is the invite key, which is refused with `DuplicateSigner` instead when both signatures are by that key, because a join that the token alone could sign would prove nothing about the agent. The signatures are in either order, and the join is signed in `tlmaccess-agent-join` by both, or refused with `Namespace`. (no vector: the corpus holds no agent document)
- A verifier MUST NOT read the join before a signature that it trusts has verified. So it verifies the invite key's signature first, reads `agent_key` from the verified bytes, and then verifies both signatures over those same bytes. It MUST refuse a join whose `tenant` or `invite_id` is not the invite's with `Scope`, and it does so before the second check. `VerifyJoin` in pkg/agentdoc does these. (no vector: the corpus holds no agent document)
- A `tenant` outside its grammar MUST be refused with `Name`, an `invite_id` that is not 32 lower-case hexadecimal digits with `Invalid`, and an `agent_key` that is not exactly 1 public key in its one spelling, or that has a comment, with `Key`. (no vector: the corpus holds no agent document)
- The coordinator MUST verify both signatures before it stores the join, and MUST store the join with both, so that the owner's device can verify them again. It MUST refuse a join whose `ts` is more than 300 seconds behind its clock or more than 30 seconds ahead of it with `Window`, and MUST NOT accept one after the invite's `expires`. (no vector: needs coordinator state and a clock)
- The owner's device MUST verify both signatures of the stored join document, by `VerifyJoin` against an invite that `VerifyInvite` returned, and hold the invite secret, by the rules of the seal from v0.2 (the sealed invite secret, below), before it asks the owner for the pairing code, and MUST NOT ask once `expires` has passed on its own clock. It MUST NOT show the code that it computes. The agent shows its code, the owner types it into the owner's device, and the device compares the typed text, in upper case, with the code that it computes from the `agent_key` of the join that it verified (the pairing code, below). On 1 difference the device MUST refuse to approve the join and MUST cancel the invite, so that a code cannot be retried or ground. A coordinator that swaps the key in the stored join changes the code that the device computes, and a join that an attacker made first has a code that the agent does not show, so each ends in a mismatch. (no vector: needs the owner's device)
- Approving names the agent: the owner gives the device the agent's name, and the device MUST refuse to approve when the tenant holds more than 1 open invite for that name, an open invite being one in `INVITE_STATE_OPEN` or `INVITE_STATE_JOINED`, which it reads from `ListInvites`. Any device can now approve any invite, so without the rule a coordinator could serve invite j where the owner means invite i, and the device would ask for the code of j's agent. With it, the coordinator has to hide invite i as well, and the pairing code still binds the key that the device approves to the agent that shows the code. (no vector: needs the owner's device)
- The approval is the owner's publish that adds `agent_key` to the policy as the key of the agent that the invite names, which the owner's device signs only after the pairing code matched. No separate approval document exists, and the namespace `tlmaccess-agent-invite-approval` is reserved and never signed (sshsig.md), so that it can't be given another meaning. The coordinator moves the invite to `approved` when its stored policy head holds the key, as proto.md's invite states say. (no vector: needs the owner's device)

### Example

```json
{"agent_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJBz8g7VLfCGYsRWPew5e59PHeU5aXZSom0cXvU6lR24","invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000100}
```

### The pairing code

An attacker who holds the join token can join before the agent does, and the owner's device would verify that join as it verifies the agent's. The pairing code ties the owner's approval to the key that the agent holds. The agent computes the code from its own key and shows it, and the owner types it on the owner's side, where the device computes the code from the key that it is about to approve and compares (the rule above). 40 bits are enough, because an attacker must see the agent's code, keep the agent from the coordinator, and grind a matching key before the owner types, which takes minutes, and any second use of the token cancels the invite and so does 1 wrong entry. The invite secret is in the hash so that the coordinator, which sees `agent_key`, cannot compute or grind codes without the token, and it cannot open the seal that carries the secret to the owner's devices. `PairingCode` in pkg/agentdoc holds the derivation, and the CLI and the Mac app MUST call it or compute these steps and no others.

1. The input is 3 parts joined with no separator and no length, which is unambiguous because the first 2 have a fixed length: the 25 bytes of the ASCII text `tlmaccess-pairing-code-v1`, then the 32 bytes of the invite secret, then the wire encoding of `agent_key`. The invite secret is the private seed of the invite key, which are the 32 bytes that RFC 8032 calls the private key of Ed25519. The agent holds it, in the join token, and the owner's devices hold it, the device that made the invite in the memory of that run and every other one through the seal, and nobody else does. The wire encoding is the SSH encoding of the public key that RFC 4253 section 6.6 gives, which is the data inside the base64 of the key line, with the type string first and no comment.
2. The hash is SHA-256 of the input.
3. The truncation keeps the first 5 bytes of the hash, which are 40 bits.
4. The alphabet is Crockford's base32, upper case, `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. The 40 bits are read from the most significant bit in groups of 5, and each group is the character at its index, so the code is 8 characters, with no padding, no check symbol and no hyphen.

The worked example takes an invite secret of 32 bytes that are each `01`, which is the seed of the invite example's `invite_key`, and the `agent_key` of the join example above, whose wire encoding is `0000000b7373682d6564323535313900000020` followed by the key's 32 bytes `9073f20ed52df08662c4563dec397b9f4f1de539697652a26d1c5ef53a951db8`. The SHA-256 of the input is `3c74c16c4f936f30222623baebd750225d7ac06ab5c0c7205ab92d6445db1313`, its first 5 bytes `3c74c16c4f` are the groups 7, 17, 26, 12, 2, 27, 2 and 15, and the code is `7HTC2V2F`. A test in pkg/agentdoc holds this code. (no vector: the corpus holds no agent document)

## The sealed invite secret

Sealing and opening are v0.2 (access#265). The format, its checks and the coordinator's storage of a seal are built, and no v0.1 device seals a secret or opens a seal.

Every owner device of the policy head can approve a join, so each needs the invite secret that the pairing code hashes. The device that makes the invite keeps the secret and seals it to the devices of its head: the seal has 1 entry for each read key of the head that has a `seal_key` (policydoc.md), and each entry is the secret encrypted to that key with HPKE (RFC 9180). The coordinator stores the seal with the invite and serves it with the invite (proto.md), and it can open no entry. The seal is canonical JSON with a closed field set, carried beside the invite and not inside it. It is not signed, because every opener checks that the secret it opens is the seed of the verified invite's `invite_key`, which nobody can seal without holding the seed already, so a signature would cost a touch and stop nothing more. `SealInvite` and `OpenInvite` in pkg/agentdoc make and open it.

### The seal object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `invite_id` | string | required | 32 lower-case hexadecimal digits | The invite whose secret the seal holds. |
| `recipients` | array of seal entry objects | required | 1 to 16, in ascending byte order of `device`, with no `device` twice | 1 entry for each read key of the head that has a `seal_key`. |
| `tenant` | string | required | a UUID of 36 bytes, in the spelling of readauth.md's audience | The invite's tenant. |
| `version` | unsigned integer | required | an integer from 1 to 2^53-1 | The version of the policy head whose read keys gave the recipients. |

The seal is at most 8,192 bytes, and a reader MUST refuse one over it with `Limit`. The largest legal seal has 16 entries with each `device` at 32 bytes, and `version` at its cap, and it is 5,050 bytes. (no vector: the corpus holds no agent document)

### The seal entry object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `device` | string | required | account name grammar | The `device` of the read key that the entry is sealed to. |
| `key` | string | required | 88 bytes, the standard padded base64 of an uncompressed P-256 point of 65 bytes, as policydoc.md spells a `seal_key` | That read key's `seal_key`, so that a device whose seal key changed sees that the entry is not for its key. |
| `sealed` | string | required | 152 bytes, the standard padded base64 of 113 bytes | HPKE's encapsulated key, which is a P-256 point of 65 bytes, then the ciphertext of the 32 bytes of the secret and its 16-byte tag. |

### The construction

Each entry is 1 HPKE seal in base mode of the 32 bytes of the invite secret to the entry's `key`, with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, which are the suite ids 0x0010, 0x0001 and 0x0003. The `info` is the 24 ASCII bytes `tlmaccess-invite-seal-v1`, which sshsig.md lists so that no namespace takes it. A later suite is a new label, so the seal has no suite field. The KEM is P-256 because a TPM and the Secure Enclave hold P-256 keys and no X25519 ones, so a device can open a seal with a key that never leaves its hardware. Base mode is enough because the check of the secret against `invite_key` already says who could have sealed it, and no post-quantum KEM is needed because a secret is worthless after its invite's `expires`, at most 3,600 seconds after its `ts`.

The associated data of an entry is the canonical JSON of an object with 6 fields: `device`, which is the entry's own, `invite_id`, `tenant` and `version`, which are the seal's, `invite_key`, which is the verified invite's, and `recipients`, an array that holds an object of `device` and `key` for each entry of the seal, in the seal's order. So an entry opens only for its own device, invite, invite key, tenant and head version, and only beside the list of recipients that it was sealed with. A coordinator that drops the entry of a device that the head has removed since changes the associated data of every other entry, so it cannot hide that the removed device holds the secret.

### The rules of the seal

- A `tenant` or a `device` outside its grammar MUST be refused with `Name`. An `invite_id` that is not 32 lower-case hexadecimal digits, a `version` of 0, a seal with no recipients, recipients out of order or with a `device` twice, and a `sealed` that is not the standard padded base64 of 113 bytes MUST be refused with `Invalid`, and a seal of 17 recipients or more with `Limit`. A `key` that is not the standard padded base64 of an uncompressed point of P-256, or that is the point at infinity, MUST be refused with `Key`, as policydoc.md refuses a `seal_key`. (no vector: the corpus holds no agent document)
- The device that makes an invite MUST seal the secret to every read key of its own verified head that has a `seal_key`, its own included, with the `version` of that head, so that it never seals to a key on the coordinator's word, and sends the seal in `CreateInviteRequest.seal`. A retry of that call MUST send the bytes of the first seal and never seal again, because a seal draws fresh randomness and the coordinator refuses other seal bytes for an invite that it holds. The device keeps its own copy of the secret in its key store until the invite ends, so that it approves without opening the seal, and before it asks for the code it MUST hold the seal that it sent to the recipient rule below against its current head, because a device that the head has removed since holds the secret. (no vector: needs the owner's device)
- The coordinator MUST refuse a seal over its cap, one that is not canonical, and one whose `tenant` or `invite_id` is not the invite's, as proto.md says. It never judges the recipients, because every opener does. (no vector: needs coordinator state)
- Every other owner's device opens the seal with `OpenInvite`, after `VerifyInvite` under its own verified head and `VerifyJoin`, and before it asks for the pairing code. It MUST refuse a seal whose `tenant` or `invite_id` is not the verified invite's with `Scope`. It MUST refuse, with `Chain`, a seal whose recipients, compared as pairs of `device` and `key`, are not exactly the pairs of `device` and `seal_key` of its head's read keys that have a `seal_key`: a pair of the head that the seal lacks is a device that the seal leaves out, and a pair of the seal that the head lacks is a device that the head has removed, which still holds the secret. When the seal's `version` is above its head's, it fetches the newer head and tries again. It MUST refuse a seal that has no entry for its own `device` under its own seal key with `Scope`. None of these refusals cancels the invite, because a device added since the invite, a device whose seal key changed and a head that is behind each end there without an attack, and the device names the next step: approve on a device that the seal names, or cancel and invite again from this one. (no vector: needs the owner's device; pkg/agentdoc's refusal table holds the refusals)
- It MUST refuse an entry that does not open, and a secret whose Ed25519 public key is not `invite_key`, with `Seal`. It then MUST NOT ask for the pairing code and MUST cancel the invite, because neither is a typo: only a sealer that changed the seal, or a bug, makes one. A device holds an opened secret in memory for the command and never writes it. (no vector: needs the owner's device; pkg/agentdoc's refusal table holds the refusals)

### Example

This is the open vector, which another implementation opens to check its suite, its label and its associated data. The invite is the invite example above, whose `invite_key` is the key of the seed of 32 bytes that are each `01`. The head is at version 7 and has 2 read keys with a seal key, `laptop`'s, whose private scalar is 32 bytes that are each `02`, and `phone`'s, whose scalar is 32 bytes that are each `03`. Each of the 2 opens its entry to that seed, and a test in pkg/agentdoc holds that. (no vector: the corpus holds no agent document)

```json
{"invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","recipients":[{"device":"laptop","key":"BFUPRxAD89+Xw99QaseX9nIfsaH7e49vg9IkSYplyI4kE2CT1wEuUJpzcVy9CwCjzA/0tcAbP/oZarH7MnA2uOY=","sealed":"BIs5ZQkcwejoD/lFUh/s6qxJ+vj8NbVumRJD1nwJe/aiZNX4rYYEyTl6HT8HaRrY+u1pZm1P2Mqo5AvPyzzLpKMz1C87np+xcJOxYExfF9IY5ps5g//gpMb1CAbqYaCCnZu7lo9rHmhx1hoE7f1dWhU="},{"device":"phone","key":"BFkat3HrvP1tnLkJTRBlKK3Rpp1EwsH2J/CJ7Fi5xhrfn05qvw0EXAxpOjxorXyXynK+ZN70om/s0mPdmKkngPA=","sealed":"BB95i6cYif/TYlTdgokh4GVGAm9lessAj12q+zu9mDCxNpsNksU+kPrJxFHKRsocUpet1kroTcawILHj6E990JG7kRRoZIIW66QPqQe1OUKYQHy6s/kL6x/y4yT53flzZcAB5NADI6uVsLkrkMXNfCc="}],"tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","version":7}
```

## The clock window

A coordinator checks the `ts` of a request, of an invite and of a join, and the CA checks the `ts` of an ask, by 1 rule. The checker reads its clock in whole Unix seconds, dropping any fraction, and compares in signed seconds, so a clock before 1970 moves the window with it. A `ts` more than 300 seconds before that time, or more than 30 seconds after it, is refused with `Window`, and a `ts` exactly 300 seconds behind or exactly 30 seconds ahead is accepted. The window is short on the behind side because a signed document that is held back is a certificate that an attacker can still ask for, and its ahead side only covers the skew between 2 honest clocks. `CheckWindow` in pkg/agentdoc holds the comparison for both checkers. (no vector: needs a clock)

The window is the one that proto.md gives `Narrow`, and hostreport.md's 10 minutes in either direction is another rule, for host reports. It is not the life of a stored request, which is 15 minutes because an owner reads the request later than the coordinator receives it.

A reader of a stored request reads its own clock as the checker above does, and refuses a `ts` more than 900 seconds before it, or more than 30 seconds after it, with `Window`. A `ts` exactly 900 seconds behind or exactly 30 seconds ahead is accepted. `CheckStoredWindow` in pkg/agentdoc holds that comparison for the owner's device and a delegate. (no vector: needs a clock)

## Refusals

The names are those of the refusals of the other documents, and `Window` and `Seal` are this file's own. `Stale` is the refusal that proto.md gives a join for an invite that is no longer open. The first 5 are the decoder's, described in canonical-form.md. A signature that fails is refused with sshsig.md's reason, which this table does not repeat.

| Reason | When a reader gives it |
|---|---|
| `NotCanonical` | The bytes are not the canonical form of what they say. [vector: bundle/grants-refuse-not-canonical] |
| `UnknownField` | The document has a key that the tables above lack. (no vector: the corpus holds no agent document) |
| `MissingField` | The document lacks a required field. (no vector: the corpus holds no agent document) |
| `FieldType` | A field has the wrong JSON type. [vector: bundle/grants-refuse-wrong-type] |
| `Limit` | The document or the seal is over its cap, or the seal has more than 16 recipients. (no vector: the corpus holds no agent document) |
| `Name` | A `tenant`, an `agent`, a `host`, an `account`, a `command` or a seal entry's `device` is not in the grammar of its name. (no vector: the corpus holds no agent document) |
| `Key` | An `invite_key` or an `agent_key` is not exactly 1 public key in its one spelling, an `agent_key` has a comment, an `invite_key` is not `ssh-ed25519`, or a seal entry's `key` is not a P-256 point in its one spelling. (no vector: the corpus holds no agent document) |
| `Invalid` | An `id` or an `invite_id` is not 32 lower-case hexadecimal digits, a `ttl_s` is outside its range, an `expires` is not 1 to 3,600 seconds after its `ts`, a `reason` is not printable text of 1 to 500 bytes, a request has an `id` that the coordinator keeps for other bytes, an invite has an `invite_id` that the coordinator keeps for other bytes, an ask has a spent `id` and other bytes than the ask that spent it, or a seal has a `version` of 0, no recipients, recipients out of order or with a `device` twice, or a `sealed` that is not the base64 of 113 bytes. (no vector: the corpus holds no agent document) |
| `Window` | The `ts` is more than 300 seconds behind the clock of the coordinator or the CA, or more than 30 seconds ahead of it, or the `ts` of a stored request is more than 15 minutes behind its reader's clock or more than 30 seconds ahead of it. (no vector: needs a clock) |
| `Scope` | The `tenant` or the `agent` of a document is not the tenant and the agent of the call, or that its reader expects, or the `tenant` or `invite_id` of a join or a seal is not the invite's, or a seal has no entry for the opener's device under the opener's seal key. (no vector: needs the reader's state) |
| `Chain` | The recipients of a seal are not the read keys with a seal key of the opener's head. (no vector: needs the reader's policy) |
| `Seal` | A seal entry does not open under the opener's seal key, or the secret that it opens to is not the seed of `invite_key`. (no vector: needs the reader's key; pkg/agentdoc's refusal table holds it) |
| `NoAgent` | A reader that tries every agent of its verified policy finds none whose key signed the stored request, or the request names another tenant or agent than the one whose key signed it. pkg/agentdoc's `VerifyByAnyAgent` gives it. (no vector: needs the reader's policy) |
| `Stale` | A join has other bytes than the stored join, and its invite is no longer `open`. (no vector: needs coordinator state) |
| `Cap` | The agent already has 10 pending requests. (no vector: needs coordinator state) |
