# The pairing code

An owner's device approves a new key only after the owner has typed a code that the device holding that key shows. This file gives the construction of that code that every flow which adds a key of an agent or of an owner device shares: an agent that joins by invite, a new owner device that joins by invite, and a new owner device that signs in and sends a join request. Another construction of a typed code is hostjoin.md's, in which a new server shows a code that a PAKE checks, and it shares this file's alphabet and its reader ("Reading a typed code"). It gives the commitment that comes before each code, the order in which the 2 sides commit and reveal, how a typed code is read, the device invite with its join and its token, the join request of the sign-in flow, and the rules that hold the 2 sides to that order. agentdoc.md gives the agent's invite, its seal and its join token, which the device invite builds on, and proto.md gives the procedures that carry each message. The coordinator relays every message of every flow, and the construction is built so that it gains no more than 1 online guess at a 40-bit code per run.

The words in capitals that mark a requirement are used as README.md describes. The corpus has the family `pairing`, which holds the worked examples below as cases, so a requirement that computes a value or reads a typed code ends with the case that exercises it, and every other requirement ends with a reason and no vector. The worked examples hold the bytes that a second implementation checks its encoder against.

## Terms

A run is 1 attempt to approve 1 key. The joiner is the side that holds the new key and shows the code. The approver is the owner's device that types the code and, when it matches, signs the publish that adds the key. In each run 1 side is the committer: it sends a commitment to a 32-byte nonce before it sees the other side's value, and reveals the nonce only after it has that value.

| Flow | Joiner | Committer | Run id | Specified by |
|---|---|---|---|---|
| `agent-invite` | an agent that holds a join token | each approver, for its own nonce | the invite's `invite_id` | agentdoc.md |
| `device-invite` | a new owner device that holds a device invite | each approver, for its own nonce | the invite's `invite_id` | this file, "The device invite" |
| `device-signin` | a new owner device that signed in | the joiner | the join request's `request_id` | this file, "The join request" |

The 2 invite flows share 1 order, "The invite flows", and `device-signin` has the other, "Device sign-in". A run of an invite flow lasts until the invite's `expires`, and a run of `device-signin` lasts until the join request's `ts` plus 600 seconds, each by the clock of the side that judges it.

The commit entry and step 6 of "Opening a seal" in agentdoc.md, and proto.md's `RevealInvite`, take the flow of the invite that they serve, which is `agent-invite` for an agent invite and `device-invite` for a device invite, so a code of one never matches in the other.

## Encoding

`S(x)` is the 4-byte big-endian length of x followed by the bytes of x, which is the string of RFC 4253 section 5. Every input of every hash below is framed by `S()`, so no 2 field sets give 1 input. A text field is its ASCII bytes. The fields and their bytes are these.

| Field | Bytes |
|---|---|
| `flow` | The ASCII text of the flow's name: `agent-invite`, `device-invite` or `device-signin`. |
| `tenant` | The 36 bytes of the tenant ID (README.md, "Terms"). |
| `run_id` | In the invite flows, the 32 ASCII bytes of the `invite_id`'s hexadecimal text. In `device-signin`, the 16 bytes that the `request_id`'s 32 hexadecimal digits spell. |
| `device` | In the invite flows, the ASCII text of the `device` of the approver that revealed, which is the `device` of its read key (policydoc.md). In `device-signin`, the empty string. |
| `wire(joiner_key)` | The SSH encoding of the key that the run approves, as RFC 4253 section 6.6 gives it, which is the data inside the base64 of the key line, with the type string first and no comment. It is the join's `agent_key` in `agent-invite`, the device join's `key` in `device-invite`, and the join request's `key` in `device-signin`. |
| `commit_nonce` | The committer's nonce: the approver's E in the invite flows, and the joiner's N in `device-signin`. |
| `answer_nonce` | The approver's E in `device-signin`, and the empty string in the invite flows, where the stored join fixes the joiner's key before the reveal. |
| `head` | The 32 bytes of the SHA-256 hash of a policy document (policydoc.md), which is the hash that a `previous` spells after `sha256:`, in the 2 device flows. Each side fills it as its flow says: an approver from its own verified head, a new device that signed in from the head that it holds, and a new device that joins by invite from its token's `HASH`. It is the empty string in `agent-invite`, where the agent anchors on its join token. |

A nonce is 32 bytes from a cryptographically secure random number generator, and it serves 1 run. A side MUST draw each nonce that way and MUST NOT use it in a second run. (no vector: a property of the side's random source)

## The commitment

```
commit = SHA-256(S("tlmaccess-sas-commit-v1") || S(flow) || S(tenant) || S(run_id) || S(commit_nonce) || S(extra))
```

`extra` is the empty string in the invite flows. In `device-signin` it is `S(wire(joiner_key)) || S(head)`, with the head that the joiner holds, and the whole of it is then framed once more as the last field. A commitment is written as 64 lower-case hexadecimal digits. Every implementation MUST compute a commitment by this formula and no other. [vector: pairing/commit-agent-invite-laptop] [vector: pairing/commit-device-signin]

## The code

```
code = first 5 bytes of SHA-256(S("tlmaccess-sas-code-v1") || S(flow) || S(tenant) || S(run_id) || S(device) || S(wire(joiner_key)) || S(commit_nonce) || S(answer_nonce) || S(head))
```

The 40 bits are written in Crockford's base32, upper case, with the alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. They are read from the most significant bit in groups of 5, and each group is the character at its index, so the code is 8 characters, with no padding and no check symbol. The joiner shows it as the first 4 characters, a hyphen and the last 4, as `65E6-H7P0`. Every implementation MUST compute a code by this formula and no other. [vector: pairing/code-agent-invite-laptop] [vector: pairing/code-device-signin]

The invite secret is not an input. It still signs an agent's join, which shows that the joiner holds the join token (agentdoc.md, "The rules of the join").

## The confirmation code

In `device-signin` the owner compares on the approver, so the new device would never learn whether the codes matched. Once the owner's code matches, the approver shows a second code, which the owner types into the new device.

```
confirm = first 5 bytes of SHA-256(S("tlmaccess-sas-confirm-v1") || S(tenant) || S(run_id) || S(wire(joiner_key)) || S(N) || S(E) || S(head))
```

The approver fills `head` with the verified head that it compared with the join request ("The approver's steps", step 4), and the new device fills it with the head that its join request committed to. It is written and shown as a code is. Every implementation MUST compute it by this formula and no other. [vector: pairing/confirm-device-signin]

## Reading a typed code

A side that reads any code that the owner typed, such as a code on the approver, a confirmation code on the new device or the console sign-in code on the owner's device (signin.md), reads the UTF-8 bytes of the line that the owner typed, without its line ending, by these steps. The flow that reads gives the code's length, 8 characters or 12. Every code of this file and signin.md's console sign-in code have 8, and hostjoin.md's join code has 12. The steps work on bytes. Every reader MUST read input by these steps and no others, so that 2 implementations accept the same input. [vector: pairing/read-accept-lower-case-with-hyphen] [vector: pairing/read-refuse-en-dash]

1. When any byte is above 0x7F, which is any character outside ASCII, the input is a typo.
2. Every leading and trailing byte 0x20 (space) and 0x09 (tab) is dropped.
3. Each byte from 0x61 to 0x7A, `a` to `z`, becomes its upper-case letter, 0x20 lower. No other byte changes, and no letter is mapped to a digit.
4. A code is shown in groups of 4 characters with a hyphen between 2 groups, so a code of 8 characters has 1 hyphen and a code of 12 has 2. When the result is then that many bytes longer than the code and every 5th byte, counting from 1, is 0x2D (`-`), those bytes are removed: the 5th byte of 9 for a code of 8, and the 5th and 10th bytes of 14 for a code of 12. No other byte is removed, so a code of 12 with only 1 of its 2 hyphens keeps it.
5. When the result is not exactly the code's length in bytes, each a character of the alphabet, the input is a typo. A space inside the code and a hyphen that step 4 did not remove are typos by this step.
6. A typo counts for nothing: the reader says so and asks again. A well-formed input is compared with the expected code. The 2 are equal or they differ, and the flow says what a difference does.

## The invite flows

In `agent-invite` and `device-invite` the approvers commit. The owner's device that makes the invite draws 1 nonce E_i for each device that the invite's seal goes to, writes each `commit` over E_i in the invite that it signs, an agent invite with an admin key and a device invite with its read key, and seals each E_i to its device (agentdoc.md, "The invite" and "The seal"). The joiner learns the invite's hash by a path that the coordinator does not control, the join token that the owner carries to it, so the commitments it checks a reveal against come from an owner device. The joiner posts its join. An approver verifies the stored join, pins it, and reveals its E_i. The joiner checks the reveal against its device's `commit` and only then computes and shows its code, labelled with the approver's `device`. The owner types the code into that approver, which computes its own code from the join it verified and its E_i.

agentdoc.md gives the steps of each side for `agent-invite` ("Approving a join" and "The agent's wait"). "The device invite" below gives the device invite and its token, which follow the same order with `head` filled by the approver from its own verified head and by the new device from its token's `HASH`. A new device that joins by invite follows the chain from its token's anchor once it is approved, and takes as its own only a verified head that holds its key, so it needs no confirmation code: the coordinator holds no admin key, so it can't sign such a head.

These rules hold for both invite flows.

- **Reveal after verifying.** An approver MUST reveal its E_i only after it has verified the stored join, at most once per run, and never once the run has ended by its own clock. (no vector: needs the approver's state and clock)
- **The pin.** Before it reveals, an approver MUST record the run's `invite_id` and the SHA-256 of the join document that it verified, and MUST refuse to reveal for, or to approve, any other join of that invite, across restarts, with `Pinned`. (no vector: needs the approver's store) The pin belongs to the approver's seal key, so every program on a device that opens seal entries under 1 seal key MUST read and write the same pins, for example in the store that holds the seal key's private half when that program holds it, written with an atomic create-if-absent. When a helper holds the seal key, only `tilism` reveals under it, and the pin and its count are in `tilism`'s store (signer.md, "`seal-pub` and `open-seal`"). (no vector: needs the approver's store) 2 programs on 1 machine that both approve with keys of their own, such as the CLI and the Mac app, are 2 devices of the policy, each with its own read key and seal key (policydoc.md). A CLI that signs through the app's helper is a front end of the app's device and not a second device.
- **The reveal it takes.** A joiner takes the first reveal, in the order that the coordinator serves them, whose E_i meets the `commit` of the `device` that it names, and ignores every reveal after it. Before it has taken one, a reveal that names a device that the invite's commitments lack, or whose E_i does not meet that device's `commit`, is refused with `Commit`, and the joiner MUST then show no code and stop. (no vector: needs the joiner's state)
- **1 approver per run.** Only the approver whose reveal the joiner took can complete the run, so a retry on another device is a new invite. An approver whose reveal is not the first of the invite's reveals tells the owner which device to approve on, by that reveal's `device`, and does not cancel the run.

## The device invite

The device invite lets the holder of a device token bring 1 new owner device to the coordinator, and its run is the flow `device-invite`. It is agentdoc.md's agent invite with a device in place of an agent. Its invite, join and token are agentdoc.md's with the changes that this section gives, its seal is agentdoc.md's seal unchanged, and agentdoc.md owns every rule that this section does not change. The owner's device that makes it is the device that runs `tilism device add LABEL`.

### The device invite object

The device invite is canonical JSON that the inviting device's read key signs with a detached SSHSIG in the namespace `tlmaccess-device-invite` (sshsig.md). A read key signs without a touch, so the owner's 1 approval of a device invite is the publish of step 10 of "The approver's steps for a device invite", and the invite adds nothing until that publish. It has the fields of agentdoc.md's invite object, with `label` in place of `agent`.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `commits` | array of commit entry objects | required | 1 to 16, in ascending byte order of `device`, with no `device` twice | 1 entry for each entry of the invite's seal, in the seal's order, as agentdoc.md's commit entry object gives it, with the flow `device-invite`. |
| `expires` | unsigned integer | required | an integer from `ts` + 1 to `ts` + 3,600, and at most 2^53-1 | The Unix time in seconds at which the invite stops working. |
| `invite_id` | string | required | 32 lower-case hexadecimal digits | 16 random bytes that the owner's tool chose, which name the invite. |
| `invite_key` | string | required | exactly 1 `ssh-ed25519` public key, in the spelling of bundle.md's section on key lines | The public half of the invite key. |
| `label` | string | required | account name grammar (policydoc.md) | The label that the owner gives the new device, which its admin key and its read key's `device` take. |
| `tenant` | string | required | a UUID of 36 bytes, in the spelling of readauth.md's audience | The tenant of the owner. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the owner signed. |

The document is at most 4,096 bytes, and a reader MUST refuse one over it with `Limit`. (no vector: the corpus holds no device invite) `label` has the length and the grammar of `agent`, so the largest legal device invite is 3,192 bytes, as the largest agent invite is.

Every rule of agentdoc.md's "The rules of the invite" holds for a device invite, with `label` in place of `agent`, with the namespace `tlmaccess-device-invite` in place of `tlmaccess-agent-invite`, and with the read keys of the reader's verified policy in place of its admin keys wherever those rules verify the invite, and its refusals are the ones that those rules name. A `label` outside its grammar is refused with `Name`. (no vector: the corpus holds no device invite) The device that makes a device invite MUST also refuse, before it signs, a `label` that an admin key of its verified head has, and a head that holds 16 admin keys, and an invite whose `ts` is outside agentdoc.md's "The clock window" by its own clock, and say which. The read keys need no count of their own, because each read key's device is the label of an admin key and no device has 2 (policydoc.md, "Rules a document satisfies on its own", rule 3). (no vector: needs the device's head and clock) The approver checks the label and the count again ("The approver's steps for a device invite", step 5), because the head can move during the run. It doesn't hold `ts` to its clock, because it reads a real invite later, up to its `expires`.

### The device join object

The device join is what the new device sends to bring its keys to an open device invite. It is canonical JSON with 2 detached SSHSIGs over the same bytes in the namespace `tlmaccess-device-join` (sshsig.md): the invite key's shows that the device holds the device token, and the signature by `key` shows that it holds its new admin key. It carries the whole new device, as the join request of `device-signin` does, so that every key of the device is under the new admin key's signature and the approver publishes the device as 1 unit. Its label is the invite's `label`, which the inviting device signed, so the join does not repeat it.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `invite_id` | string | required | 32 lower-case hexadecimal digits | The `invite_id` of the device invite that the join is for. |
| `key` | string | required | exactly 1 public key, of a type that policydoc.md allows for an admin key, which is any type of a key line, in the spelling of bundle.md's section on key lines, with no comment | The new device's admin key, which the run approves and which signs the join. |
| `kind` | string | required | 1 of policydoc.md's admin key kinds other than `recovery`: `se`, `sk`, `software` or `device` | How the new device says that it holds `key`. It is the device's own report, which nothing verifies. It is never `recovery`, because a recovery key stays off every device and alone can set the whole admin set (policydoc.md, "Recovery keys"), so a device that joins can't make itself one. |
| `read_key` | string | required | exactly 1 public key, `ssh-ed25519` or `ecdsa-sha2-nistp256`, in the spelling of bundle.md's section on key lines, with no comment | The new device's read key. |
| `seal_key` | string | optional | a P-256 point in the spelling of policydoc.md's `seal_key`: 88 bytes of the standard padded base64 of an uncompressed point of 65 bytes, other than the point at infinity | The new device's seal key, which its read key carries. |
| `tenant` | string | required | a UUID of 36 bytes, in the spelling of readauth.md's audience | The tenant of the invite. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the new device signed. |

`seal_key` is optional because a device may have no place to hold one, such as a device whose signer answers `seal-pub` or `open-seal` with `unknown command` (signer.md, "`seal-pub` and `open-seal`"). A device that signs in a call makes and approves invites when its signer answers both, and otherwise none. A device whose read key has no seal key approves an agent's request and a join request as any owner device does, and makes and approves no invite of either kind. agentdoc.md's rules already hold it to that: a device without a seal key makes no invite ("The rules of the invite"), and the seal has no entry for it, so it opens none ("Opening a seal", step 4).

The document is at most 2,048 bytes, and a reader MUST refuse one over it with `Limit`. (no vector: the corpus holds no device join) The largest legal join has `key` at the 1,024 bytes of a key line, `read_key` at the 160 bytes of an `ecdsa-sha2-nistp256` key line with no comment, a `seal_key`, `kind` at 8 bytes and `ts` at its cap, and it is 1,445 bytes.

A verifier of a device join, which is the coordinator or an approver, verifies it by the 5 steps of agentdoc.md's "The rules of the join", with the namespace `tlmaccess-device-join` in place of `tlmaccess-agent-join`, `key` in place of `agent_key` and the rules of the fields below, and it MUST accept a join only when every step passes. (no vector: the corpus holds no device join) The coordinator's rules of the join in agentdoc.md hold for a device join. The rules of the fields:

- A `tenant` outside its grammar MUST be refused with `Name`. An `invite_id` that is not 32 lower-case hexadecimal digits and a `kind` outside the 4, `recovery` included, MUST be refused with `Invalid`. A `key` or a `read_key` that is not exactly 1 public key in its one spelling, or that has a comment, a `read_key` of another type than the 2, and a `seal_key` that is not a P-256 point in its one spelling MUST be refused with `Key`, and so MUST a `read_key` that is the invite key, whose secret is in the device token. (no vector: the corpus holds no device join)
- A reader MUST NOT treat `kind` as true, and no check, gate or decision relies on it, as policydoc.md says of an admin key's kind. (no vector: needs the reader's decisions)
- A signer that holds an anchor (signer.md, "`read-token`") and reads the device join that it signs, such as the owner's app or a helper that describes `tlmaccess-device-join` through decode/, MUST refuse to sign one whose `tenant` is not the anchor's `TENANT`, and one that holds none shows the `tenant` in its approval. A signer that reads the device join that it signs also MUST refuse to sign one while it holds a baseline, whether or not it holds an anchor, because a new device signs its join before `follow` takes its anchor and a rerun resends the stored join and never signs a new one ("The new device's steps for a device invite"). Both refusals answer with stderr starting `refusing to sign this join` (signer.md, "Answers"). The coordinator and the approver refuse such a join with `Scope` anyway (agentdoc.md, "The rules of the join", step 4), so this is an earlier refusal on the device itself, before a `tilism` that an attacker controls can spend the owner's key on a join for another account. (no vector: needs the signer's state)

### The device token

The device token is the text that the owner carries by hand from the inviting device to the new device. It is agentdoc.md's join token for a new owner device: the same 10 words, in the same order and the same spellings, except the first word and the second.

```
tlmaccess-device-v1 LABEL TENANT URL PIN INVITE_ID INVITE_HASH SECRET VERSION HASH
```

`tlmaccess-device-v1` is the format and its version. `LABEL` is the invite's `label`, which the new device shows and nothing trusts. `INVITE_HASH` is the SHA-256 of the device invite's bytes, and `VERSION` and `HASH` are the head that the inviting device had verified, which is the new device's anchor (policydoc.md, "The rules of the key list"). The inviting device MUST write the head whose read keys it sealed the invite to, so that `VERSION` is the seal's `version`. A reader MUST read a device token by the 4 steps of agentdoc.md's join token, with `tlmaccess-device-` in place of `tlmaccess-join-` and `tlmaccess-device-v1` in place of `tlmaccess-join-v2`, and MUST NOT repeat any part of the text in a refusal. (no vector: the corpus has no token family yet; the device token's parser is in the client, beside the join token's in internal/client/join, and its tests are to cover each accept and refuse rule of the token line) So a reader of a join token refuses a device token, and a reader of a device token refuses a join token, each as text that is not a token of its kind. The token's life is the invite's, at most 3,600 seconds.

While the invite waits, the inviting device MUST keep showing the token's `TENANT`, `VERSION` and anchor check, which the new device's signer asks the owner to compare (signer.md, "`read-token`"). (no vector: needs the inviting device's screen)

```
anchor_check = first 16 bytes of SHA-256(S("tlmaccess-device-anchor-v1") || S(invite_hash) || S(head))
```

`invite_hash` is the 32 bytes that `INVITE_HASH` spells, and `head` is the 32 bytes that `HASH` spells after `sha256:`, each framed by `S()` ("Encoding"). The check is written as 32 lower-case hexadecimal digits. The inviting device computes it from the SHA-256 of the invite that it signed and the head that it writes in the token. The new device's signer computes it from the token's own `INVITE_HASH` and `HASH`, and checks neither against anything else. Every implementation MUST compute it by this formula and no other. (no vector: the pairing family has no case for it yet; "Worked examples" gives its bytes) The invite is fresh, so a token whose `HASH` differs and whose check matches is a second preimage of 128 bits that an attacker has to find while the invite waits, and a head whose bytes it chose earlier gives it no collision, as 32 digits of `HASH` alone would at about 2^64 work.

### The approver's steps for a device invite

An owner device approves a device join by the steps below, which are agentdoc.md's "Approving a join" with the changes that they name. Every owner device that has an entry in the invite's seal can approve, the device that made the invite included. Its inputs are those of agentdoc.md's steps, with the label that the owner gives in place of the agent's name. It MUST NOT sign the publish of step 10 unless steps 1 to 9 have passed. (no vector: needs the owner's device)

1. **The invite.** It verifies the device invite under the read keys of its own verified head, as agentdoc.md's step 1 verifies an invite under its admin keys. The inviting device is the `device` of the read key that signed it. Before it asks for the code, it MUST show the inviting device and the invite's `ts`, so that an invite that the owner did not make stands out. It MUST name that device as the one whose `tilism` made the invite, such as "invite made by DEVICE", in words that don't say the device approved it, because a read key signs an invite with no prompt ("The device invite"). (no vector: needs the owner's device)
2. **1 open invite for the label.** agentdoc.md's step 2, with the label in place of the agent's name. It counts the open invites of both kinds whose name, which `ListInvites` gives in a row's `agent`, is that label.
3. **The join.** It verifies both signatures of the stored device join against the invite of step 1 ("The device join object") before it asks for the code.
4. **The time.** agentdoc.md's step 4.
5. **The device.** The device of the join, with the invite's `label`, fits its own verified head, by the checks of step 5 of "The approver's steps" of device sign-in, with the join's `key`, `read_key` and `seal_key`, when it has one, in place of the request's, and with their refusals. The `read_key` is not the invite's `invite_key`, whose secret is in the token, which step 5 of agentdoc.md's join already holds for `key`. Otherwise `Key`. When a check fails it reveals nothing, asks for no code and cancels the invite with `CancelInvite`, because the invite takes only 1 join.
6. **Its nonce.** agentdoc.md's step 5, which opens its entry of the seal with the flow `device-invite` at step 6 of "Opening a seal".
7. **The pin.** agentdoc.md's step 6.
8. **Reveal.** Before it reveals, when the `version` of its own verified head is not the seal's `version` (agentdoc.md, "The seal object"), it warns the owner that the policy changed after the invite was made, so the code that the new device shows will not match, and offers to cancel the invite and invite again. The seal's `version` is the version of the head that the token names, because the inviting device seals with the head that it writes in the token. It then reveals by agentdoc.md's step 7.
9. **The code.** It computes the code with the flow `device-invite`, its own `device`, the join's `key`, its E and the hash of the head that step 5 held the device to, which is its own verified head, and reads the owner's input as agentdoc.md's step 8 does, which ends the run on the 3rd well-formed input that differs and cancels the invite. The new device fills `head` with its token's `HASH` ("The new device's steps for a device invite", step 5), so the 2 codes match exactly when this head is the head that the inviting device had verified when it made the token.
10. **Approve.** On a match it signs the publish, after that head, that adds the device of the join as 1 unit: an admin key with the join's `key` and `kind` and the invite's `label`, and a read key with the join's `read_key`, whose `device` is that label and whose `seal_key` is the join's `seal_key`, or which has none when the join has none. A new device's keys enter the policy by an invite only through that publish. It needs the head's `admin_threshold` of signatures, as step 9 of device sign-in's approver says.

### The new device's steps for a device invite

The new device's inputs are its device token, its new keys, its clock, what `GetInvite` of `AgentService` returns, and after the publish the policies that its read key fetches. It MUST NOT show a code that these steps did not compute, and MUST NOT take a head as its own before step 7. (no vector: needs the new device's state)

1. **The anchor.** It reads the device token ("The device token"). When its admin key is held by a signer that keeps a baseline, it takes the token from that signer, which reads it from the owner (signer.md, "`read-token`"), so that the signer holds the anchor from the owner's hand. Its anchor is the token's `VERSION` and `HASH`, and it fetches no policy before step 7. Before the publish the only key of its own that the coordinator accepts is the invite key, and the coordinator accepts that key for `JoinInvite` and `GetInvite` alone (proto.md, "The AgentService schema"), so the new device can't read the chain.
2. **The invite.** It takes the invite by agentdoc.md's step 1 of "The agent's wait", with the device token's `INVITE_HASH`, `TENANT` and `INVITE_ID`. It takes its label from the invite.
3. **The join.** It makes its admin key and its read key, and a seal key when it has a place to hold one ("The device join object"), signs a device join with the invite key and its admin key, and sends it with `JoinInvite` (proto.md).
4. **The end and the reveal.** agentdoc.md's steps 2 and 3 of "The agent's wait".
5. **The head of the code.** Its head is the token's `HASH`, the head that the inviting device had verified, and it fetches nothing for it, for the reason of step 1. The approver fills `head` from its own verified head, so the codes differ when the approver holds another head, such as after a publish that came after the invite.
6. **The code.** It computes the code with the flow `device-invite`, the `device` of the reveal, its `key`, the reveal's nonce and the token's `HASH`, and shows it with that device's name, as "type this on laptop".
7. **Joined.** It waits on `GetInvite` for `INVITE_STATE_APPROVED`, which is the coordinator's word and only tells it when to look. It then follows the chain from the anchor, as policydoc.md's rule of the key list for a reader that holds no head and no admin key of the owner's chain says, under read tokens that its own read key signs, which `OwnerService` accepts once the head holds that key (proto.md). It follows until a verified head holds its `key` as an admin key with the invite's `label`, and its `read_key`, with its `seal_key` when it sent one, as that device's read key. That head is its first head, from which it follows the chain (policydoc.md), and the join is done only then. When the document that carries the anchor's hash fails a check that reads only its bytes, such as its tenant, its version, or the first-document rules on its keys and threshold, no rerun can fix it, because the owner carried that hash. `tilism` checks these before it sends the chain to the signer (signer.md, "`follow`", `tilism`'s step 1). When the signer's `follow` answer names a version whose hash differs from that of the document that `tilism` verified at that version, which `tilism` compares itself, and the signer then refuses the verified documents from that version with `refusing to follow: fork at <version>` (signer.md, "`follow`", `tilism`'s step 2), the signer followed another chain. In each of these cases the device is not on the owner's chain. It MUST say so, offer no retry, and say that `tilism key revoke LABEL` on another of the owner's devices removes its keys. When the document's bytes failed a check that reads only them, it MUST say that, once that revoke has landed, a new device invite joins it again with the same keys, because its signer took no baseline. When the signer refused a fork, it MUST say that a new device invite joins it again only with a new admin key, which holds no baseline, because the old key's signer keeps the baseline that `follow` took and `forget-first-publish` never clears one (signer.md, "`forget-first-publish`"). A document at the anchor's version with another hash than the anchor is the coordinator's fault and not the device's, whatever keys sign it, because the device holds only the anchor's hash and can't tell 2 documents that the owner signed at 1 version from 1 that a coordinator signed under keys of its own. So are the anchor's own bytes with signatures, which the hash does not cover, that don't verify or don't meet the quorum. A hostile coordinator alone therefore can't make the owner revoke an honest key. Those refusals, and any other, such as a signature that can't be checked yet (sshsig.md), are reported with their reason and can be retried. A signer that keeps a baseline takes it by signer.md's `follow`, from the anchor. Its admin key then signs that head's key list, as policydoc.md's rules of the key list say of an admin key that another device holds. When the invite reads `INVITE_STATE_CANCELLED`, or its `expires` has passed with no such head, it MUST say that the join did not complete, that running the same command again with the same token finishes the join if a later publish adds its keys, and that `tilism key revoke LABEL` on another of the owner's devices removes them, with LABEL the invite's `label`. (no vector: needs the new device's screen)

At an `admin_threshold` above 1 the publish waits for co-signers ("The approver's steps for a device invite", step 10), so it can land after `expires`, when the new device has stopped at step 7. The new device keeps its keys and its join after it stops, so that a rerun can finish. A rerun with the same token reads the token again by step 1 and MUST NOT sign a new join, because a join of other bytes cancels the invite (agentdoc.md, "The rules of the invite"). (no vector: needs the new device's state) While the invite key works, the rerun resends the bytes of its first join, which the coordinator answers as a duplicate, and goes on from step 4, or from step 7 when the invite reads `INVITE_STATE_APPROVED`. Once the invite key no longer works, it runs step 7 alone from the anchor, and is joined when a verified head holds its keys. A signer that keeps a baseline holds its anchor for at most 86,400 seconds after the owner approved it (signer.md, "`read-token`"), so a later rerun asks the owner to compare against an invite that no longer waits, and the owner then invites again. A device that never sent a join has nothing to finish, and a rerun after `expires` tells the owner to invite again.

## Device sign-in

In `device-signin` no token exists, so the joiner commits. The new device holds a policy head that it fetched, draws N and a `request_id`, and signs a join request with its new key that carries `commit` over N, its key and that head, and the rest of the device that it asks to add. The coordinator stores the request and relays it to the owner's devices (proto.md, "Join requests"). An approver verifies the request, draws E and posts it as its answer. The new device takes the first answer, reveals N once, and shows its code. The approver checks N against the request's `commit`, reads the owner's code, and on a match signs the publish that adds the key and shows the confirmation code, which the owner types into the new device. The new device takes the head that it committed to as its first baseline only when the confirmation matches.

### The join request

The join request is a document of canonical JSON that the new key signs with a detached SSHSIG in the namespace `tlmaccess-join-request` (sshsig.md). It names its own key, so its verifier reads the key from the bytes, after their size cap, to verify the signature over them. The signature shows only that the sender holds the key. Nothing else in the request is trusted until the codes match.

The request carries the whole new device, which is its admin key with a label and a kind, and its read key with a seal key, so that the approver publishes the device as 1 unit and every field of it is under the new key's signature.

#### The join request object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `commit` | string | required | 64 lower-case hexadecimal digits | The commitment of "The commitment" over N, with `extra` made of `key` and `head`. |
| `head` | string | required | policydoc.md's Hash | The hash of the policy head that the new device holds, which it takes as its first baseline if the run succeeds. |
| `key` | string | required | exactly 1 public key, of a type that policydoc.md allows for an admin key, which is any type of a key line, in the spelling of bundle.md's section on key lines, with no comment | The new device's admin key, which the run approves and which signs the request. |
| `kind` | string | required | 1 of policydoc.md's admin key kinds other than `recovery`: `se`, `sk`, `software` or `device` | How the new device says that it holds `key`. It is the device's own report, which nothing verifies. It is never `recovery`, because a recovery key stays off every device and alone can set the whole admin set (policydoc.md, "Recovery keys"), so a device that joins can't make itself one. |
| `label` | string | required | account name grammar (policydoc.md) | The new device's label, which its admin key and its read key's `device` take. |
| `read_key` | string | required | exactly 1 public key, of a type that policydoc.md allows for a read key, which is `ssh-ed25519` or `ecdsa-sha2-nistp256`, in the spelling of bundle.md's section on key lines, with no comment | The new device's read key. |
| `request_id` | string | required | 32 lower-case hexadecimal digits | 16 random bytes that the new device chose, which name the run. |
| `seal_key` | string | required | a P-256 point in the spelling of policydoc.md's `seal_key`: 88 bytes of the standard padded base64 of an uncompressed point of 65 bytes, other than the point at infinity | The new device's seal key, which its read key carries. |
| `tenant` | string | required | a UUID of 36 bytes, in the spelling of readauth.md's audience | The tenant that the new device asks to join. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the new device signed. |
| `version` | unsigned integer | required | an integer from 1 to 2^53-1 | The version of the head that `head` names. |

The document is at most 2,048 bytes, and a reader MUST refuse one over it with `Limit`. (no vector: the corpus holds no join request case) The largest legal request has `key` at the 1,024 bytes of a key line, `read_key` at the 160 bytes of an `ecdsa-sha2-nistp256` key line with no comment, `label` at 32 bytes, `kind` at 8 bytes and every number at its cap, and it is 1,673 bytes. A `tenant` or a `label` outside its grammar MUST be refused with `Name`. (no vector: the corpus holds no join request case) A `commit` or a `request_id` that is not its count of lower-case hexadecimal digits, a `head` that is not a Hash, a `kind` outside the 4, `recovery` included, and a `version` of 0 MUST be refused with `Invalid`. (no vector: the corpus holds no join request case) A `key` or a `read_key` that is not exactly 1 public key in its one spelling, or that has a comment, a `read_key` of another type than the 2, and a `seal_key` that is not a P-256 point in its one spelling MUST be refused with `Key`. (no vector: the corpus holds no join request case) These are the rules of each field alone. The approver holds the device to policydoc.md's rules across the document at step 5 of "The approver's steps". A reader MUST NOT treat `kind` as true, and no check, gate or decision relies on it, as policydoc.md says of an admin key's kind. (no vector: needs the reader's decisions)

#### Verifying a join request

A reader of a join request, which is the coordinator or an approver, MUST accept it only when every step below passes, and MUST NOT trust any field before step 3 has passed. (no vector: the corpus holds no join request case)

1. **Size.** The bytes are at most 2,048. Otherwise `Limit`.
2. **Form and fields.** The bytes are in canonical form and decode as the join request object, and each field meets its rules. Otherwise the refusal of canonical-form.md, or the one that the rule names.
3. **Signature.** A signature in `tlmaccess-join-request` by `key` verifies over the same bytes. Otherwise the reason that sshsig.md gives.
4. **Scope.** The request's `tenant` is the tenant that the reader expects. Otherwise `Scope`.

### The new device's steps

The new device's inputs are the head that it holds, its new key, its clock, the answers and the confirmation code. It MUST take its first baseline only by step 7. (no vector: needs the new device's state)

1. **Commit.** It draws N and a `request_id`, and signs a join request whose `commit` is over N, its key and the hash of the head that it holds, with that head's `version`, its label, its kind, its read key and its seal key. It sends the request with `CreateJoinRequest` (proto.md).
2. **The answer.** It reads answers with `GetJoinRequest` and takes the first E that it reads. An answer with other bytes than that E, read at any time after it took one, before or after it revealed N, MUST end the run: it reveals nothing more, stops showing the code and goes to step 6. (no vector: needs the new device's state) Only a coordinator that lies serves 2 answers, because the coordinator stores the first answer and refuses every other.
3. **Reveal.** Once it holds E, it reveals N with `RevealJoinRequest`, at most once, and never once the run has ended by its own clock. (no vector: needs the new device's state and clock)
4. **The code.** It computes the code with `device` empty, its key, N, E and the head of step 1, and shows it. The prompt MUST say that only the tilism app or CLI on a device that the owner already uses shows this code, and never a browser. (no vector: needs the new device's screen)
5. **The confirmation.** It asks for the confirmation code and reads each input by "Reading a typed code". A typo or a code that differs lets the owner try again until the run ends, because the coordinator neither types nor steers the confirmation.
6. **Giving up.** When the run ends with no matching confirmation, it keeps its key and takes no baseline. The approver may already have published the key when the codes matched, so it MUST say that the key may be in the policy and that `tilism key revoke LABEL` on another of the owner's devices removes it, with LABEL the request's `label`, which is the label of the admin key that the approver would have published. (no vector: needs the new device's screen)
7. **Baseline.** When the confirmation matches, it takes the head of step 1 as its first baseline, and from there follows the chain (policydoc.md).

### The approver's steps

The approver's inputs are the stored join request, its own verified head, its clock, its store of request ids, the reveal and the code that the owner types. It MUST NOT sign the publish of step 9 unless steps 1 to 8 have passed. (no vector: needs the approver's state)

1. **Verify.** It verifies the request by "Verifying a join request", expecting its own tenant.
2. **A fresh run.** It MUST keep the `request_id` and the SHA-256 of the request's bytes of every request that it answers, with its E, until at least 630 seconds after the request's `ts` by its own clock, across restarts, which is as long as step 3 accepts the request. (no vector: needs the approver's store) A request with a kept `request_id` and other bytes is refused with `Stale`. A request with a kept `request_id` and the same bytes continues its run at step 7 with the E that it kept.
3. **The time.** The request's `ts` is no more than 630 seconds behind the approver's clock, the run's 600 seconds and the 30 of skew, and no more than 30 seconds ahead of it. Otherwise `Window`, and it asks for no code.
4. **The head.** The request's `version` and `head` are those of its own verified head. Otherwise `Head`: it says that this device sees another policy, and it asks for no code.
5. **The device.** The device that the request carries fits that head. The head has fewer than 16 admin keys, which bounds its read keys too by policydoc.md's rule 3. Otherwise `Limit`, and it says that the owner has the most devices that a policy holds. Its `label` is the label of no admin key of the head. Otherwise `Invalid`, which is the reason of policydoc.md's rule 3 for 2 admin keys with 1 label, and it says that the owner already has a device of that name. The head with the request's `key` added as an admin key and its `read_key` and `seal_key` added as a read key meets policydoc.md's rule 2, so no key is in 2 places, the 2 keys of the request included, no other read key has its seal key, and its seal key is the point of no P-256 key of the head or the request. Otherwise `Key`, the reason of rule 2. Either way it answers nothing and asks for no code. (no vector: needs the approver's head)
6. **Answer.** It draws E, keeps it by step 2, and posts it with `AnswerJoinRequest`. When the stored request already holds an answer that is not its own, it tells the owner that another device answered and to approve there, and it stops.
7. **The reveal.** It reads N with `GetJoinRequest`. The request in that response has the bytes whose SHA-256 step 2 keeps. Otherwise `Stale`, and it cancels the run with `CancelJoinRequest`. N meets the request's `commit`, computed with the request's `key` and `head`. Otherwise `Commit`: it shows nothing and cancels the run with `CancelJoinRequest`.
8. **The code.** It computes the code with `device` empty, the request's key, N, E and the verified head that step 4 compared, and reads the owner's input by "Reading a typed code" and "The rules of every flow", which end the run on the 3rd well-formed input that differs. It then cancels the run with `CancelJoinRequest`.
9. **Approve.** On a match it shows the confirmation code, computed with that same head, and signs the publish that adds the device of the request that step 1 verified, as 1 unit: an admin key with the request's `key`, `label` and `kind`, and a read key with the request's `read_key`, whose `device` is that `label` and whose `seal_key` is the request's `seal_key`. A new device's keys enter the policy only through that publish. The publish changes the admin keys and the read keys, so it needs the head's `admin_threshold` of signatures, as any such change does (policydoc.md, "How many signatures a change needs"), and at a threshold above 1 it waits for co-signers like any other change.

## The rules of every flow

- An approver MUST NOT show the code that it computes, and MUST cancel the run on the 3rd well-formed input that differs, with `Mismatch`. (no vector: needs the approver's state) Malformed input asks again and is not counted. The count covers 1 run on 1 approver. So a coordinator that ignores the cancel and keeps the invite listed gets 3 more inputs on each other device of the owner, which is accepted: each device reveals its own E only after it pins the join, so the coordinator never holds an E that it could grind a join against, and the extra inputs buy no key, while 1 count across devices would need state that they do not share.
- An approver MUST keep the count of a run with the run's pin, which is the pin of the invite flows and the kept `request_id` of `device-signin`'s step 2, in the same store and across restarts, so that a restart does not give a coordinator 3 more tries. (no vector: needs the approver's store) An approver may drop a pin and its count once the run has ended by its own clock with the 30 seconds of skew, which is the invite's `expires` plus 30 seconds in the invite flows and the join request's `ts` plus 630 seconds in `device-signin`.
- An approver MUST sign nothing that adds the joiner's key before the owner's code matches. (no vector: needs the approver's state)
- A side that receives a reveal MUST check it against a commitment that came by a path the coordinator can't forge before it computes a code. That is the invite whose hash the join token holds in the invite flows, and the signed join request in `device-signin`. (no vector: needs the side's state)
- A web console MUST NOT show or ask for a pairing code or a confirmation code. (no vector: needs the console) The console is served by the coordinator, so a console could stand in for the approver and show a confirmation that the coordinator computed for its own E.
- An owner's device and the coordinator MUST NOT put a code or a confirmation code in a push or a log, so that the owner types a code only from the screen of the side that shows it. (no vector: needs the device's push and log) A code is not a secret, because an attacker that sees one has already fixed its own value, so an agent's code that reaches a transcript gives nothing away.

## Refusals

| Reason | When a side gives it |
|---|---|
| `Commit` | A revealed nonce does not meet the commitment that the side holds, or names a device that the invite's commitments lack. |
| `Typo` | A code that the owner typed is a typo by step 1 or step 5 of "Reading a typed code". It counts for nothing toward `Mismatch`, and the reader asks again. [vector: pairing/read-refuse-no-break-space] [vector: pairing/read-refuse-too-short] |
| `Mismatch` | The 3rd well-formed code that the owner typed differs from the approver's. |
| `Pinned` | An approver that pinned 1 join of an invite is asked to reveal for, or approve, another. |
| `Head` | A join request names a head other than the approver's own verified head. |
| `Stale` | A join request has a `request_id` that the approver keeps for other bytes. |
| `Window` | A join request's `ts` is more than 630 seconds behind the approver's clock or more than 30 seconds ahead of it. |
| `Scope` | A join request is for another tenant. |
| `Limit`, `Name`, `Invalid`, `Key` | A join request, a device invite or a device join is over its cap or breaks a rule of its fields. On an approver, `Invalid` also refuses a `label` that an admin key of its head has, and `Key` a device whose keys break policydoc.md's rule 2 beside its head (step 5 of each approver's steps) or a device join whose `read_key` is the invite key. |

A signature that fails is refused with sshsig.md's reason, and bytes that are not canonical with canonical-form.md's. Each reason of this table is the device's own and travels in no message, except that the coordinator's checks of the same messages give the refusals that proto.md names.

## Worked examples

The examples use the tenant `0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77` and the `agent_key` of agentdoc.md's join example, whose wire encoding is `0000000b7373682d65643235353139000000209073f20ed52df08662c4563dec397b9f4f1de539697652a26d1c5ef53a951db8`. Each value that the examples compute, except the anchor check, is a case of the family `pairing`, and the documents of the examples, the 2 invites, the device join and the join request, are not.

**An agent invite.** The invite is agentdoc.md's invite example, `invite_id` `1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f`, sealed to `laptop` and `phone`. `laptop`'s E is 32 bytes that are each `11`, and `phone`'s is 32 bytes that are each `22`. The commitments, with `run_id` the 32 bytes of the text `1f1f…1f` and an empty `extra`, are these.

| Device | `commit` |
|---|---|
| `laptop` | `730456d9225e77c25cfa995b15656a65376464cc23e42b054c17decef88820bb` [vector: pairing/commit-agent-invite-laptop] |
| `phone` | `9d8604c83d6528dadb18d0a7fe116db6cbde5d3ef6a7c4966dda32872f81041e` [vector: pairing/commit-agent-invite-phone] |

The v0.2 invite with those commitments is the 450 bytes below, and its SHA-256, which the join token carries as `invite_hash`, is `c1c1d219cf90f047584e73d64972ac013fa66d395950607ecc22efabe065bdfa`.

```
{"agent":"agent-m","commits":[{"commit":"730456d9225e77c25cfa995b15656a65376464cc23e42b054c17decef88820bb","device":"laptop"},{"commit":"9d8604c83d6528dadb18d0a7fe116db6cbde5d3ef6a7c4966dda32872f81041e","device":"phone"}],"expires":1700000900,"invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","invite_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000000}
```

When `laptop` reveals, the input of the code is the 226 bytes below, as hexadecimal on 1 line. Its SHA-256 is `315c689ec0c8591feb013827c7080bd88dafd46c0f7d3ce3816b8d19b0ed2a97`, and the code is `65E6H7P0`, shown as `65E6-H7P0`. [vector: pairing/code-agent-invite-laptop] When `phone` reveals, the code is `93DQS63G`, from the hash `48db7c98708cd14ed90f93fb25579153902025b19c59402292230f89d81697ae`. [vector: pairing/code-agent-invite-phone]

```
00000015746c6d6163636573732d7361732d636f64652d76310000000c6167656e742d696e766974650000002430623963376130652d356434312d346331652d396133622d326636643865316334613737000000203166316631663166316631663166316631663166316631663166316631663166000000066c6170746f70000000330000000b7373682d65643235353139000000209073f20ed52df08662c4563dec397b9f4f1de539697652a26d1c5ef53a951db80000002011111111111111111111111111111111111111111111111111111111111111110000000000000000
```

**A device invite.** The new device is `desktop`, and its admin key, its read key and its seal key are those of the sign-in example below, so its key's wire encoding is `0000000b7373682d65643235353139000000208a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f17`. The invite's `invite_id` is `3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f`, its `invite_key` is the agent invite's, and it is sealed to `laptop` and `phone` with the E of each in the agent invite. The commitments, with the flow `device-invite`, `run_id` the 32 bytes of the text `3f3f…3f` and an empty `extra`, are these.

| Device | `commit` |
|---|---|
| `laptop` | `90c2adfbeb95823a181c56cca853c088855458265b7d5ca5383e270322cef338` [vector: pairing/commit-device-invite-laptop] |
| `phone` | `827207d7c0e1e9752c9212141dabbe8f38cc2f7359f03f1223df4689392254ae` [vector: pairing/commit-device-invite-phone] |

The device invite is the 450 bytes below, and its SHA-256, which the device token carries as `INVITE_HASH`, is `b4d83ef6babedd54bd584786f5929e62c4b6db3e691f54eb7271683eb46fd396`.

```
{"commits":[{"commit":"90c2adfbeb95823a181c56cca853c088855458265b7d5ca5383e270322cef338","device":"laptop"},{"commit":"827207d7c0e1e9752c9212141dabbe8f38cc2f7359f03f1223df4689392254ae","device":"phone"}],"expires":1700000900,"invite_id":"3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f","invite_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c","label":"desktop","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000000}
```

The device token, for the coordinator and the anchor of agentdoc.md's join token example, is this 1 line. Its `SECRET` is the 32 bytes that are each `01`, whose public key is the `invite_key`.

```
tlmaccess-device-v1 desktop 0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.test sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f b4d83ef6babedd54bd584786f5929e62c4b6db3e691f54eb7271683eb46fd396 0101010101010101010101010101010101010101010101010101010101010101 7 sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658
```

The input of its anchor check is the 102 bytes below, as hexadecimal on 1 line. Its SHA-256 is `0668b55b7b6def802a9fc267eb1304d3c712d772813c3110bba1d9501092576f`, so the anchor check that both devices show is `0668b55b7b6def802a9fc267eb1304d3`. With the head `sha256:2f69e1c0473f581e3384a5fa3215f054c087816ec244cd93287be46a7c7e958e` in place of the token's, it is `9da4207bef03aec9ac75a5506d553ce5`. (no vector: the pairing family has no anchor check case yet)

```
0000001a746c6d6163636573732d6465766963652d616e63686f722d763100000020b4d83ef6babedd54bd584786f5929e62c4b6db3e691f54eb7271683eb46fd39600000020ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658
```

The device join is the 415 bytes below.

```
{"invite_id":"3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqHX/8es4RRV3rNWv7kBUVlaN18ieCQhjoFV7x69J8X","kind":"software","read_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs","seal_key":"BDrasV1mJWvxXNcWA1s/BBRE5RL+0d1k1Lp1WX0g42bxVG0skKg+uroBWVCZ5fP/u9M4THSU3mdZ/dXmXvrpzGc=","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000100}
```

The approver's verified head is the head of the sign-in example, version 7 with the hash `sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658`, which is the head that the token names, so both sides fill `head` with that hash. When `laptop` reveals, the input of the code is the 259 bytes below, as hexadecimal on 1 line. Its SHA-256 is `20483702cfdfdede316827252785dfbe84150724980b79fc9632d6087f97ce96`, and the code is `4143E0PF`, shown as `4143-E0PF`. [vector: pairing/code-device-invite-laptop]

```
00000015746c6d6163636573732d7361732d636f64652d76310000000d6465766963652d696e766974650000002430623963376130652d356434312d346331652d396133622d326636643865316334613737000000203366336633663366336633663366336633663366336633663366336633663366000000066c6170746f70000000330000000b7373682d65643235353139000000208a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f170000002011111111111111111111111111111111111111111111111111111111111111110000000000000020ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658
```

**A sign-in join.** The new key is the `ssh-ed25519` key of the seed of 32 bytes that are each `06`, `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqHX/8es4RRV3rNWv7kBUVlaN18ieCQhjoFV7x69J8X`. The `request_id` is `2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f`, so `run_id` is 16 bytes that are each `2f`. N is 32 bytes that are each `44`, E is 32 bytes that are each `55`, and the head is version 7 with the hash `sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658`. The new device is `desktop`, of the kind `software`. Its read key is the `ssh-ed25519` key of the seed of 32 bytes that are each `07`, `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs`, and its seal key is the P-256 point of the scalar of 32 bytes that are each `08`. `extra` is `000000330000000b7373682d65643235353139000000208a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f1700000020ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658`, and the commitment is `17342b55596b0050f3e0d9b9bc4bf4dad59f61443721e0fe4a82a956283ddfbe`. [vector: pairing/commit-device-signin] The join request is the 603 bytes below.

```
{"commit":"17342b55596b0050f3e0d9b9bc4bf4dad59f61443721e0fe4a82a956283ddfbe","head":"sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqHX/8es4RRV3rNWv7kBUVlaN18ieCQhjoFV7x69J8X","kind":"software","label":"desktop","read_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs","request_id":"2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f","seal_key":"BDrasV1mJWvxXNcWA1s/BBRE5RL+0d1k1Lp1WX0g42bxVG0skKg+uroBWVCZ5fP/u9M4THSU3mdZ/dXmXvrpzGc=","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000000,"version":7}
```

The code and the confirmation code do not read the request's bytes, so the device's label, kind, read key and seal key change neither. The code is `Q81P2ZE7`, from the hash `ba03617dc7b179cf3fc3cfa588f753fda06bfcb859371d28a7208198521ef6a7`. [vector: pairing/code-device-signin] The confirmation code is `1FVDK9QF`, from the hash `0bf6d9a6ef4c3bb8115f6be43d48ddf49b73f2de4fd22a51f7449859c9a7fc9e`. [vector: pairing/confirm-device-signin]

**Cases that must differ or fail.** Each row changes 1 input of the examples above and gives what a correct implementation computes.

| Case | Input changed | Result |
|---|---|---|
| A reveal 1 bit off | `laptop`'s E with its first byte `10` in place of `11` | `commit` `7fb120caf3563b4aa8d6ea77f50196a952d487858728c0b11c8a326c2b4ea48b`, which is not `laptop`'s, so `Commit` [vector: pairing/commit-reveal-one-bit-off] |
| Another run | `laptop`'s E under the `invite_id` `2f2f…2f` | `commit` `27e440d1fcf1c757a8111ac80640e8a946b2dd98bf11c57e48621ad102496c48` [vector: pairing/commit-another-run] |
| A swapped key | `laptop`'s code with the invite example's `invite_key` as the joiner's key | `SSN0473E` [vector: pairing/code-swapped-key] |
| Another flow | `laptop`'s inputs of the agent invite with only `flow` changed to `device-invite`, so that the flow is the 1 input that differs. No run computes this code, because a device invite fills `head` with 32 bytes | `15QP76S2` [vector: pairing/code-another-flow] |
| Framing | `device` `lapto` and a key of the byte `p` followed by `laptop`'s key, which plain concatenation would join to the same bytes as `laptop` and its key | `S3K0VPAT`, where `laptop` gives `65E6H7P0` [vector: pairing/code-framing] |
| A forked head | the sign-in example with the approver's head `sha256:2f69e1c0473f581e3384a5fa3215f054c087816ec244cd93287be46a7c7e958e` in its `head` slot | the approver's code `QSNN3M6T` and confirmation `G2SQPCES`, where the new device's are `Q81P2ZE7` and `1FVDK9QF` [vector: pairing/code-forked-head] [vector: pairing/confirm-forked-head] |
| A device invite at another head | `laptop`'s code of the device invite with the head `sha256:2f69e1c0473f581e3384a5fa3215f054c087816ec244cd93287be46a7c7e958e`, as an approver whose verified head is not the token's computes it | `1F2BVJ6B`, where the shared head gives `4143E0PF` [vector: pairing/code-device-invite-other-head] |
| A sealed E that is not committed | a seal entry that opens to any value whose `commit` is not its device's | `Seal` (agentdoc.md, "Opening a seal") (no vector: needs a seal, which pkg/agentdoc's seal tests hold) |

The forked head is the relay that a code with 2 head slots, 1 for each side, would let through: a coordinator that serves the 2 sides different heads and relays each side's hash to the other makes both compute over the same 2 hashes, and the codes match. With 1 slot that each side fills from its own view, the 2 sides' codes differ.

**Typed input.** Against the code `65E6H7P0`, the inputs `65E6H7P0` [vector: pairing/read-accept-bare], `65e6-h7p0` [vector: pairing/read-accept-lower-case-with-hyphen] and `65E6-H7P0` [vector: pairing/read-accept-hyphen] match, and so does ` 65E6-H7P0` with a leading space, which step 2 drops. [vector: pairing/read-accept-leading-space] `65E6-H7P0` followed by a non-breaking space U+00A0, the bytes `c2 a0`, is a typo by step 1, because step 2 drops only the ASCII space and tab. [vector: pairing/read-refuse-no-break-space] `65E6H7P` [vector: pairing/read-refuse-too-short], `65E6H7P00` [vector: pairing/read-refuse-too-long], `65E-6H7P0` [vector: pairing/read-refuse-hyphen-in-the-wrong-place], `65E6 H7P0` [vector: pairing/read-refuse-space-inside], `65E6–H7P0` with an en dash [vector: pairing/read-refuse-en-dash], and `65E6H7PO` with the letter O [vector: pairing/read-refuse-letter-o] are typos. `65E6-H7P1` is well formed and differs. [vector: pairing/read-accept-code-that-differs]

A runner for these cases is the reference implementation's corpus test, and the decoder's in Rust.

## Evolving the construction

Each hash has a label that carries its version, `tlmaccess-sas-code-v1`, `tlmaccess-sas-commit-v1`, `tlmaccess-sas-confirm-v1` and `tlmaccess-device-anchor-v1`, which sshsig.md lists so that no namespace takes them. A change to any input is a new label and never a new reading of an old one. A new flow is a new `flow` name, so a code of one flow never matches in another. The join request, the device invite and the device join are canonical JSON, so a reader refuses a field that it does not know, and a new field reaches every reader before any writer sends it. The device invite and the device join have namespaces of their own and the device token has its own first word, so no reader takes an agent's bytes for a device's, and a change that an older reader would read differently is a new namespace or a new version word, never a new reading of the old bytes.

## Security considerations

The construction assumes a coordinator that relays, reorders, drops and forges every message of both sides, and a holder of a leaked join token. In the invite flows the coordinator has to store its own join, and so fix its key, before any approver reveals, and it can't serve the joiner another E, because no other value meets the commitment in the invite that the join token's hash pins. Each approver pins the join that it verified before it reveals, so a key that the coordinator grinds against a revealed E_i can be approved only by that approver, which has pinned another join, and every other E_i is still hidden when the coordinator has to fix its join for that approver. In `device-signin` the coordinator has to commit to its N before it sees E, and the real device's N stays hidden until the real device has taken its 1 E. The new device commits to its head before E, so the coordinator can't grind document bytes against a revealed N. The device's label, kind, read key and seal key are under the new key's signature, so a coordinator that relays the real device's request can change none of them, and a request of its own carries its own key, whose code the real device does not show. So each run leaves an attacker 1 guess at 2^-40 that its fixed value gives the same code, and the 3 well-formed tries that an approver allows give it at most 3 such chances, about 1 in 366,000,000,000. `RevealInvite`'s call token and its 1 reveal per device bind only an outsider, and no step of this argument rests on them.

The `head` slot holds each side's own view, which for a new device that joins by invite is its token's anchor, so the codes of a device flow match only when both sides name 1 head. A coordinator that never forwards a join request can answer it with its own E and serve the new device a forked head under an admin key of its own. The confirmation code defeats that, because no real owner device shows it for the coordinator's E, and a real approver shows a confirmation over the real head, which does not match on a forked one. A new device that joins by invite needs no confirmation, because it verifies its chain from the token's anchor. It reads no policy before the publish, so the coordinator has nothing to serve it before then, and its code binds the approver's verified head to the anchor that the owner carried.

A device invite keeps the agent invite's argument whole, because its order, its seal, its pin and its commitments are the agent invite's. What it adds is a whole device under the new admin key's signature. A coordinator that relays the real join can change none of its keys, and a join of its own carries its own `key`, whose code the real device does not show. The label comes from the invite that the inviting device signed, so a token's holder can't rename the device. A read key signs that invite without a touch, so a thief who holds an unlocked device can open a device invite, but it adds no device: the device enters the policy only by the publish that the admin keys sign after the owner types the code, and the approver shows the device that made the invite and when (step 1 of "The approver's steps for a device invite"). A join whose admin key or read key is the invite key is refused, because every holder of the token holds that key's secret.

What stays open is the human channel and staleness. The owner reads a code on 1 device and types it into another, and a person who types a code from a source other than the joiner's screen, such as a page that a coordinator serves, defeats every check above, which is why the console shows no code and the new device's prompt names the only places that show one. No protocol change closes that. A coordinator that freezes both sides at the same stale head passes the head check, so a new device's first baseline is no fresher than the approver's own view, and the approver's bound on how stale a head it accepts is its own. A coordinator can always withhold a message, which stops a run and grants nothing.
