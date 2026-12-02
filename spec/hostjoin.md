# Adding a server from the server

A server can join an owner's account from its own side. Root on the server starts a join, and the server shows a code. The owner types that code into an owner's device, which answers, checks the server's answer in turn, and then publishes the server under the owner's approval. A PAKE run under the code binds the server's keys to the owner's account in both directions, so that the coordinator can neither swap the server's host key for its own nor hand the server an account that is not the owner's. This file gives the code and how it is read, the PAKE profile with every input byte for byte, the account check that the server shows, the offer that the server sends and the answer that the owner's device sends, and the steps that each side takes. proto.md gives the calls that carry the 3 messages and the coordinator's record of a waiting server, and this file does not restate them.

The file assumes a coordinator that relays every message of the join and can read, drop, replay, reorder and forge any of them, and a network that it can't trust either. Such a coordinator gains at most 1 online guess at a 40-bit secret for each code against the server and 1 against each owner's device that answers it ("Security considerations").

The words in capitals that mark a requirement are used as README.md describes. The corpus has no family for this file yet. The draft's own vectors for the PAKE's cipher suite are the data file `testvectors/hostjoin/cpace-draft21-ristretto255.json`, and 1 full run of this file's profile is the data file `testvectors/hostjoin/profile-full-run.json`. The PAKE's own tests read both, and every requirement here ends with a reason and no vector.

## Terms

A join is 1 attempt by 1 server to join 1 account, which root on the server starts. The server is the side that joins, and it holds the host key, the report key and, on a server with a TPM, the delegate key that the join binds. The owner's device is the side that types the code, answers, and on success signs the publish that adds the server. A join has 3 messages, each relayed by the coordinator.

| Message | From | Holds |
|---|---|---|
| 1 | the server | `sid`, Ya and the offer ("The offer"), which is ADa |
| 2 | the owner's device | Yb, the answer ("The answer"), which is ADb, and Tb |
| 3 | the server | Ta, when the answer passed every step of "The server's steps", and otherwise a refusal |

Ya, Yb, Ta, Tb, `sid`, ADa and ADb are the values of "The PAKE profile". A pending join is what a server keeps once it has taken an answer: the answer's anchor and policy anchor, under which it verifies its first grants document ("After Ta").

## Encoding

`S(x)` and `wire(k)` are pairing.md's ("Encoding"): `S(x)` is the 4-byte big-endian length of x followed by the bytes of x, and `wire(k)` is the SSH encoding of the key k, with its type string first and no comment. `prepend_len(x)` and `lv_cat(x_0, ..., x_n)` are the draft's (section 6.3 and Appendix A.1 of draft-irtf-cfrg-cpace-21): `prepend_len(x)` is the LEB128 encoding of the length of x followed by the bytes of x, and `lv_cat` is the concatenation of `prepend_len` of each argument in order. `||` is the concatenation of 2 byte strings, and a text in quotation marks is its ASCII bytes. The PAKE uses the draft's framing, so that its inputs are the draft's, and the account check uses `S()`, as pairing.md's hashes do.

## The code

The code is 12 characters of pairing.md's alphabet (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, "The code"), which the server shows in 3 groups of 4 joined by hyphens, as `4F7K-29QD-M3XP`.

- The first group is the handle. It is 20 bits that the coordinator assigns to the waiting server when the server registers its message 1 (`RegisterHostJoin`, proto.md "Host joins"), and it names that server at the coordinator. It is not secret, nothing is computed from it but that lookup, and it is no input of the PAKE.
- The last 2 groups are the secret. Its 8 characters decode to 40 bits, most significant bit first, each character giving the 5 bits of its index in the alphabet, and those 40 bits are the 5 bytes of PRS ("The PAKE profile").

The server MUST draw the secret and `sid` from a cryptographically secure random number generator for each code, independently of the handle and of every earlier code. (no vector: a property of the server's random source) A secret that came from the handle, or a handle computed from the secret, would hand the coordinator an offline search, which is why the 2 parts are drawn apart.

The server MUST NOT send the secret, or any value computed from it other than Ya and Ta, to the coordinator or to anyone else, and MUST NOT write it to a log, so that the code reaches only root on the server, who shows it to the owner. (no vector: the server's output, which no corpus case holds) The owner's device MUST NOT send the secret, or any value computed from it other than Yb and Tb, to anyone, and MUST NOT put it in a push or a log. (no vector: the device's output, which no corpus case holds) A web console MUST NOT ask for or show a join code, because the coordinator serves the console, and a console that asked for the code would hand the coordinator the secret. (no vector: needs the console)

Each side spends a code once.

- A server MUST end each code at the first of these: 900 seconds after it drew the secret, by its own clock, its first answer that fails a step of "The server's steps", the answer that passes them all, and reading `HOST_JOIN_STATE_CANCELLED`, `HOST_JOIN_STATE_EXPIRED` or `not_found` from `GetHostJoinAnswer` (proto.md, "Host joins") before it has taken an answer. (no vector: needs the server's clock and state) It MUST take at most 1 answer for each code, and none once the code has ended. (no vector: needs the server's state) When a code ends without an answer that passed, the server draws a new secret and a new `sid`, registers again for a new handle, and shows the new code, unless its terminal has closed, which ends the join ("The server's steps", step 6). A join MUST show at most 5 codes, and after the 5th has ended the join ends with nothing kept, and root on the server starts a new join to try again. (no vector: needs the server's state)
- An owner's device MUST answer each secret at most once, whatever handle, `sid` and Ya come with it, and MUST refuse a code whose secret it has answered with `Tried`, before it sends anything. (no vector: needs the device's store) It MUST check that a secret is unanswered and record it as answered in 1 atomic step, before it computes Yb, so that 2 runs of 1 code that overlap can't both answer. (no vector: needs the device's store) It MUST keep the record of each code that it answered across restarts for at least 930 seconds after the answer, the code's 900 seconds and 30 seconds of margin. (no vector: needs the device's store) After a refusal the owner types the new code that the server shows.

A coordinator that plays the server chooses Ya under a secret that it guesses, and the owner's device's answer then tells it whether that guess was right, in a run that the server never sees. So each answer is 1 guess, and these rules hold a hostile coordinator to 1 guess for each code against the server, which burns the code on the first failed answer, and 1 against each owner's device that answers it. The device keeps a record of the secret and not of its handle or `sid`, because a coordinator that reports a failure and serves the same handle again under a new `sid` would otherwise get a second guess at a secret that the server still shows. A typo that the reader catches is never sent, so it costs nothing.

## Reading the code

The owner's device reads the code by steps 1 to 5 of pairing.md's "Reading a typed code" with the length 12, so `4F7K-29QD-M3XP`, `4f7k-29qd-m3xp` and `4F7K29QDM3XP` read as 1 code, and `4F7K-29QDM3XP` and `4F7K 29QD M3XP` are typos. A typo counts for nothing: the device says so and asks again, as step 6 there says, and it sends nothing. A well-formed code has no expected value on the device. Its first 4 characters are the handle and its last 8 the secret ("The code"). (no vector: the pairing family has no case of a code of 12 characters yet)

## The PAKE profile

The PAKE is the cipher suite CPACE-RISTR255-SHA512 of draft-irtf-cfrg-cpace-21, "CPace, a balanced composable PAKE", of 23 April 2026 (https://www.ietf.org/archive/id/draft-irtf-cfrg-cpace-21.txt), in the draft's initiator-responder setting. The server is the initiator, the draft's party A, and the owner's device is the responder, its party B. Every function and value that this section names and does not define, such as `G.calculate_generator`, `G.sample_scalar`, `G.scalar_mult_vfy`, `G.DSI`, `G.I` and `transcript_ir`, is the draft's, with the group ristretto255 of RFC 9496 (section 8.3 of the draft) and the hash SHA-512. Every implementation MUST compute Ya, Yb, K and ISK as the draft gives them for that suite and setting, from the inputs below and no others. (no vector: the corpus has no family for this profile yet; testvectors/hostjoin/cpace-draft21-ristretto255.json holds the draft's own cases of the suite's functions, and testvectors/hostjoin/profile-full-run.json holds g, Ya, Yb, K and ISK of 1 full run of this profile's inputs)

| Input | Bytes |
|---|---|
| PRS | The 5 bytes of the code's secret ("The code"). |
| CI | `lv_cat("tlmaccess-host-join-v1", "initiator:server", "responder:owner")`, the 56 bytes of "Worked examples". It names the construction and its 2 roles, which keeps this profile's inputs apart from those of any other use of CPace. It never goes on the wire. |
| `sid` | 16 bytes that the server draws for each code ("The code") and sends in message 1. |
| ADa | The bytes of the offer exactly as the server sends them in message 1. |
| ADb | The bytes of the answer exactly as the owner's device sends them in message 2. |

The handle is not in CI. The coordinator assigns it after the server has computed Ya, which needs CI first, and it would add nothing, because only the secret tells 2 waiting servers apart and `sid` is fresh for each code.

The run is the draft's section 7.2, with the key confirmation of its section 10.4.

1. The server computes `g = G.calculate_generator(H, PRS, CI, sid)`, draws `ya = G.sample_scalar()`, and sends Ya, which is `G.scalar_mult(ya, g)` and 32 bytes, in message 1 with `sid` and the offer.
2. The owner's device computes `g` from the same inputs, draws `yb`, and computes Yb, which is `G.scalar_mult(yb, g)`, and `K = G.scalar_mult_vfy(yb, Ya)`.
3. Each side computes ISK as the draft gives it for the initiator-responder setting: `ISK = SHA-512(lv_cat(G.DSI || "_ISK", sid, K) || transcript_ir(Ya, ADa, Yb, ADb))`, where `G.DSI || "_ISK"` is the text `CPaceRistretto255_ISK` and `transcript_ir(Ya, ADa, Yb, ADb)` is `lv_cat(Ya, ADa) || lv_cat(Yb, ADb)`. The owner's device needs the whole offer before it can answer, because the offer is in ISK.
4. Each side computes `mac_key = SHA-512("CPaceMac" || sid || ISK)`, the draft's suggested form unmodified, with the 16 bytes of `sid` and the 64 bytes of ISK. Ta is `HMAC-SHA512(mac_key, lv_cat(Ya, ADa))` and Tb is `HMAC-SHA512(mac_key, lv_cat(Yb, ADb))`, each 64 bytes, with HMAC as RFC 2104 gives it over SHA-512. The tags carry no role label, because the roles are held by the order of `transcript_ir`, which puts the initiator's Ya and ADa first, and by the tags' inputs, which are Ya and ADa for Ta and Yb and ADb for Tb. CI's role strings only keep this profile's inputs apart from those of other uses of CPace.
5. The owner's device sends Yb, the answer and Tb in message 2. The server computes `K = G.scalar_mult_vfy(ya, Yb)`, ISK and `mac_key`, and checks Tb.
6. The server sends Ta in message 3, and the owner's device checks it.

Every implementation MUST compute `mac_key`, Ta and Tb by step 4 and no other way. (no vector: the draft gives no case of its key confirmation, and the corpus has no family for this profile yet; testvectors/hostjoin/profile-full-run.json holds `mac_key`, Ta and Tb of 1 full run) A side MUST draw its scalar afresh from a cryptographically secure random number generator for each run, as section 10.9 of the draft requires, and MUST NOT send K, ISK or `mac_key`, or use ISK for anything but `mac_key`. (no vector: a property of the side's random source and its output)

Each side MUST abort its run, sending no tag, when the peer's Y is not 32 bytes or does not decode as an element of ristretto255, when the peer's Y is the side's own Y, which stops a coordinator from reflecting a side's message back to it, and when K is `G.I`, the 32 zero bytes of the identity's encoding. (no vector: the draft's cases scalar-mult-vfy-invalid-not-an-encoding and scalar-mult-vfy-invalid-identity of testvectors/hostjoin/cpace-draft21-ristretto255.json hold the first and the last, and the corpus has no case of this profile yet) These aborts are the refusal `Point`, and a tag that does not verify is the refusal `Confirm`.

The order around the PAKE is part of the profile.

- The server MUST verify Tb before it reads any field of the answer, and MUST send Ta only after the answer has passed every step of "The server's steps" and the server holds its pending join ("After Ta"). (no vector: an order of operations, which no corpus case can show)
- The owner's device MUST NOT sign anything for the offer, record it as the server's, or show it as checked before Ta verifies. (no vector: an order of operations, which no corpus case can show) Before then it MAY show the offer's `hostname` and `addrs` as unchecked, to prefill the name and the addresses that the owner confirms. (no vector: what the device shows, which no corpus case holds)

A party that does not know the secret learns 1 bit from each run that it takes part in, which is whether its guess was right. ADa puts the server's keys into ISK, so a changed offer fails Ta at the owner's device, and ADb puts the tenant, the server's name and the whole anchor into ISK, so a changed answer fails Tb at the server. The 1 code therefore binds the host key, the anchor and the tenant together, in both directions.

The construction is the profile's 1 fixed point. The code, the messages, the offer, the answer and the steps of each side would stand as written if another PAKE replaced CPace, and such a change is a new CI label ("Evolving the format").

## The account check

The account check names the account that a server is joining, so that the owner can compare what the server shows with what the owner's device shows.

```
account_check = first 10 bytes of SHA-256(S("tlmaccess-account-check-v1") || S(tenant) || S(threshold) || S(wire(k_1)) || ... || S(wire(k_n)))
```

`tenant` is the 36 bytes of the tenant ID, and `threshold` is the threshold written as decimal ASCII digits with no leading zero. `k_1` to `k_n` are the admin keys, each written once, ordered by their `wire()` bytes in ascending byte order, so that a shorter encoding that is a prefix of a longer one comes first. The order comes from the keys alone, because the server takes them from its anchor and the owner's device from its own head, and the 2 may list them in different orders. The 80 bits are written in pairing.md's alphabet from the most significant bit in groups of 5, as pairing.md's "The code" writes a code, so the check is 16 characters, shown in 4 groups of 4 joined by hyphens, as `9K3K-9CYS-05KH-GE7Z`. Every implementation MUST compute it by this formula and no other. (no vector: the corpus has no case for it yet; "Worked examples" gives its bytes)

The server computes the check from the tenant, the admin keys and the threshold of the answer's anchor. The owner's device computes it from the tenant of its own account and the admin keys and `admin_threshold` of its own verified policy head, and shows it only once step 2 of "The owner's device's steps" has verified that head, beside the name that the owner gives the server at step 5. The owner's device MUST show its own account check whenever a join of its code stops or waits after the claim, including a claim that reads `used`, so that the owner can compare it with the server's. (no vector: needs the owner's device) Step 5 of "The server's steps" holds the anchor's keys and threshold to that head's, so the 2 sides show the same check exactly when the server is joining the owner's account. A coordinator assigns tenant IDs and knows the owner's keys and threshold, so to make a stranger's account show the owner's check it has to find an 80-bit second preimage, about 2^80 hashes.

## The offer

The offer is what the server says of itself. It is 1 object in canonical form (canonical-form.md), sent in message 1 as ADa, and it is not signed: Ta covers its bytes, which shows that the server that holds the code sent it, and its fields are the server's own word.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `addrs` | array of strings | optional | at most 16, each an address (policydoc.md, "Grammars"), with no address twice | The addresses that the server reports for itself, in its order. The owner confirms which of them its host certificate names. Absent means none. |
| `arch` | string | required | 1 to 32 bytes of lower-case letters and digits | The server's machine architecture, such as `amd64`. |
| `build` | string | required | 1 to 128 bytes of printable ASCII | The build ID of the server's host software, in hostreport.md's grammar of an applied report's `build`. Its version is the text before its first `@`, or the whole text when it has none. |
| `delegate_pub` | string | optional | exactly 1 `ecdsa-sha2-nistp256` public key, in the spelling of bundle.md's section on key lines, with no comment | The delegate key that the server's TPM holds (hostdelegate.md). Absent means the server has no TPM. |
| `ek_issuer` | string | optional | 1 to 1,024 bytes of printable ASCII, and only with `delegate_pub` | The issuer of the certificate of the TPM's endorsement key, as RFC 4514 writes a distinguished name. Absent means the TPM holds no certificate that names one. |
| `host_pub` | string | required | exactly 1 `ssh-ed25519` public key, in the spelling of bundle.md's section on key lines, with no comment | The server's ssh host key, which its host certificate certifies. |
| `hostname` | string | optional | a host name (bundle.md, "Grammars") | The server's own name for itself, which prefills the name that the owner gives it and is never taken as that name. Absent means the server's name is not a host name. |
| `install_user` | string | optional | an account name (bundle.md, "Grammars") | The account on the server whose user started the join through sudo, when that account is a local account that a person logs in to. Absent means none. |
| `krl_listing` | boolean | required | `true` or `false` | Whether the server's `ssh-keygen` lists a key revocation list with `-Q -l`, which a host needs to apply a grants document that gives access. |
| `os` | string | required | 1 to 32 bytes of lower-case letters and digits | The server's operating system, such as `linux`. |
| `report_pub` | string | required | exactly 1 `ssh-ed25519` public key, in the spelling of bundle.md's section on key lines, with no comment, other than `host_pub` | The server's report key, which signs its reports (hostreport.md) and which the owner's host key document names. |
| `root_login` | string | required | `direct`, `account` or `blocked` | How root reaches the server. `direct` is a server whose sshd lets root log in with a key. `account` is a server whose sshd does not, and on which an account named `tlmaccess-root`, which the host creates when it applies its first document, passes every sshd setting that can be judged before that account exists. `blocked` is a server on which neither holds, such as one whose sshd lets only listed users log in, or one that already has an account named `tlmaccess-root` with a way in of its own. |
| `root_login_why` | string | optional | 1 to 512 bytes of printable ASCII, and present exactly when `root_login` is `blocked` | The server's reason, which names the sshd setting that blocks and where it is set. |
| `v` | unsigned integer | required | the value 1 | The version of this format. |

The offer is at most 8,192 bytes, and a reader MUST refuse one over it with `Limit` before it reads any field. (no vector: the corpus holds no offer) Its other caps are those of this table, in place of the columns of canonical-form.md's "Limits", which defines each cap, and a reader MUST refuse an offer over any of them with `Limit`. (no vector: the corpus holds no offer)

| Cap | The offer |
|---|---|
| depth | 2 |
| key length | 16 |
| string length | 2,048 |
| entries | 16 |
| values | 31 |

The largest legal offer is 4,684 bytes, with every string at its limit and every printable string made of backslashes, which canonical form writes as 2 bytes each. It reaches every cap of the table but the key length, which is above its longest key, the 14 bytes of `root_login_why`: its `ek_issuer` is written as 2,048 bytes, its `addrs` holds 16 entries, and it holds 31 values.

The rules of the fields, which the owner's device holds the offer to at step 4 of "The owner's device's steps". A `host_pub`, `report_pub` or `delegate_pub` that is not exactly 1 key of its type in its one spelling, or that has a comment, and a `report_pub` that is the `host_pub`, MUST be refused with `Key`. (no vector: the corpus holds no offer) A `hostname`, an address of `addrs` or an `install_user` outside its grammar, and an address that `addrs` holds twice, MUST be refused with `Name`, and an `addrs` of more than 16 with `Limit`. (no vector: the corpus holds no offer) A `v` other than 1, an `arch`, `os`, `build`, `ek_issuer` or `root_login_why` outside its grammar, an `ek_issuer` without a `delegate_pub`, a `root_login` outside its 3 values, and a `root_login_why` that is present when `root_login` is not `blocked` or absent when it is, MUST be refused with `Invalid`. (no vector: the corpus holds no offer)

The bounds that no other file gives are chosen so that each field holds every value that an honest server writes. `arch` and `os` are the names that a Go build gives, which are short words of lower-case letters and digits. `hostname` is absent rather than refused for a server whose own name is not a host name, because the owner names the server anyway. `root_login_why` is 512 bytes, which holds a setting, its file and its line with room to spare.

## The answer

The answer is what the owner's device sends the server. It is 1 object in canonical form, sent in message 2 as ADb, and it is not signed: Tb covers its bytes, which shows that a device that holds the code sent it, and the first grants document that the owner's admin keys sign is what the server trusts after that ("After Ta").

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `anchor` | object | required | bundle.md's anchor object ("The anchor as the owner sends it"), unchanged, with its own limits | The enrolment anchor under which the server verifies its first grants document. |
| `labels` | array of strings | required | 1 to 16, each an account name, with no label twice, and as many as the anchor's `admin_keys` | The owner's labels of the anchor's admin keys, in the order of the anchor's `admin_keys`, which the server shows beside each key's fingerprint. |
| `policy` | object | required | the policy anchor below | The policy head that the owner's device followed and verified, from which the server follows the policy chain. |
| `server` | string | required | a server name (bundle.md, "Grammars") | The name that the owner gave the server, which the anchor's `server` repeats. |
| `tenant` | string | required | a tenant ID (README.md, "Terms") | The owner's tenant, which the anchor's `tenant` repeats. |
| `v` | unsigned integer | required | the value 1 | The version of this format. |

The policy anchor is 1 object with exactly these fields, all required, and it has no `v`.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `admin_keys` | array of strings | required | 1 to 16, each a key line (bundle.md, "Key lines") | The admin keys of that head. |
| `hash` | string | required | a hash (bundle.md, "Grammars") | The hash of that head's policy document. |
| `threshold` | unsigned integer | required | 1 to the number of admin keys, and at most 15 | That head's `admin_threshold`. |
| `version` | unsigned integer | required | 1 to 2^53 - 1 | That head's version. |

It is an anchor at a version (policydoc.md, "An anchor at a version"). A policy anchor that breaks step 3 of policydoc.md's "A tenant's first document" MUST be refused with that step's refusal, `Limit`, `Key`, `Quorum` or `Invalid`. (no vector: the corpus holds no answer)

The answer is at most 81,920 bytes, and a reader MUST refuse one over it with `Limit` before it reads any field or computes any tag. (no vector: the corpus holds no answer) Its other caps are those of this table, in place of the columns of canonical-form.md's "Limits", which defines each cap, and a reader MUST refuse an answer over any of them with `Limit`. (no vector: the corpus holds no answer)

| Cap | The answer |
|---|---|
| depth | 3 |
| key length | 16 |
| string length | 8,192 |
| entries | 16 |
| values | 68 |

The largest legal answer is under 76,000 bytes: 16 key lines of 1,024 bytes in each of the 2 objects, each written as at most 2,048 bytes when its comment is made of backslashes, a `coordinator_ca` of 8,192 bytes as written, 16 labels of 32 bytes, and every other field at its limit. It reaches every cap of the table but the key length, which is above its longest keys, the 15 bytes of `coordinator_pin` and `coordinator_url`: the anchor's `admin_keys` are open 3 deep, its `coordinator_ca` is the longest string, each of its lists holds 16 entries, and it holds 68 values.

The rules of the fields, which the server holds the answer to at step 3 of "The server's steps". A `tenant`, a `server` or a label outside its grammar MUST be refused with `Name`. (no vector: the corpus holds no answer) A `v` other than 1, a label that `labels` holds twice, and a count of labels other than the count of the anchor's `admin_keys` MUST be refused with `Invalid`. (no vector: the corpus holds no answer) An anchor that breaks a rule of bundle.md's "The enrolment anchor" or "The anchor as the owner sends it" MUST be refused with `Limit` where bundle.md names that refusal and with `Anchor` otherwise. (no vector: the corpus holds no answer)

## The server's steps

A server that holds an enrolment MUST NOT start a join, whether or not it has applied a grants document under it, because such a host keeps the enrolment that it has (bundle.md, "The anchor as the owner sends it"), and an owner moves it to another account by reinstalling it. A pending join under which no grants document has applied is not such an enrolment here, and neither is the enrolment of a host that a rollback left with no applied and no staged document, which enrols afresh (the same section). A pending join whose first grants document has applied is one, so a join that finds such a document stops before it registers. (no vector: needs the server's state) A join MUST show its code on the server's controlling terminal when it has one, and a join with neither a controlling terminal nor a file to write its code to MUST stop before it registers, and say to run it from a terminal or with a code file, because nobody could read its code. (no vector: the server's terminal, which no corpus case holds) A join that root starts while an earlier join waits for its answer or is held as a pending join replaces it, and the server drops the earlier join's codes and its pending join, because root chose the new one.

A server takes message 2 for a code that has not ended by these steps, in this order. Any failure ends the code ("The code"): the server sends the refusal in message 3, says on its terminal that the code did not match or was refused and why, and shows a new code as "The code" says. Ta goes out only after every step has passed, by the order of "The PAKE profile".

1. **Size.** The answer is at most 81,920 bytes. The server reads nothing of it but its length before step 2. Otherwise `Limit`.
2. **The PAKE.** Yb passes the aborts of "The PAKE profile", and Tb verifies over the answer's exact bytes. Otherwise `Point` or `Confirm`.
3. **The form and the fields.** The answer is in canonical form (canonical-form.md), and every field of the answer meets its rules ("The answer"), and the anchor's `tenant` and `server` are the answer's `tenant` and `server`. Otherwise the refusal of canonical-form.md, the refusal that the rule names, or `Anchor` when the anchor and the answer differ.
4. **The coordinator.** The anchor's `coordinator_url` and `coordinator_pin` are byte for byte those of the coordinator with which the server registered this code. A `ca-sha256:` pin comes with a `coordinator_ca` that is byte for byte the root that the server holds for that coordinator, or, when the server holds none because it took the pin alone at `tlmaccess-apply join`, one that meets the rule for a root of policydoc.md, "The services object", whose DER form hashes to the pin. Otherwise `Coordinator`. A server that took the pin alone MUST keep that root with its pending join as the coordinator's root from then on, so that its later handshakes verify to it and to no root that a handshake sends (step 2 of the same section). (no vector: needs the server's registration, which the corpus does not hold) An account on another coordinator can't move the server there through a join.
5. **The policy anchor.** The policy anchor's admin keys are the anchor's admin keys, compared as a set of `wire()` encodings, so that a comment or the order makes no difference, and its `threshold` is the anchor's `threshold`. Otherwise `Anchor`.
6. **Root's confirmation.** This step is taken only when the server shows its code on a terminal, because a join that writes its code only to a file has nobody there to answer. Below the account that it shows (the paragraph after these steps), the server asks root whether the owner's device shows the same account check, and root answers yes. Otherwise `Declined`. The server MUST ask once, on the terminal that shows its code, and MUST read the answer there, never from its standard input. (no vector: the server's terminal, which no corpus case holds) It MUST read as yes only the line `y` or `yes` in any case, after trimming the blanks at its ends, and every other line, an empty one included, as a decline. (no vector: the server's terminal, which no corpus case holds) The question MUST close as a decline 60 seconds before the code's 900 seconds end, so that message 3 can reach the coordinator while the record lives, and when the server reads `HOST_JOIN_STATE_CANCELLED`, `HOST_JOIN_STATE_EXPIRED` or `not_found` from `GetHostJoinAnswer` (proto.md, "Host joins") while it asks. (no vector: needs the server's clock and state) A terminal that closes while the server asks MUST end the join with nothing kept: the server sends the refusal in message 3 if it still can, and shows no new code, because no terminal is left to show one on. (no vector: the server's terminal, which no corpus case holds)

When every step has passed, the server first holds the answer's anchor and policy anchor as its pending join, in a store that a restart keeps ("After Ta"), and only then sends Ta. The order means that a server which stops in between leaves a pending join that nobody has approved, never an owner's device that approves a server which has kept nothing. A server that shows its code on a terminal MUST show on that terminal, before it asks at step 6, the server name of the answer, the tenant ID in full, the account check ("The account check"), and the full fingerprint of each of the anchor's admin keys (readauth.md, "The key fingerprint") in the anchor's order, each beside its label from `labels` and marked as the account's own name for it. (no vector: the server's terminal, which no corpus case holds) The fingerprints and the tenant ID are shown in full, because a shortened fingerprint of about 24 bits can be ground in seconds, and the labels are marked, because they come from the answer and say only what the account calls its keys.

## After Ta

A pending join is the server's enrolment until its first grants document applies. The server MUST verify its first grants document under the pending join's anchor as bundle.md's enrolment anchor ("What a host verifies, in order", step 1), and MUST follow the policy chain from the pending join's policy anchor as from an anchor at a version (policydoc.md). (no vector: needs the server's state) It MUST drop the pending join, and refuse every document under it, 604,800 seconds (7 days) after it sent Ta by its own clock, when the owner's device ends the join (`CancelHostJoin`, proto.md "Host joins"), when `ConfirmHostJoin` (proto.md, "Host joins") answers any state but `HOST_JOIN_STATE_CONFIRMED`, because the owner's device then never gets Ta, and when a later join replaces it, unless a grants document has applied under it by then. (no vector: needs the server's clock and state) Once a document has applied, the server is enrolled under that anchor as bundle.md says of any enrolled host.

## The owner's device's steps

The owner's device's inputs are the code that the owner types, its own verified policy head and grants chains, the host keys that it has pinned for other servers and the report keys that it knows for them, its record of the codes that it has answered, message 1, which the claim returns, and message 3, the name and the addresses that the owner confirms, its own list of the TPM certificate issuers that it trusts to keep a delegate key, and the lowest build that it accepts. It MUST take these steps in this order, MUST NOT ask for the owner's approval before step 11 has passed, and MUST NOT sign anything that adds the server unless every step has passed. (no vector: needs the owner's device) A failure at any step stops the join with nothing signed and says why. A failure after step 6 also ends the join with the coordinator (`CancelHostJoin`, proto.md "Host joins"), so that the server drops its pending join.

1. **The code.** It reads the code ("Reading the code"), and it has not answered that code's secret before ("The code"). Otherwise a typo asks again, and a code whose secret it has answered is `Tried`.
2. **The head.** It follows and verifies its own policy head and grants chains, as it does before any publish (policydoc.md, "Following the chain"). Otherwise the refusal of policydoc.md or bundle.md.
3. **The claim.** It claims the waiting record of the code's handle at the coordinator (`ClaimHostJoin`, proto.md "Host joins"), and receives message 1, which is `sid`, Ya and the offer. The claim sends the handle and nothing computed from the secret. Otherwise the refusal that proto.md gives the claim.
4. **The offer's form.** `sid` is 16 bytes, Ya is 32 bytes, and the offer is at most 8,192 bytes, in canonical form and meets the rules of its fields ("The offer"). Its `host_pub` is not a host key that this device has pinned for another server, and its `report_pub` is not a report key that this device knows for another server, each compared by `wire()`, because servers cloned from 1 image share their sshd keys and their report key. Otherwise `Point` for a Ya of another length, `Invalid` for a `sid` of another length, `Limit` for an offer over 8,192 bytes, the refusal of the field's rule or of canonical-form.md, and `HostKey` for a key of another server.
5. **The name and the anchor.** The name that the owner gives the server, which the offer's `hostname` prefills, is a server name, and no host of the head has it as its name, among its `names` or among its `addrs`. Otherwise `Name` for a name outside the grammar, and `Taken` for a name that a host holds. The anchor that it puts in the answer has the admin keys and the `admin_threshold` of that head, and its lowest version comes from the device's own verified chain state, never from a version that the coordinator states (bundle.md, "The enrolment anchor"). The answer's `policy` names that head.
6. **The answer.** In 1 atomic step it checks that it has not answered the code's secret and records it as answered ("The code"), and only then computes Yb, K, ISK and Tb ("The PAKE profile") and sends Yb, the answer and Tb in message 2. A Ya that fails the aborts of the profile is `Point`, and it sends nothing. A secret that another run answered first is `Tried`. A code that fails here is still recorded, so a coordinator gets no second answer for it.
7. **Ta.** Message 3 holds a Ta that verifies. A refusal in message 3 means that the server did not take the answer, and the owner types the new code that the server shows. A Ta that does not verify is `Confirm`, which no setting and no prompt overrides, and the device says that someone between the server and this device may have changed what the server sent.
8. **The KRL listing and the delegation.** The offer's `krl_listing` is `true`. Otherwise `KRL`, because a host whose `ssh-keygen` can't list a key revocation list refuses every document that gives access. The device gives the server a host delegation (hostdelegate.md) only when the offer has a `delegate_pub` and its `ek_issuer` names an issuer on the device's own list, and otherwise it publishes the server with no delegation and says why, which is no refusal.
9. **Root login.** The offer's `root_login` is not `blocked`. Otherwise `RootLogin`, and the device shows the offer's `root_login_why` as the server's words. For `account`, the server's host entry in the published policy names `tlmaccess-root` as its `root_account` (policydoc.md, "The host object"), and when the head has break-glass keys, its `target` is the offer's `install_user` at the first address that the owner confirmed, so that policydoc.md's rule 8 of "Rules a document satisfies on its own" holds. A server with no `install_user` in that case, with an `install_user` that rule 8 refuses as a target's user, or with no confirmed address, is `BreakGlass`, and the device says to start the join again with sudo from the owner's own account on the server. For `direct`, the entry names no root account.
10. **The principals.** The host certificate that the device signs over `host_pub` (signer.md) names as its principals the server's name and the addresses that the owner confirmed, which the offer's `addrs` prefilled. A server reports its own addresses, so it could claim another machine's, and the owner's confirmation is the check. policydoc.md's rule 7 of "Rules a document satisfies on its own" refuses an address that another host holds, with `Name`.
11. **The build.** The version of the offer's `build` ("The offer") is a version of Semantic Versioning 2.0.0 (https://semver.org/spec/v2.0.0.html), with or without a leading `v`, and it is at or above the lowest build that the device accepts, compared by that document's precedence, which ignores build metadata, so that `1.4.0+3f2a9c1` compares as 1.4.0 and a pre-release such as a build between 2 releases is below the release that follows it. Otherwise `Build`, and the device says that the server installed a release older than this device accepts. A `build` whose version is not such a version, such as `(devel)`, is below every floor. Ta covers the offer, so a coordinator can't change the build.

Then the device asks for the owner's approval, which names the server, what it gets and its host key's fingerprint, and on approval signs the host certificate over `host_pub`, the host key document over `report_pub` (hostreport.md), and the publish that adds the server, as any added server is published.

## Refusals

| Reason | When a side gives it |
|---|---|
| `Typo` | A code that the owner typed is a typo by pairing.md's "Reading a typed code". It sends nothing and the device asks again. |
| `Tried` | The owner's device has answered that code before. |
| `Point` | A peer's Y is not 32 bytes, does not decode as an element of ristretto255, or is the side's own Y, or K is the identity. |
| `Confirm` | Tb fails at the server, or Ta fails at the owner's device. |
| `Limit` | An offer is over 8,192 bytes, an answer over 81,920, an `addrs` over 16 addresses, or an anchor or a policy anchor over a limit that bundle.md or policydoc.md names. |
| `Name`, `Invalid`, `Key`, `Quorum` | A field of an offer, an answer or a policy anchor breaks the rule that names this reason, or the name that the owner gives a server is not a server name. |
| `Anchor` | An answer's anchor breaks a rule of bundle.md that names no other reason, differs from the answer in its tenant or its server, or differs from the answer's policy anchor in its admin keys or its threshold. |
| `Coordinator` | An answer's anchor names a coordinator other than the one with which the server registered the code. |
| `Declined` | Root on the server did not answer yes at step 6 of "The server's steps", or the question closed first. |
| `Taken` | A host of the owner's head already holds the name that the owner gives the server. |
| `HostKey` | An offer's `host_pub` is a host key that the owner's device has pinned for another server, or its `report_pub` is a report key that the device knows for another server. |
| `KRL` | An offer's `krl_listing` is `false`. |
| `RootLogin` | An offer's `root_login` is `blocked`. |
| `BreakGlass` | The head has break-glass keys, the offer's `root_login` is `account`, and the offer has no `install_user` that can be a target's user or the owner confirmed no address, so the host can have no `target` (policydoc.md, rule 8). |
| `Build` | The version of an offer's `build` is below the lowest that the owner's device accepts, or is not a version. |

A refusal of canonical form is canonical-form.md's. Each reason of this table is the side's own. The only one that travels is the server's refusal in message 3, which proto.md carries as 1 value and which tells the owner's device only that the server did not take the answer, so that it reveals nothing of which step failed.

## Worked examples

**Reading a code.** The server shows `4F7K-29QD-M3XP`. The handle is `4F7K`, which is the 20 bits `0x23cf3`, and the secret `29QDM3XP` decodes to the 40 bits `126eda0fb6`, which are PRS.

**CI.** `lv_cat("tlmaccess-host-join-v1", "initiator:server", "responder:owner")` is the 56 bytes below, as hexadecimal on 1 line. Its lengths are the single bytes `16`, `10` and `0f`, since each text is under 128 bytes. With a PRS of 5 bytes, the draft's zero padding of the generator string is 103 bytes, so the first 128-byte block of SHA-512 holds the DSI, PRS and the padding.

```
16746c6d6163636573732d686f73742d6a6f696e2d763110696e69746961746f723a7365727665720f726573706f6e6465723a6f776e6572
```

**The account check.** The tenant is `0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77`, the threshold is 2, and the anchor lists 3 admin keys in this order, with these labels and fingerprints.

| # | Key | Label | Fingerprint |
|---|---|---|---|
| 1 | `ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIv2Fw8GulN7aoC4EC3wIkL+ijzbltzxZeMf4aqi795Clqe5f2hRYDpd8yCRtBihAjO8PXI2u8gvEdbdFLVul0qd1k67qp0HZNwKZxKbFu6L58AANXMhuYDrLKc9bDV8rA==` | `phone` | `SHA256:+/EazwYsgzww+aM3eqXOWB0UqN1bRHirpLRmkPscrFE` |
| 2 | `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs` | `laptop` | `SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE` |
| 3 | `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqHX/8es4RRV3rNWv7kBUVlaN18ieCQhjoFV7x69J8X` | `desktop` | `SHA256:0u/o6v5dG9kGuyEnxv7IH6j0Ao57dIDrUruSyZqTrXo` |

Key 1 is the `ecdsa-p384` key of the corpus, and keys 2 and 3 are the read key and the new key of pairing.md's sign-in example. Their `wire()` encodings start with `00000013` for key 1 and `0000000b` for keys 2 and 3, and the next bytes that differ between keys 2 and 3 are `ea` and `8a`, so the sorted order is key 3, key 2, key 1, which is the reverse of the anchor's. The input of the hash is the 325 bytes below, as hexadecimal on 1 line.

```
0000001a746c6d6163636573732d6163636f756e742d636865636b2d76310000002430623963376130652d356434312d346331652d396133622d3266366438653163346137370000000132000000330000000b7373682d65643235353139000000208a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f17000000330000000b7373682d6564323535313900000020ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c000000880000001365636473612d736861322d6e69737470333834000000086e6973747033383400000061048bf6170f06ba537b6a80b8102df02242fe8a3cdb96dcf165e31fe1aaa2efde4296a7b97f6851603a5df32091b418a10233bc3d7236bbc82f11d6dd14b56e974a9dd64ebbaa9d0764dc0a67129b16ee8be7c000357321b980eb2ca73d6c357cac
```

Its SHA-256 is `4cc734b3d901671838ff208e2f3a01956b78070839d2b5105ad50931ac2a7f48`, whose first 10 bytes are `4cc734b3d901671838ff`, so the account check is the 16 characters `9K3K9CYS05KHGE7Z`, shown as `9K3K-9CYS-05KH-GE7Z`. A threshold of 3 gives `NAG4-6BNK-KXPD-2Y7E`, and keys 2 and 3 alone at the threshold 2 give `SZHY-EJ56-JHW5-V9DS`. (no vector: the corpus has no case for the account check yet)

A server joining the server name `db2` with that anchor shows the account like this, where the words are its own and the values are the rules of "The server's steps".

```
db2 will join this account once its owner approves:
  tenant         0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77
  account check  9K3K-9CYS-05KH-GE7Z
  owner keys     SHA256:+/EazwYsgzww+aM3eqXOWB0UqN1bRHirpLRmkPscrFE  (the account calls it "phone")
                 SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE  (the account calls it "laptop")
                 SHA256:0u/o6v5dG9kGuyEnxv7IH6j0Ao57dIDrUruSyZqTrXo  (the account calls it "desktop")
```

**An offer.** A server with a TPM, whose sshd refuses root logins and whose join `ops` started through sudo, sends the 693 bytes below as its offer, whose SHA-256 is `5b5069dfe2abfe6aed3207657aab9107f7a9e3f60d66e67943af8293471650a3`. Its `host_pub` is the corpus's `ed25519` key, whose fingerprint is `SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q`, its `report_pub` is `ed25519-other` and its `delegate_pub` is `ecdsa-p256`. These bytes are ADa.

```
{"addrs":["10.0.0.12","2001:db8::12"],"arch":"amd64","build":"v0.2.0@3f2a9c1e3f2a9c1e3f2a9c1e3f2a9c1e3f2a9c1e","delegate_pub":"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO0U1qK4DR5AU8bKKflWrpMMsbbt/1IvS8+WewHWwJgShLeAn6pKcVr2193+D6jUpcV9GIKAgpMfaDeRmkKDils=","ek_issuer":"CN=Infineon OPTIGA(TM) RSA Manufacturing CA 003,OU=OPTIGA(TM) TPM2.0,O=Infineon Technologies AG,C=DE","host_pub":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV","hostname":"db2","install_user":"ops","krl_listing":true,"os":"linux","report_pub":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP","root_login":"account","v":1}
```

## Evolving the format

The offer and the answer carry `v`, which is 1, and a reader refuses a field that it does not know, so a new field reaches every reader before any writer sends it, and a change that an older reader would read differently is a new `v`. A new PAKE, a new suite or a new encoding of any input of the profile is a new CI label in place of `tlmaccess-host-join-v1`, and a change to the account check's inputs is a new label in place of `tlmaccess-account-check-v1`, never a new reading of the old bytes. sshsig.md lists both labels, so that no namespace takes them.

## Security considerations

The join assumes a coordinator that relays, reads, drops, replays, reorders and forges every message, a hostile network under it, and a hostile sync process on the server. A coordinator that swaps the host key or any other field of the offer changes ADa, which is in ISK, so Ta fails at the owner's device (step 7). One that hands the server its own admin keys, another tenant, another server name or another coordinator changes ADb, so Tb fails at the server, which checks Tb itself before it reads the answer, so a hostile sync process holds nothing that it could forge. A coordinator can't grind the code offline, because a PAKE transcript gives an offline attacker nothing to test and the handle carries no bit of the secret. It can't give 2 waiting servers 1 handle to any effect, because only the server that drew the secret can make Ta, and it can't replay an old offer, because each code has a fresh `sid` and secret, so an old Ya gives a different ISK. It can't give the new server another server's grants document, because the anchor names `server` as that document does (bundle.md), or an old one, because the anchor's lowest version comes from the owner's device's own chain state (step 5). The network is held off by TLS to the pinned coordinator and by the PAKE under it, so it can do no more than the coordinator.

Each online guess is 1 run at 2^-40. A hostile coordinator gets 1 guess for each code against the server, which ends the code on the first failed answer, and 1 against each owner's device, which answers a code once. A join shows at most 5 codes, so with 1 owner's device that is 10 guesses for each join, and each failure shows on the server's terminal and on the owner's device. That is the bar of pairing.md, 1 online guess at a 40-bit code for each run. A stranger with an account of its own and no code is held further by the coordinator's budgets (proto.md), which bind an honest coordinator only, and no step of this argument rests on them.

Someone who saw the code, from the server's screen or a leak, can answer first from their own account within the code's 900 seconds. With an honest coordinator, the owner's device then reads the code as used. With a hostile coordinator as well, the stranger's own server can be shown to the owner's device as the server that the owner is adding, and it passes Ta, because the stranger knows the code, so the owner's device shows nothing wrong. In both cases a server that shows its code on a terminal shows there the stranger's tenant ID, full fingerprints and an account check that differs from the one on the owner's device, and the check is 80 bits, so no coordinator can make a stranger's account show the owner's check ("The account check"). An owner who compares the 2 checks declines at step 6 of "The server's steps", which leaves the server holding nothing, and declines the approval on the owner's device as well. A join that writes its code only to a file asks nothing. On such a server the stranger's answer leaves a pending join under the stranger's anchor, and the stranger's account can grant itself access to the server until the owner reinstalls it. With an honest coordinator the owner detects that only by the owner's device reading the code as used. With a hostile coordinator it is not detected at all, and the owner approves the stranger's server under the name that the owner chose, which the owner fixes by removing the host and reinstalling the server. The host certificate that the approval signed for the stranger's key outlives that, because nothing revokes a host certificate but the policy's `revoked_host_keys` (policydoc.md, "Revoked host keys"), and no device writes that list before a later release, so until then the certificate leads every client that trusts the owner's admin keys to the stranger's server under that name until it expires (signer.md, "The host certificate").

A server that an attacker controls can show its own code, and an owner who types it adds that server. It then holds the owner's public keys and a certificate for the name and the addresses that the owner confirmed (step 10), and `tilism host remove` takes it away again. The device's prompt asks only for a code read on a server that the owner controls. The offer's fields are the server's word, which Ta shows came from the holder of the code and not that they are true. A server could report another machine's addresses, which the owner's confirmation and policydoc.md's rule 7 check, or an old `build`, which step 11 refuses below the device's floor. A coordinator can always withhold, cancel or burn a code, which stops a join and grants nothing.

No Go library of CPace has had an audit, so this project implements the profile itself, on a ristretto255 library. The construction is the 1 fixed point of this file ("The PAKE profile"), so a library on another PAKE moves only that section and its CI label, and the code, the messages, the offer, the answer, the account check and the steps of each side stay as they are. The draft's vectors in testvectors/hostjoin/cpace-draft21-ristretto255.json hold any library on this suite to the draft, and the full run in testvectors/hostjoin/profile-full-run.json, which an implementation apart from any library of the build computed, holds it to this profile's inputs.
