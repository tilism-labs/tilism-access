# The host reports

A host tells the coordinator 3 things in signed documents: which grants document it runs and in what state (the applied-state report), which certificate logins its sshd accepted (the login report), and which certificate logins its log names when that log proves nothing (the claim report). This file describes the 3 documents, how a coordinator verifies them, and the rules that it applies to them. How they travel is in proto.md, as the payload of the `Signed` message of `Report`, `PostLogins` and `PostClaims`. The sync proof, which answers a report, is in syncproof.md. The file also describes a 4th document, which the owner signs and not the host: the host key document, which says under which key the coordinator verifies the reports.

The words in capitals that mark a requirement are used as README.md describes. A report is canonical JSON, so the rules of canonical-form.md apply to its bytes and its fields, and this file does not repeat them. The corpus has no family for the reports, so every requirement below ends with a reason and no vector.

## Signer and namespace

A report is signed with a detached SSHSIG (sshsig.md) by the key that the owner enrolled at the coordinator for the host, which is the host's own key and not a key of a grants document. The namespace is the kind of the report, and the call that carries it fixes it.

| Namespace | Report | Call |
|---|---|---|
| `tlmaccess-host-report` | the applied-state report | `Report` |
| `tlmaccess-host-logins` | the login report | `PostLogins` |
| `tlmaccess-host-claims` | the claim report | `PostClaims` |

A verifier MUST accept a report only if its signature verifies under the enrolled key of the host, in the namespace of the call, so it refuses a report that is signed in another of the 3 namespaces with the namespace check of sshsig.md. (no vector: the corpus holds no report)

The namespace is not a field of the document, because the signature covers it. A login report that is presented as a claim report fails the check, and so no claim can be counted as a login (the claim rules below say why that matters).

A reader keeps the bytes of the report exactly as it received them and verifies the signature over those bytes. It parses a report only after the signature has verified, with 1 exception: the coordinator reads the claimed `host` of the payload of a `Report` before it verifies, only to find the enrolled key (rule 1 of "What the coordinator checks"). A reader MUST NOT re-encode a report, and it MUST refuse bytes that are not in the canonical form, with `NotCanonical`. [vector: bundle/grants-refuse-not-canonical]

## The documents

Each report is a JSON object with at most the sizes in this table. The caps hold for signed input too, because a host can be compromised and signs what it likes.

| Report | Bytes | Largest legal report | Elements |
|---|---|---|---|
| applied-state | 19,456 | 19,447 | at most 16 caps, 8 refusals, 16 refused plain keys, 64 routine accounts and 64 server accounts |
| login | 458,752 | 452,286 | at most 500 logins, 500 plain logins, 500 accounts of `static_keys` and 500 fingerprints in all of them |
| claim | 327,680 | 319,135 | at most 500 claims |

The keys are at most 32 bytes and the strings at most 1,600 bytes as written, which is 800 characters with every one escaped. A document is at most 3 levels deep. A reader MUST refuse a report over any of these with `Limit`. (no vector: the corpus holds no report)

The largest legal report of each kind has every text at its cap, written with every character escaped, and every number at 2^53-1. The comment of the `fetcher_key` is backslashes, which a key line allows and which are written as 2 bytes each, up to the 1,600 bytes of a string. The payload cap of the `Signed` message of each call is the byte cap above, and a report in its largest size, as base64 with the largest signature, fits the default message cap of 1,048,576 bytes (proto.md).

The largest applied-state report holds `server_accounts` with `server_accounts_cut`, and so holds the cap `server-accounts` in place of 1 of its 16 longest caps, and it has no `login_seq`. That field needs the cap `login-proof`, which takes the place of another of the 16 longest caps and is 53 bytes shorter, so a report with the field is at most 19,423 bytes, which is 24 less than the largest. Both hold the routine CA's 3 fields with `ca_custody` `tpm`, whose `ca_pub` is the longer key, and those add 289 bytes, so the largest report without them is 19,158 bytes and the cap leaves 9 bytes.

A batch is 1 read of the login log, with any text that the read passes over unread, such as text cut from the log and text before the point where a reader that lost its place starts again, and a run of apply makes 1 or more reads. A loss is text of the batch that may hold a login and that no report carries. A read that fails before it reaches the end of the log is no loss, because the next run reads that text, and text that may hold a login and that the reader passes over and reads past is a loss.

A host MUST count a batch's loss in the `lost` of the first login report that it writes for the batch, and the part of the loss that named a certificate login in that report's `lost_cert` too, and in no other report, so that a reader places the loss after the report before it. (no vector: the corpus holds no report) A host that sends login reports MUST write a login report for a batch that has a loss and no login, with `lost` set and no `logins`, because a loss in a quiet stretch could hide logins and would never surface if only a batch with a login wrote a report. (no vector: the corpus holds no report) Apply writes a login report for any other batch only when it holds a login, and a host with more than 500 logins to report sends more than 1 report, though a reader does not refuse an empty one. Which of the login report and the claim report a host sends, and from which version, is in "The login report" and "The claim report".

## The applied-state report

The report says which grants document the host runs, with the state of its records and its clock, so that the coordinator can answer with the right bundle and a sync proof for it. It is built from the host's own status, and it is signed by apply.

### The applied report object

Every key is written in the order of the table, which is ascending, as canonical-form.md requires. A boolean that is optional is written only as `true`.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `build` | string | required | 1 to 128 printable ASCII characters | The build ID of apply, which is an upgrade-skew guard and not an authentication. |
| `ca_custody` | string | optional | `tpm` or `file`, and given with `ca_pub` and `ca_relay_pub` | How the host holds the private half of `ca_pub`, with the meaning of the offer's field of the same name (hostjoin.md, "The offer"). |
| `ca_pub` | string | optional | the offer's `ca_pub` rule: exactly 1 key with no comment, `ecdsa-sha2-nistp256` for `tpm` and `ssh-ed25519` for `file` | The routine CA key that the host holds ("The host's routine CA"). Absent means the host holds none. Every report of a host that holds a pair has it, so that the owner's tool can name the host as the routine CA from its latest report. |
| `ca_relay_pub` | string | optional | exactly 1 `ssh-ed25519` key with no comment | The relay key of the host's routine CA, given with `ca_pub`. |
| `caps` | array of strings | optional | at most 16, each 1 to 32 printable ASCII characters | What the host can do, such as `routine-accounts`. Absent means none. |
| `expired` | boolean | optional | `true` | The live generation is the one that a host swaps in at expiry (bundle.md, "Expiry"), without the routine and delegated CA lines. From v0.2 a host MUST set it in a report exactly when its live generation, as read when it writes the report, is that one for the document that the report names, and MUST read that generation, `hash` and `version` together, so that the flag never belongs to another document. (no vector: the corpus holds no report) A report that names no document never has it. A v0.1 host never sets it, although it drops those lines at expiry, so a reader MUST take a report without it as one that does not say whether the document has expired. (no vector: the corpus holds no report) |
| `fetcher_key` | string | required | an `ssh-ed25519` key line | The public key of the host's sync process, which the coordinator binds to the host. |
| `hash` | string | optional | a hash, and given with `version` | The hash of the grants document that the host has applied, as bundle.md gives it for `previous`. Absent means the host has applied none. |
| `host` | string | required | server name (bundle.md), at most 64 bytes | The server that the report is for. |
| `login_seq` | unsigned integer | optional | an integer from 1 to 2^53-1, and given with the cap `login-proof` | The `seq` of the latest login report that the host has written. Absent means it has written none. |
| `nonce` | string | required | exactly 64 lower-case hexadecimal digits | A fresh random value in every report. A sync proof answers 1 of the last 2 (syncproof.md). |
| `records` | string | required | `sha256:` and 64 lower-case hexadecimal digits | The host's digest of its own verified records, in the spelling of revocation.md. |
| `records_count` | unsigned integer | required | an integer from 0 to 2^53-1 | How many records the digest covers. |
| `refused` | array of refusal objects | optional | at most 8 | The host's notices for the owner: the logins that its sshd would refuse, and what a run could not do, by the kinds of "The refusal object". Absent means none. |
| `refused_plain` | array of plain login objects | optional | at most 16 | The plain keys that sshd refused lately, on connections that offered no certificate. Absent means none. |
| `rejected` | object | optional | a rejection object | The newest grants document that the host refused to apply, or applied and then reverted (by its login probe, a lockout check or the dead-man), with that document's version. Absent means none. A coordinator reads it to move a server's head on a reverted host (proto.md, `PublishGrants`), so a host that names a document here while `rolled_back` is set MUST also list it, and every other document that the same revert undid, as replaced and never apply them again, whatever the refusal was, even one it would otherwise retry, such as a lockout or `sshd -t` refusal. (no vector: the corpus holds no report) Only a document that passed every check of `bundle.md`, "What a host verifies, in order", "Version, chain and hash" and "Delegated documents", is named here, kept or listed as replaced. A document that fails one of those checks is reported only as a notice of kind `rejected`, because 1 key or the coordinator alone can make such a document, and listing it would let them fill the host's record of replaced documents. While `rolled_back` is set, the host MUST write `rejected` in every report, naming the newest document that it reverted, or refused after it passed those checks, since the revert, so that any fresh report carries it and a reader never mistakes a dropped field for a host that judged nothing. (no vector: the corpus holds no report) |
| `rolled_back` | boolean | optional | `true` | The host's applied state is older than what its last report named: an older `version`, or no `hash` after a report that had one. The host writes it in every report until a grants document applies, so that a reader can tell a rolled-back host from one that the coordinator withholds a document from, or one that never applied. |
| `routine_accounts` | array of strings | optional | at most 64, each an account name | The accounts that the live generation writes a routine CA line for. For a host whose `caps` hold `routine-accounts`, absent means none, and for another host it means unknown. |
| `routine_dropped` | boolean | optional | `true` | The host has dropped the routine CA line because it no longer counts as synced (syncproof.md, "When a host counts as synced"). A v0.1 host never sets it, because it does not drop (syncproof.md, "What a host checks"). |
| `server_accounts` | array of strings | optional | at most 64, each an account name, in ascending byte order and each once, and given with the cap `server-accounts` | The accounts of the server's user database that the host service did not create, other than `root`, by the names that are account names. For a host whose `caps` hold `server-accounts`, absent means none, and for another host it means unknown. A host with the cap MUST list every account that its render takes as one that the host service did not create. It MUST write the 64 lowest in ascending byte order and set `server_accounts_cut` when it has more, and MUST set it too when its name service has a source that it can't list, such as a directory that does not enumerate its accounts. (no vector: the corpus holds no report) The owner's tool reads it before it compiles a routine grant (bundle.md, "Rules the format leaves to other tools"). |
| `server_accounts_cut` | boolean | optional | `true`, and given with the cap `server-accounts` | The server may have more such accounts than `server_accounts` holds. |
| `time_mark` | unsigned integer | required | an integer from 0 to 2^53-1 | The host's high-water mark of the time it has seen, in Unix seconds. The coordinator judges which records are spent by it (revocation.md). |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the host built the report. |
| `unconfirmed` | boolean | optional | `true` | The host holds an armed change that is neither confirmed nor reverted, whatever armed it, so a revert may still undo the document that the report names (bundle.md, "The confirm window", rule 6). A host that cannot read whether it holds one writes it too. For a host whose `caps` hold `confirm-state`, absent means that the host has confirmed the document that it names, if any, and for another host it means unknown. It is v0.3 (access#1345), and a v0.2 host never writes it. |
| `version` | unsigned integer | optional | an integer from 1 to 2^53-1, and given with `hash` | The version of the grants document that the host has applied. |

The cap `login-proof` says that the host's login log proves a login and that the run which built the report read that log. A host that sends claim reports never has it, and a host whose read of its log failed in that run leaves it out of that report, so that a reader never takes a broken reader for a quiet host. The cap also says that the login reports up to `login_seq` hold every `Accepted` line that the login log held 1 hour before the report's `ts`, or count it in a `lost`. A host MUST NOT write the cap when its reader of the log is further behind than that, and such a host says so with a notice of kind `login-behind`, so that the owner sees why the host is not covered (`auditlog.md`, "Coverage"). The cap returns with the next run whose reader is within that hour and whose read did not fail. A loss is carried by `lost` and not by the absence of the cap, so a loss alone never takes the cap away. (no vector: the corpus holds no report)

The cap `confirm-state` is v0.3 (access#1345), and a v0.2 host never writes it. It says that the host keeps the rules of bundle.md, "The confirm window": it takes `confirm_by`, and it sets `unconfirmed` in every report while it holds an armed change. A host MUST NOT write the cap unless it keeps them. (no vector: the corpus holds no report) A reader MUST take a report without the cap as one whose armed state is unknown, so that a report from a binary older than the field, which arms changes too and never sets `unconfirmed`, never reads as confirmed. (no vector: the corpus holds no report)

The cap `network-denied` says that the kernel denied apply all network access for the run that built the report, as the host's service unit sets it up. A host MUST NOT write the cap when that denial is not in force, which includes every platform where the kernel cannot deny it, and such a host says why with a notice of 1 of the 3 `network-denial-` kinds below. A reader MUST take a report without the cap as one whose denial is not in force or not known, so that a report from a binary older than the cap never reads as denial in force. (no vector: the corpus holds no report)

The cap `routine-ca` says that the host's routine CA, which it runs by the steps of "The host's routine CA", holds a policy head whose `routine_ca` is the CA's own key, and so can sign. A host MUST write it in every report that it builds while its CA holds such a head and in no other, so that the owner sees a CA that can sign and not only one that runs. A CA whose first head was refused or never served runs and signs nothing, so its host writes no cap. (no vector: needs the host's state) A reader MUST take a report without the cap as one whose host runs no routine CA or doesn't say, because a binary older than the cap runs one without writing it. (no vector: the corpus holds no report)

The routine CA's 3 fields and the cap `routine-ca` are v0.2 (access#1660). The cap is a new value of `caps`, which every reader takes, and a report without the 3 fields is from a host that holds no pair: one that can't run a routine CA, one whose TPM fails, or one that has not yet had its first run after an upgrade from a release that made no pair. A reader refuses a field that it does not know, and a coordinator that refuses every report of a host holds none that the owner's tool can read, so the coordinator reads the 3 fields before any host writes them: a host build that writes them runs only after the coordinator that its reports reach decodes them.

### The rejection object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `hash` | string | required | a hash | The hash of the grants document that the host refused, or applied and then reverted. |
| `text` | string | optional | at most 800 printable ASCII characters | The host's own words for why. A reader shows it escaped and never acts on it. |
| `version` | unsigned integer | required | an integer from 1 to 2^53-1 | The version of that document. |

### The refusal object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `kind` | string | optional | at most 32 printable ASCII characters | The kind of failure, which a console words itself when it knows it. |
| `subject` | string | optional | at most 64 printable ASCII characters | What the failure is about, such as an account. |
| `text` | string | required | 1 to 300 printable ASCII characters | The sentence that the owner reads. |

The kinds in use are these. A reader shows the `text` of a notice whose kind it doesn't know, escaped, and accepts or refuses nothing because of a notice, so that a new kind needs no reader to change first. A reader that tells the owner which reports need a look shows a `network-denial-residual` notice as information and doesn't count it as needing a look, because a host whose kernel can't deny apply network access sends it in every report, and a look that never clears teaches the owner to ignore looks. A notice of any other kind, `network-denial-off` and a kind the reader doesn't know included, needs a look.

| Kind | Meaning |
|---|---|
| `render` | The live generation leaves out a grant, or holds a line that sshd would refuse, so the login it describes fails. |
| `rejected` | A grants document was refused before the host applied any version. |
| `inbox` | A run could not remove inbox entries, or removed some unread because they were over what 1 run reads. |
| `login` | A batch of the login log had a loss. A host that sends login reports also counts the loss in `lost`, which is what a reader judges, and the notice shows the loss on the host's latest state. |
| `login-behind` | The host's reader of the login log is more than 1 hour behind the report's `ts`, so the login reports up to `login_seq` may lack lines that the log holds, and the cap `login-proof` is absent. |
| `network-denial-residual` | The platform's kernel cannot deny apply network access, so only the code's own guards keep it off the network. This is the documented residual of the platform, and the cap `network-denied` is absent. |
| `network-denial-off` | The platform can deny apply network access, but the run's probe found that it was not denied, so the service's sandbox did not hold. It is a fault, and the cap is absent. |
| `network-denial-unknown` | The run's probe failed for a reason that says neither way, so the host cannot tell whether the denial is in force. The cap is absent. |
| `ca-key-tpm` | The host has a TPM and could not make its routine CA key there, so it holds no pair and can't be the routine CA until its TPM works ("The host's routine CA"). The owner fixes the TPM. |
| `ca-key-account` | The server has an account `tlmaccess-ca`, the routine CA's own, that the host service did not create, so the host makes no pair. The owner removes or renames that account. |
| `ca-start` | The applied grants document names the host's own key as `routine_ca`, and its routine CA did not start, with the host's words for why. The owner reads them on the host, and the next run tries again. |
| `more` | More notices than fit in the report, with their count. |

### The plain login object

A plain login is a login with a key and no certificate, for which sshd logs no CA or serial. The object holds the key's fingerprint and the account, with when the key was first and last seen since the previous report. It is the element of `refused_plain` and of `plain_logins`.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `count` | unsigned integer | required | an integer from 1 to 2^53-1 | How many times the key was seen. |
| `first` | unsigned integer | required | an integer from 0 to 2^53-1, at most `last` | The Unix time of the first sight. |
| `fp` | string | required | a fingerprint | The fingerprint of the key. |
| `last` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time of the last sight. |
| `user` | string | required | account name grammar | The account. |

A fingerprint is `SHA256:` and the unpadded base64 of 32 bytes, in the one spelling that `ssh-keygen -l` writes, which readauth.md describes in its section on the key fingerprint, so it is 50 bytes long.

### The rules of the applied report

The decoder holds each field to its grammar, reads nothing of the coordinator's state, and gives these refusals.

- A `host` that is not a server name (bundle.md) MUST be refused with `Name`. (no vector: the corpus holds no report)
- A `nonce` that is not 64 lower-case hexadecimal digits, or a `hash`, a `records` or a `rejected.hash` that is not a hash, MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- A `hash` without a `version`, or a `version` without a `hash`, MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- A `login_seq` without the cap `login-proof` MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- A `fetcher_key` that is not exactly 1 public key in the spelling of bundle.md's section on key lines MUST be refused with `Key`, and so MUST one that is not an `ssh-ed25519` key, because sync's key is that type. (no vector: the corpus holds no report)
- A `build`, a cap, a refusal or a rejection text that is empty where it needs text, over its length, or not printable ASCII, MUST be refused with `Invalid`, because a control character in a text would reach a log or a console. (no vector: the corpus holds no report)
- A `routine_accounts` or `server_accounts` entry that is not an account name MUST be refused with `Name`. (no vector: the corpus holds no report)
- A `ca_pub` or `ca_relay_pub` that is not exactly 1 key of the type that its row gives in its one spelling, that has a comment, or that is the other or the `fetcher_key`, compared by its `wire()` encoding, MUST be refused with `Key`. (no vector: the corpus holds no report)
- A `ca_custody` outside its 2 values, and any of `ca_custody`, `ca_pub` and `ca_relay_pub` without the other 2, MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- A `server_accounts` without the cap `server-accounts`, out of ascending byte order or holding an entry twice, and a `server_accounts_cut` without that cap, MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- A `rejected` whose `version` is 0 MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- A plain login with a `count` of 0, or a `first` after its `last`, or a `fp` that is not a fingerprint, MUST be refused with `Invalid`, and one whose `user` is not an account name with `Name`. (no vector: the corpus holds no report)
- An array over the number in the table MUST be refused with `Limit`. (no vector: the corpus holds no report)

### The host's routine CA

A host's own routine CA starts and stops by the grants document that the host applies, which every enrolled host gets, delegate or not, and which copies the policy's `routine_ca` (bundle.md, "The grants object"). So 1 publish makes a server the routine CA, with no session on it. The keys travel as `ca_pub`, `ca_relay_pub` and `ca_custody` in the host's enrol answer, in its join's offer (hostjoin.md, "The offer") and in every applied-state report.

A host that can run a routine CA MUST hold 1 key pair for it, the routine CA key and the relay key, and MUST report it in every applied-state report, in its join's offer and in its enrol answer. (no vector: needs the host's state) A host that holds no enrolment makes a fresh pair at each enrol and at each join that it starts, and deletes any pair that it held, so that a pair offered under 1 code or to 1 account never reaches another. A host that a rollback left to enrol afresh holds no enrolment here (bundle.md, "The anchor as the owner sends it"). An enrolled host that holds no pair makes one on its next run, which is how a host enrolled by an older release gets one. A host MUST make the routine CA key in its TPM when it has a TPM that it can use, and report `tpm`, and MAY make it in a file that only the CA's own account reads, and report `file`, only on a host with no such TPM. (no vector: needs the host's TPM) A host whose TPM is there and fails makes no key until the TPM works, writes a notice of kind `ca-key-tpm`, and never makes a file key in its place, because the owner's tool takes `file` to mean that the host has no TPM. The relay key is in a file under either custody. A host that can't run a routine CA, such as one without the platform that the CA needs, holds no pair and reports none.

A host MUST NOT report a pair that it has deleted, and MUST stop a routine CA that runs on a pair before it deletes it. (no vector: needs the host's state) Once `tilism ca uninstall` has deleted the pair, the host makes a new one on its next run, so the deleted pair is never offered again.

A host takes these steps on each run, after it applies a grants document or keeps the one that it has. Stopping a routine CA never deletes its pair, so a document that names the host again starts it with the same keys.

1. **The rollback.** The host is not rolled back, which is the state that `tlmaccess-apply rollback` leaves, in which the host serves its own sshd configuration and applies no grants document. Otherwise it runs no routine CA, and stops one that runs.
2. **The key.** The host has an applied grants document whose `routine_ca` is the host's own routine CA key, compared by its `wire()` encoding (hostjoin.md, "Encoding"), and whose `routine_ca_operator` is `customer`. Otherwise it runs no routine CA, and stops one that runs. A key is the host's alone, so a document that names it names this host, and the document needs no name for the CA host. A document past its `expires` still counts, because expiry takes the routine CA's lines out of this host and not the CA out of the account.
3. **The start.** The host runs its routine CA with its pair, which writes its own anchor from that document as policydoc.md's "An anchor at a version" says. A CA that does not start is a notice of kind `ca-start`, and the next run tries again.

A host MUST run a routine CA only after step 3 and MUST stop one that runs on the first run at which step 1 or step 2 fails, so that no host signs under a key that the document it applies does not give it. (no vector: needs the host's state and the document that it applies) A host whose applied document lags the policy can run its CA after the owner moved the CA away, and so can one whose document names its key while the head's `ca_host` names another relay key. Neither CA can act, because the coordinator takes a token only from the `relay_key` of the stored head's `ca_host` (proto.md, "Who may call CAService").

### The routine CA's keys in a report

The owner's tool names an enrolled host as the routine CA from the keys of its report, with no session on the host (`tilism ca host`). It MUST take `ca_pub`, `ca_relay_pub` and `ca_custody` only when these steps pass, in this order, and MUST publish nothing when one fails. (no vector: needs the tool's state)

1. **The report.** `GetHostReport` returned an applied-state report that verifies under the host's report key that the tool trusts (rule 11 of "The rules of the host key document"). Otherwise the refusal of that rule or of the signature. Its `host` is the host. Otherwise `Scope`.
2. **Its age.** Its `ts` is within the 10 minutes of rule 2 of "What the coordinator checks" of the tool's clock, so that the coordinator can serve no report older than that. Otherwise `OldReport`.
3. **A key.** The report has a `ca_pub`. Otherwise `CAKey`, and the tool says that the host can't run a routine CA or has not made its pair yet.
4. **Not removed.** Neither `ca_pub` nor `ca_relay_pub` is a key of the tool's removal mark for the host, compared by its `wire()` encoding. Otherwise `CARemoved`, whatever the report's `ts`, because the host deleted that pair, and a key that was thought stolen would go back into the policy. A tool that runs `tilism ca uninstall` on a host MUST add to the mark, before it asks the host to remove anything, the `routine_ca` and the `ca_host`'s `relay_key` of its stored head when that `ca_host` names the host, and the `ca_pub` and `ca_relay_pub` of the host's latest report that passes steps 1 and 2 when it can get one, so that a removal that fails partway is covered too. (no vector: needs the tool's state) The mark keeps every key that it was given for the host, and needs no clock.
5. **Not held.** Neither `ca_pub` nor `ca_relay_pub` is a key that the tool's stored head holds in a key field (policydoc.md, rule 2 of "Rules a document satisfies on its own"), compared by its `wire()` encoding. Otherwise `Key`, because a host that reports the current CA's pair would have the owner see the CA move while the old CA keeps signing. A head whose `ca_host` names the host, whose `routine_ca` is the `ca_pub` and whose `relay_key` is the `ca_relay_pub` is the one exception: the host is the CA already, and the tool says so and publishes nothing. (no vector: needs the tool's state)
6. **The custody.** The report's `ca_custody` is `tpm`, or the owner accepted a key in a file. Otherwise `CACustody`.

### Example

This is the report of a host `s2` that runs the grants document of version 2 and holds no records. Its records digest is that of no records, the SHA-256 of 8 zero bytes (revocation.md). Its sync key is the corpus key `ed25519`.

```json
{"build":"1.4.0+3f2a9c1","caps":["routine-accounts"],"fetcher_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519","hash":"sha256:0000000000000000000000000000000000000000000000000000000000000000","host":"s2","nonce":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","records":"sha256:af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc","records_count":0,"routine_accounts":["deploy"],"time_mark":1700000050,"ts":1700000100,"version":2}
```

## The login report

Login reports are v0.2 (access#25, access#331 and access#332). A v0.1 host writes none, so its applied report never has `login_seq`, the cap `login-proof` or `refused_plain`. The field `lost_cert` is v0.2.2 (access#1347). Tilism Access is unreleased, so no reader or host older than the field has to be served: every host writes it and every reader takes it from v0.2.2.

The login report holds the certificate logins that sshd logged since the last report, so that the coordinator can match each against what the CA issued. A host sends it only when its log proves a login, which is a log that no local process can write.

### The login report object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `host` | string | required | server name (bundle.md), at most 64 bytes | The server that the report is for. |
| `logins` | array of login objects | optional | at most 500 | The certificate logins. Absent means none. |
| `lost` | unsigned integer | optional | an integer from 1 to 2^53-1 | The size of the batch's loss, as a count of every line or span of the log that the reader skipped or could not carry. Each of these counts 1: a line that the host could not read or that was too long to read, a login that the format cannot carry, a line that names a certificate login and that the host cannot read as one, a log file cut with unread text in it, and a reader that lost its place and starts again at the log's end, as after a change of log source, or after a lost cursor once earlier reports exist. A report with `lost` may lack logins that the log held. A reader takes `lost` as a mark that the batch had a loss and not as a sum, because a run that stops between a batch's reports reads the batch's text again and counts its loss again. Absent means none. |
| `lost_cert` | unsigned integer | optional | an integer from 1 to 2^53-1, at most `lost`, and given with `lost` | How many of the lines and spans that `lost` counts named a certificate login: a certificate login that the format cannot carry, such as one whose key ID or user name is outside its grammar, and a line that names a certificate login and that the host cannot read as one, such as one that sshd cut short. Each of them counts in `lost` too, so `lost` keeps its meaning. A reader takes it as a mark, as it takes `lost`, and an owner's device lists a report with it as an alarm (`auditlog.md`, step 4 of "Coverage"). Absent means none. |
| `plain_logins` | array of plain login objects | optional | at most 500 | The logins with a plain key. Absent means none. |
| `prev_nonempty` | unsigned integer | optional | an integer from 1 to 2^53-1, below `seq`, and given with `prev_nonempty_ts` | The `seq` of the last earlier report that held a login or had `lost`, so that the chain runs through every loss. A reader that holds this report and not that one knows a report was dropped. Absent means none. |
| `prev_nonempty_ts` | unsigned integer | optional | an integer from 1 to 2^53-1 | The `ts` of that report, so that a reader knows whether it should still be held. Given with `prev_nonempty`, or not at all. Absent means none. |
| `seq` | unsigned integer | required | an integer from 1 to 2^53-1 | Counts the host's login reports from 1. |
| `static_keys` | object | optional | at most 500 entries, each a name and an array of fingerprints, and 500 fingerprints in all | Maps an account to the fingerprints of the keys in its static `authorized_keys` files. A reader does not flag a plain login by 1 of the account's own. Absent means none. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the host built the report. |

The names of `static_keys` are account names and its values are arrays of fingerprints.

### The login object

A login is 1 certificate login, as sshd logs it. It is the element of `logins` and of `claims`.

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `at` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time of the login. |
| `ca` | string | required | a fingerprint | The fingerprint of the CA key that signed the certificate. |
| `cert_fp` | string | optional | a fingerprint | The fingerprint of the key that the certificate certifies. With the CA, the serial and the key ID it pins which certificate this was, so a serial that is used for another key shows. |
| `from` | string | optional | at most 64 printable ASCII characters | The client address that sshd logged. |
| `key_id` | string | required | 1 to 128 printable ASCII characters | The key ID of the certificate. |
| `port` | unsigned integer | optional | an integer from 1 to 65,535 | The client port that sshd logged. With `at` it tells 2 logins in the same second apart. |
| `serial` | string | required | a decimal string, from 0 to 2^64-1 | The serial of the certificate, as a decimal string, because it can pass 2^53-1 (canonical-form.md). |
| `user` | string | required | account name grammar | The account that was logged in to. |

A host reads a login object from the line that sshd logs for a certificate login, which ends in the certificate's key ID, ` (serial `, the serial, `) CA `, the CA key's type and its fingerprint, followed for a security-key certificate (a type ending in `-SK-CERT`) by `, signature count = ` and a decimal count, and by nothing else. The key ID is text that the certificate's signer chose, and it may hold those same words, so a host MUST read the serial, the CA's fingerprint and the key ID by anchoring at the end of the line: the serial and the fingerprint are those of the last ` (serial N) CA <type> <fingerprint>` of the line, before that tail when there is one, and the key ID is all the text between the ` ID ` that follows the certificate key's fingerprint and that last one. A key ID that holds ` (serial 7) CA ED25519 SHA256:...` therefore stays part of the key ID, and can't name another CA or serial. (no vector: the corpus holds no log line) The fields before the key ID, which sshd writes and no signer chooses, are read from the start of the line.

### The rules of the login report

- A `host` that is not a server name (bundle.md) MUST be refused with `Name`, and so MUST a `user` of a login or of a plain login, and an account of `static_keys`, that is not an account name. (no vector: the corpus holds no report)
- A `seq` of 0, or a `prev_nonempty` that is not below `seq`, MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- A `prev_nonempty` without a `prev_nonempty_ts`, or a `prev_nonempty_ts` without a `prev_nonempty`, MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- A `lost_cert` without `lost`, or above it, MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- A `ca`, a `cert_fp`, a `fp` or a fingerprint of `static_keys` that is not a fingerprint MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- A `key_id` or a `from` that is empty where it needs text, over its length, or not printable ASCII, and a `port` over 65,535, MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- A plain login with a `count` of 0 or a `first` after its `last` MUST be refused with `Invalid`. (no vector: the corpus holds no report)
- More than 500 logins, plain logins or accounts, or more than 500 fingerprints in `static_keys` in all, MUST be refused with `Limit`. (no vector: the corpus holds no report)

### One login, one LoginID

A login report is known by its host and `seq`, and resending it resends the same bytes, which are 1 report. A reader that holds 2 different login reports with 1 `seq` from 1 host MUST treat that host's login reports as unreadable, because a host never reuses a `seq`. A login's `LoginID` is the report's host and every field of its login object, with an absent optional field counting as absent. Inside 1 report, 2 equal login objects are 2 logins, because a login with no `port` can repeat within 1 second. Across reports, a `LoginID` counts as the most times it appears in any 1 of them, because a host whose run a crash cut short may log the same login again in its next report. Claims count by the same rule, where a claim report is known by its bytes because it has no `seq`. A coordinator and every reader that counts logins count by this rule. (no vector: a rule over several reports, which a corpus case does not hold)

The count is over the reports of 1 host, which were verified under that host's key, so a conflict of `seq` makes that host's reports unreadable and no other's. A payload whose `host` is another host is refused with `Scope`, and 2 different login reports with 1 `seq` are refused with `SeqReused` ("Refusals").

### Example

This is a report with 1 login, the 7th report of the host, after one that held a login at the 6th.

```json
{"host":"s2","logins":[{"at":1700000042,"ca":"SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M","cert_fp":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","from":"192.0.2.10","key_id":"agent-m","port":50222,"serial":"42","user":"deploy"}],"prev_nonempty":6,"prev_nonempty_ts":1700000000,"seq":7,"static_keys":{"deploy":["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]},"ts":1700000045}
```

## The claim report

Claim reports are v0.2 (access#335), and a v0.1 host writes none.

A claim report is what a host sends in place of a login report when its login log can be written by any local process, such as syslog's auth log. The logins that such a log names prove nothing, so they travel as claims, in a report with its own namespace and its own call. No reader counts a claim as a login.

### The claim report object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `claims` | array of login objects | required | at most 500 | The logins that the log names. A host sends an empty list only when `dropped` says what was cut, though a reader does not refuse an empty list without `dropped`. |
| `dropped` | unsigned integer | optional | an integer from 1 to 2^53-1 | How many claims the host cut at its cap before this report. Absent means none. |
| `host` | string | required | server name (bundle.md), at most 64 bytes | The server that the report is for. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the host built the report. |

A claim report has no `lost`, because no device judges a claim report, so a count of a batch's loss would be read by nobody.

A claim is a login object. A claim that breaks a rule of the login report for the fields of a login object MUST be refused with the refusal that rule names, more than 500 claims MUST be refused with `Limit`, and a `host` that is not a server name (bundle.md) MUST be refused with `Name`. (no vector: the corpus holds no report)

### Example

This is a claim report of the same login, from a host that cut 3 claims.

```json
{"claims":[{"at":1700000042,"ca":"SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M","from":"192.0.2.10","key_id":"agent-m","port":50222,"serial":"42","user":"deploy"}],"dropped":3,"host":"s2","ts":1700000045}
```

## The host key document

The coordinator verifies every report under the key that the owner enrolled for the host. The owner's tool uploads that key as a host key document, which the owner signs, so that the key comes from the owner and not from the coordinator's word, and a coordinator cannot swap a host's key and then accept reports that it forged. The document is canonical JSON like a report, with a closed field set. The owner's tool uploads it with `OwnerService.PutHostKey` and reads it back with `GetHostKey`.

### The host key document object

| Field | Type | Presence | Limits | Meaning |
|---|---|---|---|---|
| `host` | string | required | server name (bundle.md), at most 64 bytes | The server whose report key this is. |
| `key` | string | required | exactly 1 public key, in the spelling of bundle.md's section on key lines | The key line of the key that the host signs its reports with. |
| `tenant` | string | required | tenant ID | The tenant ID that the owner signs the document for (README.md, "Terms"), so that a document of one tenant cannot be given to another that has the same owner. |
| `ts` | unsigned integer | required | an integer from 0 to 2^53-1 | The Unix time in seconds at which the owner signed the document. |

The document is at most 2,048 bytes, and a reader MUST refuse one over it with `Limit`. The largest legal document has a `key` whose comment is backslashes, written at 1,599 bytes, which is as many as the 1,600 of a string leave room for, and a `host`, a `tenant` and a `ts` at their caps, and it is 1,781 bytes. (no vector: the corpus holds no report)

### The rules of the host key document

1. The signature is a detached SSHSIG in the namespace `tlmaccess-host-key` by 1 of the admin keys of the owner's applied policy document (policydoc.md). A verifier MUST accept the document only if the signature verifies under 1 of those keys, so it refuses the host's own key, the coordinator's keys and a key that signed in another namespace. It asks for 1 signature, whatever `admin_threshold` is, because the threshold is 1 unless the owner opts in, and because 1 admin key can enrol a host that a head lists, whose key can only make that host lie about itself, but can't move a listed host to another key without a head that drops the host first, by rule 7 of this list. (no vector: the corpus holds no report)
2. A verifier MUST check the size before it verifies, and it MUST NOT read the document before the signature has verified, as the reports above. A signature that fails is refused with the reason sshsig.md gives it, such as `UntrustedKey` for a key that is not an admin key, `Namespace` or `BadSignature`, as a read token's is. (no vector: the corpus holds no report)
3. A `tenant` that is not a tenant ID (README.md, "Terms"), or a `host` that is not a server name (bundle.md), MUST be refused with `Name`, and a `key` that is not exactly 1 public key in its one spelling with `Key`. Unlike a `fetcher_key`, a `key` is any type that a key line may have. (no vector: the corpus holds no report)
4. The coordinator MUST refuse a document whose `tenant` is not the tenant of the call with `Scope`, as bundle.md refuses a grants document for another tenant. The call names no host: the coordinator files the document under its own `host`, as `PublishGrants` takes the server from the verified grants document. (no vector: needs coordinator state)
5. The coordinator MUST refuse with `Scope` a document whose `host` is a name that the tenant's stored policy head does not list, and it MUST check this inside the transaction that stores the document, as rule 8 of "What the coordinator checks" does for a host's calls. The check reads the head alone, so a document for a host that rule 8 of "What the coordinator checks" retired and whose name a later head lists again passes it, and that rule's refusal of a retired `key` and the rules below then judge it. (no vector: needs coordinator state)

   Without this rule, 1 lost admin key could upload, before the owner's recovery, a document of a thief's report key for a name that the owner lists later, and rule 7 of this list would then refuse the owner's own document for that host. The owner loses nothing by it, because a publish uploads the policy before the host key documents (proto.md, `PublishGrants`), so the head lists every host whose document the owner's tool uploads. The code is `Scope` because a host that the head does not list is outside the owner's policy, as a tenant other than the call's is, and `PublishGrants` refuses a server that holds no host key document with the same code.
6. The coordinator MUST refuse a document whose `ts` is not strictly greater than that of the document that it holds for the host with `NotNewer`, so that an older signed document cannot put an older key back. The document that it holds is no refusal: the coordinator answers a resend of the same document as a duplicate and changes nothing, so a `PutHostKey` that is retried after a lost response succeeds. (no vector: needs coordinator state)
7. The coordinator MUST refuse with `NotNewer` a document whose `key` is not the `key` of the document that it holds for a host that the stored policy head lists and whose held document rule 8 of "What the coordinator checks" has not retired, whether or not the held document counts. A host that a later head lists again after rule 8 of "What the coordinator checks" retired its document is a new host by that rule, so the rule holds again from the new document that enrols it. The coordinator keeps the `key` of the document that it holds beside the floor when it accepts the document, so it compares a held document that no longer counts as well, and a listed host whose held `key` it does not know refuses every new `key` with `NotNewer`, because no `key` can be shown to be the held one. A host's key therefore changes only after a head that drops the host, so `tilism host remove NAME` followed by `tilism host add NAME` enrols a reinstalled server under its new report key and is not refused. A host makes its report key once and never replaces it, so that reinstall is the owner's only change of a listed host's key. (no vector: needs coordinator state)

   Without this rule, 1 stolen admin key and 1 `Report` would bind a listed host to a thief's report key and fetcher key before the owner's recovery, and the recovery would then keep that binding for the thief (rule 10 of this list). The rule does not ask whether the held document counts, because a document stops counting when a recovery drops the key that signed it or when a head at an `admin_threshold` of 1 replaces that key, and 1 lost key could otherwise re-key the host after either. The simpler option, which has no rule on a changed `key` and promises the kept binding only against a thief who does nothing before the recovery, is rejected because this rule costs 1 comparison and turns a silent rebind by 1 stolen key into a head change in the chain or a root login (signer.md, "Security considerations").
8. The coordinator MUST refuse a document whose `ts` is more than 10 minutes past its clock with `Invalid`, the window of rule 2 of "What the coordinator checks", so that a `ts` far in the future, whether forged with an admin key or written by an honest clock, cannot hold the floor out of reach. (no vector: needs coordinator state)
9. A document counts as held only while it verifies under the admin keys of the applied policy. When the applied policy changes, the coordinator MUST run the verification again on the stored bytes of each document under the new admin keys. A document that fails is no longer used, so its `key` is trusted for nothing, but its `ts` stays the floor for the host, so that only a newer document replaces it. An older document by a current admin key could otherwise put a retired host key back. The owner re-enrols with a new document, which it has to sign anyway to have the host's reports accepted again. The floor is the `ts` of the document at the time the coordinator accepted it, kept apart from the document and never cleared, whether the host is listed or retired (rule 8 of "What the coordinator checks"). A stored document that the coordinator can no longer read therefore keeps its floor, an older document cannot replace it, and the owner enrols the host again with a newer one. Only a host for which the coordinator never accepted a document has no floor, and its upload is judged as a host's first. (no vector: needs coordinator state, and `hostreport.CheckReplaces` is the reference)
10. From v0.2 (access#1259), when a change of the applied policy makes the stored document of a host that the stored policy head lists stop counting, the coordinator MUST keep the host's existing binding of its fetcher key (rule 5 of "What the coordinator checks") and MUST go on answering the host's `Fetch` under that binding by every rule of `Fetch` (proto.md), with its grants documents, its records and the sync proof for its nonce. `Fetch` is the only call that the binding serves while the document does not count. The coordinator MUST refuse every other call of `HostSyncService` from the host with the Connect code `unauthenticated`, which covers `Report`, `PostLogins`, `PostClaims` and `PostRecords` (proto.md, "The `HostSyncService` service") and `GetPolicy`, `ListPending` and `Approve` (proto.md, "The host's delegation"), and it stores nothing that they carry. (no vector: needs coordinator state)

    A newly stored document whose `key` is the one that the coordinator keeps beside the floor (rule 7 of this list), such as the owner's re-enrolment over ssh (access#339), which signs the host's report key again under the admin keys that stay, makes the kept binding whole, with every call back and no new `Report`. A later policy under which the same document counts again does the same. Rule 7 of this list refuses a document with another `key` for a listed host, so the kept binding ends only when rule 8 of "What the coordinator checks" removes the host, which removes its binding as for any host, and a document with another `key` is stored only after that. By the same rule, only the holder of the host's real report key can have bound a fetcher key while the document counted, so only it can hold a kept binding, with 2 exceptions. The first is the drop and re-list that signer.md, "Security considerations", leaves open at an `admin_threshold` of 1. The second is a document that a lost key uploads for a host between the head that lists the host and the owner's own upload of its document, which rule 5 of this list leaves open at any threshold, and which the owner's tool sees at once as a `NotNewer` on that upload (the rules below on the owner's tool).

    The binding is kept because a recovery from a lost device publishes a policy that drops the lost key, and without the binding every server whose only counting document the lost key signed could no longer fetch. The recovery's grants documents, which add the owner's new device key and drop the lost one, would then never reach such a server, and the lost key would stay an admin CA there. For a single-device owner with no `break_glass` key (bundle.md), that is every server. The recovery key's grants documents reach a host whose applied grants document holds the recovery key as an admin key at an `admin_threshold` of 1, because the recovery key's signature alone then moves the host, and signer.md, "Security considerations", names the hosts that they don't reach. `Fetch` gains a holder of the kept binding that is not the host nothing to sign or upload, because it serves only documents and records that the owner's keys signed, which the host verifies under its own applied document, and a sync proof, which the host accepts only for 1 of its own nonces and its own digest (syncproof.md).

    Every other call is refused because a bound key whose document no longer counts may be the impostor of a thief. The impostor's reports would stand on a key that vouches for nothing. `PostRecords` stores a host's records whatever their role's rules and the rooms' caps say (proto.md), so the impostor could post records that the dropped key signed past those caps. The calls of the host's delegation would show it the pending requests that the delegation sees. The code is `unauthenticated` because it is the code of a key that is bound to no host and of a host that the head does not list (proto.md, "Refusals"), and the host's sync retries a report or a record refused with it. Once the owner has enrolled the host again, it therefore posts every record that it holds and every report that its outbox still holds, which keeps a report for 7 days (rule 2 of "What the coordinator checks"), so a report older than that is lost. With `failed_precondition`, the host's sync would drop as settled every login report and claim report that it posted while the document does not count (proto.md).

    The host's sync backs off a refused `GetPolicy` and never fails its round for it, so the host goes on fetching and the recovery's grants documents reach it. The host fetches but does not stay synced, because the coordinator's records digest for the host stands on the grants document and the mark of its last accepted report (revocation.md, "The records digest"), and no report is accepted while the document does not count. Once the host applies a newer grants document, or a record expires under its own mark, its own digest moves away from that one and check 5 of syncproof.md refuses every proof, so the host stops counting as synced once the window of its last verified proof ends (syncproof.md, "When a host counts as synced"), until the owner enrols it again.
11. The owner's tool MUST verify the document that `GetHostKey` returns under the admin keys of its followed head (policydoc.md, "Following the chain"), and compare its `tenant` and `host` with the ones that it asked for, before it trusts the `key`. The coordinator's copy of a key is never evidence of the key. (no vector: needs the tool's state)
12. The owner's tool MUST refuse, before it asks for any signature, a host key document for a host that its followed head lists when `GetHostKey` returned for that host a document that the tool accepted and whose `key` is another, because that document is the coordinator's current one, and the coordinator refuses the new one by rule 7 of this list. The tool names `tilism host remove NAME` followed by `tilism host add NAME` as the way to enrol the host under another key, so that the owner spends no approval on a document that the coordinator refuses. (no vector: needs the tool's state)

    `GetHostKey` returns no retired document for a host that the stored head lists (rule 8 of "What the coordinator checks"), so for a reinstalled host whose key document was not sent after the re-list, `GetHostKey` answers with none, and the tool signs the new key, which the coordinator accepts over the retired document.

    The tool MUST name the same way out when the coordinator refuses with `NotNewer` a document that the tool signed for such a host after `GetHostKey` answered with none, or with no `GetHostKey` before it, as in `tilism host add`, because the coordinator may then hold a document with another `key` that no longer counts, or one that a lost key uploaded before the owner's (the second exception of rule 10 of this list). In both cases the tool MUST say that the coordinator's document may be one that a lost key uploaded, so that the owner does not take it for another device's, and that a `NotNewer` on the same host after `tilism host add` may mean that the server's report key is that of a retired document, which only a reinstall of the server replaces, while a floor ahead of the owner's clock gives the same code and clears by waiting, because it is at most 10 minutes past the coordinator's clock (rule 8 of this list, and rule 8 of "What the coordinator checks"). (no vector: needs the tool's state)
13. The owner's tool MUST keep, for each host, the document with the highest `ts` among those that it uploaded and the coordinator accepted and those that `GetHostKey` returned and it accepted. It keeps a document that it signed only after the coordinator accepts the upload, because a refused one (an honest clock far ahead, for one) would become a floor that blocks the owner's later documents. It MUST refuse a document that `GetHostKey` returns when the coordinator's rules above on `ts` would refuse it as an upload over the kept document, so that an older document is refused and the kept one itself is accepted. A tool with no kept document, such as a new device, takes any document that verifies, which is the first use of a host and not a gap. Without the rule, a coordinator could return an older document that the owner signed for a key since retired, and the tool would trust that key and the reports forged under it. (no vector: needs the CLI's own state)
14. A change that drops an admin key, a recovery's drops and `tilism key revoke` alike, MAY carry, beside it and under its 1 approval, a host key document for each host whose every counting document a dropped key signed. Each such document is a copy of the document that the tool kept for the host (rule 13 of this list), after it verified it (rule 11 of this list), with the same `host`, `key` and `tenant` and a newer `ts`, signed by an admin key that the change keeps. So the coordinator holds a counting document of the same `key` again, which makes the host's kept binding whole (rule 10 of this list) with no new `Report`. The tool MUST NOT carry one for a host that a version after the base of the change dropped and a later version listed again (signer.md, "`sign-recovery-publish`", the lost keys' versions), or for a host whose own upload the coordinator refused with `NotNewer` until a later answer cleared it. Those are the 2 exceptions of rule 10 of this list, under which the held `key` may be a thief's. It MUST NOT carry one that would take a request that a helper signs past the helper's floor (signer.md, "The batches"). When the change takes no base (signer.md, "`sign-recovery-publish`", step 1 of the lost keys' versions), the tool MUST NOT carry one for a host whose kept document it did not upload itself, and names each such host as one that it leaves out. The approval names how many hosts the change keeps this way. The tool MUST name, with the number of the first version after the base that listed it, each host that it carries and that the base does not list, and MUST name each host that it leaves out, because the owner's tool can't tell such a host's document from one that a lost key uploaded. The tool MUST also name each host whose kept document it did not upload itself. A host whose copy the coordinator refuses with `NotNewer` is left out and named in the same way. A re-vouch shows less than an enrolment over ssh (access#339), because it rests on what the tool verified before and not on the host itself. (no vector: needs the tool's state)

The coordinator and the owner's tool apply the rules above on `ts` in the same way, against a floor. The floor is the `ts` that was kept when the document was accepted, whether or not that document still verifies or can still be read, and a host whose document was never accepted has no floor, which is not a floor of 0, because 0 is a legal `ts`. The held document is compared by `ts` (rule 6 of this list) only while it verifies. Rule 7 of this list compares the kept `key` whether or not it verifies.

### Example

This is the document for the host `s2` of the corpus's tenant, whose report key is the corpus key `ed25519`.

```json
{"host":"s2","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519","tenant":"0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74","ts":1700000000}
```

## What the coordinator checks

The decoder reads the report alone. The checks below compare it with what the coordinator holds, so no corpus case can show them. A report that fails the signature or the parse is refused, and a report that parses and fails a rule below MUST NOT be accepted. (no vector: needs coordinator state)

1. The coordinator needs the host's name before it has verified anything, because a request names no host and the first `Report` of a host comes before any binding, so it MAY read `host` from the payload of a `Report` by decoding it under the cap of the report, for that lookup of the enrolled key and for nothing else, and it MUST verify the signature, decode the report and refuse it when the decoded `host` is not the host whose key verified it. (no vector: needs coordinator state)
2. The `ts` of an applied-state report MUST be within 10 minutes of the coordinator's clock, before or after. A login report or a claim report MUST have a `ts` no more than 10 minutes past the coordinator's clock, and no more than 7 days and 10 minutes before it. The host's outbox keeps these reports for 7 days, and a reuse scan needs the ones that arrive late. A late report changes no mark and no liveness, and a resent one is the same report by the identity rule of the login report, so accepting it can only add logins. A late report is verified under the host key that the coordinator holds when it arrives, as rule 6 says, so one signed before the host key was replaced is refused, and a reader counts what it lacks as a gap in coverage, never as no login. A report outside its window is answered with the Connect code `out_of_range` (proto.md), so that sync retries it rather than dropping it. The `time_mark` of an applied-state report MUST NOT be more than 10 minutes past its `ts`, and a report that breaks this is refused with `Invalid`. The coordinator stores the mark as the host's and judges with it which records are spent, so a mark far in the future, from a clock that ran fast once or a stolen host key, would otherwise stop every entry with a `not_after` from counting toward its role's cap, for good, since the mark never decreases (revocation.md). (no vector: needs coordinator state)
3. The `ts` of an applied-state report MUST be strictly greater than the `ts` of the last applied-state report that the coordinator accepted from the host, so that a replay of an old report cannot show a dead apply as alive. (no vector: needs coordinator state)
4. When an applied-state report has a `hash`, it MUST name a grants document in the host's stored tree, and a coordinator answers `failed_precondition` to one that does not (proto.md). (no vector: needs coordinator state) A report without a `hash` is the report of a host that has applied nothing: it names no document, so the coordinator accepts it, takes the host to have applied none, and does not answer `failed_precondition`.
5. The `fetcher_key` of an applied-state report MUST equal the key of the client certificate of the call. (no vector: needs coordinator state) The coordinator then binds that key to the host, so a changed `fetcher_key` rebinds it, and every other call accepts only the bound key.
6. The `host` of a login report or a claim report MUST be the host that the binding of the client certificate names, and the coordinator MUST verify it under that host's enrolled key. (no vector: needs coordinator state)
7. A coordinator MUST NOT count a claim as a login. A claim marks no certificate as used, satisfies no check and clears no alarm, and a coordinator MAY add it to what it counts as an alarm only if it labels it as logged and not confirmed. (no vector: needs coordinator state)
8. A host that the tenant's stored policy head does not list is removed. Every call of `HostSyncService` MUST check, inside the transaction that answers it, that the stored head lists the call's host, and MUST refuse the call as it refuses a key that is bound to no host when it does not, so that a call in flight cannot bind or serve a host that a head has just dropped. When the coordinator stores a head that drops a host, it MUST, in the same transaction, remove the host's fetcher-key binding, its last applied-state report, its time mark, its own verdicts of the tenant's records and its held marks (revocation.md, "The agent and delegated rooms"), and keep its host key document as retired. A mark proves only what the host held at a report, so it goes with the report that it stands on. A retired document binds nothing and makes no `Report` verify, its `ts` stays the floor that a later `PutHostKey` for the host must pass, and the host's kept reports are verified under it. The removal deletes no revocation record of either scope, and it changes which records the coordinator may delete only as revocation.md, "Expiry and the clock", says. The coordinator keeps the host's login reports, claim reports and audit events for their retention, because they are the evidence of what happened on the host, and `ListLoginReports` answers for a removed host under its retired document. The stored head is the only trigger, so the owner's signed policy is the removal, and no other message removes a host. (no vector: needs coordinator state)
   A removed host goes on rendering its last grants document and gets no new record, so a revocation made after the drop does not reach it until that document expires. The owner's tool MUST therefore refuse to publish a head that drops a host unless that host has confirmed a rollback (`tilism host remove`), or unless the owner forces it, in which case the tool shows that window as a danger line. (no vector: an order of operations in the owner's tool)
   A host that a later head lists again is a new host. Listing it again revives nothing: its document stays retired, and every host call for it is refused, until a `PutHostKey` stores a new current document for it. The coordinator MUST refuse a `PutHostKey` whose `key` is the key of any retired document of the host with `NotNewer`, so the host needs a new report key, which only a fresh install has, since a host's enrol refuses a host that has applied a document. Its first applied-state report then binds its fetcher key as for a host that was never enrolled. The coordinator keeps each retired document for as long as it keeps a report that it verified, and `GetHostKey` answers for a removed host with its retired document while that document counts by "The rules of the host key document", and with none once it does not, because its caller trusts the `key` that it returns (proto.md, `PutHostKey`). After a re-list it answers with none until a `PutHostKey` stores a current document, and then with that one, so the owner's tool never takes the retired document for the current one of a listed host, and a reader counts the reports of the old key as a gap in coverage, never as no login. (no vector: needs coordinator state) Nothing revokes the removed host's certificate, which lapses at its policy's `expires`, so this rule ends what the coordinator serves the host and not what clients trust. (no vector: needs coordinator state)

The `hash` of an applied-state report and the `previous` of a `Fetch` call are in 1 spelling, `sha256:` and 64 lower-case hexadecimal digits (proto.md), so the coordinator compares them as they are.

## Refusals

The names are those of the refusals of the other documents. `NotNewer` is the host key document's and the key list's, each with its own error value, and `SeqReused` is the refusal of the login count, which no decoder gives. The first 5 are the decoder's, described in canonical-form.md. A signature that fails is refused with sshsig.md's reason, which this table does not repeat.

| Reason | When a reader gives it |
|---|---|
| `NotCanonical` | The bytes are not the canonical form of what they say. [vector: bundle/grants-refuse-not-canonical] |
| `UnknownField` | The report has a key that the tables above lack. (no vector: the corpus holds no report) |
| `MissingField` | The report lacks a required field. (no vector: the corpus holds no report) |
| `FieldType` | A field has the wrong JSON type. [vector: bundle/grants-refuse-wrong-type] |
| `Limit` | The report or the host key document is over a cap, or a list is longer than its limit. (no vector: the corpus holds no report) |
| `Name` | A `host`, a `tenant`, a `user` or an account is not in the grammar of its name. (no vector: the corpus holds no report) |
| `Key` | The `fetcher_key` is not exactly 1 `ssh-ed25519` public key in its one spelling, the `ca_pub` or `ca_relay_pub` is not exactly 1 key of its type with no comment or is another key of the report, or, to the owner's tool that takes a host's routine CA keys from it, is a key that the stored head holds, or the `key` of a host key document is not exactly 1 public key in its one spelling. (no vector: the corpus holds no report) |
| `Invalid` | A hash, the nonce or a fingerprint is not in its spelling, a text is not printable ASCII within its length, or a number breaks the rule of its row, such as a `ts` of a host key document more than 10 minutes past the coordinator's clock. (no vector: the corpus holds no report) |
| `NotNewer` | The `ts` of a host key document is not greater than that of the one held. Unlike `Stale` of a grants document, a coordinator answers it with a refusal and does not drop it silently, and a retried copy of the held document is no refusal. (no vector: needs coordinator state) |
| `SeqReused` | A reader that counts logins holds 2 different login reports of 1 host with 1 `seq`. (no vector: a rule over several reports, which a corpus case does not hold) |
| `Scope` | The `tenant` of a host key document is not the tenant of the call, its `host` is a host that the stored policy head does not list, or a report that a reader counts for 1 host names another host. (no vector: needs coordinator state) |
| `OldReport` | The report that the owner's tool would take a host's routine CA keys from has a `ts` more than 10 minutes from the tool's clock. (no vector: needs the tool's state) |
| `CAKey` | That report has no `ca_pub`. (no vector: needs the tool's state) |
| `CARemoved` | That report's `ca_pub` or `ca_relay_pub` is a key of the tool's removal mark for the host. (no vector: needs the tool's state) |
| `CACustody` | That report's `ca_custody` is `file`, and the owner did not accept a key in a file. (no vector: needs the tool's state) |

## Security considerations

This file assumes a hostile host, a hostile coordinator that relays what others signed, and an attacker on the network. It gives what a coordinator and an owner's tool check about a report and a host key document. It does not judge what a compromised host says about itself.

A report is signed by the key that the owner enrolled for the host, in the namespace of the call, and a reader parses it only after that signature has verified, with the 1 exception of the `host` read ("Signer and namespace"). So a coordinator or a network attacker cannot forge a report, and a login report that is presented as a claim report fails the check, so no claim is counted as a login (rule 7 of "What the coordinator checks"). The owner signs the host key document under an admin key, and the owner's tool compares the document that `GetHostKey` returns with its own state, so the coordinator's word is not the source of a host's report key (rules 1, 11 and 13 of "The rules of the host key document").

A compromised host signs what it likes, so the caps of "The documents" hold for signed input. Each text in a report is printable ASCII, and a reader shows it escaped and never acts on it ("The rejection object" and "The refusal object"). The `ts` windows and the strictly rising `ts` of an applied-state report limit a replayed report and a `time_mark` far in the future (rules 2 and 3 of "What the coordinator checks"). For the host key document, the floor of rule 9 and rules 6 and 8 of "The rules of the host key document" limit an older document and a `ts` far in the future.

A login report that a coordinator withholds shows when a later one names it as the last earlier report that held a login or a loss (`prev_nonempty`), and a reader counts what it lacks as a gap in coverage and never as no login ("The login report object" and rule 2 of "What the coordinator checks"). A CA that signs a certificate chooses its key ID, so a hostile CA can make a login's line one that a host can't carry. The host reads the key ID by anchoring at the end of the line, so the key ID can't name another CA ("The login object"), and it counts a line that it can't carry in `lost_cert`, so the login shows as a loss of a certificate login and not as no login. A key that signed a host key document and was lost can still enrol a host that a head lists, and rule 7 of "The rules of the host key document" keeps it from moving that host to another key without a head that drops the host.

What stays open is named in the rules. A kept binding has the 2 exceptions of rule 10 of "The rules of the host key document", and signer.md, "Security considerations", leaves open the drop and re-list at an `admin_threshold` of 1. A removed host goes on rendering its last grants document, so a revocation made after the drop does not reach it until that document expires, and nothing revokes its certificate (rule 8 of "What the coordinator checks"). A host whose key is stolen can make that host lie about itself (rule 1 of "The rules of the host key document"), its routine CA keys included, which the owner's tool trusts only as the keys of the host that the owner chose as the CA.

A host runs its routine CA only while the grants document that it applied, which the owner's keys signed, names the host's own key ("The host's routine CA"), so a hostile coordinator can't start a CA on a host, and a host that the owner moves the CA away from stops once it applies that document. A host's `ca_custody` is its word, which nothing verifies, so a compromised host can report `tpm` for a key that it keeps in a file, and the owner's tool holds it only to the key type that each custody makes.

A coordinator can serve the owner's tool an older report of a host within the 10 minutes ("The routine CA's keys in a report"). Its routine CA keys are then the host's own and were current at its `ts`, and the tool refuses a key that a `tilism ca uninstall` that it ran put in its removal mark, whatever the clocks say. What stays open is a removal that another of the owner's devices ran, whose mark this device doesn't hold: for 10 minutes after it, a coordinator can give this device a report that names the deleted key, and a `tilism ca host` on that host then publishes a key that nobody but a thief who stole it holds.
