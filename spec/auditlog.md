# The activity log chain

A coordinator keeps an append-only activity log for each tenant, and chains its rows by hash so that an edit to a row that a later head covers can be detected. This file specifies the row and its hash, which is what an auditor and an owner's device recompute, the signed head that commits to a run of rows, and what an owner's device checks of them ("What an owner's device checks"). The read that serves rows and heads is `ListAuditRows` (`proto.md`). The read and the check build on these formats without changing them.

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

A coordinator MUST write rows that pass these steps, and a reader MUST refuse a run of rows that fails one. [vector: auditlog/row-accept-chain-of-3] [vector: auditlog/row-refuse-not-canonical] [vector: auditlog/row-refuse-over-131072-bytes] [vector: auditlog/row-refuse-detail-without-padding] [vector: auditlog/row-refuse-seq-gap] [vector: auditlog/row-refuse-prev-hash-mismatch] [vector: auditlog/row-refuse-ts-backward] [vector: auditlog/row-refuse-clear-member-twice]

Retention drops rows from the oldest end only, so the rows that remain still form 1 run, and the `prev_hash` of the first remaining row is where a reader starts. How long a coordinator keeps rows is in `proto.md`, `ListAuditRows`, and what a device does when the rows it last checked have been dropped is step 3 of "The chain check" below. (no vector: every run of the corpus starts at a tenant's genesis, and the `auditcheck` family is planned)

## The cleartext members of each kind

Only a kind listed here has a `clear` object, and a coordinator MUST NOT write `clear` on a row of any other kind. (no vector: a rule of the writer, and the corpus holds what a reader accepts and refuses)

A kind's members are all required. A reader MUST refuse a row of a kind listed here whose `clear` holds another member, misses one, or breaks a member's limits. [vector: auditlog/row-refuse-clear-8th-member] [vector: auditlog/row-refuse-clear-6-members] [vector: auditlog/row-refuse-clear-other-member-in-place] A reader that does not know a row's kind still checks the row by the steps above, and decides nothing from its `clear`. [vector: auditlog/row-accept-clear-on-unlisted-kind]

### `cert.issued`

A routine certificate that the routine CA issued through the coordinator, written in the transaction that records the issuance. The `actor` is the agent's name. The members let a device match a host's login report (`hostreport.md`, "The login object") to the issuance and hold the issuance to the agent's key and the routine lifetime cap ("What an owner's device checks"). `cert` names the certificate's bytes, which no read serves to a device, so a device never checks the certificate itself. The members carry no principal, forced command or source address, and a login names no command and not the certificate's source address, so the device holds each login to its account, and the host's own lines hold the command and the address (`bundle.md`).

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `ca` | string | a fingerprint | The fingerprint of the CA key that signed the certificate. |
| `cert` | string | 64 lower-case hexadecimal digits | The SHA-256 of the certificate's wire bytes, signature included. |
| `cert_fp` | string | a fingerprint | The fingerprint of the key that the certificate certifies, which is the agent's key. It is not a fingerprint of the certificate. |
| `key_id` | string | 1 to 128 bytes of printable ASCII | The key ID of the certificate. |
| `serial` | string | a decimal string, from 0 to 2^64-1 | The certificate's serial. |
| `valid_after` | string | a decimal string, from 0 to 2^64-1 | The certificate's `valid_after`, in Unix seconds. |
| `valid_before` | string | a decimal string, from 0 to 2^64-1, above `valid_after` | The certificate's `valid_before`, in Unix seconds. |

A fingerprint is spelled as `hostreport.md` spells one: `SHA256:` and the unpadded base64 of 32 bytes, 50 bytes in all. A decimal string has no sign and no leading zero, except the string `0`, because the 3 numbers of a certificate can pass 2^53-1 (`canonical-form.md`). [vector: auditlog/row-refuse-cert-fp-padded] [vector: auditlog/row-refuse-serial-leading-zero] [vector: auditlog/row-refuse-valid-before-not-above-valid-after]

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

A coordinator MUST make each head from a row of the chain, with that row's own `hash`, `seq`, `tenant` and `ts`. A reader MUST verify a head's signature under an audit-head key of the tenant in `tlmaccess-audit-head` before it reads the payload, and MUST refuse a head whose payload is not the canonical form of this object. A head commits only to rows up to its `seq`. [vector: auditlog/head-accept-spec-example] [vector: auditlog/head-refuse-other-namespace] [vector: auditlog/head-refuse-key-outside-set] [vector: auditlog/head-refuse-signed-by-another-key] [vector: auditlog/head-refuse-not-canonical]

The payload of a head at the first example row above is:

```
{"hash":"fea4895d0b1926cbee5e8f5553adebfb4b9322e9030ac8288d9cbbe8f7154c77","seq":1,"tenant":"00000000-0000-4000-8000-00000000000a","ts":1700000000123456}
```

## What an owner's device checks

An owner's device checks the log without trusting the coordinator. It assumes that the coordinator is hostile, holds the audit-head key and, unless the owner runs the routine CA, the routine CA's private half, so no check rests on the CA's own rules. The coordinator can't sign as an owner, a host or an agent. The device makes 2 checks over 1 chain. The issuance check holds each `cert.issued` row to the agent's key and to the routine lifetime cap. For a certificate aimed at a host that doesn't send the cap `login-proof` (`hostreport.md`), a misissuance is seen only when the coordinator logs a row that fails this check, which a hostile coordinator need not do. The login check holds each certificate login that a host signed to a logged issuance that passed the issuance check, and to an account that the routine CA could lawfully have issued it for. Nothing that either check finds is refused or revoked: it is shown to the owner.

A judged login that has no matching row is listed to the owner with its host, account, key ID and time, in 1 of 2 tiers, unless its group would be past the 4,096 groups that the device keeps, when it is only counted in the overflow alarm ("The device's state"). It is an alarm when the device holds every row that could have matched it, and an unverified login when the device can name an honest reason that it lacks the row (step 5 of "The login check"). An unverified login is listed beside the alarms as a login that tilism can't confirm was issued, and a device MUST NOT count it as clean. A login report that the coordinator doesn't serve gets the same 2 tiers (step 3 of "Coverage"), and a host whose applied report stops moving is shown as not covered. Every one of these is an open entry that the device keeps until the owner dismisses it ("The device's state"). The terms of this section name verdicts, and a client words them itself. (no vector: the check needs the device's state, and the `auditcheck` family is planned)

The coordinator can move a login between the 2 tiers by shaping a gap, a first check or a restart, but it can't take a judged login off the list. It can hide a login only by keeping the report that holds it from the device. That report is listed as withheld, which is an alarm, when the coordinator serves an applied report signed at least 1 hour after the one that named it while the report is under 30 days old by host-signed time, and it keeps that tier (step 3 of "Coverage"). A coordinator that freezes the host's applied report for 30 days before it serves one can have the report listed as a not-covered run instead, and the host shows as not covered from 24 hours into the freeze. No rule here tries to tell an honest gap from a hostile one, because the coordinator can steer any such rule, and "Security considerations" lists what it can still move.

Every time that the steps compare is a host-signed time, a coordinator-signed time bounded by the device's clock, or the device's clock itself. No signed time moves the device's clock forward, because the bound on a host report's `ts` (`hostreport.md`, rule 2 of "What the coordinator checks") is one that only the coordinator enforces. A device clock that runs slow fails safe: entries age late, and step 2 of "A run" stops the run. Times are compared in microseconds, and a time in Unix seconds, such as a login's `at`, a report's `ts` or a row's `valid_before`, counts as that number times 1,000,000.

A device MUST reach the verdicts that the steps below give, by whatever method, as README.md, "Conventions", says of a computation that every implementation shares. (no vector, except for the 2 tenant rules of step 2 of "A run" and step 4 of "The chain check": the check needs the device's state, and the `auditcheck` family is planned) That family will hold scenarios of 1 or more runs, with the device's state, the served heads, rows, policies and reports and the clock as inputs, and the verdicts and the next state as outputs (access#556).

### The device's state

A device keeps this state for each tenant, and the steps below read nothing else but the run's reads and the device's clock.

- The held head, as its signed bytes and its payload, and its floor version, which is the newest policy version that the device had verified when it fetched that head.
- The first and the latest head that it refused, as signed bytes.
- Whether it has ever completed a chain check (step 5 of "The chain check"), and the `seq` of the first head of its first check.
- The start, which is the `ts` of the first row of the latest first check, or of the first row after the latest gap or restart.
- Every routine CA key that any verified policy version named, with its operator (`policydoc.md`, `routine_ca_operator`), for the life of this state.
- For each policy version from the oldest that a kept row's scope reaches to the newest that the device holds, the agents' keys and what the lookup "Which accounts the routine CA may issue for" of `policydoc.md` reads.
- The kept rows (step 4 of "The issuance check"), each with its scope and whether it passed that check.
- A host entry for each host that the policy head lists or that a kept row may still need, keyed by the host's name and its report key, which is the `key` of its host key document (`hostreport.md`). An entry holds:
  - whether any verified applied report of the host had `login-proof`;
  - the last judged login report `seq`;
  - the `ts` and the `login_seq` of the newest verified applied report and whether it had `login-proof`, and the `ts` of the newest applied report with `login-proof` whose `login_seq` the device has judged through;
  - for each pending login report, the `ts` of the first verified applied report that named a `login_seq` at or above its `seq`;
  - the drop mark, which is the largest `valid_before` of any row that step 5 of "The issuance check" dropped while this host still held it;
  - the `LoginID` of each login that it has judged in a report above the last judged `seq`, which "The login check" reads so that it judges each login once.
- The open entries.
- When the last run completed.

An open entry is an alarm, an unverified login, a withheld or a not-covered run of login reports (with its host, report key, `seq` range and `ts` range), a past not-covered period of a host, a gap or a refusal. A device MUST keep each open entry until the owner dismisses it, so that a run in the background can't show one once and lose it. It keeps entries as groups of 1 host, 1 kind and 1 UTC day, each with a count, and an entry that names no host, such as a row's alarm, a gap or a refusal, is grouped by its kind and day alone. It MUST keep at most 4,096 groups, keep the oldest, and turn the rest into 1 overflow alarm with their count, so that a flood can't push out what was listed first. The overflow alarm names no host, account, key ID or time. (no vector: the check needs the device's state, and the `auditcheck` family is planned)

A new report key for a host name starts a new host entry, so a reinstalled host, which counts `seq` from 1 again, is walked from its start. The old entry's reports above its last judged `seq` are a gap (`hostreport.md`, rule 8 of "What the coordinator checks"), so they become 1 not-covered entry, from the old entry's last judged `ts` to the `ts` of the new entry's first report, and a pending report of the old entry joins it. A device whose policy store is anchored again starts over with no state.

### A run

A run takes these steps in this order.

1. The device reads, for each host that its held policy head lists, the applied report that `GetHostReport` returns and the login reports that "Coverage" needs, and verifies each under the host's key (`hostreport.md`). A host that step 3 adds is read from the next run. The row of an issuance is written in the transaction that records it (the kind `cert.issued` above), before the agent holds the certificate (`proto.md`, `PostResult`), so a login that this read sees has its row under the head of step 2.
2. It fetches the head with `ListAuditRows` (`proto.md`) and verifies it under a key of `audit_head_keys` that `GetCoordinatorKeys` returned in this run ("The signed head"), and the head's `tenant` is the device's own. [vector: auditlog/head-refuse-other-tenant] A head that fails is fetched again once, and a second failure ends the run. A head whose `ts` is more than 10 minutes past the device's clock ends the run with an open alarm that the coordinator's clock and the device's disagree, and the device keeps that head's bytes as step 6 of "The chain check" keeps a refused head. This is the head of the run's first answer.
3. It follows the policy chain to the coordinator's head, in as many calls as that takes (`policydoc.md`, "Following the head"). "The policy head" in the sections below is the head after this step.
4. The chain check runs, then the issuance check on each row that the chain check read, then coverage and the login check.

A run that can't reach the coordinator, or that ends early, stores nothing but what step 2 keeps, and the device shows that issuances and logins are not checked since the last run that completed.

### The chain check

1. **Extends.** The inputs are the run's head and the held head. When the device holds a head, the run's head has a `seq` at least the held one's, and a head at the held `seq` has the held `hash`. Otherwise it is a refusal. Equal heads end the chain check, and the run goes on to the issuance check and the login check with no new row. A `not_found` from `ListAuditRows` while the device holds a head is a rewind, which is a refusal.
2. **First check.** When the device has never completed a chain check, this is its first check, and it reads with `since_ts` set to the run's head's `ts` minus 2 × 86,460 s, which is 2 of the longest routine lifetimes (step 2 of "The issuance check"). When the first returned row is not at `first_seq`, the device also reads the row before it, whose `ts` is below `since_ts`, and chains from that row, which the issuance check does not judge. When the first returned row is at a `first_seq` above 1, its `ts` is at least 30 days before the device's clock, because the retention rule of `ListAuditRows` drops no row until the row after it is 30 days and 1 hour old. Otherwise it is a refusal. Trust on first use starts there, and the start is the first returned row's `ts`.
3. **The next row.** Otherwise the device pages from 1 more than the held `seq`, and the run's first row is that next row, chained from the held `hash`. A gap is allowed only when `first_seq` is above the held `seq`, the held head's `ts` is at least 30 days before the device's clock, and the row at `first_seq` has a `ts` at least the held head's and at least 30 days before the clock. The device then chains from that row's `prev_hash`, sets the start to its `ts`, and lists the gap as an open entry. Any other first row is a refusal. When a later page's `first_seq` passes the next `seq` that the device asks for, the chain check starts again from this step once, and a second time in 1 run is a refusal.
4. **Up to the target.** Paging stops at the target, which is the run's head. Every row carries the device's tenant and passes the 4 steps of "The row", and the row at the target's `seq` hashes to the target's `hash`. [vector: auditlog/row-refuse-other-tenant] Every head that a later answer of the run serves verifies as step 2 of "A run" says, has a `seq` at least the target's, and, when the run read the row at its `seq`, has that row's hash. Otherwise it is a refusal.
5. **Stored.** Once every step passes, the device stores the target as its held head, with the floor version that it held at step 2 of "A run", and the chain check is complete.
6. **Refusal.** A refusal keeps the held head and stores the refused head's bytes. The device shows the owner that the log doesn't extend what this device checked, and that issuances and logins are not checked since the held head's `ts`. The device offers the owner a restart in 1 action, which drops the held head, reads as step 2 does, sets the start and lists the gap. A restart keeps everything else in the device's state, the floor version included, so it is not a first check for step 3 of "The issuance check" or step 5 of "The login check".

### Coverage

These steps run for each host that step 1 of "A run" read and that the policy head lists.

1. **The host's verdict.** An applied report counts only when its `ts` is above that of the newest verified applied report that the device holds for the host entry, and at most 10 minutes past the device's clock. A report from the future gets the verdict host clock ahead, and nothing is taken from it. Otherwise the device keeps the report that it holds. The host is then:
   - covered, when its newest report is under 24 hours old and has `login-proof`;
   - not checkable, with no alarm, when its newest report is under 24 hours old, lacks `login-proof`, and no earlier report had it;
   - not covered, when its newest report lacks `login-proof` after an earlier one had it, or has a `ts` over 24 hours before the device's clock, and the period runs from the `ts` of its last report with the cap, or of its newest report when none had it;
   - not covered, too, when `GetHostReport` answers `not_found`, which means that the host has not reported.
2. **The reports needed.** The device needs every login report that holds a login, from the `seq` after its last judged one up to the `login_seq` of the newest verified applied report with `login-proof`. It follows `prev_nonempty` down from the report at `login_seq` (`proto.md`, the stop rule of `ListLoginReports`). A new host entry is walked down to its first report, or to the first report whose `ts` is before the start.
3. **A missing report.** A report that the device needs and lacks is pending until the device has verified an applied report whose `ts` is at least 1 hour after the `ts` of the first verified applied report that named a `login_seq` at or above the missing report's `seq`. Then it is listed in a run of missing reports, from the `ts` of the highest report that the device holds below it, or of its last judged report when it holds none, up to the `ts` of the report above it, or, for the report at `login_seq`, up to the `ts` of the first verified applied report that named it. The missing report's own `ts` is taken as the `prev_nonempty_ts` of the report above it, or, for the report at `login_seq`, which has none above it, as the `ts` of the first verified applied report that named it, which is a host-signed upper bound. The run is withheld, which is an alarm, when that `ts` is less than 30 days before the device's clock, and not covered when it is older, because the coordinator may keep login reports for only 30 days (`proto.md`, `ListLoginReports`). Either way it is an open entry that keeps the tier it was listed with, and the last judged `seq` may then pass it. A withheld run says that the coordinator has not served these reports, it is shown beside the host's not-covered periods, and it names the honest causes: a host cut off from the coordinator for 7 days or more, the host's outbox pruning by count, and a re-enrolment that took more than 7 days (`hostreport.md`, rule 2 of "What the coordinator checks" and the rule on a kept binding in "The rules of the host key document").
4. **Reused numbers.** A host reuses report numbers when the device holds 2 different login reports of the host entry with 1 `seq` (`hostreport.md`, "One login, one LoginID"), or when a counted applied report has a `login_seq` below that of the applied report that the device held, or below the last judged `seq`. That is an alarm that the host reused report numbers, and the host is not covered from the held report's `ts` until a new host entry starts. An honest snapshot restore causes it, and the second test is the one that catches a restore, because the device pages only above its last judged `seq` and keeps no hash of the reports that it judged.
5. **Judged through.** Once the login check has run, the last judged `seq` is the `login_seq` of step 2, except that it stops below the first report that is still pending.

A login report is covered when step 2 needs it and the device holds it.

### The issuance check

These steps run for each `cert.issued` row that the chain check read, except the row before the first returned row of step 2 of "The chain check".

1. **The agent's key.** The inputs are the row, the held head's floor version, which a restart keeps, the policy versions that the device holds and the newest version that this run reached. The row's scope runs from the floor version to that newest version. On the device's first check it is that newest version alone, because step 3 already shows an older row as unverifiable and a walk back through older versions would cost up to 1 GiB. The row's `cert_fp` is the fingerprint of a key that a version in its scope gives the agent that `key_id` names. A key that the device has seen dropped fails on every row after the first head that the device fetched after it verified the drop.
2. **The lifetime.** `valid_before` minus `valid_after` is at most 86,460 s, which is the CA's 60 s backdate plus the longest `ttl_s` (`proto.md`, "The routine certificate"). A row whose `ts` is more than 10 minutes past the device's clock fails.
3. **The verdict.** A row that fails step 1 or 2 is an alarm. A row of the device's first check at or below its first head that fails is shown as unverifiable instead, because its scope may predate the device. Either way the row clears no login (step 3 of "The login check").
4. **Kept rows.** The device keeps the row's `ca`, `serial`, `key_id`, `cert_fp`, `valid_after`, `valid_before`, scope and verdict until every host entry that the policy head lists has been judged through the `login_seq` of an applied report with `login-proof` whose `ts` is at least 1 hour after `valid_before`. A host holds rows from the first policy head that lists it, whether or not it has sent `login-proof`. A row is kept at least until the run that read it has finished the login check.
5. **Dropped rows.** A row is dropped, whatever the coverage, at `valid_before` plus 30 days by the device's clock, or when the kept rows pass 262,144 and it has the oldest `valid_before`, and either drop raises the drop mark of every host entry that still held it. A drop by count is an open entry. It is an alarm when it raises the drop mark of a covered host (step 1 of "Coverage"), because about 262,144 logged rows would then move that host's alarms to unverified. Otherwise it is a notice that the tenant has more issuances than this device keeps, because the honest case is a busy tenant with 1 host that is offline or lacks the cap, which is already shown as not covered or not checkable.

### The login check

These steps run for each certificate login in a covered login report ("Coverage"). A report above a pending one is judged in the run that covers it and read again in later runs, because the last judged `seq` stays below the pending report (step 5 of "Coverage"). A login is known by its `LoginID` (`hostreport.md`, "One login, one LoginID"), so a login that the device has already judged is not judged again and adds no open entry.

1. **The CA.** A login whose `ca` is the fingerprint of a routine CA that a verified policy version named with the vendor as its operator is judged by the steps below. Otherwise, a login under an admin key, a delegation's key, or a routine CA whose operator is `customer` is skipped, and a login under any other CA is shown as outside tilism, with no alarm.
2. **The key.** A judged login with no `cert_fp` is shown as not tied to a key.
3. **The issuance.** The login needs a kept row that passed the issuance check, with the same `ca`, `serial`, `key_id` and `cert_fp`, and whose `valid_after` is at or below `at` and whose `valid_before` plus 5 s is at or above it.
4. **The account.** Some version in that row's scope covers the agent that `key_id` names, the report's host and the login's `user`, by the lookup "Which accounts the routine CA may issue for" (`policydoc.md`).
5. **The tier.** A login that fails step 3 or 4 is an alarm, with the host, the account, the key ID and the time. It is an unverified login instead when:
   - it fails step 3, and `at` minus 5 s is at or below the host entry's drop mark;
   - it fails step 3, and `at` minus 86,460 s is before the start;
   - in any run, its row is a row of the device's first check at or below that check's first head, and the login fails step 3 only because that row failed the issuance check, or it fails step 4.

A client MAY group unverified logins by host and day to show them, and the `auditcheck` family counts them one by one. (no vector: a choice of display, which no corpus case holds)

## Evolving the format

The members of the row are fixed for the life of a chain, and a change to them is a new chain with a new genesis. A new kind with `clear` members is added by a new entry under "The cleartext members of each kind", and a reader that doesn't know the kind still checks the row, because the hash covers the bytes as written. A kind's members never change once a coordinator has written a row of that kind, and new members are a new kind. The head's payload is fixed once a coordinator has exported a head, and a change to it is a new namespace. The device check reads only the row, the head and the members of `cert.issued`, so a new kind changes none of its verdicts. The device's state is its own and crosses no wire, so it is no format, and a change to a verdict is a change to this text and to the `auditcheck` family together.

## Security considerations

The chain detects an edit, an insertion or a deletion inside the rows that a later head covers, once a head is held outside the coordinator. It does not detect an edit made before the next head is signed, and it says nothing about events the coordinator never wrote, which is why the device check matches each login a host signed against a logged issuance rather than trusting the log to be complete. A split view of the log, in which the coordinator shows different devices different chains, is equivalent to omission, so a reader treats it as a coordinator that leaves rows out, and it shows as a refusal on a device that holds the other branch. The members of `cert.issued` are the coordinator's claims. A device holds them to the agent's key and the lifetime cap, and holds each login to them and to the policy's accounts, but it never sees the certificate, so the issuance check bounds only what the members say. The sealed `detail` is opaque to every reader but the coordinator, so nothing a device decides can rest on it. The `clear` members are visible to anyone who holds the rows: `key_id` is the agent's name, which the row's `actor` already gives, and the fingerprints and the hash are of public material.

The device check assumes a hostile coordinator that holds the audit-head key and, by default, the vendor's routine CA. It trusts on first use, 2 lifetimes back from the first head, and a row of the first check that fails the issuance check clears no login. The 30-day floor on what a coordinator keeps is the protocol's, whatever retention a tenant sets, so no tenant setting shortens what a device can check.

What remains open is this. The coordinator can move a judged login from alarm to unverified by a gap, a first check, a restart, a freeze of a host's reports for 30 days, or a flood of rows while every host whose drop mark rises is already not covered or not checkable, and it can't hide a judged login. It can delay detection by freezing a host's applied report for as long as the freeze lasts, and the device shows the host as not covered for all of it. A withheld report alarms once the coordinator serves an applied report signed at least 1 hour after the one that named it. By freezing the applied report for 30 days and then withholding the login report, the coordinator can turn that alarm into a not-covered run, so the login in it is never judged, and the host shows as not covered from 24 hours into the freeze. Open entries past 4,096 groups become 1 overflow alarm that names no login. A coordinator that serves heads from the future stops every check, and that shows as an open entry with the head's bytes. A key that another device saw dropped is accepted on rows up to the first head that this device fetches after following the drop. A reinstall, which the owner signs, turns the old host entry's pending reports into a not-covered entry. A host that the owner removes keeps trusting the routine CA until its grants document expires, and it no longer reports (`hostreport.md`, rule 8 of "What the coordinator checks"), so its logins in that time are not checked. A host without `login-proof` is not checkable, and a misissuance aimed at it is seen only when the coordinator logs a row that fails the issuance check, which a hostile coordinator need not do.

Coverage costs 2 calls for each host in each run, plus the walk back through a new host entry's reports. A batch read is v0.3.
