# testvectors

One corpus of signed inputs, with the verdict every implementation must reach on each and the verdict that
`ssh-keygen -Y verify` reached on each pinned OpenSSH version. The Go core, the Rust decoder and the Swift app test
against this copy.

The corpus so far is the `sshsig` family, which covers SSHSIG signatures, the `bundle` and `policydoc` families, which
cover the signed documents, the `signer` family, which covers the requests that `tilism` sends a signing helper, and
`strings`, which holds the escape and fill cases of the sentences that a client shows, and the `recoverykey` family, which
covers the software recovery key file, the `pairing` family, which holds the worked examples of `spec/pairing.md`, and
the `push` family, which holds the framing and envelope checks of `spec/push.md`, the `auditlog` family, which holds the
rows, the chain and the signed heads of `spec/auditlog.md`, and the `hostcert` family, which holds the bytes of a bundle
before and after a signing helper adds its `host_cert` (`spec/signer.md`, "`sign-host-certs`", step 8), and the `hostjoin`
family, which holds the full run and the refusals of the PAKE of `spec/hostjoin.md`, its code reader and its account check,
beside the draft's own vectors for that PAKE, and the `closure` family, which holds account closure documents and the
verdict of their check (`spec/signin.md`, "Checking a closure"), and the `revocation` family, which holds scenarios of
signed grants documents, records and sync proofs that a host takes in order, with its set, its digest and its verdict on
each proof after each step (`spec/revocation.md`, "The records digest"), and the `hostedca` family, which holds the hosted
CA's bindings and the verdict of the owner's device's check of each (`spec/hostedca.md`, "Checking a binding"). User
certificates, KRLs and `authorized_keys` lines join with the first code that
reads or renders them.

## Layout

- `keys/` holds the fixed key pairs, made once with `ssh-keygen` and never regenerated. They are test keys and trust
  nothing. `ed25519-other` is the key that a case does not trust.
- `sshsig/manifest.json` is canonical JSON with 1 entry per case, and the files it names sit beside it. An entry has
  `id`, `files` (a role such as `pub`, `msg` or `sig`, mapped to a path relative to the family directory), `namespace`,
  `want`, `reason`, `source` and `openssh`.
- `want` is Tilism Access's verdict, `accept` or `refuse`, and `reason` names the sentinel error of `pkg/sshsig` that a refusal
  carries, without its `Err` prefix. `openssh` maps each version in the table below to the verdict of its
  `ssh-keygen -Y verify`. Where the two differ, Tilism Access refuses on purpose what OpenSSH accepts.
- `source` is `ssh-keygen` when that version signed the case, and `authored` when the generator built the bytes: a
  tampered signature, or a FIDO signature made in software, since `ssh-keygen` needs a device for those.
- Case ids that start with `refusal-` are the byte-input rows of `pkg/sshsig`'s refusal table. The others are
  `<key>-<hash>-<version>`, and `sk-*-authored` for the FIDO keys.
- `auditlog/manifest.json` is canonical JSON with 1 entry per case, and "The auditlog family" below gives its fields.
- `vectest/` is the check that `pkg/bundle`, `pkg/policydoc` and `pkg/auditlog` run on their family. It holds the family to an exact list
  of ids, and it requires that every exported `Err` sentinel of the package has a case or is named in that test's list of
  the sentinels that only a stateful check returns.
- `strings/escapes.json` is canonical JSON of `escapes` that is written by hand, not by the generator. "The escapes
  vectors" below gives its fields.
- `signer/manifest.json` is canonical JSON with 1 entry per case, and "The signer family" below gives its fields.
- `pairing/manifest.json` is canonical JSON that is written by hand, as `strings/escapes.json` is, and `make vectors`
  does not touch it. "The pairing family" below gives its fields.
- `hostjoin/manifest.json` is canonical JSON with 1 entry per case, and the changed values of each case are in
  `hostjoin/<id>/`. Every PAKE case names `hostjoin/profile-full-run.json`, canonical JSON of 1 full run of the profile of
  `spec/hostjoin.md`, and `hostjoin/cpace-draft21-ristretto255.json` is canonical JSON of the draft's own vectors for that
  profile's PAKE, which no case names. "The hostjoin family" below gives their fields.
- `push/manifest.json` is canonical JSON with 1 entry per case, and the push of each is a file in `push/push/`. "The push
  family" below gives its fields.
- `hostcert/manifest.json` is canonical JSON with 1 entry per case, and the files of each case are in `hostcert/<id>/`.
  "The hostcert family" below gives its fields.
- `closure/manifest.json` is canonical JSON with 1 entry per case, and the files of each case are in `closure/msg/` and
  `closure/stored/`. "The closure family" below gives its fields.
- `hostedca/manifest.json` is canonical JSON with 1 entry per case, and the files of each case are in `hostedca/msg/` and
  `hostedca/sig/`, beside `hostedca/run.json`. "The hostedca family" below gives its fields.
- `revocation/manifest.json` is canonical JSON with 1 entry per case, and the files of each case are in
  `revocation/<id>/`. "The revocation family" below gives its fields.
- `vectors.go` is the Go loader, package `github.com/tilism-labs/tilism-access/testvectors`, which embeds the corpus. A case id is unique
  in its family, and every family but `strings`, whose cases have no id, loads through 1 reader that refuses 2 cases
  with 1 id.

## The document families

A case of `bundle` or `policydoc` is a document that the Go encoder wrote in canonical form, a key from `keys/` that is
trusted to sign it, and a signature that `ssh-keygen -Y sign` made in the document's namespace. The roles are `pub`
(a path into `keys/`), `msg` (the document) and `sig`. Only `OpenSSH_10.0p2` signs them, because a verdict on the
signature is the sshsig family's, and the case asks what the package makes of a document whose signature is good. There
is no `openssh` map. A case that holds a certificate holds one that `ssh-keygen -s` made, with the key `ed25519` as the
CA. Each certificate carries a random nonce, so it differs from run to run, and a case keeps the one it was made with.
A rerun writes nothing because the generator only adds.

`want` is what `Parse` of the package returns for the signed bytes, and `reason` is the sentinel it returns, without
`Err`. A case holds no decoded fields: the document is the evidence, and an implementation in another language decodes
it by its own rules. The accept cases between them write every field of the format at least once.

Every sentinel that `Parse` can return has at least 1 case. The checks that need an anchor, an applied document, a
clock or a store (`CheckFirst`, `CheckNext`, `Check`, `Admit`, `DelegateAllows` and the stored-record checks) are not
cases of the corpus, and their refusals stay with the package's own tests. Each package's `corpus_test.go` names the
sentinels that only those checks return, with the checks. A case joins for a stateful check when a second implementation
makes that check.

## The auditlog family

A case of `auditlog` is a run of activity log rows or a signed head (`spec/auditlog.md`), with the verdict that a reader
reaches on it. The reader is of the tenant `00000000-0000-4000-8000-00000000000a`, the tenant of the spec's first example
row, which `AuditTenant` in `auditlog.go` names. The family is single-message: a case needs no state, and the device's
check of a log over several runs is a scenario family of its own. Each case id is `row-<want>-<what>` or
`head-<want>-<what>`, and `want` and `reason` are as in the document families, with the sentinels of `pkg/auditlog`.

A row case is a run that a reader checks by the 4 steps of "The row", starting after the tenant's genesis, which is the
hash of 64 zeros, a `seq` and `ts` of 0, and the reader's tenant. Its files are its rows in the order of the run, with the
roles `row-1`, `row-2` and on, and each file is the exact bytes of 1 row, so its SHA-256 is the row's hash. The rows are
files under `row/`, and the runs that share a row share its file. `source` is `authored`, since nothing is signed. The
accept case `row-accept-chain-of-3` is a chain of 3 rows: the spec's first example row, a row at the same `ts`, which step 4 allows, and a row with
the escapes of the spec's second example row. It sets `hashes`, the hash of each row in order as 64 lower-case hexadecimal
digits. A refused run's last row is the one that the reader refuses, and the rows before it are a run that it accepts: a
row that breaks a rule of step 1 is a run of its own, and a row that breaks a rule of steps 2 to 4 or the tenant follows the
first example row. Its other fields are those of the second row of the chain. The row over 131,072 bytes is of a kind
that the spec does not list, with a clear that pads it, because a listed kind's limits keep a row under the cap. A reader
accepts such a clear on a row within the cap, which `row-accept-clear-on-unlisted-kind` holds with a second row of the
kind `note` that carries a clear. That a writer must not write one is a rule of the writer, which no case holds.

A head case is the payload of a head (`msg`), its signature (`sig`), the key line that the head names beside them (`pub`,
a path into `keys/`) and the audit-head keys that the reader holds (`keys`, `audit-head-keys.txt`, 1 key line to a line),
which are `ed25519` and `ecdsa-p256`. `ssh-keygen -Y sign` of `OpenSSH_10.0p2` made each signature in the case's
`namespace`, and `source` is `ssh-keygen`. The signature is by the key that `pub` names, except in
`head-refuse-signed-by-another-key`, whose head names `ed25519` and which `ecdsa-p256` signed. The accept case is the spec's example
payload, signed by `ed25519` in `tlmaccess-audit-head`. A reader verifies the head for the family's tenant, so the head of
another tenant is refused.

`pkg/auditlog`'s `corpus_test.go` runs each row case through `Chain` and each head case through `VerifyHead`, and holds
the accept cases to the spec's examples. The coordinator's tests hold its writer and hasher to the same bytes.

## The revocation family

A case of `revocation` is a scenario. A host of 1 server takes signed grants documents, records and sync proofs in
order, and after each step the case gives what the host holds: its active entries, its records digest and, after a
proof, its verdict (`spec/revocation.md`, "The records digest", and `spec/syncproof.md`, "What a host checks"). It holds
rules that need state, which a case of 1 message can't, with 1 case for each threat that a set of records answers. The
generator builds every document, record and proof in Go and signs it with keys from `keys/`, as the document families'
cases are signed. Nothing in a case is random, so a rerun repeats the family byte for byte. There is no `openssh` map,
because a verdict on a signature is the sshsig family's.

An entry has these fields. Every path is relative to the family directory and is in `<id>/`, and every name is
lower-case words joined by `-`.

- `id` is the case id, and `threat` is the threat that it answers: `stale`, `withheld`, `replay` or `rotation`.
- `host` is the server that the scenario's host runs as, a server name (`spec/bundle.md`, "Grammars"). `aud` is the
  audience that the host writes for its tenant and its coordination service, which check 1 of "What a host checks"
  compares with a proof's `aud` byte for byte.
- `documents` maps a name to a grants document: `msg`, the path of its canonical bytes, and `sigs`, the paths of its
  armored signatures in `tlmaccess-grants`.
- `records` maps a name to a record: `msg`, `namespace`, which is 1 of the namespaces of `spec/revocation.md`, "Roles,
  namespaces and signers", and `sigs`, the paths of its signatures in that namespace.
- `proofs` maps a name to a sync proof: `msg`, and `sigs` with 1 signature in `tlmaccess-sync` by a sync key of the
  case's documents.
- `steps` is the scenario, a list of objects in the order that the host takes them. Each has an `op` and a `want`.

The `op` of a step is 1 of these 6, and a step has the fields that its `op` names and no others.

1. `apply`, with `document`, a name of `documents`. The host takes the document as its applied grants document and
   judges its held records again, as "Judging a refused record again" says for a newly applied document. A scenario
   tests no chain check, which the bundle family and the host's own tests hold, so the step applies the document
   without one.
2. `receive`, with `records`, a list of names of `records`. The host takes each in turn by the steps of "What a host
   verifies, in order". A case sends a held ID again only with the bytes and signatures of the held copy, so the held
   copy stays ("Copies of 1 record", rule 3).
3. `mark`, with `mark`, in Unix seconds. The host's time mark becomes `mark`. The marks of a case ascend, because a
   host's mark never falls.
4. `report`, with `nonce`, 64 lower-case hexadecimal digits. The host sends an applied-state report with that nonce,
   so its last 2 report nonces are those of its last 2 `report` steps.
5. `proof`, with `proof`, a name of `proofs`, and `now`, in Unix seconds. The host checks the proof with its clock at
   `now`.
6. `fresh-host`, with no other field. A host of the same server that holds nothing, with the first host's time mark,
   applies the document of the last `apply` and takes every record of the `receive` steps before this one, in their
   order. The steps after this one are that host's.

A `want` has these fields.

- `active` is the host's active entries ("What the active entries take away"), each as `id`, the record ID ("The record
  ID"), and `index`, the entry's place in the record's `add` from 0, in ascending order of `id` and then of `index`.
- `digest` and `count` are the host's records digest and the number of IDs that it covers.
- `verdict` is set exactly on a `proof` step. It is `sync` when the proof counts as a sync, and `refuse` otherwise, and a
  refusal also has `check`, the number of the first check of "What a host checks" that the proof fails.

The 4 cases are these.

- `stale-old-nonce` (`stale`): the host sends 3 reports, and a proof that answers the first is refused by check 2,
  because a proof answers 1 of the last 2 report nonces.
- `withheld-host-loses` (`withheld`): the coordinator's set is R1 and R2 and the host holds R1, so a proof whose
  `records` is the digest of both is refused by check 5.
- `replay-retired` (`replay`): R1 revokes a serial, an owner record retires R1, and R1's bytes come again. R1 is the same
  ID, so the retire ends it again, and a record that holds R1's entry with another `ts` is a new record, whose entry is active (`spec/revocation.md`,
  "The record ID").
- `rotate-narrowing` (`rotation`): R is signed by narrowing key N1, a document rotates the narrowing key to N2, and the
  owner's tool carries R's entries into R2, an owner record that an admin key of both documents signs (`spec/revocation.md`,
  "What the owner's tool does", step 6), because a coordinator never signs a narrowing copy of a dropped key's entries. Under the new document R stays active and leaves the digest, R2 is in it, and a
  fresh host holds only R2 (`spec/revocation.md`, "Removing a key that signs records").

A host's tests run each step through their own verification, admission, digest and proof check, and fail on the first
`want` that differs.

## The escapes vectors

The sentences that a client shows are templates of shipped code, so they are `pkg/texts/strings.json` and not part of
the corpus. The package doc of `pkg/texts` (`doc.go`) gives their slots, the escape rule, the contract of `Fill` and
`FillList`, and the list join. The corpus keeps the cases that every language runs against its own escape and fill of
those templates.

`strings/escapes.json` holds an `escapes` list. A case of the escape alone has `input`, the hex of the bytes, and
`want`, the escaped text. A case of a fill has `id`, a template of `pkg/texts/strings.json`, `values`, which maps each
slot to the hex of its value, and `want`, the filled text. Hex keeps a byte from hiding behind a JSON escape.
`Escapes()` decodes the hex and refuses a case of neither form or of both (`ErrEscapeCase`), and Go runs the cases in
`pkg/texts`' `TestEscapeAndFillPassTheSharedVectors`.

## The signer family

A case of `signer` is a request to a signing helper (`spec/signer.md`): the bytes on its stdin, what the helper knows
besides them, and the verdict that a conforming helper reaches. Every case is built in Go, so there is no `source`, and
there is no `namespace` and no `openssh`. The signatures in a case are the host certificate of
`sign-host-certs-refuse-bundle-has-host-cert`, in the cases that carry a dropped key's records, the signatures of
those records and of the bases, and in the `sign-recovery-publish` and `sign-move-publish` cases, the policy's
signatures in their chunk of signatures, which in a `sign-move-publish` case follows the chunk of the head. Fixed-seed ed25519 keys make them all, so that a rerun repeats them. The
helper's key is `keys/ecdsa-p256.pub`, since an exec key is P-256, and every baseline names it as an admin key, because
the helper refuses a key that its baseline does not name. A `sign-recovery-publish` or `sign-move-publish` case has no
baseline, and its policy names the helper's key as an admin key for the same reason. The expected `Description`, `to_sign` and agent keys of an accept are the
decoder's own fixtures in `decode/`, keyed by case id, and are not part of the corpus.

An entry has these fields.

- `argv` is the call after `PREFIX`, without `--presence`, 1 token per element: `["sign"]`, `["sign","--message-stdin"]`,
  `["sign-first-publish"]`, `["sign-recovery-publish"]`, `["sign-move-publish"]`, `["sign-publish"]`,
  `["sign-host-certs"]`, `["sign-record"]` or
  `["forget-first-publish","sha256:<64 hex>"]`.
- `want` is the helper's verdict, `accept` or `refuse`.
- `answer` is set exactly on a refusal. It is 1 answer of signer.md's "Answers" table, which the helper's stderr starts
  with, or `other` for that table's "any other failure", whose stderr starts with none of them.
- `reason` is the Go sentinel without `Err`, such as `Shape`, `PlainSSHSIG` or `Carry`, set when Go refuses the request before
  the helper runs. It is set only on a refusal, because the helper repeats each check that Go makes first, and an empty
  `reason` on a refusal is a check that only the helper makes.
- `digest` is the 64 lower-case hex digits of the digest line, which signer.md's `sign-host-certs` defines. It is set
  exactly on a `sign-host-certs` accept.
- `files` maps `stdin` (`stdin/<id>.bin`, the exact bytes on the helper's stdin, empty for `forget-first-publish`) and
  `context` (`context/<id>.json`) in every case, and `baseline` (`baseline/<id>.bin`, the signed message bytes of the
  helper's stored policy) when the helper holds one. `sign-publish`, `sign-host-certs`, `sign-record` and
  `sign --message-stdin` of a later policy carry a baseline, and the other calls carry one only when the case is about
  it. A `sign-record` baseline holds the 2 servers that its records' scopes name. `bases`
  (`bases/<id>.bin`) holds the helper's bases (`spec/signer.md`, "`follow`", step 6) when it has any, which it can only
  have under a baseline, so a case with `bases` has a `baseline`. It is the grants entries that a `follow` call would carry
  to give the helper those bases, each a document and its armored signatures as "Notation" frames an entry, by server, with
  each server's run oldest first. A decoder's runner loads them as it would after a `follow` that brought the baseline to
  the head. The cases of "The dropped keys' records" have bases, since the helper judges the servers of its baseline by
  them. The `sign-record` cases that refuse a request over the size limit or of 259 chunks hold the decoder's limits,
  16,843,898 bytes and 258 chunks, which are the preimage, the record and the 256 named records of 64 KiB that
  signer.md has a helper accept.

A case id is `<call>-<want>-<what>`. `<call>` is `sign`, `sign-message`, `sign-first-publish`,
`sign-recovery-publish`, `sign-move-publish`, `sign-publish`, `sign-host-certs`, `sign-record` or `forget-first-publish`, and `<what>` is lower-case words
joined by `-`. `LoadSigner()` computes the prefix from `argv` and `want` and compares it, so a copied case whose call or
verdict is stale fails. It does not compare `<what>`.

A context is canonical JSON of `now`, the helper's clock in whole Unix seconds, `role`, `admin` or `read`, and
`held_tenants`, the helper's held tenants (`spec/signer.md`, "Notation"), a list of up to 4 tenant IDs that is absent
when the helper holds none. A held tenant is only a tenant, because the context does not say how the helper came to
hold it, so a case names that in its `<what>`. The version and hash of the baseline are not fields, so a context can't
disagree with its baseline: a runner computes the hash as the SHA-256 of the baseline's bytes and reads the version from
the parsed document. A field such as the tenant joins in the PR that adds the first case that needs it. A server's base
is the `bases` file's, which holds each one with its signatures, so a context has no field for it.

`LoadSigner()` holds every case to these rules and decodes each context with no unknown field. What Go makes of each
case is `internal/signer`'s corpus test, and what the decoder makes of it is the runner in `decode/`.

## The pairing family

A case of `pairing` is 1 value that `spec/pairing.md` defines, 1 line that an owner typed, or 1 scan that a camera read,
with the answer that a conforming implementation reaches. Its inputs are in the case and no file is named, since each is a few dozen bytes, so
there is no `files`, `source`, `namespace` or `openssh`. The manifest is written by hand from the file's "Worked
examples", and each case is cited there as `[vector: pairing/<id>]`. An entry has these fields.

- `function` is `commit` ("The commitment"), `code` ("The code"), `confirm` ("The confirmation code"), `read`
  ("Reading a typed code"), `payload` ("The scan payload"), `scan` ("Reading a scanned payload") or `proof` ("The
  proof of the role swap").
- `inputs` maps each input name to its value, and `LoadPairing()` holds each function to the names that it reads. A name
  that is absent is the empty string, which the formulas frame as `S("")`. `flow` is `agent-invite`, `device-invite` or
  `device-signin`, and `tenant` and `device` are text. `head` is `sha256:` and 64 lower-case hex digits, which a runner
  turns into the 32 bytes. `run_id` is the text of the `invite_id` or `request_id`, which a runner turns into its 32
  ASCII bytes in an invite flow and its 16 bytes in `device-signin`, as "Encoding" gives. `joiner_key`, `commit_nonce`,
  `answer_nonce`, `typed` and `payload` are lower-case hex of at least 1 byte, so a value that is set is never the empty
  string. `joiner_key` is the hex of the wire encoding and not a key line, and `typed` and `payload` are the hex of the
  bytes that the owner typed or the camera read, so that no JSON escape can hide a byte. `secret` is the 32 lower-case
  hex digits of the role swap's 16 bytes, `kind` is `code` or `confirm`, the input `code` is 8 characters of the
  alphabet, and `swap` is `true` where it is set. `LoadPairing()` holds `flow`, `head`, `secret`, `kind`, `code`, `swap`
  and the hex inputs to these forms, and `tenant`, `device` and `run_id` to none.
- `commit` reads `flow`, `tenant`, `run_id` and `commit_nonce`, and in `device-signin` also `joiner_key` and `head`,
  which are its extra. `code` reads `flow`, `tenant`, `run_id`, `joiner_key` and `commit_nonce`, and may set `device`,
  `answer_nonce` and `head`, which are empty in some flows. `confirm` reads `flow`, `tenant`, `run_id`, `joiner_key`,
  `commit_nonce` (N), `answer_nonce` (E) and `head`. It does not hash `flow`, but `run_id` takes its byte form from it, so
  every case names it. `read` reads `typed` alone. `proof` reads the inputs of a device flow's `code`, with `head`
  required, and `secret`. `payload` reads `flow`, `run_id`, `kind` and `code`, and may set `device` and `secret`, which
  are the payload's DEVICE and SECRET. `scan` reads `payload`, and the `flow`, `run_id`, `kind` and the optional `device`
  that the reader expects, and `swap` when the reader is the new device in the role swap, which reads 8 fields.
- `hash` is the full SHA-256, which is the commitment itself for a `commit`, or for a `proof` the HMAC-SHA-256 that is
  the proof. It is set on every `commit` and `proof`, and on a `code` or `confirm` only where `pairing.md` prints it.
  `code` is the 8 characters of the alphabet, without the hyphen that the joiner shows. `payload` is the hex of the scan
  payload that a `payload` case writes, and is set exactly on one. `preimage` is the hex of the bytes that the hash is
  over, set only where `pairing.md` gives them.
- `want` is `accept` for every computation. A `read` is `accept`, with the normalized `code`, or `refuse`, with the
  `reason` `Typo`. `65E6-H7P1` is an accept with the code `65E6H7P1`, because reading only normalizes, and comparing it
  with the expected code is the flow's. A `scan` is `accept`, with the payload's `code`, or `refuse`, with the `reason`
  `Payload` and the `step` of "Reading a scanned payload" that refuses, 1 to 3, which `pairing.md`'s table of refused
  payloads gives.

A case id is `<function>-<what>`, and a `read` or `scan` id is `<function>-<want>-<what>`, where `<what>` is lower-case
words joined by `-`. `LoadPairing()` computes the prefix from `function` and `want` and compares it, so a copied case
whose function or verdict is stale fails. It does not compare `<what>`. It also holds `reason` and `step` to a refusal
and a refusal to `Typo` or `Payload` by its function, `hash`, `code`, `payload` and `preimage` to their forms and
functions, and every case to its inputs, and it decodes the manifest with no unknown field.

The cases are the commitments and codes of the agent invite and the device invite, the commitment, code and confirmation
of the sign-in join, the rows of "Cases that must differ or fail" that compute a value (the forked head gives a code and
a confirmation), the 12 inputs of "Typed input", the 4 payloads of "Scan payloads" and "The role swap", the 2 accepted
reads of them and the 8 rows of the table of refused payloads, and the 3 proofs of "The role swap". The row that needs a
seal stays with `pkg/agentdoc`'s seal tests.

This package checks the shape of the manifest only. The Go computations are `pkg/agentdoc`'s corpus test, and the Rust
ones are the decoder's runner in `decode/`.

## The hostjoin family

A PAKE case of `hostjoin` is the full run of `spec/hostjoin.md`'s profile, or that run with 1 value changed and the
verdict of the side that checks it. The cases of the code reader and of the account check are below the PAKE's. The full run is the data file `hostjoin/profile-full-run.json` below, which the spec's
own implementation computed apart from the build's, because the build is reviewed against it. A refusal holds no value
that the build computed: each changed value is a constant of the generator or a stated edit of the run's own bytes, and
the generator writes the family from the run on every run of `make vectors`, so a rerun repeats it byte for byte. The
family is single-message: a case is 1 side's check of its peer's message, and the rules that need a side's store or
clock stay with that side's tests.

An entry has `id`, `source`, which is `authored`, `want`, `reason` on a refusal that hostjoin.md names, and `files`. In a
PAKE case `files` maps `run` to `profile-full-run.json`, and maps the name of each value that the case changes, as the
run file names it among its inputs and outputs, to a file in `hostjoin/<id>/` that holds the value's bytes: `ADa.json`
and `ADb.json` for the offer and the answer, and `<name>.bin` for the rest. Every value that a case does not change is
the run's.

The id is `<side>-<want>-<what>`, and the first word of a PAKE case's id is its side. The side `run` is the full run itself, which changes nothing and which both sides
accept, and its outputs hold each side's messages. A case of the side `server` is the server's check of message 2: it
starts with PRS, `sid`, ADa and `ya`, and checks Yb, ADb and Tb. A case of the side `device` is the owner's device's
check of message 1 and Ta: it answers Ya and ADa with PRS, `sid`, ADb and `yb`, and checks Ta once it has answered. A
side's case is a refusal, and `reason` is hostjoin.md's name for it, `Point` or `Confirm`.

- `run-accept-full-run` is the run unchanged.
- `server-refuse-wrong-code` changes the server's PRS to the secret of `4F7K-29QD-M3XQ`, the examples' code with its last
  character 1 step on in the alphabet, so the device's Tb does not verify: `Confirm`.
- `device-refuse-swapped-ada` exchanges `host_pub` and `report_pub` in the offer that the device answers, so the server's
  Ta does not verify: `Confirm`.
- `server-refuse-swapped-adb` changes the tenant of the answer and of its anchor to
  `00000000-0000-4000-8000-00000000000b`, so the device's Tb does not verify: `Confirm`.
- `device-refuse-role-swap` returns the device's own Tb to it as Ta, which does not verify, because the tags carry no
  role label and their inputs hold the roles apart: `Confirm`.
- `server-refuse-reflected-y` returns the server's own Ya to it as Yb: `Point`.
- `device-refuse-identity-y` gives the device the identity's encoding, 32 zero bytes, as Ya, so K is the identity:
  `Point`.

The id of a case of the code reader starts with `reader`, and the id of a case of the account check starts with `check`.
Each has 1 file, in `hostjoin/<id>/`, which is JSON on 1 line and which `files` names by that first word: `reader` is
`<id>/reader.json` and `check` is `<id>/check.json`. Their values are the worked examples of `spec/hostjoin.md` and the
generator holds them as constants, so that the family holds no byte that the build computed.

- `reader.json` has `typed`, the list of spellings that the owner types, each as the bytes of the line, and on an accept
  `code`, which has `handle`, `secret` and `prs`, the PRS as 10 lower-case hexadecimal digits. Every spelling reads as that
  code. A refusal has `reason` `Typo` and each of its spellings is a typo.
  - `reader-accept-3-spellings` has `4F7K-29QD-M3XP`, `4f7k-29qd-m3xp` and `4F7K29QDM3XP`, which read as the handle
    `4F7K` and the secret `29QDM3XP`.
  - `reader-refuse-1-of-2-hyphens` has `4F7K-29QDM3XP`, whose 1 hyphen step 4 of `spec/pairing.md`'s "Reading a typed
    code" does not remove, so that it is not 12 characters of the alphabet.
- `check.json` has `tenant`, `threshold`, `keys`, the admin keys as `authorized_keys` lines without a comment, and on an
  accept `check`, the account check as `AccountCheck` writes it: its 16 characters in 4 groups of 4 with hyphens between, 19 in all. A refusal has no `reason`, because hostjoin.md gives the
  account check's refusal no name.
  - `check-accept-threshold-2` is the worked example's account at the threshold 2, whose keys are listed in the anchor's
    order and not in the order that the check sorts them to: `9K3K-9CYS-05KH-GE7Z`.
  - `check-accept-threshold-3` is the same account at the threshold 3: `NAG4-6BNK-KXPD-2Y7E`.
  - `check-accept-keys-2-and-3` is the example's keys 2 and 3 alone at the threshold 2: `SZHY-EJ56-JHW5-V9DS`.
  - `check-refuse-upper-case-tenant` is the example's tenant in upper case, which is no tenant ID, so that no 2 spellings
    of 1 tenant give 2 checks.

The Go runner of the PAKE's cases is `internal/cpace`'s corpus test, which runs each through the production run, and
fails a case that changes a value its side does not read before its verdict. The Go runner of the other 2 groups is
`pkg/agentdoc`'s `hostjoin_corpus_test.go`, which runs `ReadJoinCode` on each spelling and checks only `Secret()` and
`PRS()` of the code that it gives, and runs `AccountCheck` on each check. `gen/hostjoin_test.go` holds the checked-in
family to the generator byte for byte. `4F7K 29QD M3XP`, the other typo that `spec/hostjoin.md`'s "Reading the code"
names, has no case of its own, because step 5 refuses it as it refuses `4F7K-29QDM3XP`.

The 2 data files are written by hand and the generator never writes them. `hostjoin/cpace-draft21-ristretto255.json`
holds the test vectors of the cipher suite CPACE-RISTR255-SHA512 that draft-irtf-cfrg-cpace-21 publishes, which is the
PAKE of `spec/hostjoin.md`, "The PAKE profile". They are the draft's cases and not ours, no case of the family names
them, and the PAKE's own tests read them from the tree. `hostjoin/profile-full-run.json` holds 1 full run of the
profile's own inputs, which is ours.

The draft's file is canonical JSON written from the draft's text, which was fetched from `url` and whose SHA-256 is
`draft_sha256`. The extraction decoded the draft's base64 JSON of each section, compared it with the hex that the text
prints, and recomputed every output from its inputs, the group operations with an implementation of ristretto255 from
RFC 9496, before it wrote the file. It has these fields.

- `draft` is `draft-irtf-cfrg-cpace-21`, `suite` is `CPACE-RISTR255-SHA512` and `url` is the draft's address.
- `cases` lists 20 cases in the draft's order. Each has an `id`, unique in the file, a `function`, which names the
  draft's function or step that it exercises, `inputs` and `outputs`, which map the draft's names to lower-case hex of
  the bytes, and `source`, which names the draft and the section of its appendix that prints the case.
- The `function`s are `prepend_len` and `lv_cat` (Appendix A.1), `transcript_ir` and `transcript_oc` (A.3),
  `calculate_generator` (B.3.1), `message_a` and `message_b` (B.3.2 and B.3.3, Ya and Yb from the generator and a
  scalar), `scalar_mult_vfy` (B.3.4, B.3.10 and B.3.11, K and the invalid points that return the identity), `isk_ir` and
  `isk_oc` (B.3.5 and B.3.6), and `sid_output_ir` and `sid_output_oc` (B.3.7). A scalar is the draft's 32 little-endian
  bytes. `hostjoin.md` uses the initiator-responder setting, so `isk_oc`, `transcript_oc` and `sid_output_oc` are carried
  only because the draft prints them for the suite.

The full run's file is canonical JSON that the spec's own Python implementation computed, the same ristretto255
and CPace functions that first recomputed every one of the draft's 20 cases above. It shares no code with the Go library
that the build uses, so the file is no copy of that library's output. It has these fields.

- `draft` and `suite` are as above, and `profile` names `spec/hostjoin.md`, "The PAKE profile".
- `cases` lists 1 case, `full-run`, whose `function` is `full_run` and whose `source` says how it was computed. Its
  `inputs` are PRS, which is the secret of the code `4F7K-29QD-M3XP` of `hostjoin.md`'s worked examples, CI, `sid`, ADa,
  which is the offer of those examples, ADb, which is an answer for that offer under the account of the examples' account
  check, and the scalars `ya` and `yb`, which are fixed for the case. Its `outputs` are the generator `g`, Ya, Yb, K,
  ISK, `mac_key`, Ta and Tb. Every value is lower-case hex of the bytes, and a scalar is 32 little-endian bytes.

## The push family

A case of `push` is 1 push as the owner's device writes it to `tlmaccess-apply receive` (`spec/push.md`), as raw bytes,
and what the host's framing and envelope checks make of it. The generator builds each push in Go from the rules of the
spec and calls no host code, and the objects and signatures in its lines are those of the bundle family's
`revoke-narrowing-accept` and `grants-accept-base`, so that `accept-spec-example` is the push that `push.md` prints, byte
for byte. The envelope is not signed, and a host reads no object, so there is no `source`, `namespace` or `openssh`. An
entry has these fields.

- `files` has the 1 role `push`, the path of the push relative to the family directory (`push/<id>.bin`).
- `want` is `accept` when the push passes the framing checks, whatever becomes of its lines, and `refuse` when the host
  refuses it whole. A case id is `<want>-<what>`, with `<what>` lower-case words joined by `-`, and `LoadPush()` compares
  the prefix, so a copied case whose verdict is stale fails.
- `reason` is set exactly on a refusal. It names the check of "Framing" that refuses the push: `Size` (over 8,912,912
  bytes), `Empty`, `NoFinalLF` or `Lines` (more than 16 lines).
- `lines` is set exactly on an accept, with 1 entry for each line of the push, in order. A line that a host reads has a
  `kind` (`grants` or `revocation`) and a `hash`, the SHA-256 of its decoded object as `sha256:` and 64 lower-case hex
  digits. A line that it does not read has a `reason`: `Canonical` (any break of canonical-form.md, such as a line with
  no envelope), `Kind` (the kind `sync`, with a body that is otherwise a push's), `Version` (a `v` other than 1), `Build`
  (a build ID over 128 bytes), `Cap` (a line over the cap of its kind) or `Base64` (a line break in base64). `LoadPush()` holds each entry to 1 of the 2 shapes, and
  holds an accept to 1 entry for each LF of its push.

The accept cases are a push of the spec's example, of a record and a grants document, of 16 lines, and of a record at its
kind's cap of 175,053 bytes. Six more accepts each hold a bad line between a record and a grants document, so that the
bad line is not read and both neighbours are. The refusals are an empty push, a push with no final LF, a push of 17 lines
and a push of 2 grants lines, each within its own cap, that is 8,912,913 bytes together. That one is 8.9 MB, since the
cap that it holds the host to is in bytes, and the objects in its lines are zeros. The host's test shortens its last line
by 1 byte to show that a push of exactly 8,912,912 bytes is read. The object of the line at the cap decodes to about 131
KB, which is over revocation.md's 65,536 bytes, so a host reads that line at the envelope check and would refuse the
object when it verifies it, which no case holds. The records come before the grants
documents in every accept case that a host reads whole, as the client's push writes them, so that its encoder can be held
to those bytes.

A host's tests read each case and hold the outcome of each line to `lines` or the refusal to `reason`, and the client's
tests hold the lines that its store writes and the push that its packer makes to these bytes. This package checks the
shape of the manifest only.

## The hostcert family

A case of `hostcert` is 1 bundle of a `sign-host-certs` request and the same bundle as that request's follow-on carries it,
with the `host_cert` that step 8 of `spec/signer.md`'s "`sign-host-certs`" adds, so that the owner's tool, which builds
the follow-on, and a signing helper, which builds it again to sign it, are held to the same bytes. The generator builds it
in Go from the signer family's documents and keys, and the helper's key `ecdsa-p256` signs the certificate by RFC 6979,
so a rerun repeats the case byte for byte. The documents are not signed, so there is no `namespace`, `reason` or `openssh`.
An entry has `id`, `source`, which is `authored`, `want`, which is `accept`, and `files` with these 3 roles.

- `before` is the canonical bytes of the bundle as the request carries it, with no `host_cert` and no `host_cert_keep`.
- `cert` is the host certificate in its OpenSSH wire form, which is its bytes to sign followed by the helper's signature.
- `after` is the canonical bytes of the bundle with its `host_cert` added: the certificate's type, 1 space and the base64
  of `cert`, with no comment.

The case `grants-add-host-cert` is the bundle of the signer family's `sign-host-certs-accept-one-cert`, for the server
`db1`, with a host certificate of `db1` that the helper's key signed. This package's test decodes `before` with
`pkg/bundle`, adds `cert` in that spelling, encodes the document again and compares it with `after` byte for byte.

## The closure family

A case of `closure` is an account closure document (`spec/signin.md`, "The account closure document") and what the
coordinator stores for the tenant, with the verdict that steps 1 to 5 of "Checking a closure" reach on it. The steps
after them, whether the head can close and the signatures and their need, are not cases, because they need the head's
keys and the signers, which `pkg/policydoc`'s tests hold. The generator builds each document in Go with `pkg/readauth`'s
maker, or in canonical form without its rules for a document that breaks 1, so a rerun repeats the family byte for byte.
Nothing is signed, so there is no `namespace` or `openssh`. An entry has `id`, `source`, which is `authored`, `want`,
`reason` for a refusal, with the sentinels of `pkg/readauth`, and `files` with these 2 roles.

- `msg` is the document, under `msg/`.
- `stored` is the tenant's stored state, canonical JSON in the 2 forms of a closure: `stored/head.json` holds `head` and
  `version`, the head of version 7 whose Hash is `sha256:` and 32 bytes of 0xCD, and `stored/anchor.json` holds
  `anchor`, the fingerprints of `ed25519` and `ecdsa-p256` in that order, for a tenant with no head.

The coordinator is the one of `spec/readauth.md`'s worked example, which `closure.go` names: the tenant
`0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77`, the coordination service `https://coordinator.example.com:8443` with the pin
`sha256:` and 32 bytes of 0xAB, and the clock 1,800,000,000. The case `closure-accept-head` is the example of "Example of a
closure", byte for byte. `pkg/readauth`'s test runs each case through `ParseClosure` and `Closure.Check`, and the
decoder reads the same cases.

## The hostedca family

A case of `hostedca` is a binding of the hosted CA (`spec/hostedca.md`, "The binding document") with its signatures, and
the verdict that the steps of "Checking a binding" reach on it for 1 run. The family is written by hand: a scratch program
wrote each document, and `ssh-keygen -Y sign` of `OpenSSH_10.2p1` made each signature, so `source` is `ssh-keygen`. The
`ed25519` signatures are deterministic, so any version that signs the same bytes with that key writes the same file, and
the `ecdsa-p384` ones are kept as they were made. A generator that joins later keeps the files, as the generator keeps
every signed case. An entry has `id`, `namespace`, which is the namespace that the signatures were made in, `want`,
`reason` for a refusal, with the reasons of `spec/hostedca.md`, "Refusals", and of `spec/sshsig.md`, `hashes` for an
accept case, which is the SHA-256 of `msg` as 64 lower-case hexadecimal digits, and `files` with these roles.

- `msg` is the binding object, under `msg/`. The cases that differ only in their signatures share 1 file.
- `sig-1`, `sig-2` and on are the armored signatures of the `Entry`, in its order, under `sig/`, each named for its
  document and its signer.
- `pin` is the vendor relay key that the reader's table gives for the run, a path into `keys/`, which is `ecdsa-p384`
  for every case.
- `run` is `run.json`, canonical JSON of the run's anchor and its `tenant` and `nonce`, with the fields `admin_keys`,
  `admin_threshold`, `nonce` and `tenant` spelled as the binding spells them. The run is that of the spec's example: the
  tenant `0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77`, the keys `ecdsa-p256` and `ecdsa-p521` at a threshold of 1, and the
  nonce of the 32 bytes from 0x00 to 0x1f.

The hosted CA's key in every case is `ed25519`, and `ed25519-other` is the key that a case does not trust, so the
refusals that name `UntrustedKey` are a signature by it in either place and the 2 signatures swapped. Each refusal case
breaks 1 step and passes every other, so its reason is the contract. The readers' tests join the family with the first
code that checks a binding: pkg/hostedca, the Go reader of a run's binding (hostedca.md, "Where a binding runs"), runs
every case through its check (access#676). No Rust reader checks a binding, because the apps show the CLI's result and
never check one themselves.

## The recoverykey family

A case of `recoverykey` is a software recovery key file as `spec/recoverykey.md` specifies it, and the verdict that a
reader reaches on it. `ssh-keygen` of `OpenSSH_10.0p2` made each with `-a 100` and the comment `recovery`, so `source` is
`ssh-keygen`, and there is no `namespace`, since nothing is signed, and no `openssh` map. The key of each case is made
once with a random salt, and the generator keeps it on a rerun.

The roles are `key`, the private key file, and `pub`, the public file beside it, at `key/<id>` and `key/<id>.pub`. An
entry has 2 fields that no other family uses. `passphrase` is the passphrase of an encrypted file, a fixed test string.
`public_key` is the key line without its comment, which a reader must get from a file that it accepts, and it is set
only on an accept. A refusal carries a `reason`, a short code of this family and not a Go sentinel:

- `Unencrypted` is a file whose cipher is `none`, which rule 3 of "The private key file" refuses.

`TestRecoveryKeyAcceptCasesHoldTheFormOfRules2And3`, `TestRecoveryKeyPublicFileIsThePublicKeyOfThePrivateFile` and
`TestRecoveryKeyRefusalCasesAreUnencrypted` in this package open each file with `x/crypto/ssh` and read the header of
the `openssh-key-v1` format, so they hold the cases to the spec without a second reader. A reader's own tests join
the family with the first code that reads the file.

## OpenSSH versions

Each row is a container of `gen/compose.yaml`, built from the Dockerfile of the same name under `gen/images/`. The id is
what `ssh -V` prints in its first field, and the generator refuses to run when a container says another. The images are
pinned by digest. The Debian and Ubuntu packages are pinned by version and installed from a fixed snapshot timestamp,
and Rocky's and Alpine's by release. The last column says whether `ssh-keygen -Y sign` takes `-O hashalg`, which the
generator checks by signing with sha256 and reading the hash that the blob names.

| OpenSSH | Service | Image | Package | `-O hashalg` |
| --- | --- | --- | --- | --- |
| OpenSSH_8.2p1 | ubuntu-20.04 | ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214 | openssh-client 1:8.2p1-4ubuntu0.13 | no |
| OpenSSH_8.4p1 | debian-11 | debian:11@sha256:6f519a81440354a85eb592c5f32109ab80605f6b892455983a6f618bf87fabe9 | openssh-client 1:8.4p1-5+deb11u3 | no |
| OpenSSH_8.9p1 | ubuntu-22.04 | ubuntu:22.04@sha256:9abcaffc92a5279fff3a6a41635c0800ea33e528425fb389658806476e7defde | openssh-client 1:8.9p1-3ubuntu0.18 | yes |
| OpenSSH_9.2p1 | debian-12 | debian:12@sha256:268fb24c39bca92d326dd83ea3abebe4a3f7751c804ffef23bb6d857dd343ff8 | openssh-client 1:9.2p1-2+deb12u10 | yes |
| OpenSSH_9.6p1 | ubuntu-24.04 | ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8 | openssh-client 1:9.6p1-3ubuntu13.20 | yes |
| OpenSSH_9.9p1 | rocky-10 | rockylinux/rockylinux:10@sha256:827d37bc128288ccf160ee318bb3cb92d591164cb217e92f8bc61e3982ae1834 | openssh-clients 9.9p1-33.el10_3.rocky.0.1 | yes |
| OpenSSH_10.0p2 | debian-13 | debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6 | openssh-client 1:10.0p1-7+deb13u4 | yes |
| OpenSSH_10.2p1 | ubuntu-26.04 | ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db | openssh-client 1:10.2p1-2ubuntu3.8 | yes |
| OpenSSH_10.3p1 | alpine-3.24 | alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf | openssh-keygen 10.3_p1-r2 | yes |
| OpenSSH_10.6p2 | upstream | debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6 | openssh-10.6p2.tar.gz, SHA-256 9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b | yes |

OpenSSH 8.2p1 is the floor of this corpus, because p0.1's install floor was 8.2, and its row still tests rendering and
verification. It is below what the host service supports, which is OpenSSH 8.4 or later: `tlmaccess-apply` refuses to apply a
grants document when its `ssh-keygen` cannot list a key revocation list (`-Q -l`), as 8.2's cannot, and it still lands revocation
records and reverts. That check measures the tool and not a version, so OpenSSH 8.3, which has `-Q -l`, passes it and is untested.
10.0p2 is the version of the build image
(`ci/install-tools.sh`), which the tests run `ssh-keygen` from, and a test fails when the corpus has no verdict for it.

The 2 versions marked `no`, 8.2p1 and 8.4p1, ignore `-O hashalg=sha256` without an error and sign with sha512, so they
have no sha256 cases. Every version signs RSA with `rsa-sha2-512` by default. Versions from 10.0p2 on sign with
`rsa-sha2-256` when asked for sha256, and the versions between them sign `rsa-sha2-512` with a sha256 hash. This package
accepts both.

Left out, with the reason:

- Rocky Linux 9 ships OpenSSH 9.9p1 too, and `ssh -V` prints the same id, so Rocky 10 stands for both.
- Debian 11's snapshot ends at `8.4p1-5+deb11u3`, because the LTS builds after it are not in the snapshot archive.
- Alpine keeps only the newest build of a package, so its pin stops building when the package is superseded. The fix is
  to move the pin and its row together.
- The upstream tarball is checked against the SHA-256 in the release announcement and against its detached signature
  from the release key `7168B983815A5EEF59A4ADFD2A3F414E736060BA`, which `openssh.com/portable.html` publishes. A new
  release is a new pin, checked the same way.

## Findings from the differential fuzz

`make difffuzz` runs each night. Go's fuzzer mutates the policy, grants and revocation
documents of this corpus, and each input goes to the Go parser (`ParseDraft`) and to the Rust decoder
(`decode/crates/tlmaccess-decode-diff`). The run fails when the 2 differ in accepting or refusing an input, and when they
differ in the reason on a corpus document, which breaks 1 rule. The reason of a mutated document is not compared, because
a document that breaks several rules gets no fixed reason (`spec/canonical-form.md`, "Refusals"). It covers only the
documents that both sides read in full: the sync proof and the narrowing and delegated records have no Rust reader.

A finding becomes a corpus case in 3 steps, and the fuzz adds none itself.

1. Whoever reads the red run files an issue with the input, both verdicts and the kind. The run's log ends
   with each failing input as the file that Go wrote (`go test fuzz v1`, then the bytes), and above it the `go:` and `rust:`
   lines of the verdict that each side gave.
2. The spec's owner decides from the spec which side is wrong, or whether the spec is silent. A finding is arbitrary bytes,
   and a corpus case is written by the Go encoder and signed by the generator, so the spec's owner writes an encoder case that
   reproduces the disagreement, signed in the namespace of the kind, and adds its id to the family's list in `vectest`.
   The case records the verdict the spec gives and the reason it names. A finding that needs a format fix or a decoder fix
   is filed to that side's owner, and the case waits for it.
3. The case joins the seeds of the next night's run, because the fuzz seeds each target with every document of its kind.

## Regenerating

`make vectors` runs `go run ./testvectors/gen` on the host. It needs Docker and Go, and it builds the images the first
time. For each case it calls the container's `ssh-keygen` with
`docker compose -f testvectors/gen/compose.yaml -p tlmaccess-testvectors run --rm --no-deps <service> ssh-keygen …`,
with a directory of that case's files mounted and no network. It checks each container against the table first, and it
writes nothing unless every container answered.

The generator only adds. It adds the cases a manifest lacks, and it fills a version missing from a case's `openssh` map,
so a rerun on a complete corpus changes nothing, even for ECDSA, whose signatures differ on every run. To regenerate a
case, delete it from the manifest and run `make vectors`, and the diff shows the change. To add a version, add its
Dockerfile, compose service and table row, and run it. CI never runs the generator: `make t0` runs the harnesses on the
checked-in corpus, which needs no container and no network.
