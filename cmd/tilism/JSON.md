# The machine-readable outputs of tilism

A command that offers `--json` prints 1 JSON object and a newline on stdout, and each schema below is versioned on its own.
A command whose output type is a proto resource prints that resource. A command whose output
needs facts that the resource doesn't hold, because they were verified on this device or are held only in this device's local state,
has a section here instead.

## `tilism pending --json`

This is a preview of what waits for the owner, for a program that shows it, such as the tilism app. It is never what a
request is approved from: `tilism approve` and the approval window decode and show the real bytes of the request. Nothing in it
comes from a document that failed its check, and the coordination service's `state` and page cursor never appear.

The full document, from a device whose policy lists the agent `agent-m`, with a page of 2 documents that held more:

```json
{
  "v": 1,
  "read_at": "2027-01-15T08:00:00Z",
  "waiting": [
    {
      "kind": "request",
      "id": "r-fedcba9876543210fedcba9876543210",
      "agent": "\"agent-m\"",
      "account": "\"root\"",
      "host": "\"s1\"",
      "reaches_root": true,
      "ttl_s": 600,
      "asked_at": "2027-01-15T07:59:00Z",
      "command": "\"systemctl restart nginx\"",
      "reason": "\"restart nginx\""
    }
  ],
  "not_shown": [{"n": 2, "why": "no-agent"}],
  "unsent": [{"id": "r-0123456789abcdef0123456789abcdef"}],
  "more": true
}
```

The document when nothing waits:

```json
{"v": 1, "read_at": "2027-01-15T08:00:00Z", "waiting": [], "not_shown": [], "unsent": [], "more": false}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. A new `kind` joins version 1 only if it changes nothing about the existing kinds and is version 2 otherwise, a consumer shows an entry of a `kind` it doesn't know as unsupported and never treats it as a request, and version 1 emits only `request`.
3. Every key is always present and every list is `[]` when empty, except that `command` is optional and is absent when the request has none, as the human listing omits its line.
4. `agent`, `account`, `host`, `command` and `reason` are exactly the quoted text that the human listing prints (a Go-quoted string), and a reader shows them as they are and never unquotes them.
5. `reaches_root` is true when the policy that this device follows lets the account reach root on the host, by the same check as the approval screen's reuse sentence.
6. `id` is `r-` and the 32 hex digits, as `tilism approve` takes it, `ttl_s` is seconds, `asked_at` is the request's signed `ts`, and `read_at` is this device's clock, both in RFC 3339 and UTC to the second.
7. `not_shown` lists the documents of the page that failed their check by position `n` (from 1) and `why`, which is `no-agent` or `outside-window`, and nothing else of them.
8. `more` is true when the service has a page after this one, and the cursor is never printed.
9. Exit 0 prints the document. Exit 75 prints nothing on stdout and the lock's `tilism:` line on stderr, and means that another tilism command holds the lock and that nothing was done, so the app keeps its last list and retries. Exit 77 prints nothing on stdout and 1 `tilism:` line on stderr, and means that this device's read key is locked, which is a read key under a passphrase with no holder running and nothing here to ask on, and that nothing was done, so the app keeps its last list and offers to unlock, which is `tilism key unlock` with its askpass program. Any other exit prints nothing on stdout and 1 `tilism:` line on stderr.
10. The examples in this section are real output, because a test of the CLI compares each to what `pending --json` prints.

## `tilism key list --json`

This is what this device's local state says of its account and its keys, for a program that shows it, such as the tilism app. It
reads only public facts, which are the account's tenant, service URL and pin, the fingerprint of the read key, and each admin
key's label, kind, fingerprint, last check and whether a published policy holds it. It never holds a key file, the read key, a
passphrase, a token or what a key's signer needs, and it is never what a decision is made from.

The full document, from a published device whose state holds a key `mac` in the Secure Enclave, the backup key `backup-1` and a
key `phone` that `tilism key add --pub` staged for another device:

```json
{
  "v": 1,
  "set_up": true,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "service": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "read_key": {"fingerprint": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q"},
  "admin_keys": [
    {"label": "mac", "kind": "se", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs", "last_check": "2026-11-17T09:30:00Z", "published": true},
    {"label": "backup-1", "kind": "sk", "fingerprint": "SHA256:NcKPfqzVsQqfON4VscEDYyaPCHL8jrqeX7RgV06KS8E", "last_check": null, "published": true},
    {"label": "phone", "kind": "device", "fingerprint": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI", "last_check": null, "published": false}
  ]
}
```

The document of a device with no admin key:

```json
{"v": 1, "set_up": false, "account": null, "read_key": null, "admin_keys": []}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present. `account` is null when the state names no account, which is a device that waits for its account token, `read_key` is null when the state records none, `last_check` is null for a key that was never checked, and `admin_keys` is `[]` only when `set_up` is false.
3. `set_up` is false exactly when the text form of `tilism key list` says "this machine has no admin keys", and the command then exits 0 with the document above.
4. Every text field is a plain JSON string that holds the text that the text form prints, and neither form quotes it, because each is in a grammar with no character to escape: `label` is an account name (spec/policydoc.md, "Grammars"), `kind` is one of `software`, `sk`, `se`, `recovery` and `device`, `tenant` is a lower-case UUID, `service` is a service URL (spec/policydoc.md, "The services object") and `pin` is `sha256:` and 64 lower-case hex digits. A state that holds anything else is exit 1, so that a reader never sees it.
5. `kind` `device` is another owner device's key, `recovery` is the offline recovery key, and the other kinds are held on this device. `fingerprint` is the SHA256 form that `ssh-keygen -l` prints. `last_check` is RFC 3339 in UTC to the second. `published` is true when a published policy holds the key, and false for a key that waits for the next publish.
6. The command reads this device's owner state and nothing else. It takes no lock, makes no network call and runs no signer or helper, so what it prints is what this device last recorded and not what the coordination service holds now.
7. Exit 0 prints the document, and any other exit prints nothing on stdout and 1 `tilism:` line on stderr.
8. The examples in this section are real output, because a test of the CLI compares each to what `key list --json` prints.

## `tilism status --json`

This is what `tilism status` decides of the owner's servers, for a program that shows it, such as the tilism app. It comes from
the same judgement as the human lines (`Publisher.Status` in internal/client/publish), so the 2 forms can't differ on it. It
reads every host's report through the verifier and the read key, and nothing in it comes from a document that failed its check.
It is never what a decision is made from. `tilism status [HOST...]` names the servers to show, and shows every server of the
head when it names none.

The full document, from a device whose head is version 13, with a server that is behind and carries a finding of the host's, a
server that has made no report, and a server that is current and carries information:

```json
{
  "v": 1,
  "set_up": true,
  "checked_at": "2027-01-15T08:00:00Z",
  "policy": {"version": 13, "hash": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
  "devices": [
    {"label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"},
    {"label": "phone", "fingerprint": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI"}
  ],
  "servers": [
    {
      "name": "app1", "tags": ["web", "db"], "host_key": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q", "pin": "host-cert",
      "state": "behind", "expected_version": 13,
      "report": {"reported_at": "2027-01-15T07:58:00Z", "applied_version": 12},
      "looks": [{"kind": "render", "subject": "\"deploy\"", "text": "\"a grant is left out\""}],
      "info": []
    },
    {
      "name": "db1", "tags": [], "host_key": "SHA256:NcKPfqzVsQqfON4VscEDYyaPCHL8jrqeX7RgV06KS8E", "pin": "first-use",
      "state": "no-report", "expected_version": 13, "report": null, "looks": [], "info": []
    },
    {
      "name": "web1", "tags": ["web"], "host_key": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q", "pin": "host-cert",
      "state": "current", "expected_version": 13,
      "report": {"reported_at": "2027-01-15T07:58:00Z", "applied_version": 13},
      "looks": [],
      "info": [{"kind": "network-denial-residual", "subject": "", "text": "\"the kernel cannot deny it\""}]
    }
  ]
}
```

The document of a device that is not a complete owner setup:

```json
{"v": 1, "set_up": false, "checked_at": "2027-01-15T08:00:00Z", "policy": null, "devices": [], "servers": []}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know. Every key is always present, and every list is `[]` when empty.
2. `policy` is the verified head that the CLI judged against, as its version and hash. `devices` are its admin keys, in the head's order, as label and fingerprint (the SHA256 form that `ssh-keygen -l` prints). `servers` are its servers in the head's order, which is by name, including a server with no report. A HOST that was asked for and that the head doesn't list is dropped, and so is any report for a name that the head doesn't list. An account that has published no policy is `set_up` true with `policy` null and every list empty.
3. `report` is null unless the host's signed report verified against the host's report key, which the head's admin keys vouch for. Then it holds `reported_at`, the report's signed `ts`, and `applied_version`, which is null when the host has applied no grants document.
4. `state` is 1 word, the first of these 13 that holds, in this order:
   1. `unreadable`: a call to the service for the host failed.
   2. `not-enrolled`: the service holds no key document for the host.
   3. `no-report`: the service holds no report for the host.
   4. `unverifiable`: the report doesn't verify, so `report` is null.
   5. `clock-ahead`: the report is dated in the future.
   6. `stale`: the report fails the freshness rule that `tilism status` applies, `enrol.Fresh`, so that the threshold is the CLI's and isn't restated here.
   7. `waiting`: the service serves no document of the head for this server yet, so `expected_version` is null.
   8. `unconfirmed`: the report names the expected document, from a pin that nothing but the owner's own answer vouched for, or from no pin, which `enrol.Judge` never counts as applied.
   9. `behind`: the host runs a version below `expected_version`, or none.
   10. `ahead`: the host runs a version above `expected_version`.
   11. `other-document`: the host runs `expected_version` and another document.
   12. `needs-look`: every check above passes, and the report carries at least 1 look.
   13. `current`: every check above passes and the report carries no look, so `looks` is `[]`, though `info` can hold findings.

   A reader refuses a `state` that it doesn't know, so that a new word fails closed. Only `current` is the green tick.
5. `tags` are the head's tags of the server, in its order. `host_key` is the fingerprint of the host key that this device pinned for the server, and `pin` is how it came to trust it, in the words of the human line: `fingerprint`, `known-hosts`, `host-cert` or `first-use`. For a server that this device holds no record of, which the head names and `tilism host add` has not run for, `host_key` is `""` and `pin` is `none`, which means that this device holds no pin for the host. `expected_version` is the version that the head says the server runs, from the same expectation that the human line uses, and null when the head's change for it isn't served yet.
6. `looks` and `info` are the findings of the host's report, split by the rule of `enrol.Findings` (spec/hostreport.md, "The kinds in use"): a notice of the kind `network-denial-residual` is information, and any other finding is a look, a kind that the CLI doesn't know included. Each is `{"kind", "subject", "text"}`, and they come with any `state` that has a report. A finding that has no kind or no subject has `""` for it. `kind` is the notice's kind as the report holds it, which the decoder holds to 32 printable ASCII bytes, and `""` for the findings that the CLI words itself, which are a refused or undone document, an expired grants document and a dropped routine CA line.
7. Every host-supplied word of a finding is escaped exactly once, by the CLI, so a reader shows `subject` and `text` as they are and never unquotes or escapes them again. The CLI's own words are the `text` of the 3 findings that have no kind, 1 sentence each, and the sentence of a refused or undone document has the host's reason quoted inside it. Every other `subject` and `text` is the host's own word, whatever its kind, because the CLI writes no text for a known kind either. Each is a Go-quoted string, clipped, as the human line prints it: `canon.Quote`, which is `canon.QuoteUpTo` with a 32-byte clip that notes the full length, so that printable non-ASCII is not escaped. It is the rule of `pending --json`, and the 2 change together to the decoder's rule in #968 (v0.2).
8. `checked_at` is this device's clock when it judged, and `reported_at` is the report's signed `ts`, both in RFC 3339 and UTC to the second. The app computes relative times itself.
9. Exit 0 prints the document whatever the servers' states are, unlike the human command's exit 3 for anything that needs a look. A device that isn't a complete owner setup (the owner mode is not finished, or its account or its recovery keys are missing) exits 0 with `"set_up": false`, `policy` null and every list empty, as `key list --json` does, and reads nothing from the service. Exit 75 and 77 are as for `pending --json`. A head that has lapsed is exit 3, as the human command exits for it, with nothing on stdout and its republish advice in 1 `tilism:` line on stderr, because a document judged against a lapsed head would show ticks that nothing can vouch for. A HOST that is no host name is exit 2. Any other exit, a mode file that can't be read included, prints nothing on stdout and 1 `tilism:` line on stderr.
10. The examples in this section are real output, because a test of the CLI compares each to what `status --json` prints.

## `tilism init owner --signer-cmd CMD --label LABEL --pub FILE --recovery-pub FILE --recovery-pub FILE --json`

This is what the setup recorded when the tilism app makes this device's first owner key and its 2 recovery keys, for a
program that shows it and hands the anchor flags to the operator. The app's signer helper CMD holds the key, and `--pub FILE`
holds its public line. Each `--recovery-pub FILE`, given exactly twice, is the public file of a recovery key file of
spec/recoverykey.md that the app wrote, and the private file is beside it, at FILE without `.pub`. The setup holds each pair
to the check that `tilism init --recover` reads a recovery key file with, refuses 2 of the 3 keys that are 1 key, pins the
owner key to its line, has the helper sign a key check, and then saves the owner key, the recovery keys as `recovery-1` and
`recovery-2` of kind `recovery`, each with the absolute path of its private file, and the device's read key, and waits for
the account token, with no terminal. It asks no passphrase, because no recovery key signs here. It holds only public facts,
and it never asks for a touch itself, because the helper takes it.

The first publish, which may run long after this, has each recovery key sign the first key list from the private file whose
path the setup recorded, so the app keeps both files there until that publish. It asks each file's passphrase as tilism
asks any passphrase: on the terminal when stdin is one, and otherwise from the `SSH_ASKPASS` program, with the prompt as its
1 argument. The prompt names the key by its number among the recovery keys, so that the app's dialog can say which
passphrase it wants: `Enter passphrase for recovery key 1 of 2 (PATH): `, and `recovery key 2 of 2` for the second, where
PATH is the recorded private file and the prompt ends with a space. A passphrase that does not open the file, or an empty one, is asked again, up to 3 tries, and the prompt of a retry has the line
`That passphrase does not open recovery key 1 of 2.` before it. After the third, the publish signs and sends nothing, and its
`tilism:` line says that the passphrase was wrong 3 times for the key file at its path and to run `tilism publish` again. An
askpass program that fails, as one does when the person cancels, ends the publish at the first try, and a file that is not at
its recorded path is named by that path.

In a call from the iPhone app (`TilismCall`), `tilism init owner --label LABEL --json` prints the same document, with the
phone as the account's first device. The app's signer holds every key: the admin key is its answer to `--key admin pub`,
the read key its answer to `--key read pub`, so the read key in `anchor_flags` is an `ecdsa-sha2-nistp256` line too, and
the 2 recovery keys its answers to `--key recovery-1 pub` and `--key recovery-2 pub`, which the app makes in software and
seals in the files of spec/recoverykey.md itself. The setup asks every `pub` before any key signs, has the admin key and
both recovery keys sign their key check, and records the recovery keys as `recovery-1` and `recovery-2`, so `anchor_flags`
holds an `--anchor-key` for each of the 3 admin keys, an `--anchor-recovery-key` for each of the 2 recovery keys, and `waiting_for` lacks `backup-key`. The setup reads no file and makes or
seals no key. A call runs init in this form and no other, and a second run is the same document only for the same 4 keys
under the same label.

The document, from a device whose key `mac` is held in the Secure Enclave, with the app's 2 recovery key files:

```json
{
  "v": 1,
  "key": {
    "label": "mac",
    "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=",
    "storage": "se"
  },
  "anchor_flags": "--anchor-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=' --anchor-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBir5guulFcHIsbxbAAUAJdMweCP+46GlBMS4e+i+NoFBuDRFZQ+w5ox66qr0+EWWW7PkIvBghm3sGxf1aRwkls=' --anchor-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCxWGCZkEU59ZWBoqfXP50UpCOV2lBddAdhCyoCnSsPdcOUpK4+WiCQ2lTYFEbjWcBgD/e7IblTp5Gyjqun3aC8=' --anchor-recovery-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBir5guulFcHIsbxbAAUAJdMweCP+46GlBMS4e+i+NoFBuDRFZQ+w5ox66qr0+EWWW7PkIvBghm3sGxf1aRwkls=' --anchor-recovery-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCxWGCZkEU59ZWBoqfXP50UpCOV2lBddAdhCyoCnSsPdcOUpK4+WiCQ2lTYFEbjWcBgD/e7IblTp5Gyjqun3aC8=' --anchor-read-key 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV' --anchor-threshold 1",
  "recovery": null,
  "waiting_for": ["account-token"]
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, and `waiting_for` is `[]` when nothing is waited for.
3. `pub` is the key line in its 1 spelling, and `storage` is what the signer helper declared: `software`, `sk` or `se`. `anchor_flags` is exactly the line that the text form of the command prints, the flags of `tlmaccess-coordinator tenant create` that name the anchor, each key quoted for a POSIX shell: 1 `--anchor-key` for each admin key, 1 `--anchor-recovery-key` for each recovery key that the state holds, in the order that they were made, 1 `--anchor-read-key` for this device's read key (the public key line that signs the first publish's call token, and that `policydoc.CheckAnchorReadKeys` accepts), and `--anchor-threshold`. The read key's flag and the recovery keys' flag were added within version 1, which holds because a reader passes the line on whole, as the app does, and never reads a flag out of it. An anchor that `policydoc.CheckAnchorReadKeys` refuses, and a state with no recovery key, whose anchor a coordinator refuses from v0.2 (spec/proto.md), are failures of rule 5, with no document. `recovery` is the handoff of spec/recoverykey.md ("What the owner's tool hands the writer"): the account's `tenant`, `coordinator_url` and `coordinator_pin`, spelled as spec/policydoc.md spells the policy's tenant and its services object, which the app keeps beside each recovery key file because a recovery needs them before the device holds a head. It is null while the device records no account, which is every run that waits for `account-token`. It was added within version 1.
4. `waiting_for` holds values from `device-key`, `account-token` and `backup-key`, in that order, and a reader treats a value that it doesn't know as still waiting. `backup-key` is the 2 recovery keys, under the name that version 1 gave the backup key that they replace. This command saves them with the owner key, so its document never holds `backup-key`.
5. Exit 3, which is a setup that waits, prints the document. Exit 75 prints nothing on stdout and the lock's `tilism:` line on stderr, and means that another tilism command holds the lock and that nothing was done, so the app tries again. Any other non-zero exit prints nothing on stdout and 1 `tilism:` line on stderr. The same key under the same label, with the same 2 recovery keys, again is exit 3 with the same document, and any other key on the device is refused, other recovery keys included.
6. It never holds a token, a passphrase or a private key. The read key that it holds is the public line in `anchor_flags` and never the key itself.
7. The example in this section is real output, because a test of the CLI compares it to what `init owner --json` prints, with the device's read key, which is made at random, replaced by the one that the example shows.

## `tilism init owner --token-file FILE --confirm-tenant T --confirm-url U --confirm-pin P --json`

This is what the setup recorded when the tilism app imports the account token that the operator sent, for a program that
shows it. The app has shown the owner the account's tenant, URL and pin and has the owner's yes, so the 3 flags pass what the
owner confirmed, and the setup refuses a token that names another account before it writes anything. FILE holds the token
(`TENANT URL PIN`), or is `-` for stdin, which is allowed here because no question shares it. The flags hold only those 3
public fields. A secret of an account never goes on the command line. The device needs its owner key first. The setup makes
no key. The app's key step saves the 2 recovery keys with the owner key, so its device's setup is done here, and a device
that has no recovery key yet waits for the 2 that a terminal's `tilism init owner` makes.

The document, from a device that has its key and no recovery key:

```json
{
  "v": 1,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "url": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "recovery": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "coordinator_url": "https://coordinator.example.com:8443",
    "coordinator_pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "waiting_for": ["backup-key"]
}
```

The document, from a device whose recovery keys were made before, which is a setup that is done:

```json
{
  "v": 1,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "url": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "recovery": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "coordinator_url": "https://coordinator.example.com:8443",
    "coordinator_pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "waiting_for": []
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, and `waiting_for` is `[]` when nothing is waited for.
3. `tenant`, `url` and `pin` are the account that the device recorded, in the 1 spelling that state.json holds and that the token's audience has: a lower-case UUID, a service URL (spec/policydoc.md, "The services object") and `sha256:` with 64 lower-case hex digits. `recovery` holds the same 3 values as the key document's `recovery` (the section above) spells them, and is never null here. It was added within version 1.
4. `waiting_for` holds values from `device-key`, `account-token` and `backup-key`, in that order, and a reader treats a value that it doesn't know as still waiting. This command records the account and needs the device key, so it holds at most `backup-key`, which is the 2 recovery keys.
5. Exit 3, which is a setup that waits for its recovery keys, and exit 0, which is a setup that is done, print the document. Exit 75 prints nothing on stdout and the lock's `tilism:` line on stderr, and means that another tilism command holds the lock and that nothing was done, so the app tries again. Any other non-zero exit prints nothing on stdout and 1 `tilism:` line on stderr, and no account was recorded by it. The same account again, while the recovery keys are still to make, is exit 3 with the same document. A token of another tenant, URL or pin than the flags confirm, another account than the device has, and a setup that is done are refused.
6. It never holds the token or its bytes other than these 3 fields, a passphrase or a private key.
7. The examples in this section are real output, because a test of the CLI compares each to what `init owner --json` prints.

## `tilism init --recover --key FILE --signer-cmd CMD --label LABEL --pub FILE --confirm-tenant T --confirm-url U --confirm-pin P [--lost LABEL] --json`

This is what a recovery recorded when the tilism app recovers an account onto a device whose new admin key the app holds,
such as a Mac with its key in the Secure Enclave, for a program that shows it. `--key FILE` is 1 recovery key of the account,
a recovery key file of spec/recoverykey.md or a security key's handle, as the terminal's `tilism init --recover` takes it,
with its public file beside it, at FILE with `.pub` added. The app's signer helper CMD holds the new admin key, the file
of `--pub` holds its public line, and LABEL is its label. The 3 `--confirm-*` flags pass the account that the owner confirmed in the
app, from the values kept beside the recovery key file (spec/recoverykey.md, "What the owner's tool hands the writer") or as
typed, so the run asks no y/N and needs no terminal. Every flag of the heading but `--lost` is required, they come together,
and they come with no token, no other mode and no `--recovery-pub`. `--json` is required because the form is the app's, and
the terminal's form stays `tilism init --recover --key FILE` with the 3 flags. `--lost LABEL`, once for each device that the
owner says is lost, is the 1 flag that the form may add, and it answers the question that the terminal asks of each device
(step 6).

The run goes in these steps, and a step that refuses ends the run with nothing on stdout.

1. It holds the flags to their rules before it opens a key: LABEL to the label rule of every admin key, the file of `--pub` to 1 `ecdsa-sha2-nistp256` key line, which is what an app's signer holds, and FILE and its public file to what a recovery key's files are, as the terminal's form does, before any passphrase is asked. Then, before every other step and so before every refusal of the head, it checks whether this recovery is done. It is done when the owner mode is done and the state is this form's, with the account of the 3 `--confirm-*` flags, the app's key under LABEL with the line of `--pub` in the head that the state holds, and FILE's public file as a recovery key of that head. The run then prints the document of exit 0 again, from the state and its head, and ends. It runs no helper, asks no passphrase and calls no service, and it holds `--lost` to the label rule alone, because the choice that `--lost` gave was made and a recovery clears its record of the choice as it ends. So the same flags, `--lost` included, print the same document of exit 0 on every rerun, and a later loss of a device is `tilism key revoke`'s.
2. It pins the app's key to the line of `--pub` before the helper first runs, so that a helper that answers `pub` with another key is refused, and has the helper sign a key check, as the key step of `init owner --signer-cmd` does. `storage` is what the helper declares.
3. It opens the recovery key and has it sign a key check, which asks its passphrase (below).
4. It follows the account from the key list that the recovery key signed to the head, as the terminal's form does, with read tokens that the recovery key signs. The 3 `--confirm-*` flags are the account: the run calls only the coordination service at U under the pin P, and it refuses a key list of another tenant than T. The 1 thing written before that check is the owner mode's mark that a setup started, which `tilism status --json` reads as a device that is not set up, and from which a run with the right flags starts as from nothing. Then it holds the head to 2 refusals, before anything but that mark and the follower's record is written. A head whose `admin_threshold` is above 1 is refused, because a change of the admin keys needs the head's threshold of its keys' signatures and the run holds 1 of them, the recovery key (spec/policydoc.md, "How many signatures a change needs"). A head that gives LABEL to an admin key other than the app's key is refused too. A head that gives LABEL to the app's key is no conflict, because it is a publish of this recovery that landed, so a rerun after it still ends in exit 0.
5. It writes the state in the order that a rerun repairs: the follower's record, then this device's new read key, made and sealed as the key step of `init owner --signer-cmd` makes it, because the exec signer protocol carries the admin key alone, then `policy.yaml`, and last `state.json`. The state holds the account, the head's keys and the app's key under LABEL as a key that waits for the next publish. It copies no file of the recovery key, so every run signs from FILE, and the app passes the same FILE to each run.
6. It follows the head again, with read tokens that the recovery key signs as at step 4, because the read key of step 5 is in no policy until step 8 publishes it and no service takes a token from it before then. It does so on every run of a recovery that is not done, the first included, and holds the head that it reaches to the 2 refusals of step 4 before it records a choice, because the head can change between runs and a run that waits at `lost-device` waits for as long as the owner takes. Then it asks which devices were lost. The devices that could be lost are the head's admin keys, other than the recovery key, that a read key of the head names as its device, as in the terminal's form. While the state records no choice, a run with no `--lost` ends here with exit 3, `waiting_for` `["lost-device"]` and those devices in `candidates`. A run whose `--lost` names 1 or more of them, each once, records the choice in the state before anything is revoked, as the terminal records its yes. A `--lost` that names another label is refused, and there is no choice that keeps every device, as in the terminal's form. A head that names no device that could be lost needs no `--lost` and goes on.
7. It pins each host that the head vouches for by the keys that stay, as the terminal's form does. A host that it can't pin is no failure of the run, and `tilism status --json` shows it afterwards with `pin` `none` (that section, rule 5).
8. It makes the recovery publish: the policy that adds the app's key under LABEL and this device's read key, and drops what the revoke of each lost device's key drops. The read key's `seal_key` is the helper's answer to `seal-pub`, and the read key has none when the helper answers `unknown command` (spec/signer.md, "`seal-pub` and `open-seal`"). A lost key is dropped by the steps of `tilism key revoke`, whose record the recovery key signs with no question, so with 2 lost devices there are 2 records and 2 publishes, and the first adds this device's keys. Each revoke drops the lost admin key, every read key of the head whose device is its label, and each key that the revoke's review finds that only the lost key's versions added: admin keys, read keys and agents, other than this device's read key. An admin key past what the head's threshold leaves room for is kept, as in the terminal's form: the review drops at most as many admin keys as stay above the threshold once the lost key and the keys already being revoked are counted out. The terminal asks about each key that the review finds, with yes as the default, and this form takes that default with no question, so it drops every one of them, and an agent among them leaves `policy.yaml` too when the file holds it with that key. The record revokes the lost key and each admin key and agent among them, and it is posted before its publish, so the helper's approval of that publish is the first place where the owner sees what is dropped. An approval that is refused leaves the record posted and ends the run at exit 3 with `waiting_for` `["publish"]`. That refusal stops the recovery and cancels nothing: the record has revoked the lost key and every admin key and agent that it names, and no run can undo it, while the terminal's owner says no before the record is posted and chooses again. So the app tells the owner that those keys are revoked already and that the recovery ends only when the owner approves the publish of a rerun. A recovery with no lost device posts no record, so a refused approval of its publish is exit 1 with its `tilism:` line, nothing was posted or published, and the state stays as step 5 wrote it, so a rerun with the same flags asks for the approval again. Each head that this step follows is held to the 2 refusals of step 4 before the recovery key signs a record or a policy for it. The recovery key signs each policy, and the helper signs it too as a normal publish, through `sign-publish`, whose 1 approval is where the owner reviews the change. A head that has lapsed is renewed by that publish, which sets a new `expires` as every publish does. The helper's subcommand of this step, and whether the drops of lost keys ride in the recovery publish or in later publishes, follow a spec rule that is being written for #1114, and this step changes when that rule merges.
9. The recovery is done when the coordination service has accepted the policy that holds the app's key and this device's read key and lacks each lost key, and the run then exits 0 with the document.

A recovery key file is asked its passphrase as tilism asks any passphrase: on the terminal when stdin is one, and otherwise
from the `SSH_ASKPASS` program, with the prompt as its 1 argument, which is how the app's dialog gets it. The prompt is
`Enter passphrase for recovery key (PATH): `, where PATH is FILE made absolute, and it ends with a space. It names no number,
unlike the first publish's `recovery key 1 of 2`, because a recovery opens 1 recovery key, whose label it reads only from the
head. A passphrase that does not open the file, or an empty one, is asked again, up to 3 tries, and the prompt of a retry has
the line `That passphrase does not open the recovery key.` before it. After the third, the run signs nothing more, and its
`tilism:` line says that the passphrase was wrong 3 times for the key file at its path. An askpass program that fails, as one
does when the person cancels, ends the run at the first try. The file is opened for each thing that it signs: its key check,
the read tokens of the run, the record of each lost key and each policy. So a run that ends at step 6 asks twice, and a run
that recovers with 1 lost device asks 4 times. A security key's handle is asked for as OpenSSH asks, through the same
`SSH_ASKPASS` program, and takes a touch.

A run that stops goes on from where it stopped when the app runs it again with the same flags, because each step reads what
the last one recorded. A stop before step 5 has written at most the owner mode's mark and the follower's record, which a
rerun from the same key list keeps. A rerun after step 5 finds the state, holds the helper's `pub` to the pinned key with no
second key check, opens the recovery key again (step 3), and goes on at step 6, which follows the head again. A run that
waits for the choice prints the same document until a run gives `--lost`. Once the choice is recorded, a rerun asks nothing
and takes a `--lost` only when it names the recorded devices. A run that stops after a lost key's record is posted and
before its publish lands is exit 3 with `waiting_for` `["publish"]`, as `tilism key revoke` exits 3 then, a lock that it
meets after the post included, and the state keeps the key marked. A rerun then takes the step that `tilism key revoke`
names after such an exit: it publishes the policy without the marked key, and posts no second record. A recorded key that
the head holds and the state does not mark, because the run stopped before its record was posted or its mark was not
saved, is revoked again, which posts its record. A rerun of a recovery that is done, with the same flags and `--lost`
included, prints the document of exit 0 again by the done check of step 1, which comes before step 6 and its refusals,
and signs and sends nothing.

The document, from a run with no `--lost` on a device that recovers the account whose head holds the admin keys `mac` and
`phone`, each with a read key, and 2 recovery keys:

```json
{
  "v": 1,
  "key": {
    "label": "mac-2",
    "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=",
    "storage": "se"
  },
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "url": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "candidates": [
    {"label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"},
    {"label": "phone", "fingerprint": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI"}
  ],
  "waiting_for": ["lost-device"]
}
```

The document of the same recovery from a run with `--lost mac` whose publish did not land after the record that revokes
`mac` was posted:

```json
{
  "v": 1,
  "key": {
    "label": "mac-2",
    "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=",
    "storage": "se"
  },
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "url": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "candidates": [],
  "waiting_for": ["publish"]
}
```

The document of the same recovery when it is done, after a run with `--lost mac`:

```json
{
  "v": 1,
  "key": {
    "label": "mac-2",
    "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=",
    "storage": "se"
  },
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "url": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "candidates": [],
  "waiting_for": []
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, and `candidates` and `waiting_for` are `[]` when empty.
3. `key` is the app's key as the key step's document spells it: `pub` is the key line in its 1 spelling, and `storage` is what the signer helper declared, `software`, `sk` or `se`. `account` is the account that the device recorded, as the account token's document spells it (the section above, rule 3), which is the 3 `--confirm-*` flags.
4. `candidates` are the devices that could be lost, as step 6 finds them, each as the `label` of its admin key and the `fingerprint` of that key, the SHA256 form that `ssh-keygen -l` prints, in the head's order. `label` is an account name (spec/policydoc.md, "Grammars"), so it is a plain JSON string, as in `key list --json`, and it is what `--lost` takes. `candidates` is `[]` unless `waiting_for` holds `lost-device`.
5. `waiting_for` holds at most 1 value, `lost-device` or `publish`, and a reader treats a value that it doesn't know as still waiting. `lost-device` is the choice of step 6, which the app gives with `--lost`, and `publish` is a publish of step 8 that did not land after its lost key's record was posted, which a rerun with the same flags publishes with no second record (the reruns above). A publish with no record that did not land, as when the owner refuses its approval in a recovery with no lost device, is exit 1 and no document (step 8).
6. Exit 3, which is a recovery that waits, and exit 0, which is a recovery that is done, print the document. Exit 75 prints nothing on stdout and the lock's `tilism:` line on stderr, and means that another tilism command held the lock, so the app runs the same command again, which goes on from where this one stopped. Any other non-zero exit prints nothing on stdout and 1 `tilism:` line on stderr, and a rerun with the same flags goes on from where it stopped, except after a refusal of the flags, the account or the state. Those repeat until the flags, the account's head or the state directory change: a flag that breaks a rule of step 1, a `--lost` that names no device that could be lost in a recovery that is not done, another tenant than T, a recovery key that the head no longer holds, a key list other than the one that an earlier recovery on this device started from, a head of step 4's 2 refusals, and a state that this form does not take (below). So the app shows the line to the owner and runs the command again only when the owner asks. The same keys under the same label, with the same FILE and the same account, are the same document for as long as the head is the same. Any other key or label on the device is refused, as is another account, and so is a state that the terminal's form wrote, which signs with its copy of the recovery key in `keys/` where this form's state signs with the app's key under LABEL. With `--json` stdout holds the document alone, and the sentences of the terminal's form, the hosts that it pinned included, are not printed.
7. It never holds a passphrase, a private key or a token. `pub` is the public line of the app's key, and the recovery key and the read key are not in it.
8. The examples in this section are real output, because a test of the CLI compares each to what `init --recover --json` prints, from the build of this form on (#1114).
