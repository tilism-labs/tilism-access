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

## `tilism init owner --signer-cmd CMD --label LABEL --pub FILE --json`

This is what the setup recorded when the tilism app makes this device's first owner key, for a program that shows it and
hands the anchor flags to the operator. The app's signer helper CMD holds the key, and FILE holds its public line. The setup
pins the key to that line, has the helper sign a key check, saves the key and the device's read key, and waits for the
account token, with no terminal. It holds only public facts, and it never asks for a touch itself, because the helper takes it.

The document, from a device whose key `mac` is held in the Secure Enclave:

```json
{
  "v": 1,
  "key": {
    "label": "mac",
    "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=",
    "storage": "se"
  },
  "anchor_flags": "--anchor-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=' --anchor-read-key 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV' --anchor-threshold 1",
  "waiting_for": ["account-token", "backup-key"]
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, and `waiting_for` is `[]` when nothing is waited for.
3. `pub` is the key line in its 1 spelling, and `storage` is what the signer helper declared: `software`, `sk` or `se`. `anchor_flags` is exactly the line that the text form of the command prints, the flags of `tlmaccess-coordinator tenant create` that name the anchor, each key quoted for a POSIX shell: 1 `--anchor-key` for each admin key, 1 `--anchor-read-key` for this device's read key (the public key line that signs the first publish's call token, and that `policydoc.CheckAnchorReadKeys` accepts), and `--anchor-threshold`. The read key's flag was added within version 1, so a reader that passes the line on whole, as the app does, needs no change. An anchor that `policydoc.CheckAnchorReadKeys` refuses is a failure of rule 5, with no document.
4. `waiting_for` holds values from `device-key`, `account-token` and `backup-key`, in that order, and a reader treats a value that it doesn't know as still waiting.
5. Exit 3, which is a setup that waits, prints the document. Exit 75 prints nothing on stdout and the lock's `tilism:` line on stderr, and means that another tilism command holds the lock and that nothing was done, so the app tries again. Any other non-zero exit prints nothing on stdout and 1 `tilism:` line on stderr. The same key under the same label again is exit 3 with the same document, and any other key on the device is refused.
6. It never holds a token, a passphrase or a private key. The read key that it holds is the public line in `anchor_flags` and never the key itself.
7. The example in this section is real output, because a test of the CLI compares it to what `init owner --json` prints, with the device's read key, which is made at random, replaced by the one that the example shows.

## `tilism init owner --token-file FILE --confirm-tenant T --confirm-url U --confirm-pin P --json`

This is what the setup recorded when the tilism app imports the account token that the operator sent, for a program that
shows it. The app has shown the owner the account's tenant, URL and pin and has the owner's yes, so the 3 flags pass what the
owner confirmed, and the setup refuses a token that names another account before it writes anything. FILE holds the token
(`TENANT URL PIN`), or is `-` for stdin, which is allowed here because no question shares it. The flags hold only those 3
public fields. A secret of an account never goes on the command line. The device needs its owner key first. The setup makes
no key, and it leaves the backup key, which a terminal makes, to `tilism init owner`.

The document, from a device that has its key and no backup key:

```json
{
  "v": 1,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "url": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "waiting_for": ["backup-key"]
}
```

The document, from a device whose backup key was made before, which is a setup that is done:

```json
{
  "v": 1,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "url": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "waiting_for": []
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, and `waiting_for` is `[]` when nothing is waited for.
3. `tenant`, `url` and `pin` are the account that the device recorded, in the 1 spelling that state.json holds and that the token's audience has: a lower-case UUID, a service URL (spec/policydoc.md, "The services object") and `sha256:` with 64 lower-case hex digits.
4. `waiting_for` holds values from `device-key`, `account-token` and `backup-key`, in that order, and a reader treats a value that it doesn't know as still waiting. This command records the account and needs the device key, so it holds at most `backup-key`.
5. Exit 3, which is a setup that waits for its backup key, and exit 0, which is a setup that is done, print the document. Exit 75 prints nothing on stdout and the lock's `tilism:` line on stderr, and means that another tilism command holds the lock and that nothing was done, so the app tries again. Any other non-zero exit prints nothing on stdout and 1 `tilism:` line on stderr, and no account was recorded by it. The same account again, while the backup key is still to make, is exit 3 with the same document. A token of another tenant, URL or pin than the flags confirm, another account than the device has, and a setup that is done are refused.
6. It never holds the token or its bytes other than these 3 fields, a passphrase or a private key.
7. The examples in this section are real output, because a test of the CLI compares each to what `init owner --json` prints.
