# The machine-readable outputs of Tilism Access

A command that offers `--json` prints 1 JSON object and a newline on stdout, and each schema below is versioned on its own.
The 1 exception is `tlmaccess console --json`, which streams JSON Lines, 1 object per line, as its section says.
A command whose output type is a proto resource prints that resource. A command whose output
needs facts that the resource doesn't hold, because they were verified on this device or are held only in this device's local state,
has a section here instead.

## `tlmaccess pending --json`

This is a preview of what waits for the owner, for a program that shows it, such as the Tilism Access app. It is never what a
request is approved from: `tlmaccess approve` and the approval window decode and show the real bytes of the request. Nothing in it
comes from a document that failed its check, and the coordination service's `state` and page cursor never appear.

The full document, from a device whose policy lists the agent `agent-m`, with a page of 2 documents that held more:

```json
{
  "v": 2,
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
  "answered": [],
  "more": true,
  "stop": null
}
```

The document when nothing waits:

```json
{"v": 2, "read_at": "2027-01-15T08:00:00Z", "waiting": [], "not_shown": [], "unsent": [], "answered": [], "more": false, "stop": null}
```

From the build of the Console's owner changes, `waiting` also lists each change that a Console session asked the owner to
make (rule 13). The entry of one that asks to give `agent-m` the account `deploy` on the servers tagged `web` and on `db1`
for an hour:

```
{
  "kind": "owner-change",
  "id": "o-00112233445566778899aabbccddeeff",
  "action": "access_give",
  "agent": "\"agent-m\"",
  "as": "\"deploy\"",
  "on": ["\"tag:web\"", "\"db1\""],
  "ttl_s": 3600,
  "server": null,
  "asked_at": "2027-01-15T07:58:00Z",
  "expires_at": "2027-01-15T08:13:00Z",
  "session_key": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI",
  "held": false
}
```

From the same build, `answered` lists the owner changes that ended (rule 14). The entry of that change once the owner
approved it on `laptop`:

```
{
  "id": "o-00112233445566778899aabbccddeeff",
  "action": "access_give",
  "agent": "\"agent-m\"",
  "as": "\"deploy\"",
  "on": ["\"tag:web\"", "\"db1\""],
  "ttl_s": 3600,
  "server": null,
  "end": "approved",
  "by": "device",
  "device": "\"laptop\"",
  "ended_at": "2027-01-15T08:01:00Z",
  "session_key": null
}
```

The document of a device that another device removed (rule 12), which is exit 1:

```json
{"v": 2, "read_at": "2027-01-15T08:00:00Z", "waiting": [], "not_shown": [], "unsent": [], "answered": [], "more": false, "stop": "removed"}
```

The rules, each of which holds for version 2:

1. `v` is 2, any change to a key, a type or a meaning of version 2 is version 3, and a reader refuses a `v` that it doesn't know.
2. A new `kind` joins version 2 only if it changes nothing about the existing kinds and is version 3 otherwise, a consumer shows an entry of a `kind` it doesn't know as unsupported and never treats it as a request, and version 2 emits `request` and `owner-change` (rule 13). `owner-change` and the key `answered` (rule 14) are in version 2 from the build of the Console's owner changes, and a version 2 document from before that build has neither.
3. Every key is always present and every list is `[]` when empty, except that `command` is optional and is absent when the request has none, as the human listing omits its line.
4. `agent`, `account`, `host`, `command` and `reason` are exactly the quoted text that the human listing prints (a Go-quoted string), and a reader shows them as they are and never unquotes them.
5. `reaches_root` is true when the policy that this device follows lets the account reach root on the host, by the same check as the approval screen's reuse sentence.
6. `id` is `r-` and the 32 hex digits, as `tlmaccess approve` takes it, `ttl_s` is seconds, `asked_at` is the request's signed `ts`, and `read_at` is this device's clock, both in RFC 3339 and UTC to the second.
7. `not_shown` lists the documents of the page that failed their check by position `n` (from 1) and `why`, which is `no-agent` or `outside-window`, and nothing else of them. `n` counts positions within the page, owner changes included, so an `owner-change` entry takes a position like any document.
8. `more` is true when the service has a page after this one, and the cursor is never printed.
9. Exit 0 prints the document. Exit 75 prints nothing on stdout and the lock's `tlmaccess:` line on stderr, and means that another tlmaccess command holds the lock and that nothing was done, so the app keeps its last list and retries. Exit 77 prints nothing on stdout and 1 `tlmaccess:` line on stderr, and means that this device's read key is locked, which is a read key under a passphrase with no holder running and nothing here to ask on, and that nothing was done, so the app keeps its last list, runs `tlmaccess key unlock --json`, and then runs the same command again. Exit 1 at the `removed` stop of rule 12 prints that rule's document and its 1 `tlmaccess:` line. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr.
10. The `json` examples in this section are real output, because a test of the CLI compares each to what `pending --json` prints. The 2 entries fenced without `json`, of `waiting` and of `answered`, are what the build of the owner changes prints, and that build adds each to a `json` example, with the key `answered` in every `json` example, whose test then compares it the same way.
11. `pending --json --request r-… --no-follow` prints this same document for the 1 request that it names, which is the read of the app's push extension, and the rules above hold for it with these changes. It judges the request under the head that this device last followed and stored, held to the version and hash that the device's owner state records, and it fetches no policy, follows no chain and writes neither the owner state nor the stored head. `more` is always false, and `not_shown` holds at most 1 entry, with `n` 1. The document has an empty `waiting` and an empty `not_shown` when the service knows no such request, when the request is not pending, and when the request that verified is not the one asked for. A device with no stored head, a stored head that its owner state has passed or that has expired, a service that has no single-request call, and any other failure each exit with something other than 0 and print nothing on stdout, so that a reader that gets no document shows its fixed alert. The 2 flags go together and only with `--json`, and any other use of them is exit 2.
12. `stop` is null, and is `removed` at 1 end: the coordination service refused this device's read token in its own error body, as `permission_denied` that names `Removed`, which is its answer to a device that another device removed (spec/proto.md, "Who may call OwnerService"). That is the document above, with `waiting`, `not_shown` and `unsent` empty and `more` false, exit 1, and the line "This device was removed from your account. Join it again with a new invite if it's yours." after `tlmaccess: ` on stderr, and the terminal form of `pending` ends with that line alone. The device can't check the claim, because it can't read the head, so it erases nothing, and a reader that takes the stop says the line and not that the service can't be reached. An `unauthenticated` refusal, a 403 from a proxy or a gateway, whose body has no `code` of its own, and every other failure end as rule 9 says. `--request … --no-follow` ends as rule 11 says for every failure, a removal included, and prints nothing.
13. `owner-change` is a change to the policy that a Console session asked the owner to make, and only the owner's approval on this device makes it (`tlmaccess approve o-… --json`, below). `id` is `o-` and the 32 lower-case hexadecimal digits, as `tlmaccess approve` and `tlmaccess deny` take it. `action` is `agent_remove`, `access_give`, `access_take` or `ca_server`, and a reader shows an `action` that it doesn't know as unsupported, as it shows a `kind` that it doesn't know. `agent` is the agent that the change removes or whose access it gives or takes, and null for `ca_server`. `as` is the account that `access_give` gives and `access_take` takes, and null for the other actions. `on` lists the 1 to 16 targets of `access_give` and `access_take`, each a server's name, `tag:T` or `*`, and is `[]` for the other actions. `ttl_s` is the seconds for which `access_give` gives the access, and null when it gives no limit and for every other action. `server` is the server that `ca_server` makes the CA, and null for the other actions. `asked_at` is the service's time of the ask, and `expires_at` is `asked_at` plus 15 minutes, the change's life, which is when the service reads it as expired, each by rule 6's form. `session_key` is the SHA256 fingerprint of the key that signed the asking Console session in, in the form that `ssh-keygen -l` prints, so that the owner can tell which session asked. `held` is true when this device's verified head already holds the change, which for `agent_remove` and `access_take` is a head that holds none of what they take, and `approve` then publishes nothing (its end `already`).
    Every text of the entry that comes from the service is Go-quoted as rule 4 says, which is `agent`, `as`, `server` and each element of `on`. `id`, `action`, `session_key`, the times and `ttl_s` are held to the forms above and shown raw, and an owner change that breaks one is left out of `waiting`, with 1 `tlmaccess:` line on stderr, and out of `not_shown`, whose `why` names only a request's check, though it keeps its position (rule 7). Owner changes come from the same page of the service's list as the requests and take positions in it, and they follow the requests in `waiting`, in the service's order. A change past its `expires_at` by this device's clock leaves `waiting` and is in `answered` as `expired`, whatever the service still lists. Rule 11's form names 1 request and never lists an owner change.
    The service's own view of whether a change is approved never reaches this document, because the device decides `held` from its verified head alone. The service reads a change as approved once the head holds it, and that reading is for the Console's display only.
14. From the build of the Console's owner changes, the document has the key `answered`, in version 2 by rule 2: the owner changes whose end this device decided in the last 24 hours by its clock, newest first and at most 20, for the app's Activity. The device keeps them in its owner state, in `owner-changes.json`, with the changes that it last listed in `waiting`, in 2 rooms that never take from each other: 3 MiB for the changes that wait, which are the service's word, and 1 MiB for the ends, which are this device's decisions, so that a service that lists many changes can't push out an end. It keeps no listed change whose `asked_at` is more than 15 minutes, a change's life, past its own clock, and leaves it out of `waiting` with 1 `tlmaccess:` line on stderr, as a change that breaks a form, so that every change that it keeps expires by its own clock. It drops a change that no end decides once its `expires_at` is more than 24 hours past. Past the room of the changes, it keeps the oldest `asked_at` first, and past the room of the ends, it keeps ahead of the others the `approved` ends of changes that the head this device followed at the first read that listed them did not hold, which this device verified on its own chain after the ask, only 1 of them for each distinct change, which is the changes with the same `action`, `agent`, `as` and `server`, and for `ca_server` the same relay key however its line is spelled, whatever their `on` and `ttl_s`, the one asked first and then the lowest `id`, so that copies of 1 ask under new IDs, or with each set of the targets that 1 head's grants give, don't outrank older ends, and drops the oldest of each first. The key leaves out `session_key`, which is the service's word, so that copies with new keys can't outrank older ends either. That read's head is the earliest that the device knows of the version that it followed at `asked_at`. Every other end ranks with the service's, whose times are its word, and that includes an `approved` end of a change that the head already held when the service first listed it (rule 13's `held`), because a service can list a change of what the head holds. Each entry has the change's `id`, `action`, `agent`, `as`, `on`, `ttl_s` and `server` as rule 13 gives them, then `end`, `by`, `device`, `ended_at` and `session_key`.
    `end` is `approved`, `denied` or `expired`, and each end has its own source. The device decides a change's end once, when the change leaves the service's list or passes its `expires_at`, and never again, so a change with an end is never in `waiting` again, whatever the service lists, and a later version that takes the change back leaves the entry `approved`. A change that is missing from a page whose `more` is true may be on a later page, so it is decided only at its `expires_at`. The end is decided by these steps, in this order. An `OWNER_CHANGE_DENIED` row of the service's activity log whose `subject` is the change's `id` (spec/proto.md, "The `ActivityKind` enum") makes it `denied`, whatever the head holds, with the row's time as `ended_at`. Otherwise a verified head that holds the change, as rule 13's `held` reads it, makes it `approved`, with the time of the oldest `POLICY_PUBLISHED` row of that head's version as `ended_at`, or, when the page holds none, the `read_at` of the first read whose verified head held the change, which the device keeps in `owner-changes.json` with the change while it waits, because that read is the earliest time that the device knows of. Otherwise, once this device's clock is past the change's `expires_at`, the end is `expired`, and its `ended_at` is that `expires_at`. A change that meets none of these has no end yet, as when it leaves the list before its `expires_at` with no denial row while the head lacks it, which is also a change that another device approved after this device followed its head: it stays out of `waiting`, and the device decides it on a later read or once it expires. The `ended_at` of `approved` and `denied` is held between `asked_at` and `read_at`, because the times of the service's rows are its word, so a change that the version this device followed at `asked_at` already held is `approved` with `ended_at` `asked_at`. A read whose activity log can't be read decides nothing, prints the document with 1 `tlmaccess:` line on stderr, and leaves its changes to a later read.
    `by` is `device` for an end that an owner device made, `console` for a `denied` that the Console made, which no key signed, and null for `expired`. `device` is the label of the owner device that approved or denied, Go-quoted as rule 4 says, and it is null for `console` and `expired`. For `approved` it is the head's label of the first admin key, in the head's order, whose signature the head carries. For a `denied` by a device it is the head's label of the key whose fingerprint the row's `detail` names after `by ` (spec/proto.md, "The `ActivityKind` enum"), and null when the head has no key with that fingerprint. `ended_at` is in rule 6's form. `session_key` is the fingerprint of the key that signed in the Console session that denied, in rule 13's form, for `by` `console`, and null otherwise.
    A `denied` entry is the service's word, which no signature backs, and the app shows it as that. An `approved` entry is what this device verified on its own chain. A change that is still in `waiting`, whether `held` is true or not, is not in `answered`, so the same change is never in both lists.
    The app's words are these, where DEVICE is `device` and SESSION_KEY is `session_key`. `approved`: "Approved on DEVICE." `denied` by a device: "Denied on DEVICE." `denied` by the Console: "The Console denied this, from the session signed in by SESSION_KEY." `expired`: "Nobody answered this, and it expired." When `device` is this device's own label, the app says "Approved on this device." and "Denied on this device."

## `tlmaccess approve o-… --json` and `tlmaccess deny o-… --json`

These are the owner's answer on this device to an owner change that a Console session asked for (`pending --json`, rule
13), for the Tilism Access app. ID is the entry's `id`. The Mac app runs both as a child process, and the iPhone app runs both in
a call (`TilismCall`), where the admin key signs through the call's callback with `--key admin`, as in `publish --json`'s
step 5. Neither asks a question. The terminal's `tlmaccess approve r-…` and `tlmaccess deny r-…`, which answer an agent's
request, are not part of this section. There is no action `agent_add`: the Console's Add agent opens the app's Add agent
sheet by a deep link, and the sheet runs `agent add --json` (that section).

`approve` goes in these steps.

1. It holds the flags to their rules before it opens anything: `--json` is given, and ID is `o-` and the 32 lower-case
   hexadecimal digits. Otherwise it is exit 2.
2. Under the owner lock, it reads the change by ID from the coordination service and follows the head as step 2 of
   `publish --json` does. The service gives the change's fields whether or not it still lists the change as waiting.
3. It holds the change to that verified head, in this order. First, a head that already holds the change ends the run
   at `already`, at exit 0, with nothing signed or sent, which is `held` of `pending --json`, whether or not the
   service still lists the change as waiting. So a rerun after exit 0 ends at `already` (rule 3), and so does an
   answer from another device that this device's head has followed. Next, a change that the service knows nothing of,
   or lists as no longer waiting, is the stop `not-found`, and a change past its `expires_at` by this device's clock,
   or that the service lists as expired, is the stop `expired`. Then an `access_give` names an agent that the head
   holds, or the stop is `no-agent`, which only `access_give` meets. It names in `as` an account that the head has, or
   the stop is `no-role`, which only `access_give` meets. Every server's name in its `on` is a server of the head, or
   the stop is `no-host`, which only `access_give` meets, while `tag:T` and `*` are read as policy.yaml reads them. An
   `agent_remove` or an `access_take` ends at `already` when what it takes is gone, by the first check. An
   `access_take` whose exact grants the head holds for some of its targets and not others takes the ones that it
   holds, and is `already` only when it holds none. Last, an `access_take` whose exact grant the head has, while
   another grant still gives the agent that account on those servers, is the stop `still-covered`, because taking it
   would change nothing. And a `ca_server` is the stop `ca-host`, because `tlmaccess ca host` signs the CA key and the
   relay key that its own install reads on the server, and the change carries only the service's word for them, so
   the CLI can't build a CA move from it. Every stop signs and publishes nothing.
4. When no pair that an earlier run of this same ID kept is in the pending file, while anything is staged,
   policy.yaml's own edits included, the run ends at exit 3 with `waiting_for` `["other-changes"]` and the staged
   changes in `changes`, before it writes or signs anything, as step 3 of `publish --json` does. The app has the owner
   publish or drop those changes and then approves again. A pair that an earlier run of this ID kept (step 5) is sent
   first, as step 4 of `publish --json` sends a kept pair, and it is not another change.
5. It builds the change from the verified head and the change's fields, writes it into policy.yaml so that the next
   publish keeps it, and publishes it as `publish --json --change policy-edit` does, by that form's steps 4 to 7. The
   helper's prompt, rendered from the decoder's diff, is where the owner reads the change, and it is the 1 approval of
   the whole answer. A publish that does not happen restores policy.yaml, except when `publish --json` keeps the pair
   (`co-signers`, or a call that failed), because the kept pair is then the source of the next publish.

The document is `publish --json`'s document, with its rules, waits and reruns, and with 4 more keys: `id`, which is ID,
`end`, which is `already` or null, `stop`, which is null unless the run stopped, and `covered_by`. `covered_by` is null
unless the stop is `still-covered`, and then it is the target of the other grant that still gives the access (a
server's name, `tag:T` or `*`, as policy.yaml writes it), Go-quoted as `pending --json`'s rule 4 says. When more than 1
other grant gives it, `covered_by` is the first of them in policy.yaml's order. A published change has `changes`
`[{"change_id": "policy-edit", "kind": "policy-edit", "label": null, "threshold": null}]`. The document of a change
that the head already held:

```json
{
  "v": 1,
  "id": "o-00112233445566778899aabbccddeeff",
  "changes": [],
  "policy": null,
  "posted_to": [],
  "refused": [],
  "waiting_for": [],
  "end": "already",
  "stop": null,
  "covered_by": null
}
```

The document of an `access_give` whose agent the head no longer holds:

```json
{
  "v": 1,
  "id": "o-00112233445566778899aabbccddeeff",
  "changes": [],
  "policy": null,
  "posted_to": [],
  "refused": [],
  "waiting_for": [],
  "end": null,
  "stop": "no-agent",
  "covered_by": null
}
```

`deny` closes the change at the coordination service under a call token of this device's read key and signs nothing,
so it needs no approval. Its document holds `v`, `id`, `end` and `stop`, and a change that the service already lists as
denied, as after an answer that was lost, is `denied` again:

```json
{"v": 1, "id": "o-00112233445566778899aabbccddeeff", "end": "denied", "stop": null}
```

The rules, each of which holds for version 1 of both documents:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and so is a new id of an `end` or a
   `stop`. A reader refuses a `v` that it doesn't know. Every key is always present.
2. Exit 0 is a change that `approve` published or found held (`already`), or that `deny` denied. Exit 3 is a wait of
   `publish --json`'s rule 6, or the end `revocation-held`: an `agent_remove` whose policy was published, with
   `waiting_for` empty, or waits for the other admin keys, with `co-signers` in it, while the agent's revocation is
   signed and held on this device because the service gave its post no verdict, and the next publish or `tlmaccess host
   push` sends it (exit 3). The end's words and its `tlmaccess:` line on stderr are chosen by
   `waiting_for`. An `agent_remove` signs and posts its revocation only after the owner's approval. A revocation
   that then fails in any other way drops the signed policy and restores policy.yaml when the owner's signer can sign
   that version again, so the stop `other` leaves nothing changed. Under a signer that keeps a baseline, or beside
   another admin key's signature, the signed policy and policy.yaml are kept, and the stop `other` names a rerun of
   `approve`, which posts the revocation before it sends the policy. Every other run that sends, drops or cancels that
   policy, `publish --json`, `tlmaccess publish` and `tlmaccess change cancel` among them, posts or holds the revocation first
   on a head that still gives the agent the key whose removal the owner approved, and says so in 1 `tlmaccess:` line on
   stderr. A
   revocation that was posted or held before a wait for `head-moved`, or before a send that
   failed, is said in 1 `tlmaccess:` line on stderr, posted or held on this device. Exit 1 is a stop, which prints the
   document with `stop` set and its reason in 1 `tlmaccess:` line on stderr, and every exit 1 of `publish --json`'s
   rule 7 is the stop `other` here. `approve`'s stops are
   `not-found`, `expired`, `no-agent`, `no-role` and `no-host`, which only `access_give` meets, `still-covered`,
   `ca-host` and `other`, and `deny`'s are `expired`, `not-found` and `other`, so `deny` of a `ca_server` closes it
   as it closes any other change. Exit 2 is a flag that breaks step 1 and prints nothing on stdout. Exit 75 and 77 are as for `pending --json` (its rule 9).
3. A rerun of `approve` after exit 0 ends at `already`, because the head holds the change, and after a wait it goes on
   as `publish --json`'s rule 8 says.
4. Neither document is yet the output of a built command, and the build of the owner changes adds the test that compares
   each example to what its command prints.

The ids and the words that the app shows are these. `already`: "Your policy already has this change. Nothing was
signed." `revocation-held`, where AGENT is the entry's `agent` in `pending --json`, Go-quoted as its rule 4 says, with
`waiting_for` empty: "AGENT is removed from your policy. Its revocation is saved on this device and will be sent the
next time you publish." With `co-signers` in `waiting_for`: "AGENT will be removed from your policy once your other
admin keys sign. Its revocation is saved on this device and will be sent then."
`denied`: "Declined. Nothing changed." `no-agent`, of an `access_give`: "That agent isn't in your policy any
more, so nothing changed." `no-role`, of an `access_give`: "That account isn't in your policy, so nothing changed."
`no-host`, of an `access_give`: "A server that this change names isn't in your policy, so nothing changed."
`still-covered`, where GRANT is `covered_by` and AGENT is the entry's `agent` in `pending --json`, both Go-quoted as
its rule 4 says: "A grant on GRANT still gives AGENT that access, so taking it would change nothing. Take that grant
away instead." `ca-host`, where SERVER is the entry's `server` in `pending --json`: "Making SERVER the CA needs the
CA's keys from SERVER itself. Run tlmaccess ca host SERVER on this device." `expired`: "This request from the Console
expired. Ask again from the Console." `not-found`: "This request isn't waiting any more. It may have been answered on
another device." `other`: "Something went wrong, and nothing more changed. Try again." The waits take the words of
`agent add --json`'s same waits, and the app approves again only when the owner asks. `other-changes`: "Publish or
drop your other changes first, then approve this change again." `co-signers`: "This change waits for your other admin
keys to sign." `head-moved`: "Your policy changed on another device. Approve this change again." The other waits of
`publish --json` keep that section's handling.

## `tlmaccess key list --json`

This is what this device's local state says of its account and its keys, for a program that shows it, such as the Tilism Access app. It
reads only public facts, which are the account's tenant, service URL and pin, the fingerprint of the read key, the
`admin_threshold` of the head that this device stored, and each admin key's label, kind, fingerprint, last check, whether a
published policy holds it and, for a security key, whether its handle document is uploaded. It never holds a key file, the
read key, a passphrase, a token or what a key's signer needs, and it is never what a decision is made from. The app reads
`admin_threshold` before it offers the move of `key add`'s exec form, which refuses a head whose threshold is above 1 (the
next section), and `handle_uploaded` to know which security key still needs `tlmaccess key upload-handle`.

The full document, from a published device whose state holds a key `mac` in the Secure Enclave, the backup key `backup-1` and a
key `phone` that `tlmaccess key add --pub` staged for another device:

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

From the build of `key add`'s app forms on (#421, #1128), the document gains `admin_threshold` and `handle_uploaded`, which
were added within version 1 (rule 9), and the 2 documents above are:

```
{
  "v": 1,
  "set_up": true,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "service": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "read_key": {"fingerprint": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q"},
  "admin_threshold": 1,
  "admin_keys": [
    {"label": "mac", "kind": "se", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs", "last_check": "2026-11-17T09:30:00Z", "published": true, "handle_uploaded": null},
    {"label": "backup-1", "kind": "sk", "fingerprint": "SHA256:NcKPfqzVsQqfON4VscEDYyaPCHL8jrqeX7RgV06KS8E", "last_check": null, "published": true, "handle_uploaded": true},
    {"label": "phone", "kind": "device", "fingerprint": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI", "last_check": null, "published": false, "handle_uploaded": null}
  ]
}
```

```
{"v": 1, "set_up": false, "account": null, "read_key": null, "admin_threshold": null, "admin_keys": []}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present. `account` is null when the state names no account, which is a device that waits for its account token, `read_key` is null when the state records none, `admin_threshold` is null when the state stores no head, which is a device that has published no policy and follows none, `last_check` is null for a key that was never checked, `handle_uploaded` is null for every kind but `sk`, and `admin_keys` is `[]` only when `set_up` is false.
3. `set_up` is false exactly when the text form of `tlmaccess key list` says "this machine has no admin keys", and the command then exits 0 with the document above.
4. Every text field is a plain JSON string that holds the text that the text form prints, and neither form quotes it, because each is in a grammar with no character to escape: `label` is an account name (spec/policydoc.md, "Grammars"), `kind` is one of `software`, `sk`, `se`, `recovery` and `device`, `tenant` is a lower-case UUID, `service` is a service URL (spec/policydoc.md, "The services object") and `pin` is `sha256:` or `ca-sha256:` and 64 lower-case hex digits. A state that holds anything else is exit 1, so that a reader never sees it.
5. `kind` `device` is another owner device's key, `recovery` is the offline recovery key, and the other kinds are held on this device. `fingerprint` is the SHA256 form that `ssh-keygen -l` prints. `last_check` is RFC 3339 in UTC to the second. `published` is true when a published policy holds the key, and false for a key that waits for the next publish. `admin_threshold` is the `admin_threshold` of the head that this device stored, as a JSON integer, and a staged `tlmaccess key require N` does not change it until a publish carries it. `handle_uploaded`, for a key of kind `sk`, is true when this device recorded that the coordination service holds the key's handle document, which is a `tlmaccess key upload-handle LABEL` that ended at exit 0, and false otherwise, a document that an earlier run signed and could not send included.
6. The command reads this device's owner state and nothing else. It takes no lock, makes no network call and runs no signer or helper, so what it prints is what this device last recorded and not what the coordination service holds now.
7. Exit 0 prints the document, and any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr.
8. The `json` examples in this section are real output, because a test of the CLI compares each to what `key list --json` prints. The 2 examples fenced without `json` are what the build of #421 and #1128 prints, and that build makes them the `json` examples in place of the 2 before them, whose test then compares them the same way.
9. `admin_threshold` and `handle_uploaded` were added within version 1, which holds because each is a new key and no key, type or meaning of the ones before them changes, and the app reads the document of the CLI that it bundles, which holds both.

## `tlmaccess key add LABEL --pub FILE --handle FILE --json` and `tlmaccess key add LABEL --signer-cmd CMD --pub FILE --json`

These are the 2 forms by which the Tilism Access app adds an admin key to a device that has its owner state, for a program that
shows what was added. Neither form signs a policy or publishes. A key that the head does not hold is staged, and the next
`tlmaccess publish` carries it into the policy, as it carries every key that `tlmaccess key add` stages, the account's first
publish included. The app publishes it with `tlmaccess publish --json --change ID`, where ID is the document's `change_id`,
and the account's first publish with `tlmaccess publish --json` (that section). Every key that the app adds is kind `sk` for
a security key, and the kind that the exec signer declares for the Mac's own key. `--json` is required, because the forms
are the app's, and the terminal's form stays `tlmaccess key add LABEL [--pub FILE]`. Both forms take the owner lock and call
no service. While a signed change waits, for the coordination service or for more of the head's admin keys, where `tlmaccess
key add` and `tlmaccess key require` refuse, each form adds nothing and ends at exit 3 with the document of `pending-change`
(rule 3), and the app tells the owner to finish that change with `tlmaccess publish` or to cancel it with `tlmaccess change
cancel`, and then runs the form again. That wait comes after LABEL's label rule and before the run reads anything else,
the files of the flags and the key that the state holds under LABEL included, rerun or not. v0.2 takes no `--replace`:
from the build of #1128 on, a run of `tlmaccess key add` that passes it is a usage error at exit 2, and its 1 `tlmaccess:`
line says that `tlmaccess key add LABEL --signer-cmd CMD --pub FILE` moves this device's signing with no flag and that
`tlmaccess key remove OLD` then removes the old key.

The security key form stages a security key that the app enrolled. `--pub FILE` holds its public line and `--handle FILE`
the key file that ssh-keygen wrote for it, which is its handle. `--handle` comes with `--pub`, and never with
`--signer-cmd`. The run asks nothing through askpass, takes no touch and runs no signer, so it records no key check. It
goes in these steps, and a step that refuses ends the run with nothing written.

1. It holds LABEL to the label rule of every admin key, the file of `--pub` to 1 key line of type
   `sk-ecdsa-sha2-nistp256@openssh.com`, and the file of `--handle` to rules 3 to 6 of spec/policydoc.md, "The rules of
   the key handle document", as the `handle` of a document whose `key` is that line. The limit of 8,192 bytes counts the
   handle as the document writes it, where each LF is the 2 bytes `\n`, so the run holds the file's length plus its number
   of LFs to 8,192. It reads at most 8,193 bytes of the file, so a longer one is refused for its length and never read
   whole. It is exactly the text that ssh-keygen writes (rule 4), its bytes are an `aes256-ctr` and `bcrypt` file of at
   least 16 rounds that holds 1 key (rule 5), and the key that it embeds is the key of `--pub` by wire bytes (rule 6). A
   key that the state holds already under another label, or as this device's read key, is refused.
2. It writes the handle to `keys/LABEL` in the owner state at mode 0600, and the key line in its 1 spelling to
   `keys/LABEL.pub` at mode 0644, which are the names and the modes of the files that ssh-keygen writes for the terminal's
   key step, which links them there. A file at either name that holds other bytes is refused and never replaced, and one
   with the same bytes, which a run that stopped before its save left, is kept. Then it saves the key with kind `sk`,
   storage `sk` and a security key signer on that handle, so the app may delete its own files once the run exits 0.

The key signs for the first time at the account's first publish, when no policy is published yet. That publish has the key
sign its key list, as spec/policydoc.md's rules of the key list require of every admin key that the publishing device can
sign with. After the first publish, the key that signs here signs the publish that carries the new key, as for any staged
key, and the new key signs no list in it. `tlmaccess key upload-handle LABEL --json` then has the key sign the head's key
list, as a `PublishPolicy` of the same policy whose list gains a signer, so that a key added after the first publish can
start a recovery too, and in the same run has it sign its handle document and uploads that. A security key's handle is
asked its passphrase as OpenSSH asks, through the `SSH_ASKPASS` program with the prompt as its 1 argument, and the key
takes a touch for each signature.

The exec form adds the Mac app's key, and moves this device's signing onto it. `--signer-cmd CMD` is the app's signer
helper, which holds the Mac's own key, and `--pub FILE` holds that key's public line. `--signer-cmd` comes with `--pub`.
The app runs it on the CLI's own owner state, because a CLI that signs through the app's helper is a front end of the
app's device (spec/pairing.md, "The pin") and the 2 keep 1 state. The run is a move when this device signs with another
admin key, OLD, which is the `device` of this device's read key in the head that this device stored, and that head lacks
the helper's key. The state then records LABEL as taking over this device's signing from OLD, which is the staged move, and the next `tlmaccess publish`, or in the app `tlmaccess publish --json`, carries it
as the move (below). Otherwise the run is a plain add, which records no OLD, and the next publish carries LABEL as it
carries any staged key, through `sign-publish` once a policy is published. It goes in these steps, and a step that
refuses ends the run with nothing written.

1. It holds the flags to their rules before any key is opened: LABEL to the label rule of every admin key, and the file
   of `--pub` to 1 `ecdsa-sha2-nistp256` key line, which is what an app's signer holds. A key that the state holds
   already under another label, or as this device's read key, is refused. A move is refused, against the head that this
   device stored, when that head's `admin_threshold` is above 1, while `tlmaccess key revoke` is revoking OLD, and while
   another staged key takes over this device's signing from OLD.
2. It pins the helper to the line of `--pub` before the helper first runs, so that a helper that answers `pub` with another
   key is refused, and has the helper sign a key check, as the key step of `init owner --signer-cmd` does. The helper
   takes the touch. `storage` is what the helper declares, and the key's kind is that storage.
3. It saves the key, staged, with the exec signer, and in a move the record that LABEL takes over this device's signing
   from OLD, in 1 write of state.json. Once the state holds an exec key of this device, the CLI makes no seal key for the
   device, because a helper holds its own device's seal key (spec/signer.md, "`seal-pub` and `open-seal`").

From the build of #1128 on, the move is the publish that carries the staged move, by `tlmaccess`'s steps 1 to 6. It needs a signer call that the spec does not define yet. It adds LABEL as an admin key with the helper's key, and moves this device's read
key's `device` from OLD to LABEL, with its key and its `seal_key` as the head has them, because a read key's device is the
label of an admin key. It drops no key, so OLD stays an admin key of the account, and it keeps every other admin key, read
key and recovery key, the threshold and `console_url`, with no other edit of the policy apart from `expires`, which every
publish sets. The publish changes the admin keys and the read keys, so check 5 of spec/policydoc.md holds it to count 1,
which needs the head's `admin_threshold` of the head's admin keys, and to count 3, which needs the policy's own
`admin_threshold` of the admin keys that it names. OLD meets both at an `admin_threshold` of 1, because the policy keeps it,
and the helper's signature joins OLD's so that the helper takes its first baseline from the publish that adds its key. The
pair goes out with no grants document, no host-key document, no login certificate and no dropped keys' records, because it
drops no key and OLD still enrols every server.

The publish first calls the helper's `follow` with no entries and takes the answer as step 1 of that section says, with
this test of a move that landed: the head holds the helper's key as the admin key LABEL and a read key whose `device` is
LABEL. A head that passes it goes to step 6. On `policy none` with a head that passes it, the run finishes the move by
step 6, and says that the helper's key signs no later publish until a recovery on this device (`tlmaccess init --recover`)
gives it a baseline. Only then does it refuse, before it signs anything, a verified head whose `admin_threshold` is not 1,
whose line says that the move waits on co-signing (#801) and that a device invite adds the helper's key at any threshold,
a head that lacks OLD, whose line says that another device of the account can invite this one, and a head that holds the
helper's key under any label, whose line names that key's label and says that a drop of that key, which OLD signs alone,
followed by the move again, or a recovery on this device, gives the helper its baseline. When the first `follow` answered
`recovery` at a version whose document in the chain has another hash, or above the head, each of these refusals also names
the helper's `forget-first-publish` with that hash, because a device invite's `read-token` refuses while the helper holds
that baseline. It builds the move publish from its verified head with only the changes above, shows the owner the change,
which is the add of LABEL, and on the owner's yes OLD signs the policy. It sends the move's signer call with exactly 6 chunks,
which are the 4 of the pair, the head's bytes and OLD's signature over the policy, and the helper's 1 approval says that OLD
stays an admin key until the owner removes it. On a framing refusal of that call, and on `unknown command` to `follow` or to
it, the run stops and publishes nothing, and it never signs the move document by document. Its line after
`unknown command` says that the move needs a version of the app that takes it, and that until then the helper's key joins the
account only by a device invite. A refusal of the helper stops the run with the helper's reason. When the helper answers the
signature lines, the run writes the move record in 1 write, and then publishes the pair with OLD's and the helper's
signatures. A refusal of the pair by the coordinator is final: the run lets go of the move record and says that the move is
dead, and that a rerun builds the move anew or that the helper's `forget-first-publish` with the publish's hash clears that
baseline. On any other outcome the run follows the chain to the head again before it signs anything else, and takes
`tlmaccess`'s step 1 as a rerun does, which compares `follow`'s answer with the move record and sends the chain's document at
that version as the first entry when the chain holds it, and never the bytes that it built.

The move record is the bytes of the policy and the key list, OLD's and the helper's signatures over them, and the policy's
version and hash, which state.json keeps apart from the staged move, so that a drop of the staged move clears nothing that
a later run still needs. It serves only the resend rules. A rerun publishes the recorded bytes again, with no new approval,
while `follow` answers `recovery` with their version and hash and the verified head is at the version below, with the hash
that the publish's `previous` names. The record goes once a verified head passes the test of a move that landed, or the
chain's document at its version is the recorded publish, and `follow` no longer answers `recovery` with its version and
hash. It also goes when the publish is dead and the head fails that test. The publish is dead when the chain's document at
its version has another hash, or the one at the version below has a hash other than its `previous`, when the coordinator
refused it, and when, while the verified head is below its version, `follow` answers `policy none`, `anchor`, `recovery`
with another version or hash, or `policy` at a version below its version. The run then says that the move is dead.

In the app, `tlmaccess publish --json` carries the move, alone and in a run of its own, by `tlmaccess`'s steps 1 to 6 above, from
the build of `tlmaccess publish --json` (#1188), and that section's step 3 says what the run does and prints.

Step 6 posts the move's grants documents, and it reads no move record. Any run of any command takes it while state.json
records LABEL as taking over this device's signing from OLD and the verified head holds OLD and LABEL's key as admin keys,
after it has followed the chain and before it signs anything else, `follow` included. For each server whose grants head
at the coordination service holds OLD and lacks LABEL's key, it verifies that grants head under the verified head's admin
keys at that head's `admin_threshold`, and checks that its `tenant` is the verified head's and its `server` is that
server. A delegated grants head is verified through the owner document below its run, as a delegated base is for
`follow`, with each document of the run held to the one before it. The run fetches at most 1,024 documents of a delegated
run, the owner document included, which is the cap that `follow` sets on a request's grants entries, and past it OLD
signs nothing for that server and the run reports it as behind. The document that it posts is the verified head's compile
for the server, with `host_cert_keep` in place of any `host_cert`, which follows that grants head at the next version with
its hash as `previous`, or, for a delegated grants head, has that head's own `version` and `previous` and so replaces it.
OLD alone signs it, and the run posts it. The run posts nothing for a server, and reports it as behind, where the host's
quorum needs more than OLD: when the `admin_threshold` of the document that the compile follows or replaces is not 1, when
the compile's `recovery_keys` differ from that document's as sets by wire form, and when its `admin_threshold` differs
from that document's while that document holds a recovery key. A document that the coordinator refuses, and a server
whose grants head fails the verification or the check or holds neither key, are reported as behind too and let go of
nothing, so the next run tries again. Step 6 posts only on the grants head that the coordinator serves, so a host that
reverted a document of step 6 keeps `tlmaccess key remove OLD` waiting and is named in its stop, and the way out is `tlmaccess
host remove NAME` and then `tlmaccess host add NAME`. A run that can't reach the coordinator skips step 6, says so and goes
on. It signs no host key document again, because OLD is still an admin key and so still enrols every server. In the run
of the move, step 6 then sends the publish whose only change is the moved read key's `seal_key`, through `sign-publish`,
when the helper answers `seal-pub` with a key other than that `seal_key`, and the run reports the move as done.

After the close, the run prints on stderr that OLD is still an admin key, which `tlmaccess key list` shows under its own
label beside LABEL, and that `tlmaccess key remove OLD` removes it once every server meets the test of step 2 of `tlmaccess key remove LABEL --json`, and it names each server that doesn't meet it yet. Every later command prints that notice again
on stderr while its state records the move from OLD and its verified head holds OLD as an admin key. The app never reads that
notice. It learns which servers wait from `hosts` in the exit 3 document of `tlmaccess key remove OLD --json` (the section after
`publish --json`), which it runs while `old_key` names OLD: while a server waits, that run stops at exit 3 and signs nothing beyond
step 6, and once every server meets the test, the helper's 1 approval of the removal's publish is the owner's prompt. The
move removes nothing itself. OLD stays in state.json, under the storage that it had before the move, until `tlmaccess key remove
OLD` drops it, and that command removes it from state.json once a verified head lacks it (spec/signer.md, "Removing the old
key").

The document of the security key form, on a device whose account has published its first policy:

```json
{
  "v": 1,
  "key": {
    "label": "backup-2",
    "pub": "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBM4Urfytbcm9dT1MOPSmAgiJenLKQa4HhrXioKquatNBxZjNFv0Af2cdUY8WXFD6F35mow0Ho0+djWNAHRdCSV4AAAAEc3NoOg==",
    "storage": "sk"
  },
  "replaces": null,
  "old_key": null,
  "published": false,
  "change_id": "k-f25aaa477c7bab897cdcead8169a739d",
  "waiting_for": []
}
```

The document of the exec form's move from `laptop`, before the publish that carries it, from a Mac whose key is held in the
Secure Enclave:

```json
{
  "v": 1,
  "key": {
    "label": "mac",
    "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=",
    "storage": "se"
  },
  "replaces": null,
  "old_key": "laptop",
  "published": false,
  "change_id": "k-1da702ad51c162363053bd5cfe9fcfc9",
  "waiting_for": []
}
```

The document of either form while a signed change waits:

```json
{"v": 1, "key": null, "replaces": null, "old_key": null, "published": false, "change_id": null, "waiting_for": ["pending-change"]}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, and `waiting_for` is `[]` when nothing is waited for. `key` is the key that the state holds under LABEL, as the key step's document spells it: `pub` is the key line in its 1 spelling, and `storage` is `sk` in the security key form and what the helper declared in the exec form, `software`, `sk` or `se`. The kind that the policy gets is `storage` in both forms. At `pending-change`, `key`, `replaces`, `old_key` and `change_id` are null and `published` is false, because the run reads no file and no key of the state then. `change_id` is the `change_id` of the staged change that carries `key`, kind `key-add` or, in a move, `key-move` (the section of `publish --json`), which is `k-` and the first 32 lower-case hexadecimal digits of the SHA-256 of the key's wire bytes, and which `publish --json --change` takes. It is the same on every rerun while the key is staged, and null when the run staged nothing: at `pending-change`, for a key that the state holds before the account's first publish, which stages nothing because the first policy carries every key that the state holds, and once a published policy holds the key, `published` true. It is from the build of `tlmaccess publish --json` (#1188), or of these forms when that comes first (rule 8).
3. `replaces` is always null, because v0.2 takes no `--replace`, and it stays in the document so that a reader that decodes its exact keys reads every document of both forms. `old_key` is where this document records a move, and `replaces` never does. `old_key` is OLD, the label of the admin key that this device signed with before the move, while the state records LABEL as taking over this device's signing from OLD and the head that this device verified last holds OLD as an admin key, and null otherwise, which is the security key form, a plain add of the exec form, the `pending-change` wait and a run once a verified head lacks OLD, as after `tlmaccess key remove OLD` lands. `published` is false while the key waits for a publish, and true once a published policy holds it, as in `key list --json`. `label`, `replaces` and `old_key` are account names (spec/policydoc.md, "Grammars"), so each is a plain JSON string. `waiting_for` holds at most 1 value, `pending-change`, which is a signed change that waits, for the coordination service or for more of the head's admin keys, so the run added nothing, and a reader treats a value that it doesn't know as still waiting.
4. Exit 0 prints the document of a key that the state holds, and exit 3 prints the document of `pending-change`. Exit 75 prints nothing on stdout and the lock's `tlmaccess:` line on stderr, and means that another tlmaccess command holds the lock and that nothing was done, so the app tries again. Exit 2 is a flag that breaks its rule, `--replace` in either form included. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr, and nothing was saved. A move at a head whose `admin_threshold` is above 1 is such an exit 1, which the app avoids by reading `admin_threshold` from `key list --json`. Beside the document of exit 0, stderr can hold the notice of `tlmaccess key remove OLD` (the move, above), and the app reads `old_key`, and `hosts` of `key remove --json`, and never that line.
5. A rerun whose LABEL the state holds with the line of `--pub`, and with the same handle in the security key form, prints the document from the state, runs no helper, asks nothing and writes nothing. The wait while a signed change waits comes first, so a rerun then is exit 3 at `pending-change` too, and the app has the owner finish or cancel that change before it runs the form again. While `status --json`'s `removing` is set (its rule 15), the change may be the removal's kept pair or, once that pair has landed, another change, which the app can't tell apart, so it has the owner finish the removal first, which `removing` offers, and never cancel then, because a cancel of the removal's pair doesn't end a removal (`key revoke --json`, rule 5), and the removal's run reaches the way on of another change's pair itself (that section, step 5 and `kept-change`). Once the move publish has landed, a rerun prints the document with `published` true and `old_key` OLD, and with `old_key` null once a verified head lacks OLD. A LABEL that the state holds with another key, handle or signer is refused.
6. It never holds a passphrase, a private key, a token or the handle. `pub` is the public line of the key.
7. The examples in this section are real output, because a test of the CLI compares each to what `key add --json` prints, from the build of these forms on (#421, #1128).
8. `old_key` and `change_id` are in version 1, and `replaces` keeps its key and its type, which holds because no build prints this document before the build of these forms (#421, #1128), so no reader has read a document without `old_key` or with `replaces` set. That build prints `change_id` by rule 2 whether or not `tlmaccess publish --json` (#1188) is built yet, because rule 2 needs nothing but the state.

## `tlmaccess key upload-handle LABEL --json`

This is what the upload of a security key's handle document did, for the Tilism Access app, which runs it once the publish that
carries the key has landed. The handle document is spec/policydoc.md's "The key handle document", and the key signs its own
document, which rule 1 allows, so the run also proves that the owner can open the handle before it is a way back in. It
needs no terminal. It goes in these steps, and a step that refuses ends the run with nothing on stdout.

1. It holds LABEL to the label rule of every admin key, and refuses unless the state holds LABEL as a security key of this
   device of type `sk-ecdsa-sha2-nistp256@openssh.com` with its handle at `keys/LABEL`, which it holds to rules 3 to 6 of
   "The rules of the key handle document" against the key, as `key add --handle` does.
2. It follows the head, as `tlmaccess publish` does, with read tokens that this device's read key signs. A head that gives
   LABEL to another key is refused. A head that holds no admin key under LABEL with the key's wire encoding, which is rule
   7's check, ends the run at exit 3 with `waiting_for` `["publish"]`, and nothing is signed or sent.
3. It has the key sign the head's key list (spec/policydoc.md, "The rules of the key list"). It asks `ListKeyLists`
   (spec/proto.md) under a read token that this device's read key signs, and when the key's entry verifies under the key
   in the namespace `tlmaccess-keylist` and its `tenant` and `policy` are the head's, the key has signed the list and the
   run goes to step 4. Otherwise it sends a list signature of LABEL that an earlier run saved for this key and this head,
   or else builds the list from the head, as a signer must, has the key sign it, verifies the signature under the key and
   saves it in the owner state. It sends the signature as a `PublishPolicy` of the head's signed policy whose list gains
   the key's signature, under a call token that this device's read key signs. `UPLOAD_VERDICT_STORED` and
   `UPLOAD_VERDICT_DUPLICATE` mean that the service holds the list, and the run drops the saved signature and goes on. A
   refusal is exit 1 and drops the saved signature, and a call that fails is exit 1 and keeps it.
4. When the state holds a signed handle document of LABEL that an earlier run saved, for this key, this handle and the
   head's tenant, it goes to step 6 with that document.
5. It builds the document, whose `handle` is the text of `keys/LABEL`, `key` the key line, `label` LABEL, `tenant` the
   head's and `ts` this device's clock in Unix seconds, and holds it to the document's limit of 12,288 bytes. It has the key
   sign it in the namespace `tlmaccess-key-handle`, which asks the handle's passphrase and takes a touch as `key add`
   says, verifies the signature under the key, and saves the signed document in the owner state.
6. It uploads the document with `PutKeyHandle` (spec/proto.md), under a call token that this device's read key signs.
   `UPLOAD_VERDICT_STORED` and `UPLOAD_VERDICT_DUPLICATE` end the run at exit 0, and the saved document is then the one
   that this device holds by rule 8. A refusal is exit 1 with the refusal in its `tlmaccess:` line, and the run drops the saved
   document, so a rerun signs a new one. A call that fails keeps it, so a rerun sends the same bytes and asks for no touch.

A run that signs both the list and the document asks the handle's passphrase twice and takes 2 touches, 1 of each for each
signature, because the security key signer loads the handle into a new ssh-agent for every signature
(internal/signer/sk.go). A run that finds the list signed, or a signature or a document that an earlier run saved, asks
only for the signatures that are left.

The document of a run whose upload was stored:

```json
{
  "v": 1,
  "key": {
    "label": "backup-2",
    "pub": "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBM4Urfytbcm9dT1MOPSmAgiJenLKQa4HhrXioKquatNBxZjNFv0Af2cdUY8WXFD6F35mow0Ho0+djWNAHRdCSV4AAAAEc3NoOg==",
    "storage": "sk"
  },
  "signed_at": "2027-01-15T08:00:00Z",
  "waiting_for": []
}
```

The document of a run whose head does not hold the key yet:

```json
{
  "v": 1,
  "key": {
    "label": "backup-2",
    "pub": "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBM4Urfytbcm9dT1MOPSmAgiJenLKQa4HhrXioKquatNBxZjNFv0Af2cdUY8WXFD6F35mow0Ho0+djWNAHRdCSV4AAAAEc3NoOg==",
    "storage": "sk"
  },
  "signed_at": null,
  "waiting_for": ["publish"]
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, and `waiting_for` is `[]` when nothing is waited for. `key` is as in `key add --json`, rule 2, with `storage` `sk`.
3. `signed_at` is the `ts` of the document that the coordination service holds from this device, in RFC 3339 and UTC to the second, and null when the run uploaded none. `waiting_for` holds at most 1 value, `publish`, which is a head that does not hold the key yet, and a reader treats a value that it doesn't know as still waiting.
4. Exit 0, which is a document that the service holds, and exit 3, which is a key that waits for a publish, print the document. Exit 75 and 77 are as for `pending --json`. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr.
5. A rerun after exit 0 finds the head's list signed by the key through `ListKeyLists` and sends the saved document again, which the service answers `UPLOAD_VERDICT_DUPLICATE`, so it prints the same document and asks for no passphrase and no touch. A rerun once a later publish has moved the head has the key sign that head's list, which asks 1 passphrase and 1 touch. A rerun after a call that failed sends what that run saved and signs only what it did not save. A rerun after exit 3 follows the head again.
6. It never holds a passphrase, a private key, a token or the handle.
7. The examples in this section are real output, because a test of the CLI compares each to what `key upload-handle --json` prints, from the build of this form on (#421).

## `tlmaccess key drop LABEL --json`

This is what the drop of a staged key did, for the Tilism Access app, which runs it with no terminal when the owner declines the
approval of the publish that would carry the key, so that the next publish of anything does not carry it. It drops only a
key that no published policy holds. It takes the owner lock, reads the owner state and the head that this device stored,
and calls no service and runs no signer.

The run holds LABEL to the label rule of every admin key, and refuses while a signed policy waits, as `key add` does,
because that policy may hold the key, and `tlmaccess change cancel` drops that policy first. It refuses a key that the stored
head holds, which `tlmaccess key revoke` takes out, and the owner key and the 2 recovery keys that the setup saved. Otherwise
it removes the key from state.json in 1 write, with the staged move that names it when it is a move's LABEL, so the
move's OLD stays and keeps signing as this device's key. The move record that a publish of the move wrote stays, as `key
add`'s exec form says, so that a later run can still resend it or let it go. For a key that `key add --handle` staged it then
removes `keys/LABEL` and `keys/LABEL.pub`, which that form wrote. A removal that fails leaves the key dropped and the file
behind, and the run exits 1 with the file's path in its `tlmaccess:` line. A rerun finds no key under LABEL and removes nothing,
so the file stays, and a later `key add --handle` under LABEL keeps it only when it holds the same bytes, as that form's step
2 says. It removes no file of the app's.

The document of a run that dropped the security key `backup-2`:

```json
{
  "v": 1,
  "key": {
    "label": "backup-2",
    "pub": "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBM4Urfytbcm9dT1MOPSmAgiJenLKQa4HhrXioKquatNBxZjNFv0Af2cdUY8WXFD6F35mow0Ho0+djWNAHRdCSV4AAAAEc3NoOg==",
    "storage": "sk"
  },
  "change_id": "k-f25aaa477c7bab897cdcead8169a739d"
}
```

The document of a run that found no key under LABEL:

```json
{"v": 1, "key": null, "change_id": null}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present. `key` is the key that the run dropped, as in `key add --json`, rule 2, and null when the state holds no key under LABEL, which is what a rerun after a drop finds. `change_id` is the `change_id` that the dropped key's staged change had, as `key add --json` gave it (its rule 2), so that the app ends the change whose approval the owner declined, and null when `key` is null and for a key that the run dropped before the account's first publish, which no change named. It is from the build of `tlmaccess publish --json` (#1188), or of this form when that comes first, and it is in version 1 because no build prints this document before the build of this form (#421).
3. Exit 0 prints the document. Exit 75 is as for `key add --json`. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr. It means that nothing was dropped, except an exit 1 whose line names `keys/LABEL` or `keys/LABEL.pub`, which comes after the key was dropped and left that file behind. The app reruns the form to tell the 2 apart, because a rerun prints `key` null once the key is dropped.
4. It never holds a passphrase, a private key or a token.
5. The examples in this section are real output, because a test of the CLI compares each to what `key drop --json` prints, from the build of this form on (#421).

## `tlmaccess key unlock --json`

This is how the Tilism Access app unlocks this device's read key with no terminal, when a form of the app exited 77 because the
key sits under a passphrase and no holder runs. The app runs `tlmaccess key unlock --json` with `SSH_ASKPASS` set to its dialog's
program, and then runs the form that exited 77 again. It is the run of `tlmaccess key unlock` that a person types, through the same
open of the read key, and it changes no state file, takes no lock and calls no service. A holder that keeps the key unlocked
stays running after the command ends, in a session of its own, until the user logs out or the computer restarts (`until`).

The read key's passphrase is asked as Tilism Access asks any passphrase: on the terminal when stdin is one, and otherwise from the
`SSH_ASKPASS` program, with the prompt as its 1 argument. The prompt is `Enter the passphrase of this device's read key: ` and
it ends with a space. A passphrase that does not open the key, or an empty one, is asked again, up to 3 tries, and the prompt of a
retry has the line `That passphrase does not open this device's read key.` before it. After the third, the run stops at
`wrong-passphrase`. An askpass program that fails, as one does when the person cancels, ends the run at the first try, at
`cancelled`. A holder that is already running, and a device whose key sits in a keyring, in systemd-creds or in a signer helper,
ask nothing.

The document of a run that opened the key and started its holder:

```json
{"v": 1, "outcome": "unlocked", "until": "logout", "stop": null}
```

The document of a run that found the holder running:

```json
{"v": 1, "outcome": "already", "until": "logout", "stop": null}
```

The document of a run on a device whose key needs no unlock:

```json
{"v": 1, "outcome": "not-needed", "until": null, "stop": null}
```

The document of a run whose passphrase was wrong 3 times:

```json
{"v": 1, "outcome": null, "until": null, "stop": "wrong-passphrase"}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, and exactly 1 of `outcome` and `stop` is set. `outcome` is `unlocked` for a key that this run opened and whose holder it started, `already` for a key whose holder was running, so that nothing was asked, and `not-needed` for a key that nothing here unlocks, which a keyring, systemd-creds or a signer helper keeps. After `unlocked` and `already`, and only then, the key is unlocked for every command of this device's user until the holder ends.
3. `until` is when the holder ends: `logout` when the user logs out, and `restart` when the computer restarts, and null for `not-needed`. A reader shows a word that it doesn't know as no end that it can name.
4. `stop` is null for an outcome, and otherwise 1 of 3 words, each of which means that the key is still locked: `wrong-passphrase` is a passphrase that did not open the key in 3 tries, `cancelled` is an askpass program that failed or answered nothing, and `holder-failed` is a key that opened but whose holder did not start, which leaves no holder and no key in memory, so that every command would ask again. The app shows the owner its own words for the stop, and may run the form again.
5. Exit 0 prints the document of an outcome. Exit 3 prints the document of a stop and 1 `tlmaccess:` line on stderr. Exit 77 prints nothing on stdout and 1 `tlmaccess:` line on stderr, and means that nothing here can ask for the passphrase, which is no terminal and no `SSH_ASKPASS` program. Exit 2 is an argument, which the form does not take. Exit 75 does not happen, because the form takes no lock. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr: a read key file that is gone or does not match the state, and a state that can't be read.
6. It never holds a passphrase, a private key or a token, and the passphrase is in no `tlmaccess:` line.
7. The examples in this section are real output, because a test of the CLI compares each to what `key unlock --json` prints (#1836).

## `tlmaccess publish --json [--change ID]`

This is what a publish did, for the Tilism Access app, which publishes each change that the owner makes in it alone, behind that
change's 1 approval, and publishes everything that is staged only as its Force publish, which takes an approval too. Every
approval is the signer helper's: `sign-first-publish` at version 1, and above it `sign-publish`, the 1 approval of
`sign-host-certs` and the `sign-publish` after it for a publish that reissues host certificates, or the move's signer call for
a move. The helper renders its prompt from the decoder's diff of what it signs, which is where the owner reads the change,
so the form asks no y/N and needs no terminal, at version 1 and above it. The run takes the owner lock, follows the head
and compiles policy.yaml as `tlmaccess publish` does, and it signs and sends nothing that `tlmaccess publish` would not. `--change
ID` comes only with `--json`, `--republish` beside `--json` is the renewal of the head (below) and never comes with
`--change`, and `--policy-life` is the terminal's, and so is `--drop-refused-records`, which asks the owner to confirm, so a
run that gives either beside `--json`, or `--republish` with `--change`, is exit 2. The terminal's forms stay
`tlmaccess publish` and `tlmaccess publish --republish`. Everything in this section is from the build of `tlmaccess publish --json`
(#1188).

A staged change is 1 of the following, each of which waits for the next publish, and the run finds them in the owner
state, policy.yaml and the verified head before it signs anything of this publish. Its `change_id` is computed from what the state
records, so that it stays the same across reruns while the change is staged, and the documents of `key add --json` and
`key drop --json` name it under the same key.

- `key-add` is an admin key that state.json records as staged, which `key add --json` in either form and `tlmaccess key add
  LABEL [--pub FILE]` stage once a policy is published. Its `change_id` is `k-` and the first 32 lower-case hexadecimal
  digits of the SHA-256 of the key's wire bytes, which is the hash that the key's SHA256 fingerprint spells in base64.
- `key-move` is a staged key that the state records as taking over this device's signing from OLD, which the exec form of
  `key add --json` stages (#1128). Its `change_id` is the key's, as for `key-add`.
- `read-key` is this device's read key while the state records it as staged, as after `init --recover`. Its `change_id` is
  `k-` and the same digits of the read key's wire bytes.
- `key-remove` is a key that `tlmaccess key revoke` marked for the next publish to leave out, an admin key or a read key,
  with the read keys that leave with an admin key. Its `change_id` is `d-` and the same digits of the marked key's wire
  bytes. From the build of `key revoke --json` (P4g) that form marks no key. The terminal's `tlmaccess key revoke`
  (internal/client/publish/keyrevoke.go) marks until P5a builds it on the same kept pair, and `init --recover`'s drops
  are not a removal and keep their own marks. A removal's kept pair carries as
  `key-remove` each admin key of the head that the pair names as `previous` that its policy lacks, and each read key
  that it lacks whose `device` is no such admin key's label, in that head's order and with the same `change_id` (that
  section, step 5).
- `threshold` is the admin threshold that `tlmaccess key require N` saved, while it is not the head's. Its `change_id` is `t-`
  and N in decimal.
- `policy-edit` is a policy that the run would send, compiled from policy.yaml or kept by an earlier run, that differs from
  the head in a field other than `version`, `previous`, `expires`, `admin_keys`, `admin_threshold` and `read_keys`, which
  the head and the state fill. That is an edit of policy.yaml, or a move of the routine CA that `tlmaccess ca host` kept. Its
  `change_id` is `policy-edit`, because a run sends 1 policy, which holds 1 such change.
- `seal-key` is this device's seal key when a publish would add it to this device's read key or replace it there
  (`policy.WithOwnSealKey`), whatever else is staged, as after a move whose helper answers `seal-pub` with a key that the
  head does not hold. Its `change_id` is `seal-key`. It is staged only while the head's `admin_threshold` is 1, for a
  seal key that this CLI holds and for a helper's, because `gainSealKey` refuses it above 1 and a helper signs only a
  pair whose `need` is 1 (spec/signer.md, "`seal-pub` and `open-seal`"). Above 1 no document lists it and no form
  publishes it, so a Force publish never stops on it. The device's seal key then stays unrecorded, the device makes no
  invite, and the run says why on stderr: for a helper's seal key it gives spec/signer.md's advice, that the device
  can't record it until a helper can co-sign a publish that needs more than 1 admin key (access#801) and that a device
  invite of a new key brings that key's seal key in with its join, and for a seal key that this CLI holds, that its
  publish needs the head's threshold of admin keys and waits on co-signing (access#801). A staged `seal-key`, which the
  owner can't drop and which a Force publish takes before every change but a `key-move`, holds back every other staged
  change while the owner declines its approval, because a Force publish asks for that approval again and a run with
  `--change` or `--republish` ends at `other-changes` beside it (step 3), and that is no loop, because the wait ends once
  the owner approves the seal-key publish.

Before the first publish nothing is staged, because the first policy carries every key that the state holds. The account's
first publish is therefore a run with no `--change`, and any `--change` then names no staged change. Such a run records the account's version 1 instead when the coordination service already holds one that this
device's keys made (step 2), which is a first publish whose answer was lost and whose kept pair was then cancelled.

`tlmaccess publish --json --republish` renews the head, which is how the app renews a head that has lapsed (`status --json`,
rule 9), and it is the app's form of `tlmaccess publish --republish`. It needs no staged change. It signs the head's policy
again as the next version with a new `expires` and nothing else changed, with the servers' grants documents, as `tlmaccess
publish --republish` signs them when policy.yaml compiles to the head's own policy. It does so behind the helper's 1
approval, as any publish above version 1 does, and the prompt, from the decoder's diff, says "Nothing differs from the
stored version N.", where N is the head's version. It takes steps 2 and 4 to 7, and in place of step 3, while anything is staged, it ends at
exit 3 with `waiting_for` `["other-changes"]` and every staged change in `changes` before anything of this publish is
signed, as a run with `--change` does. The app then has the owner publish or drop those changes, and any publish of them
renews the head as well, because every publish sets a new `expires`. Before the account's first publish there is no head
to renew, so this form refuses at exit 1, although `tlmaccess publish --republish` there ignores the flag today and makes
the first policy. `head-moved`, `co-signers`, `posted_to`, `refused` and the other rules of this section
hold for it, and at exit 0 `policy` is the new version and `changes` is `[]`. A rerun after exit 0 renews the head again
at the next version, so the app runs the form once for each yes of the owner's. This form is from the build of `tlmaccess
publish --json` (#1188).

The run goes in these steps, and a step that refuses ends the run with nothing on stdout and 1 `tlmaccess:` line on stderr.

1. It holds the flags to their rules before it opens anything: `--json` is given, `--change` at most once and only with
   it, `--republish` never with `--change`, and no `--policy-life` and no `--drop-refused-records`. `--recovery-key FILE`
   and `--recovery-passphrase-file PATH` come only in a call, together and as absolute paths (step 5).
2. Under the owner lock, above version 1, it does what `tlmaccess publish` does before it plans. It posts the revocations
   that the coordination service has no verdict on, follows the head with read tokens that this device's read key signs,
   and takes the move's step 6 while the state records a move (the section of `key add --json`). While this device's read
   key is staged, as after `init --recover`, no policy holds it, so the admin key that signs for this device signs the
   run's read tokens and call tokens in its place, the call token of step 6 below included (`keys.Admin.OpenReadKey`): through the
   helper's `sign --message-stdin` when the helper holds that key, through `tlmaccess`'s own signer when `tlmaccess` holds it,
   and in a call through the callback with `--key admin`. That key
   signs only tokens there, in the namespaces `tlmaccess-read` and `tlmaccess-call`, and so nothing of the policy, though
   the helper runs before the stop of step 3. A pair that an earlier run kept and that the head already is, which is a
   publish whose answer was lost, is recorded as the head, as `tlmaccess publish` records it, and the run ends at exit 0 with
   that policy and `changes` `[]`. Otherwise, while no pair that an earlier run kept is in the pending file, it sends the
   grants documents that this device holds above each server's floor and that the service never took, as `tlmaccess publish`
   sends them (`sendHeld`). A held document that the coordinator refuses is said on stderr and stays held, and the run
   goes on, and an upload that fails with no verdict ends the run at exit 1 before anything of this publish is signed.
   Then it finds the staged changes.

   On a run at version 1 with neither `--change` nor `--republish` (a run with either is
   refused at exit 1 before it asks anything), while no pair that an earlier run kept is in the pending file (step 4
   sends such a pair first and asks nothing before it), the run asks the coordination service for version 1 of the
   account's chain, as `status --json` asks it (its rule 13), under the owner lock and a read token of this device's
   read key, and no other key opens before the answer. When the service answers that it holds no version 1, which is
   rule 13's case 1, the run goes on to step 5. When it holds a version 1 that passes the check of rule 13's case 2 and
   has not expired, the run records that version 1 as this device's head, as a first publish records its own, and ends
   at exit 0 with that policy, `changes` `[]` and `posted_to` `[]`. It signs and sends nothing and asks the helper
   nothing, because the next publish's `follow` brings the helper to that head before it signs (spec/signer.md,
   "`follow`"), and a rerun goes on as any publish above version 1. Every other answer ends the run at exit 1 with
   nothing signed, sent or recorded. A read token that the service refuses gets a line that names no kept pair, says to
   check this device's clock, and gives the flags that make an account whose anchor names this device's read key. Any
   other answer of rule 13's case 3 gets the reason that `status --json` gives it, and its case 4 gets the line of that
   case. The run never signs a new version 1 after a version 1 that fails the check, because the service's chain refuses
   every other version 1, and a helper that keeps a baseline signs version 1 once.
3. When no pair that an earlier run kept is in the pending file (step 4 sends such a pair first and finds nothing here), with
   `--change ID`, an ID that names no staged change is exit 1, and when the staged changes are anything but exactly
   that 1 change, the run ends at exit 3 with `waiting_for` `["other-changes"]` and every staged change in `changes`, the
   named one included, before anything of this publish is signed. As on every command, step 2 may first take an earlier
   move's step 6, which posts grants documents that OLD signs, and
   nothing else is signed before that stop. 2 kinds of change always publish alone, each in a run of its own: a
   `key-move`, because the move's signer call allows no other edit in a move publish, and `seal-key`,
   whose publish carries only that `seal_key` (spec/signer.md, "`seal-pub` and `open-seal`"). `--change` names either
   only when nothing else is staged, as for any change. With neither `--change` nor `--republish`, which is the app's
   Force publish, the run publishes 1 of these per run, in this order: a staged `key-move`, else a staged `seal-key`, else
   every staged change together, except that a move's run also publishes its own seal key when nothing else is staged
   (below). When changes are still staged after the one that it published, it ends at exit 3 with `waiting_for`
   `["other-changes"]`, `policy` the one that it published and the changes still staged in `changes`, so each run makes
   progress and the app's loop of Force publish ends. A Force publish with nothing staged publishes nothing and exits 0
   after step 2.

   A run that publishes a `key-move` takes `tlmaccess`'s steps 1 to 6 of the section of `key add --json` in place of steps 4
   to 7. A move publish that is dead because the head moved since the run built it ends at exit 3 with `waiting_for`
   `["head-moved"]`, signs nothing more and lets go of the move record, and the move stays staged, so the rerun builds it
   anew on the new head and the helper's approval asks again. `posted_to` names the servers whose grants documents the
   move's step 6 posted, because the move publish itself carries none. Once the move publish lands, the change of its
   seal key, which the helper answers to `seal-pub`, is a staged `seal-key` of its own with its own `change_id`. The
   move's run publishes it right after the grants documents, by steps 4 to 7 as a run with `--change seal-key`, only
   when nothing else is staged, so its `head-moved` ends the run at exit 3 with `policy` the move's and `seal-key` in
   `changes`. Otherwise it stays staged, and the run ends at exit 3 with `waiting_for` `["other-changes"]` and lists it
   in `changes` with the rest.
4. A pair that an earlier run of this device signed and kept, because its upload failed, goes first. When the state
   holds it to the staged changes, as `tlmaccess publish` holds it, the run sends it again with no new approval before it
   classifies or chooses anything, whatever is staged and whatever `--change` or `--republish` names, so that no staged
   change, a `seal-key` included, keeps it from being sent, and a kept `--republish` pair is sent by a Force publish
   too. Nothing new is signed. At exit 0 `changes` lists what the pair carried. Every other staged change, the
   seal key and the named change included, stays staged for the next run, and the run then ends at exit 3 with
   `waiting_for` `["other-changes"]`, `policy` the one that the pair published and those changes in `changes`. A kept
   pair is held to the head-moved test of step 6 first. From the build of `key revoke --json` (P4g), a removal's pair,
   which is the kept pair whose policy is the recorded policy of the state's removal record (that section, step 5),
   carries its own `key-remove` changes and, when the drops drop more than admin keys and read keys, its own
   `policy-edit`, and nothing else. It was built from the head that it names as `previous` and not from what is
   staged, so no staged change rides in it, and a change staged beside it, such as a key that `key add` staged before
   the owner's yes, stays staged and ends a Force publish that sends the pair at `other-changes` as above, unlike the
   other kept pairs, which carry what the state stages (internal/client/publish/appform.go, `keptChanges`). The pair
   is held to those recorded bytes by their hash and to `chained` (internal/client/publish/later.go), in place of the
   staged changes and of `checkSavedNext`'s other checks, `caMoveOf`, `CheckCurrent` and the host delegations of
   hosts.json. It is held so because the drops that made it drop what no staged change names, such as the routine CA,
   and because a delegation that names a host has 1 key, so the drops keep it as the head holds it or drop it and move
   no host onto another key. A removal stages no marks, so a write of this form that removes that pair, at a moved head
   or a final refusal (step 6), removes the pending file alone, and `status --json`'s `removing` stays set, so the app
   finishes the removal there. A kept change that needs more of the head's admin keys, or that another admin key signed,
   sends nothing, and the run ends at exit 3 with `waiting_for` `["co-signers"]`, which is the exit 4 of `tlmaccess
   publish`.
5. Otherwise it compiles policy.yaml with the staged changes, over the head above version 1, and the helper's 1 approval
   signs the policy, its key list and the servers' grants documents. A run that publishes `seal-key`, whether a move's
   run makes it or a Force publish does, builds the policy from the verified head with only that `seal_key`
   (`policy.WithOwnSealKey`), as spec/signer.md's "`seal-pub` and `open-seal`" builds it, so the publish carries that 1
   change, and every other staged change stays staged and is left out of the compile of that publish. A publish that
   needs more of the head's admin keys than this device signs with is signed once under that approval and kept with its
   grants documents, as `tlmaccess publish` keeps it (`newChange`). It sends nothing and ends at exit 3 with `waiting_for`
   `["co-signers"]` and `policy` null, so the approval is spent on the kept pair, and a rerun goes to the wait of step 4
   and asks nothing. At version 1 the helper signs first, through `sign-first-publish`, whose prompt is the owner's
   approval, so that no other key signs the first publish before the owner approves it. The terminal form signs in the
   same order, and asks its y/N before any key opens only when no batch helper shows the publish. The run then keeps the
   pair, and the recovery keys sign the first key list, each asked its passphrase through the `SSH_ASKPASS` program as
   the section of `init owner --signer-cmd` says. A recovery key that does not sign ends the run at exit 1 with the pair
   kept, and the rerun has only the keys that have not signed sign the key list and never asks the helper again, as
   `tlmaccess publish` completes a kept first pair (`completeFirst`). That order is from the build of `tlmaccess publish
   --json` (#1188), for both forms and `tlmaccess publish` included (`signFirst`), because the kept pair removes the old
   reason to have the recovery keys sign first. In a call from the iPhone app (`TilismCall`) the admin key signs through
   the call's callback with `--key admin`, so no passphrase is asked for it. The phone's recovery key is the software key
   that `init owner --begin` made and sealed in a call, which the callback never holds, so Tilism Access signs with its
   file. The call passes it to the first publish as `--recovery-key FILE --recovery-passphrase-file PATH`, FILE where the
   app keeps the key file now, with FILE.pub beside it, and PATH a private file of mode 0600 that holds the passphrase's
   exact bytes, as for `init owner --begin` in a call. Both paths are absolute and come together. Once the 2 flags pass
   their rules, the run reads PATH and removes it before anything else, whatever it holds, and under the owner lock,
   before anything of this run signs, it opens FILE under that passphrase and holds its key to this device's 1 recovery
   key. A key file of another key and a passphrase that does not open it end the run at exit 1 before anything signs,
   and the `tlmaccess:` line says which.
   The opened key signs the first key list, and the run drops it when it ends, so no owner state holds it. A call that
   doesn't pass the file ends at exit 1 with the pair kept when the recovery key's turn comes, as for a recovery key that
   does not sign, and a rerun with the 2 flags signs only the key list. Outside a call both flags are exit 2, because a Mac
   signs with its own recovery key files. A key that would sign the policy
   and shows the owner nothing, which is every such key but an exec helper that takes the batch, and a helper that
   answers `unknown command` to the batch, are exit 1 with the policy unsigned, because the form has no terminal to ask
   on. The recovery keys of version 1 are the exception, because they sign only the key list, after the helper's
   approval and through `SSH_ASKPASS` or the call's callback as above. A refusal of the helper is exit 1 with the
   helper's reason.
6. It sends the policy under a call token that this device's read key signs. Above version 1, a head that moved between
   the build and the coordinator's answer is exit 3 with `waiting_for` `["head-moved"]`. On any answer but that the
   coordinator holds the policy, a refusal or a call that failed, the run follows the chain to the head again before it
   signs anything else. A verified head that is the pair's policy is recorded as the head, and the run goes on at step 7.
   The head moved when the verified head is neither that policy nor the one that the pair names as `previous`. The pair
   can then never land, so the run removes the pending file that holds it, drops the grants documents that it kept for it
   and signs nothing more. That removal is from the build of `tlmaccess publish --json` (#1188): `tlmaccess publish` keeps a
   pair that no longer chains and refuses it with the way to drop it, `tlmaccess change cancel` (`keptChange`), and this
   form also removes a kept pair that another admin key signed, which the terminal form leaves for `tlmaccess change
   cancel`, because no pair on a moved head can land. The staged changes stay staged, and the rerun builds on the new
   head, so the helper's prompt, rendered from the decoder's diff, asks again. A refusal on a head that did not move is
   exit 1, and what becomes of the pair is the same in every form that sends a policy (`notHeld`), by whether the refusal is
   final for the pair's bytes (`finalRefusal`, the 1 list of them: a chain, signature or shape that no coordinator takes) and
   by whether the signer keeps a baseline. A signer that is no exec helper, a helper whose `follow` answers `policy none`
   and a helper that answers `unknown command` to `follow` keep none. A final refusal above
   version 1 for a signer that keeps no baseline removes the pair and the grants documents that it kept for it, because the
   coordinator refuses that pair the same way every time, and the signer is asked again at the rerun, unless another key signed
   the pair too, which is always kept, because that key's helper may hold its version as its baseline. A final refusal for a
   signer that keeps a baseline keeps the pair and drops its grants documents, as does every refused version 1, because that
   signer signs only the version after its baseline, which is the version that it signed, so a rerun would be refused by the
   signer. The
   run's line then says what to do, which is `tlmaccess change cancel` to drop the pair, and that once another device's next
   version is the head, `tlmaccess publish` moves the signer onto it and signs the version after it. A refusal that is not final,
   such as `REFUSAL_UNKNOWN_FIELD` from a coordinator that is older than this client, keeps the pair and its grants
   documents, so that the same pair is sent again after the coordinator is upgraded. A call that failed and a run that can't
   follow the chain again are exit 1 too, and keep the pair and its grants documents, so a rerun sends the pair again.
7. Once the coordinator holds the policy, the run records it as the head and posts each server's grants document, as
   `tlmaccess publish` does, which stops at the first document that the coordinator refuses or that a call fails to send. It
   then exits 0 with the document, whatever the grants documents did. When the change dropped a read key, the run then
   signs through the helper's `sign-record` the retire of each record that the change's approval covers
   (spec/revocation.md, "The review after a drop", step 4), which is a 2nd prompt, and a no leaves the publish landed and
   the records listed for `tlmaccess key review --json`.

The document of a run with `--change k-f25aaa477c7bab897cdcead8169a739d` that published the security key `backup-2` as
version 14 of a policy whose servers are `app1`, `db1` and `web1`:

```json
{
  "v": 1,
  "changes": [{"change_id": "k-f25aaa477c7bab897cdcead8169a739d", "kind": "key-add", "label": "backup-2", "threshold": null}],
  "policy": {"version": 14, "hash": "sha256:187c698c306756806c09c7fb8241db4d7b60ddbb9c7a718946ab1e9d55f31526"},
  "posted_to": ["app1", "db1", "web1"],
  "refused": [],
  "waiting_for": []
}
```

The document of the same run while the key `phone` that `tlmaccess key add --pub` staged and a threshold of 2 that `tlmaccess key
require 2` saved are staged as well:

```json
{
  "v": 1,
  "changes": [
    {"change_id": "k-f25aaa477c7bab897cdcead8169a739d", "kind": "key-add", "label": "backup-2", "threshold": null},
    {"change_id": "k-99d5b900d0abe2713dd4e786b21befa5", "kind": "key-add", "label": "phone", "threshold": null},
    {"change_id": "t-2", "kind": "threshold", "label": null, "threshold": 2}
  ],
  "policy": null,
  "posted_to": [],
  "refused": [],
  "waiting_for": ["other-changes"]
}
```

The document of the same run when another device published version 14 after this run followed version 13:

```json
{
  "v": 1,
  "changes": [{"change_id": "k-f25aaa477c7bab897cdcead8169a739d", "kind": "key-add", "label": "backup-2", "threshold": null}],
  "policy": null,
  "posted_to": [],
  "refused": [],
  "waiting_for": ["head-moved"]
}
```

The document of the account's first publish, a run with no `--change`:

```json
{
  "v": 1,
  "changes": [],
  "policy": {"version": 1, "hash": "sha256:bb2959bd3ddce640f5fbfa76b01132d7e0b0f50f95c7bfef24ec17fdc3614e7e"},
  "posted_to": [],
  "refused": [],
  "waiting_for": []
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, and every list is `[]` when empty. `policy` is the version and hash of the policy that the run published, the last one that the coordinator holds in a move's run, or that it recorded as the head from a pair that an earlier run kept (step 2), or from the coordination service's version 1 (step 2), with the hash spelled as in `status --json`, and null when it published none, which is every exit 3 but an exit 3 after a `key-move` or a `seal-key` that the run published (step 3) or after a kept pair that it sent (step 4), and a run that found nothing staged.
3. `changes` list staged changes, in this order: the staged admin keys in the order that state.json holds them, this device's read key, the marked keys in the order that they were marked, or a removal's pair's `key-remove` changes in the order of the head that the pair names as `previous`, the threshold, `policy-edit` and `seal-key`. Each is `{"change_id", "kind", "label", "threshold"}`. `kind` is 1 of the 7 words above, and a reader shows a `kind` that it doesn't know as a change that it can't name. `label` is the label of the admin key, or for a read key its `device`, which is an account name (spec/policydoc.md, "Grammars") and so a plain JSON string, and null for the other kinds. `threshold` is N as a JSON integer for `threshold`, and null for the other kinds. At exit 0 `changes` are what the publish carried, which is `[]` at the first publish, in a run that found nothing staged, in a run with `--republish` and in a run that recorded a kept pair as the head (step 2), in a run that recorded the coordination service's version 1 (step 2), in a run that sent a kept pair that carried nothing staged (step 4), other than a removal's pair, whose `changes` are its own `key-remove` changes and any `policy-edit` of its own (step 4), and `key-move` followed by `seal-key` when a move's run published its seal key (step 3). At every exit 3, `head-moved` included, they are every change still staged when the run ends, each with its `change_id`, so after a `key-move` that the run published they are the changes left, its `seal-key` included, and the app never reruns with an ID of an earlier document.
4. `change_id` is a JSON string of 1 of the spellings above, which a reader compares whole and never reads anything out of. It is the same in every document that names the change, here, in `key add --json` and in `key drop --json`, and it is what `--change` takes.
5. `posted_to` are the servers whose grants document this run posted and the coordinator took, as stored or as one that it held already, the documents of step 2, of the move's step 6 and of its seal-key publish included. `refused` are the servers whose document the coordinator refused: a document of step 7, which the run drops as `tlmaccess publish` drops it, and 1 `tlmaccess:` line on stderr gives the refusal and what to do, such as `tlmaccess host add NAME` for `REFUSAL_SCOPE`, or a held document of step 2, which stays held. Each list names a server at most once, and 1 server may be in both when the coordinator took 1 of its documents and refused another, such as its held document of step 2 and its new document of step 7, in either order. The app treats a server in both as a server of `refused`: it never waits for it to reach `current`, and shows it by its `status --json` state. Both are in the policy's order, and each is a server name, which is a host name and so a plain JSON string. The app follows each server of `posted_to` that is not in `refused` through `status --json` until its `state` is `current` or `needs-look`, the 2 states of that section's rule 4 in which the host runs the document that the head expects, the second with a look for the owner. A server of the policy in neither list got no document from this run, because a call failed, the run stopped posting before it, or this device could not follow its chain, which a `tlmaccess:` line on stderr says. `status --json` shows it as `waiting` unless a state before `waiting` in that rule holds, such as `no-report` or `stale`, and the next run of this form or of `tlmaccess publish` sends the document that this device holds for it (step 2).
6. `waiting_for` holds at most 1 value, and a reader treats a value that it doesn't know as still waiting. `other-changes` is the stop of step 3, or of a run with `--republish` while anything is staged, or of step 4 after the kept pair that it sent, for what is staged on the head that the pair became. With `policy` null the app answers it by having the owner drop the other changes (`key drop --json` for a staged key) or by its Force publish, and with `policy` set, which is after a `key-move` or a `seal-key` that the run published or after a kept pair that it sent, by its Force publish again for the rest. `head-moved` is the stop of step 6, or of a move or its seal key in step 3, which the app answers by running the form again, with `--change` and a `change_id` of this document's `changes`, which are what is staged now (rule 3), or with no `--change`, and never with an ID that only an earlier document named. `co-signers` is a signed change that is kept and waits for more of the head's admin keys, or that another admin key signed (steps 4 and 5), which the app shows, and reruns when the owner asks, and the rerun then sends the pair if it is complete (step 4). `removal` is a run that would sign a new pair while the state holds the record of a removal that this device started and the pending file holds no pair of it (`key revoke --json`, step 5), which no publish signs beside: the run signs nothing, `policy` is null, and `changes`, `posted_to` and `refused` are `[]`, because the hold ends the run before it lists them, so `status --json` is where the app reads what is staged and where each server stands. The app answers it by finishing the removal that `status --json`'s `removing` names, and then runs this form again. `pending-change` in `key add --json` is that form's refusal to stage while any signed change waits, this one included.
7. Exit 0, which is a run whose policy the coordinator holds, whatever its grants documents did, or a run that found nothing to publish, and exit 3, which is a wait of rule 6, print the document. Exit 75 and 77 are as for `pending --json`. Exit 2 is a flag that breaks its rule (step 1). Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr: an ID that names no staged change, a `--republish` before the account's first publish, a first publish that waits for its recovery keys or has no account, a first publish whose read of the coordination service's version 1 failed, was refused, could not be checked to a verdict, or found a version 1 that fails the check of `status --json` rule 13's case 2 or that has expired (step 2), a recovery key that did not sign the first key list, a signing key that can't sign with no terminal (step 5), a held document whose upload fails with no verdict (step 2), a move that `tlmaccess`'s step 2 refuses, a refusal of the helper, and a refusal of the coordinator or a call that failed on a head that did not move (step 6), the seal-key publish of a move that landed in the same run included (step 3). That last exit 1 comes after the move and its `posted_to`, which no document reports, so the app reads `key list --json`, where the helper's key is `published` once the move landed. With `--json` stdout holds the document alone, and the sentences of the terminal's form are not printed.
8. A rerun after `head-moved` builds on the new head, and the helper asks again. A rerun after a call that failed sends the kept pair again with no new approval. A rerun after a final refusal on a head that did not move (step 6) finds no pair above version 1 when the signer keeps no baseline and no other key signed the pair, because the run removed it, and the helper asks again, as for `tlmaccess publish`. A signer that keeps a baseline, a pair that another key signed too, and every refused version 1, keep the pair, so the rerun sends it and is refused the same way until `tlmaccess change cancel` drops it or another device publishes the next version, which the signer moves onto. The run after that cancel records the version 1 that the service holds when this device's keys made it (step 2). From the build of `kept_change` (#1188), `status --json` names the kept pair and whether its refusal is final (its rule 11), and `tlmaccess change cancel` drops a kept version 1 even on a device that has published no head. A refusal that is not final keeps the pair for the rerun too. A rerun with the same `--change` after exit 0 finds the change no longer staged and is exit 1, so the app reads `published` in `key list --json` to tell a change that landed from one that was never staged.
9. It never holds a passphrase, a private key or a token.
10. The examples in this section are real output, because a test of the CLI compares each to what `publish --json` prints, from the build of this form on (#1188).

## `tlmaccess key remove LABEL --json`

This is what the removal of the admin key that a move left did, for the Tilism Access app, which runs it while `key add --json`
gives `old_key`, and reads the servers that wait from `hosts` at exit 3. The helper's 1 approval of the removal's publish is
the owner's prompt, and a run that stops at exit 3 signs nothing beyond the move's step 6 (step 1). It is the removal of a move's old key, from the build of #1128 on, and LABEL is the move's OLD. It is not `tlmaccess key revoke`, because OLD
is not lost: it posts no revocation record, reviews none of OLD's versions, and drops OLD alone and no read key, because the
move gave this device's read key to the helper's key. It needs no terminal, and the terminal's form is `tlmaccess key remove
LABEL`, which says the same in sentences.

The run goes in these steps, and a step that refuses ends the run with nothing on stdout and 1 `tlmaccess:` line on stderr.

1. It holds LABEL to the label rule of every admin key. Under the owner lock it follows the head, as `tlmaccess publish` does,
   with read tokens that this device's read key signs, and takes what any run of any command takes then: it posts each
   host-key pair that an earlier removal kept (step 3) and takes the move's step 6, before it signs anything else. It
   refuses any key but an admin key of its verified head that its state records as the OLD of a move.
2. It holds every server of the verified head to a test, which holds for a server when
   this device holds 2 applied-state reports of that server's host, each verified under the key of a host key document
   that `GetHostKey` returned and this device verified in the same run, that name as applied the same grants document by
   `version` and `hash`, which is the grants head that `GetGrants` serves for that server in the same run and holds the
   helper's key as an admin key, neither with `rolled_back` set, and the later one's `time_mark` at least 3,960 seconds
   after the earlier one's `ts`. A report whose `time_mark` is more than 600 seconds past its `ts` counts for nothing, and
   is never kept as the earlier report. The state keeps, for each server, the earliest report that counts for the document
   that the server's host has applied, and replaces it when a verified report names another document, so the wait starts
   again after each document that the host applies. When a server does not meet the test, the run signs nothing beyond the
   move's step 6 that step 1 takes, publishes nothing and ends at exit 3 with `waiting_for` `["hosts"]` and each such server in
   `hosts`. Its `tlmaccess:` line on stderr says that the removal waits for those hosts, is not a failure, and is taken by a
   later run, and names `tlmaccess host remove`, which takes a server out of the policy, for a server whose host never
   reports. A host that reverted a grants document of the move's step 6 waits in the same way, and its way out is `tlmaccess
   host remove NAME` and then `tlmaccess host add NAME`.
3. Once every server meets the test, it publishes the head without OLD through `sign-publish`, under the helper's matched
   baseline, with OLD's records carried as spec/signer.md's "The dropped keys' records" says, and its bundles drop OLD from
   each server's admin keys. The publish also carries a `tlmaccess-host-key` pair, which the helper signs, for each server
   whose host key document that `GetHostKey` returned and this device accepted in the same run is one that OLD signed. The
   run builds that pair only from that document, with its `tenant`, `host` and `key` and its `ts` plus 1, and never from
   the clock. It keeps each pair with the helper's signature in state.json from the helper's answer until the coordinator
   accepts or refuses it, and the publish uploads the policy before the host key documents. A pair that the coordinator
   refuses, as with `NotNewer` for a host whose key was rotated since, puts its server in `not_enrolled`, unless the host
   key document that `GetHostKey` then returns verifies under the policy without OLD.
4. It follows the chain to the head again. Once a verified head lacks OLD, it removes OLD from state.json, and from then on
   no run takes the move's step 6 or gives the move's notice. The run then exits 0 with the document.

The removal publishes in its own run and keeps this form, and the head-moved wait and `posted_to` of `publish --json` (its
step 6 and rule 5) hold for its publish, from the build of `tlmaccess publish --json` (#1188). A head that moved between the
build of step 3 and the coordinator's answer, by that step's test, ends the run at exit 3 with `waiting_for`
`["head-moved"]`: the run drops the removal's policy, signs nothing more, and the rerun takes the steps again on the new
head, so the helper's approval asks again. `posted_to` names the servers whose grants document this run posted and the
coordinator took, the documents of the move's step 6 that step 1 takes included, and `refused` the servers whose grants document the coordinator
refused, as that form's rule 5 says.

The document of a removal of `laptop`, a key that the move to `mac` left, that landed:

```json
{
  "v": 1,
  "key": {"label": "laptop", "pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMynH80US6lFPl3Rc9AsdzJCh7Wy9VbgwEccjRiYgT/C", "storage": "software"},
  "hosts": [],
  "not_enrolled": [],
  "posted_to": ["db1", "web1"],
  "refused": [],
  "waiting_for": []
}
```

The document of the same removal while the host of `db1` has not shown 2 reports of the grants head that holds `mac`:

```json
{
  "v": 1,
  "key": {"label": "laptop", "pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMynH80US6lFPl3Rc9AsdzJCh7Wy9VbgwEccjRiYgT/C", "storage": "software"},
  "hosts": ["db1"],
  "not_enrolled": [],
  "posted_to": [],
  "refused": [],
  "waiting_for": ["hosts"]
}
```

The document of the same removal, landed, whose host-key pair for `web1` the coordinator refused:

```json
{
  "v": 1,
  "key": {"label": "laptop", "pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMynH80US6lFPl3Rc9AsdzJCh7Wy9VbgwEccjRiYgT/C", "storage": "software"},
  "hosts": [],
  "not_enrolled": ["web1"],
  "posted_to": ["db1", "web1"],
  "refused": [],
  "waiting_for": []
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, and `hosts`, `not_enrolled`, `posted_to`, `refused` and `waiting_for` are `[]` when empty. `key` is OLD, as in `key add --json`, rule 2, with the `storage` that the state holds it under, and it is never null, because the run refuses a LABEL that its state does not record as a move's OLD.
3. `hosts` are the servers of the verified head that do not meet the test of step 2, in the head's order, and it is `[]` unless `waiting_for` holds `hosts`. `not_enrolled` are the servers whose host-key pair the coordinator refused and whose host key document does not verify under the policy without OLD (step 3), in the head's order. `tlmaccess status --json` then shows each in the state `unverifiable` and not `not-enrolled`, because the coordinator still holds a host key document for it, which does not verify under a head without OLD, and `not-enrolled` is a service that holds none. `posted_to` and `refused` are as in `publish --json`, rule 5, and the app follows each server of `posted_to` through `status --json` in the same way. Each is a server name, which is a host name, so a plain JSON string.
4. `waiting_for` holds at most 1 value, `hosts`, which is the stop of step 2, or `head-moved`, which is a head that moved before the removal's publish landed (above), and a reader treats a value that it doesn't know as still waiting.
5. Exit 0, which is a removal whose verified head lacks OLD, and exit 3, which is the stop of step 2 or `head-moved`, print the document. Exit 75 and 77 are as for `pending --json`. Exit 2 is a flag that breaks its rule. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr: a LABEL that is not a move's OLD or no admin key of the verified head, a refusal of the helper, a refusal of the coordinator on a head that did not move, and a run that published the removal and could not follow the chain to a head that lacks OLD. A pair that the run could not post, other than one that the coordinator refused, is no failure: the run says so on stderr, keeps the pair and goes on, so a run whose verified head then lacks OLD exits 0, and that pair's server is in neither `hosts` nor `not_enrolled`. The app sees that server in `tlmaccess status --json`, which shows it in the state `unverifiable` until a later run posts the pair, as for a server of `not_enrolled` (rule 3), because the coordinator still holds the host key document that OLD signed, which does not verify under a head without OLD. The next run of any command posts a kept pair before it signs anything else, and a run that can't reach the coordinator skips posting, says so, goes on, and keeps the pair.
6. A rerun after exit 3 takes the test again with the reports that the state keeps, so it goes on from the wait. A rerun after a removal that landed is refused at exit 1, because its state no longer holds OLD once a verified head lacks it, so the app reads `key list --json`, where OLD is gone, to tell a removal that landed from one that did not.
7. It never holds a passphrase, a private key or a token. `pub` is the public line of OLD.
8. The examples in this section are real output, because a test of the CLI compares each to what `key remove --json` prints, from the build of this form on (#1128).
9. `posted_to`, `refused` and `head-moved` are from the build of `tlmaccess publish --json` (#1188), and are in version 1 because no build prints this document before them: the CLI half of #1128, which builds this form, comes after #1188.

## `tlmaccess key revoke [LABEL] --json [--keep LABEL]... [--confirm-drops HASH | --drop-carry]`

This is the removal of a lost device from a device that the owner still has, for the Tilism Access app. The Mac app runs
it as a child process, and the iPhone app runs it in a call (`TilismCall`), which has no stdin, returns once and lasts
at most 300 seconds, so the form asks no question, and each run goes as far as it can without the owner and prints the
document of where it stopped, as `device add --json` does. In a call the admin key signs through the call's callback
with `--key admin`, as in that form. It removes the device with the drops, carry and re-vouch of the recovery engine,
with 1 yes or no on the whole drops (`init --recover --json`, the paragraphs of the recovery engine). LABEL is the lost
device's admin key, `--confirm-drops HASH` is the owner's yes to the drops, and `--drop-carry` is the owner's 1 step
that drops all that the drops carry, as in that form.

The form keeps no device by name. `--keep LABEL` is declared and refused at exit 2 as not built, and every device but
the lost one stays. Where the steps below name `--keep` labels, a run has none.

The terminal's `tlmaccess key revoke LABEL` is a different run, which prints no document and builds no drops. It reviews
what the versions of LABEL's key changed, and offers each key that only those versions added, 1 question each with yes
as the default. It shows what it drops and asks the owner to confirm. Only then does it post an owner record with a key
entry for LABEL's key and for each key and agent the owner chose, mark those keys so that none signs again on this
device, and publish from `policy.yaml` without LABEL's admin and read keys and the chosen agents, lowering an
`admin_threshold` above 1 to what the remaining keys can meet. It refuses a device whose keys the Tilism Access app
holds, and it is done only when the stored head lacks LABEL's key.

The run goes in these steps.

1. It holds LABEL to the label rule of every admin key, and HASH to `sha256:` and 64 lower-case hexadecimal digits.
   `--confirm-drops` with `--drop-carry`, and either one with no LABEL, are exit 2.
2. Under the owner lock it follows the head, as `tlmaccess publish` does, with read tokens that this device's read key
   signs, and takes what any run of any command takes then. A head that lacks this device's admin key is the `new-key`
   stop. While the state holds no removal's record (rule 5), a pair of an earlier change that `publish --json`'s step 4
   can't send, because it waits for more of the head's admin keys or another admin key signed it (`co-signers`), or
   because the service refused it for good (`status --json`'s `kept_change` with `refused` `"final"`), is the
   `kept-change` stop (rule 6), before the run builds or signs anything, so the removal never waits on a pair that it
   can't send.
3. It reads the removal's phase from the removal's record (rule 5), the choice that the state records with the drops
   and the verified chain, and stores no phase, because only the chain says what the coordinator took. The removal
   stages no marks (step 5), so nothing else in the state can disagree with the record. The choice is LABEL, the lost
   key, the `--keep` labels and the `--drop-carry` choice, and the lost key is the fingerprint of LABEL's admin key in
   the head that the choice's first drops were built on, which a later head may lack. While the record is held, the run
   judges no choice: a run with no LABEL, or with the record's LABEL, goes on with the record's LABEL and `--keep`
   labels, whatever `--keep` and `--confirm-drops` it gives, a run with another LABEL is the `removal-held` stop (rule
   6), and a `--drop-carry` changes nothing, the let-go phase's build included, which reads the record's choice, and 1
   `tlmaccess:` line on stderr says so, because the helper has signed the drops already, as `init --recover --json` does
   beside a recovery record that holds signed drops (its step 8). Where D2's removal phase table differs from these
   steps and the rules below, they hold: the table stages marks and reads the phases from them, has no let-go or chosen
   phase and no rerun after exit 0, and its done row prints the done document, where rule 7 has that rerun end at
   `choice-stale`. A head whose `admin_threshold` is above 1 is the `threshold` stop in the let-go, chosen and none
   phases, after the let-go phase's writes and before any wait or build, because this form has no wait for more admin
   keys. The landed and signed phases never meet it, because they sign nothing new, so a held record never stops there.
   The terminal's form keeps such a change for more admin keys, as `publish --json`'s `co-signers` wait does, so that
   stop's way on is the terminal's `tlmaccess key revoke LABEL` on the Mac. The phases are these, and each run takes the
   step of the first one that holds.
   1. Landed: the record is held, and the verified chain holds the recorded policy, by its hash, at any version. The
      run takes step 7.
   2. Signed: the record is held, the chain lacks the recorded policy, the verified head is the head that the drops
      were built on, which the recorded pair names as `previous`, and the policy's `expires` has not passed on this
      device's clock. The run takes step 5's resend and then step 6.
   3. Let go: the record is held, and neither phase 1 nor phase 2 holds, so the pair can never land, as after a publish
      of this device that met a moved head, or another device's publish. The run reads the record's `--drop-carry`
      choice, drops any pair of the removal, and then in 1 write drops the record and the drops' documents and keeps the
      choice, so a stop between the 2 writes is this phase again. It then takes step 4 for the choice with that
      `--drop-carry` choice, and ends at `drops` for a new yes or at a stop of step 4.
   4. Chosen: no record is held, and the state records a choice. A run with no LABEL goes on with the choice's LABEL and
      `--keep` labels. A run with another LABEL, or with the choice's LABEL and other `--keep` labels, holds them to
      phase 5's test and builds new drops for them in place of the choice's (step 4), because nothing is signed. A run
      that gives the choice's LABEL, with any `--keep` and with neither `--confirm-drops` nor `--drop-carry`, while the
      head holds LABEL under another admin key than the choice's lost key and the state holds the choice's drops, which
      then list that device, is the removal of the device that rejoined under LABEL (step 4): it clears the choice with
      its drops and goes on in the none phase, so the lost key is the rejoined key and the build carries that key's
      records and not the old lost key's. The owner's decline of drops that list the rejoined device runs nothing (rule
      4), so it is this run that leaves no choice that names the old lost key. The owner's yes and the `carry` stop's
      way on give 1 of those 2 flags, so they go on with the choice. A run cut before the choice's drops are written, as
      a let-go run cut after its write (phase 3), holds no drops, so its rerun with the same flags takes step 4 for the
      choice and lists the rejoined device again (rule 7). A run with `--confirm-drops` takes step 5, and any other run
      takes step 4 for the choice.
   5. None: no record and no choice. A run with no LABEL ends at the `lost-device` wait, and a LABEL or `--keep` that
      rule 3 doesn't allow is the `choice-stale` stop. Otherwise the run takes step 4 with the fingerprint of LABEL's
      admin key in the head as the lost key. A rerun after exit 0, `head-moved` or `refused` is in this phase.
4. It builds the drops of rule 4 on the verified head with the choice's lost key, whether or not that head still holds
   it, so a build after another device's publish dropped that key still drops what the head keeps of the lost device,
   such as a read key whose `device` is LABEL, and the rest that the clause drops. A `--keep` label of a recorded choice
   that is no longer a candidate whose `keep` is true is left out of the build, because `init --recover --json`'s rule
   11 judges a recorded choice once, and `drops.devices` lists that device while the head holds its keys. A head that
   holds LABEL under another admin key than the lost key holds a device that rejoined under LABEL, and the build drops
   it with the rest, its read keys included, because the clause keeps a device only by the owner's keep and offers no
   label whose head keys are not the keys of the version that first listed it, which here listed the lost key
   (spec/signer.md, step 2 of "What is kept"). `drops.devices` lists it, so the owner reads that before the yes, as rule
   4 says, and the build still drops every key of another role that the clause drops and carries the lost key's records
   by its fingerprint. Such a build comes only from the let-go phase, or from a run in the chosen phase with no LABEL,
   with `--confirm-drops` or `--drop-carry`, or with no drops held, because a run with LABEL there that holds the
   choice's drops removes the rejoined device instead (step 3, phase 4). A build for a recorded choice is the
   `choice-stale` stop, which clears the choice, only for drops that would change no key or setting of the head and
   would carry and re-sign nothing, because the head holds nothing that the removal drops, so the `status --json` that
   the app reads at that stop lacks LABEL in `devices` with `removing` null, which rule 7 reads as landed. A carry past
   its caps is the `carry` stop of rule 6, and a recorded choice stays, so the rerun with `--drop-carry` builds from it.
   Otherwise the run records the drops in the state with the choice, the head that they were built on and each
   document's bytes, in 1 write, signs nothing, and ends at the `drops` wait. `--drop-carry` builds and records the
   drops with no carry, as step 8 of `init --recover --json` says, and the choice keeps it, so a let-go phase builds
   with no carry too.
5. The owner's yes is a rerun with the choice's LABEL and `--keep` and with `--confirm-drops` set to `drops`'s
   `policy`. It sends the recorded bytes to the helper only when the verified head is the one that they were built on,
   the recorded policy hashes to HASH and its `expires` has not passed on this device's clock, and otherwise it takes
   step 4 again (rule 6). Before the helper is asked, and before the signed phase writes the pair, a kept pair of
   another change comes first, because the pending file holds 1 change. One that `publish --json`'s step 4 can't send
   is the `kept-change` stop, and one that it can send is sent as that step sends it. A call that fails then is the
   `service` stop, and a refusal that keeps that pair is the `kept-change` stop, both before the helper is asked, so the
   run never holds a 2nd pair. A refusal that removes that pair leaves the pending file empty on the same head, and the
   run goes on. A send that lands, or that meets a moved head, leaves a head other than the drops' head, so the run
   takes step 4 again, or the let-go phase while the record is held. Once the helper has signed, the run writes the
   removal's record and the helper's signatures with the recorded drops in 1 write. Then it writes the signed pair, its
   grants documents and the carry's owner records as the kept pair of `publish --json`'s step 4
   (internal/client/changes, `Change`), in the pending file alone. The removal stages no marks, the lines of
   state.json's `removing` (internal/client/keys/state.go, `State.Removing`), because a removal held in 2 files, the
   marks and the pair, is left half dropped by every path that drops 1 of them, and a publish of the marks alone signs
   the lost device's admin key and read key out and keeps the rest of the drops. So the kept pair is the removal's only
   staged state, and what the marks would give comes from the pair and the record. `publish --json` lists the pair's
   `key-remove` changes from its policy against the head that it names as `previous` (that section's `key-remove`),
   with its own `policy-edit` and no staged change, because the pair carries none (that section, step 4). The hold
   reads the record (below), and `key add`'s refusal reads the pending file. `tlmaccess status` keeps no host key document
   while the state holds the record, the test of `removing` (status rule 15), or a mark, and not the pair's test,
   because the record outlives the pair after a moved head, a cancel or a landing. No publish leaves a key out for the
   removal (internal/client/policy/next.go, `NextSources`), so only the pair drops the removal's keys. The paths
   that drop the pair keep 1 rule: a write outside this form's run leaves the record, and this form's run drops the pair only where it
   ends the record too. So `publish --json`'s moved head and final refusal (its step 6) and `tlmaccess change cancel` leave
   the record, and the next run is in the landed phase, the let-go phase, or the signed phase, which writes the pair
   again from the recorded bytes with no new approval, as it does after a stop between the record's write and the
   pair's. The let-go phase and step 7 drop the pair and then, in a later write, the record, so a stop between them is
   the same phase again. Step 6's `head-moved` stop, where publish removes the pair, and its `refused` stop, where the
   pair goes or stays as `publish --json`'s step 6 says (`notHeld`), clear the record and the choice. A pair that stays
   is then one that the service refused for good, and nothing else is staged for the removal, so no part of the removal
   can land, and step 2 meets that pair as the `kept-change` stop. A publish holds the removal's pair, the kept pair
   whose policy is the record's policy by its hash, to those recorded bytes in place of the staged changes (`publish
   --json`, step 4), so every publish of this device, `tlmaccess publish` and the Mac's Force publish included, sends the
   whole removal first with no new approval, a removal that drops the routine CA or a read key with no admin key
   included. While that pair is kept, `key add` refuses as it refuses beside any kept pair
   (internal/client/keys/commands.go, `lockedKeyChange`), and `key add --json` ends at its `pending-change` wait, whose
   way on here is to finish the removal, which `status --json`'s `removing` offers. A no is the app not running the
   command again. The owner's no at the helper's approval is the `declined` stop, and the recorded drops stay for the
   next yes.
6. It sends the pair as `publish --json`'s step 4 sends a kept pair, with its grants documents and the carry's owner
   records, and follows the chain after the answer as that form's step 6 does. A verified chain that holds the recorded
   policy, by its hash at any version, as phase 1 reads it, goes on at step 7 whatever head is above that policy, so a
   send whose answer was lost and that another device's publish then followed is landed and never let go. The hold of
   `publish --json`'s step 4 checks only the hash and `chained`, whose tests phase 2 has passed, so the 1 local
   refusal left is a policy whose `expires` passes during the run, which is the `other` stop, and its rerun is in the
   let-go phase. On the head that the drops were built on, with a chain that lacks the recorded policy, a call that
   fails is the `service` stop and a refusal that is not final is the `other` stop, which both keep the pair and the
   record, so the rerun is in the signed phase and sends the pair again. A definite refusal there is the `refused`
   stop: nothing landed and the keys that the drops drop still sign on the account, so the run clears the choice and
   the record, and the pair goes or stays as `publish --json`'s step 6 says (`notHeld`). A pair that stays, for a
   helper that keeps a baseline, is then the `kept-change` stop of step 2 at the rerun, with `status --json`'s rule 11
   way out at `"final"`. Any other head is a moved head. One that still holds the lost key ends at the `head-moved`
   wait: publish removes the pair, and the run clears the choice and the record, so the rerun with the same LABEL and
   `--keep` is in the none phase and builds on the new head. A moved head that lacks the lost key is the let-go phase in
   this run, because a rerun by LABEL could no longer name the lost key.
7. In the landed phase, and once step 6's send lands, the run takes what any run takes after it follows, which sends
   the grants documents that the coordinator never took (`publish --json`, step 2), then posts the carry's owner records
   with the bytes that the helper signed, and then uploads each host key document that the drops re-sign. It builds and
   signs nothing new. The state keeps each of those records and documents with the recorded drops until the
   coordinator stores it, holds it already or refuses it, so a run that stops among them, at a `service` stop or at the
   call's 300 seconds, leaves the rest to its rerun, which is in this phase and sends them again with the same bytes, as
   spec/revocation.md's step 7 of "What the owner's tool does" posts a record again. A record that the coordinator
   refuses here is let go with 1 `tlmaccess:` line that names it, because the publish that it rode in has landed. The
   coordinator's refusal of a host key copy as not newer leaves its server out, as spec/hostreport.md's rule 14 of "The
   rules of the host key document" says, and `revouch_refused` names it (rule 5). Any other refusal of a copy, the
   coordinator's or this device's own before the upload, such as a floor that a later read raised, is a verdict too,
   so the run lets that copy go with 1 `tlmaccess:` line that names its server as one that the removal does not re-vouch
   and gives the reason, and `revouch_refused` names that server too (rule 5). Only an upload with no verdict leaves
   the copy to the rerun. A copy that the coordinator stores is the document that this device keeps for its server
   from then on, so the rerun does not send it again. Once the state keeps nothing to send, the run drops any pair of
   the removal, and then, in 1 write, the choice, the recorded drops and the record, with the dismissal of rule 5,
   and exits 0 with the document. The agents pair, the drops' tail cut (D2), is signed in step 5 as
   the last pair of the approval. The state keeps it as it keeps the records, and the run posts it once the chain holds
   the recorded policy, with the carry's owner records, after the grants documents and before the host key uploads, by
   the same rules, so a run that stops before it leaves the pair to its rerun, and a pair that the coordinator refuses
   is let go.
   The pair holds only the removed keys of the dropped agents that check 5 of spec/signer.md's "The dropped keys'
   records" accepts, so it leaves out every key whose secret a key field of the policy holds, and it is no pair when
   that leaves no key. A request with no bundle for some server of the policy sends no pair, and a pair that would take
   the request past the most that the helper takes after the bundle pairs is left out whole. A key left out, a request
   with no bundle, a pair past the most and a pair that the coordinator refuses are each reported by 1 `tlmaccess:` line on
   stderr that names the agents left out and says that their certificates end at their expiry. The removal always goes
   on, because no agents pair is a reason for a stop.

The document of a run with no LABEL on the device `phone`, whose head holds the admin keys `phone`, `mac` and `ipad`, each
with a read key, and 2 recovery keys:

```json
{
  "v": 1,
  "candidates": [
    {"label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs", "kind": "se", "read_fingerprint": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q", "added": null, "signers": []},
    {"label": "ipad", "fingerprint": "SHA256:DG0wR7gxwMyGBsH2+Jg0xHAyM546MaLWtf83N4mzW+k", "kind": "se", "read_fingerprint": "SHA256:s1zZDKMXu6OTzeutbI4VPrXT3+G07xw2bS+GNVqhbm0", "added": null, "signers": []}
  ],
  "chain_reached": null,
  "drops": null,
  "posted_to": [],
  "refused": [],
  "revouch_refused": [],
  "restore": [],
  "threshold": null,
  "stop": null,
  "started": false,
  "waiting_for": ["lost-device"]
}
```

The document of a run of `mac` with `--drop-carry` and no `--keep`, so that `ipad` is dropped, on a head whose servers
`db1` and `web1` have host key documents that only `mac` signed, of which this device kept the one of `db1`, and whose
full description passes 16,777,216 bytes:

```json
{
  "v": 1,
  "candidates": [],
  "chain_reached": null,
  "drops": {
    "policy": "sha256:101bfc496e2fc0dd92cb91b00b6f0a84ddc8574f28a7d379b9ae3f7bbed0ee34",
    "records": [],
    "lines": [
      "120000 revocations that only mac's admin key signed stop when this takes effect, giving back access that 40 revocation entries took away on 2 servers",
      "This removes the key \"mac\" from your account.",
      "It also drops the admin key \"ipad\", a device that you did not keep, and the read keys of both devices.",
      "120000 records that mac's admin key signed are not listed, and 3 of their retires stop acting when this takes effect",
      "The revocations that lapse stop on each server once it takes the policy without the key."
    ],
    "devices": [{"label": "ipad", "kind": "se"}],
    "keys": [
      {"field": "admin_keys", "label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"},
      {"field": "admin_keys", "label": "ipad", "fingerprint": "SHA256:DG0wR7gxwMyGBsH2+Jg0xHAyM546MaLWtf83N4mzW+k"},
      {"field": "read_keys", "label": "mac", "fingerprint": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q"},
      {"field": "read_keys", "label": "ipad", "fingerprint": "SHA256:s1zZDKMXu6OTzeutbI4VPrXT3+G07xw2bS+GNVqhbm0"}
    ],
    "kept_break_glass": [
      {"field": "break_glass", "fingerprint": "SHA256:d3fgcxgipOMG6Nh1eLmo1arXU70kah0xBgRnRrEw0nA"}
    ],
    "agents": [],
    "revouched": [{"server": "db1", "added": "2026-10-12T09:30:00Z", "listed_after_base": null, "uploaded_here": false}],
    "not_revouched": ["web1"],
    "carried": [],
    "regains": [],
    "loses_again": [],
    "short": true
  },
  "posted_to": [],
  "refused": [],
  "revouch_refused": [],
  "restore": [],
  "threshold": null,
  "stop": null,
  "started": false,
  "waiting_for": ["drops"]
}
```

The document of the same removal once it landed, from a run of `mac` with the `--confirm-drops` of that document's
`policy` in place of `--drop-carry`:

```json
{
  "v": 1,
  "candidates": [],
  "chain_reached": null,
  "drops": null,
  "posted_to": ["db1", "web1"],
  "refused": [],
  "revouch_refused": [],
  "restore": [
    {"id": "servers", "name": "web1"},
    {"id": "devices", "name": "ipad"}
  ],
  "threshold": null,
  "stop": null,
  "started": false,
  "waiting_for": []
}
```

The document of a run of `mac` with `--keep ipad`, whose lost key's records revoke `deploy-bot` on `db1`, which the
drops carry, after an earlier yes sent a publish that met a moved head, so that this rerun built the drops on the new
head, and the moved head cleared the removal (rule 6):

```json
{
  "v": 1,
  "candidates": [],
  "chain_reached": null,
  "drops": {
    "policy": "sha256:53d726bbe422acf1184090d0ed6111b7112a2552377bbe9310445f3b62147c03",
    "records": ["sha256:e035be77cb285716a4b3fd0889b1fb8c6a0ebeac1ee46ab5f8f52be0820cb80c"],
    "lines": [
      "This removes the key \"mac\" from your account.",
      "That device is also signed out of your account once the removal is published.",
      "Your records sign again the revocations of deploy-bot on db1, so they stay in force.",
      "The admin threshold stays at 1."
    ],
    "devices": [],
    "keys": [
      {"field": "admin_keys", "label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"},
      {"field": "read_keys", "label": "mac", "fingerprint": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q"}
    ],
    "kept_break_glass": [
      {"field": "break_glass", "fingerprint": "SHA256:d3fgcxgipOMG6Nh1eLmo1arXU70kah0xBgRnRrEw0nA"}
    ],
    "agents": [],
    "revouched": [{"server": "db1", "added": "2026-10-12T09:30:00Z", "listed_after_base": null, "uploaded_here": false}],
    "not_revouched": ["web1"],
    "carried": [{"who": "deploy-bot", "servers": ["db1"]}],
    "regains": [],
    "loses_again": [],
    "short": false
  },
  "posted_to": [],
  "refused": [],
  "revouch_refused": [],
  "restore": [],
  "threshold": null,
  "stop": null,
  "started": false,
  "waiting_for": ["drops"]
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, every list is `[]` when empty, `drops` is null unless `waiting_for` holds `drops`,
   `chain_reached`, `threshold` and `stop` are null unless rules 3 and 6 set them, and `started` is a JSON boolean.
3. `candidates` are as in `init --recover --json` (its rule 4) at the `lost-device` wait and the `choice-stale` stop,
   and `[]` at every other end. They are the devices that could be lost: the head's admin keys, other than this
   device's own and the recovery keys, that a read key of the head names as its device, as in step 6 of `init
   --recover --json`. A run with no LABEL, while this device holds no drops or removal to go on with, ends at the
   `lost-device` wait. A LABEL that is not 1 of them, or a `--keep` that is not 1 whose `keep` is true, is the
   `choice-stale` stop, whose `candidates` are the head's, so the app asks again. `chain_reached` is as in its rule 11
   at those 2 ends and at the `drops` wait, and null at every other end. It is set from the build of this form (P4g), which builds the clause's step 1 that finds the
   base, `chain_reached`'s fallback included, as 1 function that the "What is kept" rule (P5c) reuses for the drops.
   Until P5c the base decides only the re-vouch (that form's rule 13), so while `chain_reached` is set the app says
   beside the drops' lines that the account's history could not be read back far enough to re-vouch the servers that
   other devices added, and from P5c it shows rule 11's notice. At the wait the app asks which device was lost and
   passes it as LABEL, and then shows the keep list over the other candidates as that form's rule 11 says, and passes
   the ticked ones in `--keep`. LABEL is the choice, so from P5c's build (rule 4) a run with LABEL and no `--keep`
   keeps no other device, and this form needs no `--keep-none`.
4. `drops` is the object of `init --recover --json`'s rules 5, 13 and 14, less `posted`. The drops drop every key of
   the head that the clause "What is kept" of spec/signer.md's "`sign-recovery-publish`" does not keep, with the
   choice's lost key (step 3): the keys of the base less any later version's drop of them, this device's admin key and
   read key, and the admin key and read key of each device that `--keep` names, and the clause's step 1 decides the
   base as `init --recover --json`'s rule 11 says, `chain_reached` included. A role that the drops empty takes with it
   every setting and line that is not valid without it. The drops carry the lost keys' records by
   spec/revocation.md's "What the owner's tool does", through the owner records that sign again what the owner keeps
   of them, and re-sign each host key document that this device kept and that only dropped keys signed, other than the
   servers that `not_revouched` names, as a `tlmaccess-host-key` document with the same `key` and a newer `ts`. The
   helper signs those owner records and host key documents with the policy, under the 1 approval of `sign-publish`
   (spec/signer.md, "The dropped keys' records" and "Host-key pairs"), so the removal is that 1 approval. Its
   `records` are the IDs of those owner records, in the head's order, and they are `[]` when the drops carry nothing,
   as with `--drop-carry`, which builds the drops with no carry as step 8 of `init --recover --json` says, because the
   run builds no other record. It builds no owner record that revokes LABEL's admin key. Until the build of this form
   (P4g), `tlmaccess key revoke LABEL` signs one with this device's admin key, revoking LABEL's admin key and each admin
   key and agent that its review drops, and posts it before its publish (internal/client/publish/keyrevoke.go,
   `revokeKey`). From that build neither form builds it, because no recovery key signs it, so it falls short of
   spec/revocation.md's "Cutting an admin key by record", and hosts skip its admin entries while a key is an admin key
   ("The owner exception"), so dropping it loses nothing. `revouched` are the servers whose host key document the
   drops re-sign, as that form's rule 13 says. A server that refuses the policy without the dropped keys still lets
   them in until it takes a document that drops them, which `status --json`'s `restore` names in its `servers` item.
   Until the build of the keep choice (P4j), `--keep` is exit 2. Until the build of the "What is kept" rule (P5c), the
   drops are those of `init --recover --json`'s step 8 before that build, with LABEL as the 1 lost device, so every
   other candidate stays, whatever `--keep` says, and P4j is built with P5c or before it. An untick changes nothing
   until P5c, so the apps show the keep list from P5c's build on and pass no `--keep` before it. In this form the
   device that `init --recover --json`'s rule 13 calls marked lost is the choice's lost key and not LABEL, so
   `drops.devices` lists every admin key that the drops drop other than the lost key, and an entry whose `label` is
   LABEL is a device that rejoined under LABEL after the lost one (step 4), and `keys` names its admin key under that
   label with its own fingerprint. The app says "Another device named LABEL was added after the lost one, and it is
   removed too." beside the drops' lines, with LABEL as the label, so the owner never reads that entry as the lost
   device. Cancel is the owner's decline, which runs nothing, and the next removal under LABEL removes the rejoined
   device with its own records (step 3, phase 4).
5. `posted_to` and `refused` are as in `publish --json` (its rule 5), for the removal's publish, and `[]` before it.
   `revouch_refused` are the servers whose re-signed host key document step 7 let go, in the order of their names,
   and `[]` before the upload. That is each copy that the coordinator refused as not newer, which leaves the server
   out as spec/hostreport.md's rule 14 of "The rules of the host key document" says, and each copy that any other
   refusal let go, the coordinator's or this device's own before the upload. The 2 are 1 list because the app says the
   same of both, what it says of `not_revouched`, and the `tlmaccess:` line of the second gives its reason. `restore` is
   `[]` unless the exit is 0, and then it is `status --json`'s `restore` (its rule 15) as this run computed it once the
   chain held the recorded policy, after the write that ends the removal. From the build of status's checklist (P4f),
   that write records the dismissal of the `devices` item of LABEL, as `tlmaccess restore dismiss devices LABEL` records
   one, because the chain doesn't say which device the owner lost. So the app shows the done screen's "Set up N
   things again…" from it and then follows `status --json`. `started` is true while this device's state holds the
   removal's record, which is LABEL, the choice's lost key (step 3), the `--keep` labels and the drops' `--drop-carry`
   choice, and which the run writes once the helper has signed the pair and before it sends the publish, so from D2's
   signed phase on, and false otherwise. So it is false at exit 0, at `head-moved` and `refused`, and at the `drops`
   wait or the stop after the run lets the pair go, which clear it (step 3). While it is true, the app says beside the
   words of every stop and wait that removing the lost device has started and can't be stopped, because a `change
   cancel` of the removal's pair doesn't end it. The run holds the signed pair, its grants documents and the carry's
   owner records as the kept pair of `publish --json`'s step 4 (step 5), so a Force publish or a `tlmaccess publish`
   while the removal is held sends the whole removal first with no new approval. Its exit 0 `changes` then list the
   pair's `key-remove` changes, which come from its policy against the head that the pair names as `previous` (step
   5), and `policy-edit` when the drops drop more than admin keys and read keys, and nothing else. A change staged
   beside the pair stays staged, so that publish ends at `other-changes` with it (`publish --json`, step 4). The app
   reads `removing` after it and finishes the removal, which uploads what the publish doesn't send.
6. `waiting_for` holds at most 1 value, `lost-device`, `drops` or `head-moved`, and a reader treats a value that it
   doesn't know as still waiting. At `drops` the app shows the drops (rule 4), and the owner's yes is a rerun with the
   same LABEL and `--keep` and with `--confirm-drops` set to `drops`'s `policy`. While the state holds no removal's
   record, a yes whose head is no longer the one that the drops were built on, whose LABEL or `--keep` differ, whose
   HASH is not the recorded policy's or whose policy's `expires` has passed on this device's clock ends at `drops` again
   with new drops, so that no yes signs bytes other than those that the owner saw, and the app shows them again. While
   it holds one, a rerun asks no new approval and goes on with or without `--confirm-drops` or `--drop-carry` (step 3),
   so the finish that `removing` offers passes neither, never asks the helper for the held pair and never ends at
   `declined`, and it ends at `drops` only once the let-go phase has cleared the record. A no is the app not running the
   command again. `head-moved` is a head that moved before the coordinator took the pair and that still holds the lost
   key, so that the pair can never land, as in `publish --json` (its step 6). Nothing landed, the run cleared the
   removal, and the rerun with the same LABEL and `--keep` builds new drops on the new head and ends at `drops`, so the
   owner reads them again. This form's `head-moved` and `refused` clear the record and the choice with its
   `--drop-carry` choice, so their rerun carries nothing only with `--drop-carry` again, and the let-go phase keeps the
   choice (step 3). `stop` is 1 id on exit 1 and null at every other end. At `declined`, the owner's no at the helper's
   approval, the recorded drops stay for the next yes. At `refused`, a definite refusal on a head that did not move,
   nothing landed and the keys that the drops drop still sign on the account, so the run cleared the removal, and the
   app's way on is the removal again from its first question. While `status --json`'s `kept_change` is set then, which a
   helper that keeps a baseline leaves (step 6), the rerun meets the `kept-change` stop at step 2, so the app's way on
   is that stop's words at `"final"` in place of the removal again. This form's stops are `service`, `refused`,
   `declined`, `new-key`, `threshold`, `carry`, `choice-stale`, `removal-held`, `kept-change` and `other`, and a reader
   shows any other id as `init --recover --json`'s rule 12 says. Each but `removal-held` and `kept-change` is an id of
   that rule, with the same words, which name this app's own device where they name the Mac. At `threshold`, `threshold`
   is the head's `admin_threshold`, and the app says "This account needs N approvals for every change, so a device can't
   be removed here.", with the way on of step 3. This form's own words are these. 1. `removal-held`: the state holds the
   record of a removal of another LABEL than this run's (D2). "Removing another device has started on this device and
   isn't finished. Finish it first.", and the way on is to finish the held removal: the app reruns this form with the
   LABEL and `--keep` labels that `status --json`'s `removing` names (its rule 15), in place of the ones that stopped.
   2. `kept-change`: this device keeps a signed pair of an earlier change that no publish can send (steps 2 and 5). "An
   earlier change is waiting. Cancel it first.", and the way on is `tlmaccess change cancel ID` (its section) with the
   `kept_change.id` of `status --json`, and then this form again. When that `kept_change`'s `refused` is `"final"`, the
   app says in place of these words and this way on what status's rule 11 says at `"final"`, so the way out is another
   device or recovery onto a new device key, because the pair that stays kept then is one whose helper keeps a baseline
   or that another key signed too, and a rerun after its cancel can be refused again.
7. Exit 0 is a removal whose verified chain holds its recorded policy once the run has sent all that the removal posts
   and uploads, exit 3 is a wait of rule 6, and exit 1 is a stop, and each prints the document. Exit 2 is a flag that
   breaks its rule (step 1). A `--drop-carry` while the state holds the removal's record (rule 5) is no flag that
   breaks its rule, because whether the record is held is a check against the state, so the run goes on as it would
   without the flag, with a `tlmaccess:` line on stderr (step 3). Exit 75 and 77 are as for `pending --json`. Exit 2, 75
   and 77 each print nothing on stdout and 1 `tlmaccess:` line on stderr. The `tlmaccess:` line of a stop stays on stderr
   beside the document. A rerun with the same flags goes on from where a run ended. A rerun with LABEL after exit 0 is
   the `choice-stale` stop, because the head no longer holds LABEL and the state no longer holds its drops, so at that
   stop the app reads `status --json` first, and a `devices` there that lacks LABEL, with `removing` null, is a removal
   that landed, as `key remove --json`'s rule 6 sends the app to `key list --json`. While the state records a choice, a
   run meets `choice-stale` at step 4's drops that would change nothing, where the head holds nothing that the removal
   drops, and at phase 5's test, which phase 4 holds another LABEL or a new `--keep` to and which a rejoin's run takes
   once it clears the choice (step 3). The app's reading holds at both, because a `devices` that lacks LABEL with
   `removing` null is a removal that landed, this device's or another's.
8. It never holds a passphrase, a private key or a token. `drops` holds hashes and the description's lines, and no byte
   of the policy or the records.
9. The examples in this section are what the build of this form prints, and that build's test compares each to what
   `key revoke --json` prints, with the fences that its test reads.

## `tlmaccess key review --json [--offer HASH [--retire ID | --retire all]...]`

This is the review after a drop (spec/revocation.md, "The review after a drop"). The app runs it when it starts and after
each `publish --json`, `init --recover … --json` and `key revoke --json` that ends at exit 0, and the iPhone runs it as a
call. With no `--offer` it signs and records nothing. `--offer HASH` answers the document whose `offer` is HASH: `--retire
all` retires every record of it, `--retire ID` that record, and `--offer` alone is a no. Every record of the offer is
recorded as shown, so one that no `--retire` names, or that waits past the run's cap, comes back only in `earlier`.

The steps:
1. It holds the flags to their rules: HASH is `sha256:` and 64 lower-case hex digits and comes once, ID is a record ID
   and comes once, `--retire` needs `--offer`, and `all` comes alone. Under the owner lock it follows the head and posts the records that
   this device holds and the coordinator has no verdict on.
2. With nothing owed, it ends at exit 0 with `reviews` `[]` and reads no list.
3. It reads the report of each server of the head, and keeps the servers still open for each owed key in `open_on`.
4. It reads the records of every owed key in 1 pass and sorts them (rule 4). A key whose review is done leaves the state
   after this run's pass, unless the run offers records and has no `--offer`, records wait past its 16 owner records, the
   pass left out a record that it could not judge, or a `signed` record's retire waits to post.
5. An offer that differs from HASH signs and records nothing and ends with the new document, at exit 3 while it offers
   records, so no answer signs records the owner didn't see, and an ID that the offer lacks is the `other` stop. Otherwise
   it records the offer as shown and signs the chosen through `sign-record`, up to 256 in each owner record and 16 owner
   records in a run, posting each before it signs the next. The helper's approval of each owner record is the owner's
   prompt.

The document, after a recovery that dropped the read key of the lost device `phone`, whose host `web1` has not reported the
drops, abridged where `…` stands for the rest of an ID, a fingerprint or a line. The first record revokes the key of the
agent `bot` and a forced-command line of the routine CA, and the second was also signed by a key of the head:

```json
{"v": 1,
 "reviews": [{"role": "agent", "label": "phone", "fingerprint": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI",
              "version": 14, "open_on": ["web1"]}],
 "lines": ["bot's key (agent record) regains every login it gives on every server of the tenant; deploy@web1's forced-command line under the routine CA (agent record) regains its logins on every server of the tenant"],
 "records": [{"id": "sha256:a864…", "role": "agent", "retire": "offered",
              "lines": ["bot's key (agent record) regains every login it gives on every server of the tenant",
                        "deploy@web1's forced-command line under the routine CA (agent record) regains its logins on every server of the tenant", "…"],
              "regains": [{"who": {"kind": "agent", "name": "bot"}, "what": "every_login", "principal": null,
                           "servers": ["web1"], "every_server": true},
                          {"who": {"kind": "key", "name": null}, "what": "forced_command", "principal": "deploy@web1",
                           "servers": ["web1"], "every_server": true}]},
             {"id": "sha256:0c1f…", "role": "agent", "retire": "cosigned", "lines": ["…"], "regains": []}],
 "earlier": {"records": [], "line": null}, "offer": "sha256:5e88…", "retired": [], "waiting": 0,
 "waiting_for": ["choice"], "stop": null}
```

The rules, each of which holds for version 1:
1. `v` is 1.
2. Every key is always present and every list is `[]` when empty. `offer`, `earlier.line` and `stop` are null when they
   hold nothing.
3. `reviews` are the open reviews, 1 for each dropped key, in the state's order. `role` is `agent`, `owner`, `narrowing`
   or `delegated:<id>`. `label` is the admin key's label or the read key's device, and null for the narrowing key and a
   delegate's key. `fingerprint` is the form that `ssh-keygen -l` prints, `version` the policy version that dropped the
   key, and `open_on` the head's servers, in its order, that have not reported its drop.
4. `records` are what this run shows, in ID order. `retire` is `offered` for a record that the review can end, `cosigned`
   for one that a key of its role in the head also signed, `stays` for one that can't be retired, whose line says to issue
   the access again, and `signed` for one whose retire this device signed and the coordinator has given no verdict on. A
   reader shows a value it doesn't know as `stays`. A record whose retire this run stored is left out, because the next
   pass no longer takes it. `lines` are the record's headlines and then its lines, shown in order and never edited. `regains` are
   the headlines as structure (rule 12).
5. `lines` at the top is the full description: the count headline first past 16 headlines, then the headlines in their 1
   joined line. The app shows it whenever it shows the records as rows.
6. `earlier` are the records that this device showed before on every server where the pass takes them, by ID, with 1
   `line` that counts them. They are in the offer, and are never shown again in full.
7. `offer` is `sha256:` and the hex SHA-256 of the IDs of every `offered` record and of `earlier`, sorted and each ended by
   1 LF. It is what `--offer` takes. The document of a run that answered its offer holds null, because that offer is
   answered.
8. `retired` are the IDs of the owner records that this run signed and the coordinator stored. `waiting` counts the
   records past the run's 16 owner records, which the next run offers.
9. `waiting_for` holds at most 1 value: `choice` while `offer` is not null or `waiting` is above 0, else `posting` while
   a `signed` record is unposted, else `hosts` while a review is open. A reader treats a value it doesn't know as still
   waiting.
10. Exit 0 is no review open with nothing to choose or post, exit 3 a wait of rule 9, and exit 1 a stop, and each prints
    the document. `stop` is `service`, `declined` or `other`, with `init --recover --json`'s rule 12 words, and
    `retired` says what landed before it. Exit 2 is a flag that breaks its rule, and exit 75 and 77 are as for `pending
    --json`. Exit 2, 75 and 77 print nothing on stdout and 1 `tlmaccess:` line on stderr.
11. It never holds a passphrase, a private key or a token.
12. From the build of #1840, each record has 1 more key, `regains`, added within version 1 as `status --json` added its keys
    within version 2 (rule 18 there), because it is a new key and no key, type or meaning before it changes, and the app reads
    the document of the CLI that it bundles. It holds 1 entry for each headline among the record's `lines`, in their order,
    and `[]` for a record whose `lines` hold none, such as a `cosigned`, `stays` or `signed` record. The CLI writes each entry
    and its headline from the same values, so that the 2 can't differ, and a reader takes the entry and never parses a line.
    An entry has these keys:
    1. `who` is `{"kind", "name"}`, the key or holder that regains the access. `kind` is `admin` for an admin key of the
       head, `agent` for an agent's key and for the certificates of an ID entry, `device` for a read key, and `key` for any
       other key: the narrowing key, the routine CA, a delegation's key and a key that the head does not hold. A line of a CA
       or a certificate of a CA by serial is the CA's key. `name` is the head's label for it, which is the admin key's label,
       the agent's name, the read key's device, a delegation's name, and the ID of an ID entry that the head holds as an
       agent. It is null when the head gives the key no label, and it is never a fingerprint.
    2. `what` is `every_login` for a key's every login and for every line of a principal under a CA, `certificates` for
       the certificates of an ID or a serial, and `forced_command` for a principal's forced-command line under a CA.
    3. `principal` is the principal of an entry that names one, which is every line of a principal and a forced-command
       line, as account@host, and null for any other. It sits beside `what` so that `what` stays a plain value to switch
       on, and the app says "logins as PRINCIPAL" for `every_login` and "the forced command of PRINCIPAL" for
       `forced_command`.
    4. `servers` are the head's servers that the access comes back on, in name order, and `every_server` is true when it
       also comes back on every server enrolled later. A headline "on every server of the tenant" has all the head's
       servers and `every_server` true.

    A reader that meets a `kind` or a `what` that it doesn't know shows the record's `lines` instead.

## `tlmaccess key break-glass --pub FILE --json`

This adds a break-glass key to the policy and publishes it, for the app's restore checklist, whose `break-glass` item
(`status --json`, rule 15) says that the account has no emergency key. A break-glass key is an ordinary SSH key that has to
work when Tilism Access does not, so the app makes it with `ssh-keygen` into a file that the owner keeps, and this form takes
its public line and nothing else: it never makes, reads or holds the private key. The Mac app runs it as a child process, and
the iPhone app runs it in a call (`TilismCall`), where the admin key signs through the call's callback with `--key admin`, as
in `publish --json`'s step 5. It asks no question: the helper's prompt, rendered from the decoder's diff, which names the new
emergency key, is the owner's 1 approval. A run without `--json` is exit 2, because the form is the app's, and the owner who
edits `policy.yaml` by hand puts the line under `break_glass` and runs `tlmaccess publish`.

The run goes in these steps.

1. It holds the command line to its rules before it opens anything: no argument, `--json`, and `--pub` once, as an absolute
   path, because the app's working directory is not this run's. FILE holds exactly 1 public key line that a policy can hold
   (spec/policydoc.md, "Rules a document satisfies on its own", rule 2, which is the rule of every key field and holds
   `break_glass` to no type of its own). Otherwise it is exit 2, and nothing is printed on stdout.
2. Under the owner lock it follows the head as step 2 of `publish --json` does. An account with no published policy is the
   stop `other`.
3. It holds the key to that verified head. A key that the head holds under `break_glass` already is the stop `already`, and a
   key that the head holds in any other field is the stop `other-role`, an admin key, a read key, a recovery key, an agent's
   or a CA's among them, because a key has 1 role (spec/policydoc.md, the same rule 2). A key and its FIDO twin are 1 key.
   Neither stop signs or sends anything.
4. While anything is staged, `policy.yaml`'s own edits included, or a signed pair waits in the pending file, the run ends at
   exit 3 with `waiting_for` `["other-changes"]` and the staged changes in `changes`, before it writes or signs anything, as
   step 3 of `publish --json` does. The app has the owner publish or drop those changes and runs the form again.
5. It writes the line under `break_glass` in `policy.yaml`, which it makes when the file has none, and publishes it as
   `publish --json --change policy-edit` does, by that form's steps 4 to 7, behind the helper's 1 approval. A change of the
   break-glass keys costs the head's admin threshold (spec/policydoc.md, "How many signatures a change needs"), so above 1 the
   run signs once and keeps the pair, and ends at `waiting_for` `["co-signers"]`. A publish that does not happen restores
   `policy.yaml`, except when `publish --json` keeps the pair, because the kept pair is then the source of the next publish. A
   policy that the compile refuses, such as a 17th break-glass key or a server with a `root_account` and no `target`
   (spec/policydoc.md, rule 8 of the same section), is the stop `other`, and its `tlmaccess:` line says why.

The document is `publish --json`'s document, with its rules, waits and reruns, and with 1 more key, `stop`, which is null
unless the run stopped. The document of a key that the coordination service holds:

```json
{
  "v": 1,
  "changes": [{"change_id": "policy-edit", "kind": "policy-edit", "label": null, "threshold": null}],
  "policy": {"version": 9, "hash": "sha256:0f8a5c3e7d1b4a6c92e0b8d4f6a1c3e5b7d9f0a2c4e6b8d0f1a3c5e7b9d1f3a5"},
  "posted_to": ["web1"],
  "refused": [],
  "waiting_for": [],
  "stop": null
}
```

The document of a run on a head with an admin threshold of 2, whose pair waits for the other admin keys:

```json
{
  "v": 1,
  "changes": [{"change_id": "policy-edit", "kind": "policy-edit", "label": null, "threshold": null}],
  "policy": null,
  "posted_to": [],
  "refused": [],
  "waiting_for": ["co-signers"],
  "stop": null
}
```

The document of a key that the head holds as a break-glass key already:

```json
{
  "v": 1,
  "changes": [],
  "policy": null,
  "posted_to": [],
  "refused": [],
  "waiting_for": [],
  "stop": "already"
}
```

The document of a key that the head holds as an admin key:

```json
{
  "v": 1,
  "changes": [],
  "policy": null,
  "posted_to": [],
  "refused": [],
  "waiting_for": [],
  "stop": "other-role"
}
```

The rules, each of which holds for version 1:

1. `v` is 1, and any change to a key, a type or a meaning of version 1 is version 2, and so is a new `stop` id. A reader
   refuses a `v` that it doesn't know. Every key is always present, and every list is `[]` when empty.
2. `changes`, `policy`, `posted_to`, `refused` and `waiting_for` are those of `publish --json` (its rules 2, 3, 5 and 6). A
   run that published the key has `changes` of the 1 `policy-edit` and a `policy` that the coordination service holds, and a
   run that ended at a stop has `policy` null and no change.
3. Exit 0 is a key that the coordination service holds, whatever its grants documents did. Exit 3 is a wait of `waiting_for`
   and prints the document. Exit 1 is a stop, which prints the document with `stop` set and 1 `tlmaccess:` line on stderr that
   says why. `stop` is null at exit 0 and 3, and 1 of these ids at exit 1:
   - `already`: the head holds the key under `break_glass` (step 3).
   - `other-role`: the head holds the key in another field (step 3).
   - `declined`: the owner's no at the helper's approval (step 5).
   - `other`: any other end, whose `tlmaccess:` line says why.
4. Exit 2 is a command line that breaks step 1. Exit 75 and 77 are as for `pending --json`. Exit 2, 75 and 77 print nothing on
   stdout and 1 `tlmaccess:` line on stderr.
5. Nothing is signed before the stops of steps 1 to 4, so a rerun after any of them starts over. A rerun after the key was
   published ends at `already`.
6. It never holds a passphrase, a private key or a token. FILE is a public key.
7. The examples in this section are real output, because a test of the CLI compares each to what `key break-glass --json`
   prints, from the build of this form on (#1839).

## `tlmaccess change cancel ID`

This drops the change that this device keeps and that the service does not hold, for a program such as the Tilism Access app,
which takes ID from `kept_change.id` of `status --json` (its rule 11). The section is from the build of `kept_change`
(#1188), and so are rule 5's drop at no published head and the ID that the app reads. It has no `--json` form, because
it has no document to print: the app reads the outcome from its exit and then from `status --json`, whose `kept_change`
is null once the change is gone. It needs no network and no key, and a call from the iPhone app (`TilismCall`) runs it.

1. Exit 0 is a change that was dropped. Its 2 lines on stdout are for a terminal, and the app ignores them.
2. Exit 2 is a form that breaks its rule: an ID that is not `c-` and 32 lower-case hexadecimal digits, a count of
   arguments other than 1, or a flag such as `--json`.
3. Exit 75 is as for `pending --json`: another tlmaccess command holds the lock, nothing was done, and the app tries again.
4. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr, and nothing was dropped. Among its causes are
   a device that keeps no change or keeps one under another ID, a device with no admin key, and a change file that can't
   be read or removed, so the app reads `status --json` again and acts on its `kept_change`, and never on that line.
5. Dropping a kept version 1 works on a device that has published no head (`publish --json`, rule 8). It does not undo
   what a signer that keeps a baseline holds, which is why the start-over of `status --json` rule 11 has the helper
   forget that first publish afterwards.
6. From the build of `key revoke --json` (P4g), dropping a removal's pair removes the pending file alone and leaves the
   removal's record, because a removal stages nothing else, and the removal's next run writes the pair again from the
   recorded bytes (that section, step 5). A cancel never ends a removal.

## `tlmaccess notifications register --json` and `unregister --json`

These are the answers to the app's registration of its APNs token with the coordination service, for a program that shows or
acts on them, such as the Tilism Access app. `tlmaccess notifications register --apns-token HEX --environment development|production`
and `tlmaccess notifications unregister` are hidden commands, because only an app holds a token. Each is signed by this device's
read key, with no touch, and sends a `ts` that is above the `ts` of its last counted call to the account, which is every call
except one that the service refused for its authentication, its message, its clock or its environment (spec/proto.md,
"Notifications"). The token never appears in the document, on stderr or in a file.

`register` in production:

```json
{"v": 1, "environment": "production", "head_version": 13, "refused": null}
```

`unregister`, which has no environment:

```json
{"v": 1, "environment": null, "head_version": 13, "refused": null}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present. `environment` is `development` or `production` for `register`, as the flag gave it, and null for `unregister`.
3. `head_version` is the version of the policy head that this device holds when it calls, read under the same lock, and not the coordination service's. The app compares it with the version that it verifies later (spec/notify.md, "What the app registers"), and a device whose head lags gets 1 harmless repeat registration.
4. `refused` is null when the service took the call, and otherwise the Connect code that refused it (spec/proto.md, "Notifications"): `unimplemented` for a service that sends no notifications, `out_of_range` for a device clock more than 30 seconds ahead of the service's or 300 seconds behind it, `failed_precondition` for an environment that the service sends no notifications in (`register` only), and `aborted` for a later call of this device's read key, which the app shows the owner as a warning, because the holder of the key may be someone else. A reader treats a string that it doesn't know as refused.
5. Exit 0 prints the document with `refused` null, and it is the same for a call that the service applied and for one that it had seen already. Exit 3 prints the document with `refused` set and 1 `tlmaccess:` line on stderr, and means that the service answered and nothing changed. Exit 75 prints nothing on stdout and the lock's `tlmaccess:` line on stderr, and exit 77 prints nothing on stdout and 1 `tlmaccess:` line on stderr, as in the section of `pending --json` (its rule 9), and both mean that nothing was done. Exit 2 is a flag that is missing or not in its 1 spelling (`--apns-token` is lower-case hex, and `--environment` is `development` or `production` in lower case). Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr: a device that follows no published policy or whose read key is not in one yet, a record of this device's earlier calls that can't be read, and any other answer of the service.
6. The examples in this section are real output, because a test of the CLI compares each to what the commands print.

## `tlmaccess status --json`

This is what `tlmaccess status` decides of the owner's servers, for a program that shows it, such as the Tilism Access app. It comes from
the same judgement as the human lines (`Publisher.Status` in internal/client/publish), so the 2 forms can't differ on it. It
reads every host's report through the verifier and the read key, and nothing in it comes from a document that failed its check.
It is never what a decision is made from, except that the start-over of rule 14 reads from it whether the service holds
a policy for the account, and that the app offers to finish a recovery or a removal and to set things up again from rule
15, each of which runs a command that holds its own checks. `tlmaccess status [HOST...]` names the servers to show, and shows
every server of the head when it names none.

The full document, from a device whose head is version 13, with a server that is behind and carries a finding of the host's, a
server that has made no report, a server that is current and carries information and could take the routine CA that the vendor holds now, and 2 sign-ins, of which this device can
read 1:

```json
{
  "v": 2,
  "set_up": true,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "service": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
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
      "info": [], "ca_ready": false
    },
    {
      "name": "db1", "tags": [], "host_key": "SHA256:NcKPfqzVsQqfON4VscEDYyaPCHL8jrqeX7RgV06KS8E", "pin": "first-use",
      "state": "no-report", "expected_version": 13, "report": null, "looks": [], "info": [], "ca_ready": false
    },
    {
      "name": "web1", "tags": ["web"], "host_key": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q", "pin": "host-cert",
      "state": "current", "expected_version": 13,
      "report": {"reported_at": "2027-01-15T07:58:00Z", "applied_version": 13},
      "looks": [],
      "info": [{"kind": "network-denial-residual", "subject": "", "text": "\"the kernel cannot deny it\""}], "ca_ready": true
    }
  ],
  "kept_change": null,
  "waiting_for": [],
  "retry": null,
  "recovery": null,
  "removing": null,
  "restore": [],
  "retired": [],
  "sign_ins": {
    "listed": true,
    "entries": [
      {
        "signed_in_at": "2027-01-15T07:40:00Z", "session_id": "\"5e5510115e5510115e5510115e551011\"", "readable": true,
        "id": "0123456789abcdef0123456789abcdef", "kind": "github", "email": null, "login": "octocat", "passkey_label": null
      },
      {
        "signed_in_at": "2027-01-14T21:05:00Z", "session_id": "\"5e5510225e5510225e5510225e551022\"", "readable": false,
        "id": null, "kind": null, "email": null, "login": null, "passkey_label": null
      }
    ]
  },
  "sign_in": {
    "listed": true, "providers_on": true,
    "methods": [
      {
        "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "kind": "google", "status": "signed",
        "email": "owner@example.com", "login": null, "passkey_label": null,
        "signed_by": "mac", "signed_by_key": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs", "added_at": "2027-01-10T09:00:00Z"
      },
      {
        "id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "kind": "github", "status": "sign_up",
        "email": null, "login": "octocat", "passkey_label": null,
        "signed_by": null, "signed_by_key": null, "added_at": "2026-12-01T10:00:00Z"
      },
      {
        "id": "cccccccccccccccccccccccccccccccc", "kind": "passkey", "status": "unsigned",
        "email": null, "login": null, "passkey_label": "Laptop",
        "signed_by": null, "signed_by_key": null, "added_at": "2027-01-14T21:00:00Z"
      }
    ],
    "warning": true
  },
  "console": "https://console.example.com",
  "sign_outs": {
    "listed": true,
    "entries": [
      {
        "ended_at": "2027-01-15T07:52:00Z", "session_id": "\"0123456789abcdef0123456789abcdef\"",
        "ended_by_key": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI",
        "ended_by_session_id": "\"fedcba9876543210fedcba9876543210\""
      }
    ]
  },
  "routine_ca": {"operator": "vendor", "server": null},
  "stop": null
}
```

The document of a device that is not a complete owner setup:

```json
{
  "v": 2,
  "set_up": false,
  "account": null,
  "checked_at": "2027-01-15T08:00:00Z",
  "policy": null, "devices": [], "servers": [], "kept_change": null, "waiting_for": [], "retry": null,
  "recovery": null, "removing": null, "restore": [], "retired": [], "sign_ins": null,
  "sign_in": null, "console": null, "sign_outs": null, "routine_ca": null, "stop": null
}
```

The document of a device that has stored no head, whose service holds no version 1 (rule 13, case 1), which is the
only document that the start-over of rule 14 acts on:

```json
{
  "v": 2,
  "set_up": true,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "service": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "checked_at": "2027-01-15T08:00:00Z",
  "policy": null, "devices": [], "servers": [], "kept_change": null, "waiting_for": [], "retry": null,
  "recovery": null, "removing": null, "restore": [], "retired": [], "sign_ins": {"listed": false, "entries": []},
  "sign_in": {"listed": false, "providers_on": null, "methods": [], "warning": false}, "console": null,
  "sign_outs": {"listed": false, "entries": []}, "routine_ca": null, "stop": null
}
```

The document of a device that has stored no head and could not ask its service (rule 13, case 3), which is exit 3:

```json
{
  "v": 2,
  "set_up": true,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "service": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "checked_at": "2027-01-15T08:00:00Z",
  "policy": null, "devices": [], "servers": [], "kept_change": null, "waiting_for": ["follow"], "retry": "service",
  "recovery": null, "removing": null, "restore": [], "retired": [], "sign_ins": {"listed": false, "entries": []},
  "sign_in": {"listed": false, "providers_on": null, "methods": [], "warning": false}, "console": null,
  "sign_outs": {"listed": false, "entries": []}, "routine_ca": null, "stop": null
}
```

The rules, each of which holds for version 2:

1. `v` is 2, any change to a key, a type or a meaning of version 2 is version 3, and a reader refuses a `v` that it doesn't know. Every key is always present, and every list is `[]` when empty.
2. `policy` is the verified head that the CLI judged against, as its version and hash. `devices` are its admin keys, in
   the head's order, as label and fingerprint (the SHA256 form that `ssh-keygen -l` prints). `servers` are its servers
   in the head's order, which is by name, including a server with no report. A HOST that was asked for and that the head
   doesn't list is dropped, and so is any report for a name that the head doesn't list. An account that has published no
   policy is `set_up` true with `policy` null and every list empty, and a device that has stored no head learns that
   from the coordination service (rule 13).
3. `report` is null unless the host's signed report verified against the host's report key, which the head's admin keys vouch for. Then it holds `reported_at`, the report's signed `ts`, and `applied_version`, which is null when the host has applied no grants document.
4. `state` is 1 word, the first of these 13 that holds, in this order:
   1. `unreadable`: a call to the service for the host failed.
   2. `not-enrolled`: the service holds no key document for the host.
   3. `no-report`: the service holds no report for the host.
   4. `unverifiable`: the report doesn't verify, so `report` is null.
   5. `clock-ahead`: the report is dated in the future.
   6. `stale`: the report fails the freshness rule that `tlmaccess status` applies, `enrol.Fresh`, so that the threshold is the CLI's and isn't restated here.
   7. `waiting`: the service serves no document of the head for this server yet, so `expected_version` is null.
   8. `unconfirmed`: the report names the expected document, from a pin that nothing but the owner's own answer vouched for, or from no pin, which `enrol.Judge` never counts as applied.
   9. `behind`: the host runs a version below `expected_version`, or none.
   10. `ahead`: the host runs a version above `expected_version`.
   11. `other-document`: the host runs `expected_version` and another document.
   12. `needs-look`: every check above passes, and the report carries at least 1 look.
   13. `current`: every check above passes and the report carries no look, so `looks` is `[]`, though `info` can hold findings.

   A reader refuses a `state` that it doesn't know, so that a new word fails closed. Only `current` is the green tick.
5. `tags` are the head's tags of the server, in its order. `host_key` is the fingerprint of the host key that this device pinned for the server, and `pin` is how it came to trust it, in the words of the human line: `fingerprint`, `known-hosts`, `host-cert`, `code` or `first-use`, where `code` is a server that `tlmaccess host join` added by a code that this device verified. For a server that this device holds no record of, which the head names and `tlmaccess host add` has not run for, `host_key` is `""` and `pin` is `none`, which means that this device holds no pin for the host. `expected_version` is the version that the head says the server runs, from the same expectation that the human line uses, and null when the head's change for it isn't served yet.
6. `looks` and `info` are the findings of the host's report, split by the rule of `enrol.Findings` (spec/hostreport.md, "The kinds in use"): a notice of the kind `network-denial-residual` is information, and any other finding is a look, a kind that the CLI doesn't know included. Each is `{"kind", "subject", "text"}`, and they come with any `state` that has a report. A finding that has no kind or no subject has `""` for it. `kind` is the notice's kind as the report holds it, which the decoder holds to 32 printable ASCII bytes, and `""` for the findings that the CLI words itself, which are a refused or undone document, an expired grants document, a dropped routine CA line, what a refusing host still gives and what the check of its records says (rule 22). A host whose report names a refused document in `rejected` defers every later document, so the CLI compares the document that it runs, once it verifies under the owner's keys, with the one that the service serves, when the host runs a lower version than that one and its report is not stale. Then it adds 1 look that names the version that the host runs, and the refused version and its reason when no look of an undone document names them, and tells the owner to fix the cause and publish again, and after it 1 look for each thing that the served document removes and the host still gives (`enrol.Withheld`). A refusing host whose document removes nothing that the host still gives adds no look. One whose documents can't be compared adds 1 look that says why and tells the owner to fix the cause and publish again (`enrol.WithheldUnknown`).
7. Every host-supplied word of a finding is escaped exactly once, by the CLI, so a reader shows `subject` and `text` as they are and never unquotes or escapes them again. The CLI's own words are the `text` of the findings that have no kind, 1 line each, and the line of a refused or undone document, or of a refusing host that names its refusal, has the host's reason quoted inside it. A look for what a refusing host still gives quotes the owner's own document whole, as the diff of `publish` does. The look that says why it can't be shown quotes its cause after the CLI's words, clipped, because the cause can hold the coordination service's words. Every other `subject` and `text` is the host's own word, whatever its kind, because the CLI writes no text for a known kind either. Each is a Go-quoted string, clipped, as the human line prints it: `canon.Quote`, which is `canon.QuoteUpTo` with a 32-byte clip that notes the full length, so that printable non-ASCII is not escaped. It is the rule of `pending --json`, and the 2 change together to the decoder's rule in #968 (v0.2).
8. `checked_at` is this device's clock when it judged, and `reported_at` is the report's signed `ts`, both in RFC 3339 and UTC to the second. The app computes relative times itself.
9. Exit 0 prints the document whatever the servers' states are, unlike the human command's exit 3 for anything that
   needs a look. A device that isn't a complete owner setup (the owner mode is not finished, or its account or its
   recovery keys are missing) exits 0 with `"set_up": false`, `policy` null and every list empty, as `key list --json`
   does, and reads nothing from the service. From the build of rule 15 (P4f), such a device whose owner mode a recovery
   started and has not finished also has `recovery` set, from its state alone, so that the app finds the unfinished
   recovery there. Exit 75 and 77 are as for `pending --json`. A device with no stored
   head exits as rule 13 says. A head that has lapsed is exit 3, as the human command exits for it, with its republish
   advice in 1 `tlmaccess:` line on stderr. Until the build of rule 12 it prints nothing on stdout,
   because a document judged against a lapsed head would show ticks that nothing can vouch for, and from that build it
   prints the document of rule 12, whose lists are empty for the same reason. That line names the terminal's
   `tlmaccess publish --republish`, and the app renews the head with
   `tlmaccess publish --json --republish` (that section) in its place, from the build of `tlmaccess publish --json` (#1188). A
   HOST that is no host name is exit 2. Exit 1 at the `removed` stop of rule 17 prints that rule's document and its 1
   `tlmaccess:` line. Any other exit, a mode file that can't be read included, prints nothing on stdout and 1 `tlmaccess:` line
   on stderr.
10. The examples in this section are real output, because a test of the CLI compares each to what `status --json` prints.
11. From the build of `kept_change` (#1188), the document has 2 more keys, `kept_change` and `waiting_for`, and the
    examples gain them in that build. They are in version 2 because no release prints this document before them: v0.1.0
    has no `status --json`, and the apps that read it ship with that build. A reader of version 2 may therefore require
    both keys. `kept_change` is the signed pair that this device keeps for its next publish (`tlmaccess publish --json`,
    rule 8), and null when it keeps none. Otherwise it is `{"id": I, "version": N, "hash": H, "refused": R}`, where I is
    the kept change's ID, `c-` and 32 lower-case hexadecimal digits, which `tlmaccess change cancel` takes, N is the
    version of the kept policy, H is its hash in the form of `policy.hash`, and R is 1 of 3 values. An R of null means
    that no refusal has come for the pair, as when it waits for more of the head's admin keys. `"final"` means that the
    service refused the pair for good, so no rerun on this device can publish it. `"retrying"` means that the refusal
    was not final, and the next publish sends the pair again with no new approval. A reader treats an R that it doesn't
    know as `"final"`, so that a new word fails closed. The CLI stores R beside the pair when the refusal comes in, and
    drops both with the pair, so status reads it from this device's state and makes no call for it. At `refused`
    `"final"`, the app says that this device can't publish the change and that the way out is another device or recovery
    onto a new device key. While `removing` is set (rule 15), the app offers to finish the removal in place of that way
    out, as `key add --json`'s rule 5 says, because the removal's run ends at its `refused` or `kept-change` stop when
    the final pair blocks it, and the app then gives this way out (`key revoke --json`, steps 5 and 6). At `version`
    1, a first publish with no account behind it, the way out is to start over instead: `tlmaccess change cancel I` (its
    section) drops the kept version 1 (`publish --json` rule 8), the app's helper forgets that first publish with
    `forget-first-publish` and H once this document says what rule 14 asks for, and setup runs again. The app reads H
    from `kept_change` before it cancels, since nothing on this device holds H once the pair is dropped. `waiting_for`
    is `["republish"]` at a lapsed head (rule 12), `["follow"]` in rule 13's case 3 and `[]` on exit 0, and a reader
    treats a value that it doesn't know as still waiting.
12. From the same build, a head that has lapsed is still exit 3, but it prints the document in place of nothing: `set_up` true, `policy` null, every list empty, `kept_change` as this device keeps it, and `waiting_for` `["republish"]`. No server can show a tick then, because `servers` is empty, and `kept_change` is this device's own state, which no head vouches for. This is how the app learns that a renewal can't succeed: after `tlmaccess publish --json --republish` ends at exit 1, it reads `kept_change` here, as rule 11 says. The stderr line is as rule 9 says.
13. The document has the keys `account` and `retry`, which are in version 2 for the reason that rule 11 gives, so that a
    reader of version 2 may require both. `account` is the account that this run read from this device's owner state,
    in the same read of the state as every call that the run made, as `{"tenant", "service", "pin"}` in the spellings of
    `key list --json` (its rule 4), and null when `set_up` is false. `retry` is null unless
    `waiting_for` holds `follow`. On a device that has stored no head, which is the device that made the account before
    it has recorded the account's first publish, status asks the coordination service that `account` names, under a read
    token of this device's read key, for version 1 of the account's chain, and the document says which of these 4 came
    back.
    1. The service holds no version 1. `policy` is null, every list is `[]`, `retry` is null and the exit is 0. Only
       this answer says that the service holds no policy for the account.
    2. The service holds a version 1 that this device verifies as it verifies the head of its own first publish: by an
       anchor at version 1 whose keys and threshold are this device's admin keys and the first threshold
       (spec/policydoc.md, "An anchor at a version"), and for `account`'s tenant. `policy` is its version and hash,
       `devices` are its admin keys, `servers` is `[]`, because this device follows no head and reads no report, `retry`
       is null, and the exit is 0. The account exists, and this device has not recorded it.
    3. The service could not be asked, or its version 1 could not be held to a verdict. `policy` is null, `devices` and
       `servers` are `[]`, `waiting_for` is `["follow"]`, `retry` is a word of `init --device-token-file --json`'s rule
       8, and the exit is 3, with the reason in 1 `tlmaccess:` line on stderr. `retry` is `cannot-verify` for a signature
       that this device could not check to a verdict. It is `service` for a call that failed or that the service
       refused, its authentication included, an answer that holds no policy, and a version 1 that fails the check of
       case 2, which is a document of another tenant, one that no admin key of this device signed, one whose admin keys
       or threshold are not this device's, one over the decoder's limits, and bytes that don't decode. Two of these
       don't clear by waiting and need recovery: a state whose keys drifted from the served version 1, and a read key
       that the anchor lacks, which the service refuses as unauthenticated. The service refuses a token from a clock
       that is off in the same way (spec/readauth.md, "The time"), so the owner checks this device's clock before a
       recovery. So `service` keeps init's rule 8 meaning for every other case. A reader treats a `retry` that it
       doesn't know as `service`.
    4. The service holds a version 1 that passes the check of case 2 and has expired. That is exit 1, with nothing on
       stdout and 1 `tlmaccess:` line that says that the service holds the account's version 1, which expired at its time,
       and that this device has recorded no head to renew it from. It is not the document of rule 12, because that
       document sends the app to a republish, which a device with no head can't run.

    `kept_change` is as rule 11 says in each case. In cases 2 and 4 the service holds a version 1 that this device has
    not recorded, and the app forgets nothing and needs to tell the 2 cases apart from nothing else: case 2 reads as an
    account with no servers, and case 4 as any other exit 1. Case 2's step while `kept_change`
    is null is `tlmaccess publish`, which is `tlmaccess publish --json` with no `--change` in the app, and which records that
    version 1 as this device's head and signs nothing (`publish --json`, step 2), after which status follows it as rule
    9 says. Case 4 has no step on this device but recovery onto a new device key, because an expired version 1 that this
    device never recorded is trusted for nothing. A device that has stored a head follows it as rule 9 says, and its
    document always has `retry` null and never has `follow` in `waiting_for`.
14. The app's start-over of rule 11 calls the helper's `forget-first-publish` only after 1 document of exit 0 in which
    `v` is 2, `set_up` is true, `policy` is null, `retry` is null, `waiting_for` is `[]` and `kept_change` is null, and
    whose `account` has the `tenant`, `service` and `pin` that the helper's version 1 names as its `tenant`,
    `coordinator_url` and `coordinator_pin`. The document must carry `account`, not null, and `retry`, both present: a
    missing key counts as a mismatch, not as a match, so an app that meets an older status document forgets nothing.
    The document that passes is case 1 of rule 13 for the account that the helper signed for. Every other document,
    every exit other than 0, and a key or a word that the app doesn't know mean that the app forgets nothing. The
    comparison of `account` is there because `account` comes from this device's state, which the owner's session can
    write, so a state that names another service gets that service's answer, while the version 1 that the helper holds
    names the service that the owner signed for. The app reads that version 1 from its data-protection keychain item,
    the baseline's `PolicyHead.document`, which only the app's signed binary can read, and takes its 3 values with the
    decoder's `policy_account` (PR 1302). The 2 are compared as bytes, and they are equal by construction: `init` stores
    the canonical origin that `keys.AccountOf` returns, the first policy copies the state's `coordinator_url` and
    `coordinator_pin` into its services object, and `account` is printed in `key list`'s spelling from that same state.
    A state edited to another spelling of the same origin prints the same canonical `account`, which is the origin that
    status asked. Case 1 is the coordinator's answer that it holds no version 1 of the tenant, after which
    spec/signer.md, "`forget-first-publish`", allows the forget of a version 1 while no upload of the pair can still
    reach it. No run of this device can, because status reads that answer under the lock of this device's owner state,
    which every Tilism Access run holds while it uploads a pair, and on a device that keeps no change. Two residuals remain. A
    request that the coordinator received before a run's timeout can still commit after status's answer, and so can a
    pending file or a state directory that the owner's session copied and restores after status answers. The chain rule
    refuses a second version 1 in both, so neither forks, and the worst case is a lockout.
    `tlmaccess publish` records the version 1 that landed (`publish --json`, step 2), but the helper has forgotten it, so
    `follow` can't bring the helper onto that chain, and the way out is recovery onto a new device key. The app
    reads this document after `tlmaccess change cancel` and after a relaunch alike, so 1 rule covers both.
15. From the build of status's checklist (P4f), the document has 3 more keys, `recovery`, `removing` and `restore`, in
    version 2 for the reason that rule 11 gives, and the `json` examples gain them in that build, as null, null and
    `[]`. Each is always present.
    1. `recovery` is null unless this device's owner mode was started by a recovery (`tlmaccess init --recover`, in
       either form) that is not done, and then it is `{"unfinished": true, "posted": P, "form": F}`, read from this
       device's state alone with no call, so it is set on a device whose `set_up` is false too (rule 9). `unfinished`
       is true whenever `recovery` is set. P is the `posted` of `init --recover --json` (its rule 5), a JSON boolean
       that is true while the state holds the IDs of posted records. F is `app` for a recovery that `init --recover
       --json` started and `terminal` for one that the terminal's `tlmaccess init --recover --key FILE` started, and a
       reader treats an F that it doesn't know as `terminal`. At `app` the app offers to finish recovering, which runs
       the recovery's form again with the FILE and flags that it saved. At `terminal` the Mac app offers the same, and
       that form takes the state over (that section, step 5), but it saved no FILE, so the app asks the owner for the
       recovery key file, FILE, and its public file beside it. That run may end with the `terminal-published` stop
       (that section, rule 12), whose way on is making new keys for the Mac. The iPhone app, whose state only the app's
       form writes, never reads it. At P true the app says what that form's rule 6 says of posted records.
    2. `removing` is null unless this device's state holds the record of a removal by `tlmaccess key revoke` (that
       section, rule 5), and then it is `{"label": LABEL, "keep": K}`, where K are the record's `--keep` labels, in
       the order that the run took them, each a plain JSON string. It stays set after the pair lands, until that
       form's own run clears the record at its exit 0, its `head-moved` or `refused` stop or its let-go phase (its steps
       3 to 7), so a removal whose pair landed and whose uploads did not finish is still offered. A moved head or a
       final refusal that `publish --json` meets, and `tlmaccess change cancel`, leave `removing` set whether or not they
       drop the pair, so the app's finish is right there too, and that form's next run takes the let-go phase or writes
       the pair again (its step 5). It is null while `set_up` is false. The app offers to finish removing, which runs
       `key revoke LABEL --keep K... --json` again with each label of K (that section), so the rerun goes on with the
       recorded choice and never judges another.
    3. `restore` is the checklist of what a removal, a recovery or a recovery key's replace took away, in items
       `{"id", "name"}`. It is the union of the items of every version of the verified chain that removed an admin
       key, each held to its clearing test against the head, so an item goes once its test holds, and less the items
       that this device dismissed (`tlmaccess restore dismiss`, its section). Nothing stores the list, so every device of
       the account computes the same list but for its own dismissals and the `servers` clears that it recorded (item
       1), over the versions that it verified, which on a
       device whose chain starts above version 1, as after a recovery that set `chain_reached`, are the versions from
       its oldest one on. It is `[]` while `set_up` is false. The items come
       in the order of the ids below, and by name within an id. A reader shows an item whose `id` it doesn't know as 1
       thing to set up again that this app can't name.
       1. `servers`: `name` is a server of the head that the policy of a device's removal lists, where a device's
          removal is a version that dropped an admin key together with its read key, as the `devices` item tests it,
          or that dropped a recovery key, as a recovery key's replace does, so a move's `key remove` with nothing lost
          raises none, and a server that the account added after that
          version is in no item of it. The item stands from that version until this device sees the server's `state`
          (rule 4) be `current` or `needs-look` at a head of that version or a later one. Status then records, in this
          device's state as `tlmaccess restore dismiss` records a dismissal, the head's version for that server, and the
          item stays cleared for every removal at or below that version, so a server that lags behind a later publish,
          is `unreadable` for a moment or is `stale` raises nothing again until a later removal. The test compares
          only the policy versions of 1 chain, and no grants version, because grants versions count per server. A
          server whose report names a refused document in `rejected` (rule 6) reads "db1 turned down the change, so it
          may still let your lost Mac in, and it won't let a new device in.", and its way on is to reinstall the host
          and run `tlmaccess host remove NAME` and then `tlmaccess host add NAME`. Every other server reads "Tilism Access can't
          confirm that db1 took the change. Until it does, it may still let your lost Mac in.", and its way on is the
          one that the app gives for its `state` in the server list. For a version that dropped only a recovery key,
          both read "may still trust your old recovery key" in place of "may still let your lost Mac in".
       2. `devices`: `name` is the label of an admin key, other than a recovery key, that 1 of those versions dropped
          together with the read key whose `device` was that label, and it clears once the head holds that label
          again. A move's old key that `tlmaccess key remove` drops names none, because the move gave its read key to the
          new key first. No version records which device the owner marked lost, so the chain alone gives the lost
          device an item too. The device that lands a removal or a recovery dismisses the lost devices' items itself,
          in the write that ends it (`key revoke --json`, rule 5, and `init --recover --json`, rule 16), so on that
          device the items are the other devices that the change took. "Your
          iPad was removed from your account. Join it again if it's yours.", and the way on is `tlmaccess device add
          --json` (its section).
       3. `agents`: `name` is the name of an agent or the ID of a delegation that a removal took, and it clears once
          the head holds that name again. "ci-runner was removed. Invite it again if it's yours.", and the way on is
          `tlmaccess agent add`.
       4. `ca`: `name` is null, and the item is there while a removal took the routine CA and the head names no
          `routine_ca`. "Routine access is off until you set up the service that signs your agents in again.", and the
          way on is `tlmaccess publish` and then `tlmaccess ca host SERVER`, which sets the operator for its CA.
       5. `break-glass`: `name` is null, and the item is there while a removal took the last break-glass key and the
          head holds none. "Add a break-glass key again.", and the way on is `tlmaccess key break-glass --pub FILE --json`
          (its section), which adds the public line of a key that the app made. No form of this document records the
          owner's answer that a lost device was taken, so status prints no item for a break-glass key that the head
          kept, and the app shows that warning at the removal from `drops.kept_break_glass` (`init --recover --json`,
          rule 13).

       The app shows "Set up N things again…" with N the count of items, the words of each with its way on, which on
       the Mac includes the Terminal steps and on the iPhone says that the step needs a Mac, and "Don't need it",
       which runs `tlmaccess restore dismiss ID NAME` on this device.
16. From the build of the retired state (C1b), the document has 1 more key, `retired`, in version 2 for the reason that
    rule 11 gives, and the `json` examples gain it in that build as `[]`. It lists the state directories that a
    recovery with `--fresh-state` retired on this device (`init --recover --json`, the paragraphs of the fresh state),
    which are the directories beside the state directory, in its parent, whose name is the state directory's name,
    `-retired-` and a UTC time in the form of `20261123T110800Z`. A name of any other form is not listed. It is read
    from this device's files alone, with no call, and it is `[]` while `policy` is null. Each item is `{"dir": D,
    "since": T, "removable": R}`, in the order of T, oldest first. D is the directory's absolute path, and T is the time
    in its name, in RFC 3339 and UTC to the second. R is true when `tlmaccess state remove-retired D` (its section) would
    remove it now, which needs 2 things. The directory's `state.json` must be of this document's account. And no key
    file in the directory, at any depth, may hold a key that a key field of the head of `policy` holds, compared by
    secret, whatever its role, recovery keys included. The test reads the files on disk, and not only what `state.json`
    records, because the removal deletes every file. A retired state can still hold a recovery key that the head
    trusts, such as the copy of FILE that a terminal recovery keeps, and deleting it could lose that key's only copy
    on a disk. An empty directory, which a removal that a crash cut short leaves, is removable too. A directory counts
    as empty when it holds nothing but its lock files, `lock` and `ensure.lock`, which are never key files and which
    any command that locks it makes. R is false for any
    other directory, such as one whose `state.json` this Tilism Access can't read or that holds files but no `state.json`,
    because nothing then says whose keys it holds. D is the item's identity, and a reader keys its rows by D, because
    T can be out of order after the clock went back. At R true the app says "An old setup of this Mac is still here,
    with keys your account no longer uses.", with "Remove old setup", which runs `tlmaccess state remove-retired D`, and
    then it reads this document again. An item at R false has no way on in the app, so the app may show it only in a
    details view, with "Tilism Access keeps this old setup because it holds a key that your account may still use." The
    command's `tlmaccess:` line names the files that keep it, which the owner can move out in Terminal.
17. `stop` is null, and is `removed` or `not-known` at 2 ends. It is `removed` when the coordination service refused this
    device's read token in its own error body, as `permission_denied` that names `Removed`, which is its answer to a device
    that another device removed (spec/proto.md, "Who may call OwnerService"). That is the last document of this section:
    `set_up` true, `account` as rule 13 says, `policy` null and every other key empty or null, exit 1, and the line "This
    device was removed from your account. Join it again with a new invite if it's yours." after `tlmaccess: ` on stderr, and
    the terminal form of `status` ends with that line alone. It is `not-known` when the service refused the read token in
    its own error body as `unauthenticated`, which is what it answers every device of an account that it no longer holds,
    after a closure or a delete (spec/signin.md, "What the owner's devices do"). That document, the one before the last, is
    the same with `stop` `not-known`, and the line is "The coordination service no longer knows this device's account. If
    you closed it, remove it from this device with tlmaccess state end-account --confirm-tenant T. If you didn't, check that
    this device's clock is right. Nothing was erased.", with the tenant of the owner state for T. The device can't check
    either claim, because it can't read the head, and it can't tell a closure from a service that is faulty or hostile, so
    it erases nothing, and a reader that takes the stop says the line and not that the service can't be reached. The owner
    state stays as it was until the owner runs `tlmaccess state end-account`. An `unauthenticated` or a 403 from a proxy or a
    gateway, whose body has no `code` of its own, and every other failure end as rule 9 says. A device that has stored no
    head ends as rule 13 says, whatever the service answers.
18. From the build of the sign-in rows (v0.2.1), the document has 1 more key, `sign_ins`, added within version 2 as rule
    11's keys were, because it is a new key and no key, type or meaning before it changes, and the `json` examples gain
    it in that build. It lists the provider and passkey sign-ins that opened console sessions of the account, newest
    first, from the page of `ACTIVITY_KIND_SESSION_STARTED` rows of the service's activity log (spec/proto.md, "The
    `ActivityKind` enum", row 18) that status reads under a read token once it has followed a head that has not lapsed,
    so it holds at most that read's limit of 1,000 rows. Each row is the coordination service's word, which no
    signature backs, and a service can leave a row out, so nothing in it changes the exit. It is null when `account` is
    null, and otherwise `{"listed": L, "entries": [E...]}`. L is false when status read no log, because the read failed,
    a row's session ID broke its grammar, or the device follows no head (`policy` null, rule 13, case 2), and then
    `entries` is `[]`, so a reader tells "not read" from "none", and the terminal form prints 1 line that says the
    service didn't list the sign-ins when the read ran, and the rest of status. Each E has exactly these 8 keys, in the
    names of owner.proto's `SignInMethod`, as rule 19's methods have: `{"signed_in_at": T, "session_id": S, "readable":
    R, "id": I, "kind": K, "email": M, "login": G, "passkey_label": P}`. T is the row's time, in rule 8's form. S is the
    row's `subject`, the session's public ID, which spec/proto.md gives no grammar of its own, so it is 32 lower-case
    hexadecimal digits as every opaque ID of v0.2.1 is, Go-quoted as rule 7 says, and never null. R is false for a row
    whose detail is not in row 18's grammar, which is still listed with I, K, M, G and P null, and the app shows it as a
    sign-in that this device can't read. Otherwise I is the method's ID, 32 lower-case hexadecimal digits, which "I
    didn't do this" blocks, K is `apple`, `github`, `google` or `passkey`, and the display identity is in the 1 key of K,
    a plain JSON string: M for `apple` and `google`, G for `github`, the login without its `@`, and P for `passkey`.
    The other 2 are null, and all 3 are null when the omission rule left the identity out of the row. M, G and P are
    plain, as `device pending`'s identity fields are (its rule 6), because their grammars are printable ASCII checked on
    the wire, and they become Go-quoted if a grammar ever admits more.
19. From the build of the sign-in method list (v0.2.1), the document has 1 more key, `sign_in`, added within version 2 as
    rule 18's key was. It is null when `account` is null, and otherwise `{"listed": L, "providers_on": P, "methods":
    [M...], "warning": W}`. Status reads it with 1 `ListSignInMethods` and 1 `ListMethodChanges` under a read token once
    it has followed a head that has not lapsed. L is false when either read failed or status read neither, as on a
    device that follows no head, and then P is null, W is false and `methods` is `[]`, so a reader tells a list that was
    not read from one that holds nothing and shows no switch for a state that the device didn't read. After a failed
    read the terminal form prints "The coordination service didn't list your sign-in methods." and the rest of status.
    P is a JSON boolean when L is true, the coordination service's word on whether signing in with Google, GitHub and
    Apple is on, which the app's switch shows. Each M has the names of owner.proto's `SignInMethod`, as rule 18's
    entries do: `{"id": I, "kind": K, "status": S, "email": E, "login": G, "passkey_label": B, "signed_by": D,
    "signed_by_key": F, "added_at": T}`. I is the method's ID, 32 lower-case hexadecimal digits. K is `apple`, `github`,
    `google` or `passkey`, and a reader shows another K as a method that it doesn't support. S is this device's
    judgement, 1 of `signed`, `sign_up`, `before_listed` and `unsigned`, and a reader shows another S as a status that it
    doesn't support. `signed` is a method whose newest signed change, among the listed changes, is an add that verifies
    in `tlmaccess-signin-method` under an admin key of the verified head, its recovery keys included, names this
    account's audience and names the method's provider and subject or its key hash (spec/signin.md, "Checking the
    document"). A signed remove of the method that is newer than its add leaves it with no signed add, so a service
    that lists the method again with no document raises the same warning as any unsigned method. Every other S is a method
    with no signed add: `sign_up` for the first that the coordination service says came with the account's sign-up,
    `before_listed` for another when the list holds 100 changes and the method is no newer than the oldest of them, so
    its add may have dropped off the list, and `unsigned` for the rest. E, G and B are the coordination service's
    display of the method in the 1 key of K, as rule 18 gives them, plain for the reason that rule 18 gives, and null in
    the others and when it gives none. D is the label that the verified head gives the key that signed the add, a plain
    JSON string as every device label in status is, and F that key's SHA-256 fingerprint as `ssh-keygen -l` prints it,
    both null unless S is `signed`, and D null too when the head gives the key no label. T is the coordination
    service's word on when the method was added, in RFC 3339 and UTC to the second. W
    is true exactly when an S is `unsigned`, and the terminal form then prints "A sign-in method that no device of yours
    signed is on your account. Remove it with tlmaccess signin remove, and check your devices." Nothing in `sign_in`
    changes the exit, because a service can leave a method or a change out.
20. From the same build, the document has 1 more key, `console`, added within version 2 as `sign_in` is. It is the
    console's origin that the account names, a plain JSON string in the 1 spelling that `policydoc.ValidConsoleURL`
    allows for `console_url`, with no path and no escape to undo, as `account.service` is. It is the `console_url` of
    the head that status read, a lapsed one included, and null when that head names none. While the device holds no
    head it is the console that the account token named, as the state recorded it at sign-up (`init owner
    --token-file`), and null when the state recorded none. It is null when `account` is null and in the document of rule
    17. It is never read from the coordination service, so status makes no call for it.
21. From the build of the session-end rows (v0.2.1), the document has 1 more key, `sign_outs`, added within version 2
    as rule 18's was. It lists the console sessions of the account that another session ended, newest first, from the
    newest page of `ACTIVITY_KIND_SESSION_ENDED` rows (spec/proto.md, "The `ActivityKind` enum", row 19), which status
    reads beside rule 18's and on the same terms, so nothing in it changes the exit. It is null when `account` is null,
    and otherwise `{"listed": L, "entries": E}`. L is false when status read no log, as while `policy` is null, or the
    read failed, or the page held a row that this device refuses, and E is then `[]`, so that a reader tells "not read"
    from "none". Each entry has exactly these 4 keys, none ever null, because a session's end of itself writes no row:
    `ended_at`, the row's time in RFC 3339 and UTC to the second, `session_id`, the row's subject, which is the ended
    session's public ID, `ended_by_key`, the SHA256 fingerprint after `by ` in the row's detail, which is the admin key
    that made the ending session, and `ended_by_session_id`, the ID after `, session `, which is the ending session's.
    Both IDs are 32 lower-case hexadecimal digits, Go-quoted as rule 7 says, in the spelling of `sign_ins`' `session_id`,
    so that a reader matches a session to its sign-in as 2 equal strings. A row whose subject or detail is not in that
    form refuses the page, as a reader refuses an unknown field, and L is false.
22. From the build of the records check (#1713), each server whose report verifies and is fresh is also checked against
    the records that this device has seen listed or posted (spec/revocation.md, "The owner's check of a host's digest"),
    and the check adds to `looks` and `info` within version 2, because no key or type changes. Each of its findings has
    `kind` and `subject` `""`, and `text` in the CLI's words. There are 3 looks. `the coordination service withholds the
    record R from it, …` names a record R that this device has seen, that no mark of the host has spent, and that the
    service's list for the server lacks or shows with no signature by a key of its role, and R is the only word in it
    that is not the CLI's, `sha256:` and 64 lower-case hexadecimal digits. `it has stayed behind the records that you have
    seen for …` comes once the host's digest has not matched them for 405 seconds by this device's clock, through runs
    that can't run and changes of the host's document, and it says that it does not show that the service withholds a
    record, because an honest burst of records gives it too. Before then the host has the information `it has not caught
    up with the records that you have seen yet`. `the coordination service lists more ROLE records for it than it may
    hold`, where ROLE is `owner`, `narrowing`, `agent` or `delegated`, comes once for each role when a list shows
    the server more records of that role than its safety net room, and stays while a record of that role and the
    server's scopes that the list showed past that room is kept by its ID, until a policy drops the keys that signed
    them (step 3). It is evidence against the service, because an honest list never passes that room. It counts only
    what this run's list for the server showed, so records that this device kept from earlier lists and that take the
    count past that room only together with the list are no evidence, because a lag in the marks that this device read
    keeps records that an honest service deleted (step 3). A list that takes a pool of this device past its bound is no
    evidence either, for any role, because the pool holds the records of every host and this device can't tell an
    overflow from such a lag. In both cases the server has 1 information for the pool. For the narrowing pool it is `its records can't be checked, because the coordination
    service lists more narrowing records than this device keeps, until a policy rotates or drops the narrowing key or
    every host's mark spends them` while only records kept by their ID stand, and `its records can't be checked,
    because the coordination service lists more narrowing records than this device keeps, until a policy rotates or
    drops the narrowing key` while an over mark stands, which no mark clears. It says so as a fact and not as
    misconduct, and names the way out that the owner signs. For the owner, agent and delegated pools, which the owner's
    own keys can fill too, it is `its records can't be checked, because the ROLE records that you have seen fill the
    room that this device keeps them in, until a policy drops the keys that signed them or every host's mark spends
    them` while only records kept by their ID stand, and `its records can't be checked, because the ROLE records that
    you have seen fill the room that this device keeps them in, until a policy drops the keys that signed them` while an
    over mark stands, which no mark clears (step 3). An over mark leaves out what a list showed past a room as well as
    past a pool, so it is always information, and a list past a room has the look in the run that shows it. A check
    that can't run, such as one whose list or kept records can't be read, is 1 information `its records can't be
    checked, because …`, never a look, because a read that failed says nothing of what was withheld. A check also can't run while a revocation that this device posted into a full pool of its
    own posts is kept by its ID alone, or past that pool's room of IDs leaves an over mark on its scope (step 3), with the information `its records can't be checked, because the
    revocations that you posted fill the room that this device keeps them in`, because the owner's own posts fill that
    pool and the service can't. A server with any look is `needs-look` unless an earlier `state` of rule 4 holds.
23. From the build of the routine CA's signer (#559), the document has 2 more keys, `routine_ca` and the `ca_ready` of
    each entry of `servers`, added within version 2 as rule 18's key was, because they are new keys and no key, type or
    meaning before them changes, and the `json` examples gain them in that build. They let the app say who signs the
    owner's agents' certificates and list the servers that could, and it reimplements no rule of either.
    `routine_ca` is null exactly while `policy` is, because nothing judged a head then: a device that is not set up, a
    device with no stored head (rule 13), a head that has lapsed (rule 12) and the stops of rule 17. Otherwise it is
    `{"operator": O, "server": S}`, read from the verified head that `policy` names, by the reader that `tlmaccess ca host`
    and `tlmaccess ca managed` name the CA that a move replaces by, so no second reading can differ from theirs. O is 1 of
    4 words. `vendor` is a head that names a `routine_ca` and no `routine_ca_operator`, which is the vendor's hosted CA
    (spec/policydoc.md, rule 15). `server` is a head whose `routine_ca_operator` is `customer` and whose `ca_host` names
    one of the head's servers. `none` is a head that names no `routine_ca`. `unknown` is a head that names a routine CA
    that the owner runs, from a `ca_host` that is no server of the head, so that no signer can be named. S is the name of
    that server, a plain JSON string as `servers`' `name` is, for `server`, and null for the other 3. A reader treats an O
    that it doesn't know as `unknown`, so only `vendor` and `server` name a signer, and a null `routine_ca` names none. The
    text form of `tlmaccess status` says the same from the same value, in 1 line after the servers: `Tilism Access signs your
    agents' certificates.` for `vendor`, `NAME signs your agents' certificates.` for `server`, 1 sentence that the policy names a
    routine CA that none of the owner's servers runs for `unknown`, and no line for `none` or a null `routine_ca`.
    `ca_ready` is a JSON boolean that is always present. It is true exactly when `tlmaccess ca host NAME`, run now with no
    `--no-tpm`, would take the routine CA key of the newest verified report of the server NAME, by the checks that it
    makes before it asks: the head names NAME, this device added it with a pin that vouches for its key, `policy.yaml`
    names it, the report is within 10 minutes of this device's clock, it carries a CA key and a relay key that
    `tlmaccess ca uninstall` did not remove and the head does not hold, and the key is not in an unencrypted file, which only
    `--no-tpm` accepts. It is false for every other server, such as one with no verified report (`report` null), one that
    already runs the routine CA, one whose report is older than that, and one whose state on this device can't be read, so
    an unknown state is never ready. It reads this device's files and the report that the entry already shows, so it makes
    no call. `ca_ready` is not a promise, because `tlmaccess ca host` makes its checks again under the owner lock over the
    head that it publishes after, so the app lists the servers whose `ca_ready` is true and reads a refusal from that
    command.

The document from the device `phone` once its removal of the lost `mac` has landed, which also took the device `ipad`
and the agent `backup`, while the server `db1` is behind and the coordination service didn't list the sign-in methods
(rule 19), from the build of rule 15:

```json
{
  "v": 2,
  "set_up": true,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "service": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "checked_at": "2027-01-15T08:00:00Z",
  "policy": {"version": 14, "hash": "sha256:8cd308efdada4ef57b54737956bcf0e17b3ae983ff6b57ed3fd4a6501db80d88"},
  "devices": [
    {"label": "phone", "fingerprint": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI"}
  ],
  "servers": [
    {
      "name": "db1", "tags": [], "host_key": "SHA256:NcKPfqzVsQqfON4VscEDYyaPCHL8jrqeX7RgV06KS8E", "pin": "first-use",
      "state": "behind", "expected_version": 14,
      "report": {"reported_at": "2027-01-15T07:58:00Z", "applied_version": 13},
      "looks": [], "info": [], "ca_ready": false
    }
  ],
  "kept_change": null,
  "waiting_for": [],
  "retry": null,
  "recovery": null,
  "removing": null,
  "restore": [
    {"id": "servers", "name": "db1"},
    {"id": "devices", "name": "ipad"},
    {"id": "agents", "name": "backup"}
  ],
  "retired": [],
  "sign_ins": {"listed": true, "entries": []},
  "sign_in": {"listed": false, "providers_on": null, "methods": [], "warning": false},
  "console": null,
  "sign_outs": {"listed": true, "entries": []},
  "routine_ca": {"operator": "none", "server": null},
  "stop": null
}
```

The document of a device whose owner mode a recovery started, while the recovery's posted records may be in force:

```json
{
  "v": 2,
  "set_up": false,
  "account": null,
  "checked_at": "2027-01-15T08:00:00Z",
  "policy": null, "devices": [], "servers": [], "kept_change": null, "waiting_for": [], "retry": null,
  "recovery": {"unfinished": true, "posted": true, "form": "app"}, "removing": null, "restore": [], "retired": [], "sign_ins": null,
  "sign_in": null, "console": null, "sign_outs": null, "routine_ca": null, "stop": null
}
```

The document of a device whose coordination service no longer knows its account, which is exit 1 (rule 17):

```json
{
  "v": 2,
  "set_up": true,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "service": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "checked_at": "2027-01-15T08:00:00Z",
  "policy": null, "devices": [], "servers": [], "kept_change": null, "waiting_for": [], "retry": null,
  "recovery": null, "removing": null, "restore": [], "retired": [], "sign_ins": {"listed": false, "entries": []},
  "sign_in": {"listed": false, "providers_on": null, "methods": [], "warning": false}, "console": null,
  "sign_outs": {"listed": false, "entries": []}, "routine_ca": null, "stop": "not-known"
}
```

The document of a device that another device removed, which is exit 1 (rule 17):

```json
{
  "v": 2,
  "set_up": true,
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "service": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "checked_at": "2027-01-15T08:00:00Z",
  "policy": null, "devices": [], "servers": [], "kept_change": null, "waiting_for": [], "retry": null,
  "recovery": null, "removing": null, "restore": [], "retired": [], "sign_ins": {"listed": false, "entries": []},
  "sign_in": {"listed": false, "providers_on": null, "methods": [], "warning": false}, "console": null,
  "sign_outs": {"listed": false, "entries": []}, "routine_ca": null, "stop": "removed"
}
```

## `tlmaccess restore dismiss ID [NAME]`

This is the owner's "Don't need it" for 1 item of the checklist that `status --json` prints in `restore` (its rule 15),
from the build of that checklist (P4f), for a program such as the Tilism Access app, which takes ID and NAME from the item. It
records on this device that the owner needs no step for that item, so this device's `restore` leaves it out from then on,
and every other device still shows it, because each device's dismissals are its own. It has no `--json` form, because it
has no document to print, and a call from the iPhone app (`TilismCall`) runs it. It needs no network and no key.

1. Exit 0 is an item that is dismissed, and so is an item that this device dismissed already, so a rerun is harmless.
   Its line on stdout is for a terminal, and the app ignores it.
2. Exit 2 is a form that breaks its rule: an ID that is not 1 of the 5 ids of `restore`, a NAME given for an item whose
   `name` is null or missing for one whose `name` is set, a NAME that is not a server name, label, agent name or
   delegation ID by spec/policydoc.md's "Grammars", or a flag such as `--json`.
3. Exit 75 is as for `pending --json`: another tlmaccess command holds the lock, nothing was done, and the app tries again.
4. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr, and nothing was recorded, as for a device
   with no owner setup or a state that can't be written, and the app reads `status --json` again.
5. It holds ID and NAME to their forms and checks no head, which is why it needs no network. It records the dismissal
   with the version of the head that this device holds, and the dismissal hides only what the versions up to that one
   took, so a later version that takes the same thing again shows it again. An item that clears its test is gone from
   `restore` whether it was dismissed or not.

## `tlmaccess state remove-retired DIR`

This removes 1 state directory that a recovery with `--fresh-state` retired, from the build of the retired state (C1b),
for a program such as the Tilism Access app, which takes DIR from a `retired` item of `status --json` (its rule 16) whose
`removable` is true. Tilism Access deletes a retired directory only here, because it holds the admin key files of the device
that the account removed, under their passphrases, and can hold recovery key files. It has no `--json` form, because it
has no document to print, and it needs no network and no key.

1. Exit 0 is a directory that is removed, and so is a DIR of that name that no longer exists, so a rerun is harmless.
   Its line on stdout is for a terminal, and the app ignores it.
2. Exit 2 is a form that breaks its rule: a DIR that is not an absolute path, that is not, once cleaned, the state
   directory's path with its last element replaced, or whose last element is not a name that status lists (its rule
   16), or a flag such as `--json`. The comparison is of the paths' text and follows no link.
3. Exit 75 is as for `pending --json`: another tlmaccess command holds the lock, nothing was done, and the app tries again.
4. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr, which says why, and the app reads `status
   --json` again. It is a directory that is not removable, whose line names the key files that keep it, a DIR that is
   not a directory of the user's, is a link or can be reached by the group or others, as the fresh state's item 2
   requires, or a removal that failed.
5. A DIR that does not exist is exit 0 before any lock, because taking DIR's locks makes DIR and its lock files. Any
   other DIR is held to item 4's checks of what it is, and then the command takes the mode lock, the state directory's
   own lock, and DIR's own lock and the lock of the login certificate in it, each without a wait, so a held one is exit
   75 before anything changes. DIR's locks are the ones that a command
   run on DIR itself, through `--state` or `TLMACCESS_STATE`, takes, so nothing writes a state into DIR while it goes.
   Under them it holds DIR to status's test of `removable`, against the head that this device stores, which status
   judged against, so a state that changed since status read it is never removed.
6. Then it ends what the retired state kept of its device's keys outside its directory, as the swap does, other than
   the keys of the state in the state directory: the holder of its read key under `$XDG_RUNTIME_DIR`, and the items of
   the Secret Service that kept its sealed read key, seal key and login key, each found by its key's fingerprint. An
   item that is gone already, as after the swap removed it, is nothing to end. A failure to end any of them is the
   other exit with nothing deleted, because the directory holds what finds those items, and a rerun tries again.
7. Last it deletes everything in DIR but `state.json` and the 2 lock files, subdirectories included, following no
   link, and syncs DIR. Only then does it delete `state.json` and sync DIR again, and last, while it still holds them,
   the lock files and DIR, and it syncs DIR's parent. So a stop or a power cut on the way leaves DIR holding its
   `state.json` and lock files, or its lock files alone, which is empty, and a rerun finds either removable, and
   treats a key whose file is gone as nothing to end. The lock files go last so that no command takes DIR's lock
   while its state is still there.

## `tlmaccess state end-account --confirm-tenant T --json`

This ends the account whose owner state this device holds, from #1673, for the Tilism Access app's Make new keys,
which runs it before it sets anything up again. Start over doesn't run it, because `init owner --drop-account` keeps the
owner's keys on purpose. T is the tenant of the account that the caller ends, which the app takes from the account
whose keys it is about to retire and not from `status --json`, and it is empty (`--confirm-tenant=`) for an owner state
that holds no account, as after `init owner --drop-account`. The command deletes the
owner state directory, which holds `state.json` with its keys, the rest of the owner files, the ssh config and known_hosts
that Tilism Access wrote, and the login key, certificate and holder sockets, and it deletes the retired directories and the
directories where a recovery with `--fresh-state` began beside it. For each of them it first ends what the state kept of its
device's keys outside its directory. It deletes with the functions of `tlmaccess state remove-retired DIR` (its section), so
Tilism Access has 1 way to delete an owner state. It ends the account on this device only: it needs no network and no key, and the
coordination service and the account's other devices are not told.

```json
{
  "v": 1,
  "tenant": "123e4567-e89b-42d3-a456-426614174000",
  "ended": true,
  "removed": ["/home/me/.config/tlmaccess/owner-retired-20261123T110800Z", "/home/me/.config/tlmaccess/owner-ended-20261124T120000Z"],
  "kept": [],
  "agent_joined": false,
  "failed": []
}
```

1. Exit 0 is a run with nothing in `failed`, and so is a device that had nothing to end, so a rerun is harmless. It
   prints the document.
2. Exit 2 is a form that breaks its rule, which is a missing `--confirm-tenant` or an argument, and a T that is
   not the tenant of the owner state, an empty T included when the state holds an account, which changes nothing, so an app whose view is stale can't end another account. It
   prints nothing on stdout and 1 `tlmaccess:` line on stderr.
3. Exit 75 is as for `pending --json`: another tlmaccess command holds the lock, nothing was done, and the app tries again.
4. Exit 1 prints the document, and stderr has `tlmaccess:` and the failures, 1 to a line. `failed` names each path whose
   keys or files could not be removed, or the state directory when it was not ended, so a rerun finishes the job. It
   includes an owner state that can't be read, or whose directory is a link or can be reached by the group or others,
   which changes nothing. It also includes a name of an ended directory (item 8) that is a link, a file or a directory
   that others can reach, which is refused before anything is written in it and stays until the owner moves it, and a
   directory of item 9 that can't be read to the end. A failure to take the locks of item 6 for any reason but another
   command's hold is exit 1 with no document, only the `tlmaccess:` line, because the run read nothing and has no document
   to print.
5. In the document, `v` is 1 and `tenant` is T as the call gave it. `ended` is true when no owner state of the account is
   left in the state directory's place, so it is false only when the run did not rename the state directory. `removed`
   is the absolute paths of the directories that the run deleted, in the order that it deleted them. `kept` is the
   directories beside the state directory that the run judged and keeps (item 9), and stderr has a line for each that
   says why, at exit 0 too. `agent_joined` is true when the agent directory holds a join, or a record that this Tilism Access
   can't read, which may hold one (item 10). Every key is always present, and a list with nothing in it is `[]`.
6. The run takes the mode lock, the state directory's own lock and the lock of the login certificate in it, each without
   a wait, so a held one is exit 75 before anything changes. A device with no owner state and no ended directory has
   nothing to end, and the run changes nothing, the mode file included.
7. An owner state is held to T, and its directory to `remove-retired`'s checks of what DIR is (its item 4), because a
   rename moves a link and not what it names. Then the run renames the state directory to its name followed by
   `-ended-` and the UTC time, such as `owner-ended-20261124T120000Z`, in 1 rename within its parent, and syncs the
   parent. The rename takes the state and its ssh config and known_hosts out of ssh's `Include` at once, and that is the
   only ssh config that Tilism Access wrote. The `Include` line in `~/.ssh/config` stays, because it names a path and not an
   account. Once no owner state is in the state directory's place, the run drops the owner mode from the mode file, as
   `tlmaccess mode remove owner` does, so the next `tlmaccess init owner` starts as on a machine that never had one.
8. The ended directories are then taken up together, and each is deleted in the order of its name, so one that a crash
   left goes first. One that this run did not rename is held to `remove-retired`'s item 4 checks before its locks are
   taken, and its locks are taken without a wait. Under them it is read and deleted only through 1 open of it, as
   `remove-retired` reads DIR. Once the run holds every ended directory's locks and has read each one's `state.json`, it
   takes the directories of item 9 once, for the accounts of all of those states, so no path is in both `kept` and
   `removed`. For each ended directory it then ends what the state
   kept of its device's keys outside the directory, keeping none: the holder of its read key under `$XDG_RUNTIME_DIR`,
   the items of a store that sealed its read key, seal key and login key, and the holders whose sockets are in the
   directory's own `run`, which are the login holder at `run/login.sock` and the read key's holder when it is there. A
   holder watches the path that its socket had, which the rename took away, and ends at its next look, within 2 seconds.
   The run waits until nothing answers at each of those sockets, for at most 6 seconds, so the holder has ended before
   the run reports. Last it deletes the directory in `remove-retired`'s order (its item 7). A key that could not be
   ended, or a directory of item 9 that could not be removed, keeps the ended directory, because its `state.json` names
   those keys and that account to a rerun.
9. Beside the state directory the run judges each retired directory of status's rule 16 and each directory where a
   recovery with `--fresh-state` began, under that directory's own locks, as item 8 takes an ended one. A directory where
   a recovery began is one only by the name that `init --recover --fresh-state` gives it, the state directory's name,
   `-recovering-` and a UTC time in the form of status's rule 16, so a directory that a person named is never one. The owner's
   choice stands in place of `removable`'s test of the head. A directory is ended and deleted as in item 8 when it holds
   no `state.json`, as an empty one or a recovery's scratch does, or a `state.json` of an account that an ended state
   names, whatever keys it holds. A directory whose `state.json` is of another account, or can't be read, is kept and
   listed in `kept`, because the owner ended this account and no other, and that directory can hold the other account's
   recovery keys. A directory that can't be read to the end is in `failed`, not `kept`, because nothing was judged, and
   the ended directories that hold a `state.json` stay with it, so a rerun takes it up.
10. The agent directory (`--agent-dir`, by default `~/.config/tlmaccess-agent`) stays, with its mode, because an agent is
    its own identity with its own key. `agent_joined` says whether an agent may still be joined, so that the app can say
    so.
11. A rerun after a stop at any point finishes the job. A stop before the rename changed nothing. A stop after it leaves
    the ended directory, which the next run takes up first (item 8). That run needs no T to match when no owner state is
    in place, because the owner chose to end the account when the directory was renamed. A stop within a deletion leaves
    what `remove-retired`'s item 7 says, which a rerun takes up. Status does not show an ended directory, so the app runs
    this command again until it exits 0 before it sets anything up.
12. On a Mac the app's signer helper holds the admin key and the read key in the keychain, and the app retires those
    items itself. Tilism Access ends what Tilism Access made: the holders, the items of a store that it sealed a key with, which is the
    Secret Service on Linux, and every file.
13. An ended directory is never a retired one. Status never lists it in `retired`, and `tlmaccess state remove-retired`
    refuses it as a DIR that breaks its path rule (its item 2), because this command is its 1 deleter.

## `tlmaccess account close --confirm-tenant T --json [--confirm-head HASH]`

This closes the account whose owner state this device holds, from access-coordinator#399, for the Tilism Access app's
control and for the terminal. The coordination service then deletes everything that it holds for the account at once
(spec/signin.md, "The account closure document"), and once it answers that the account is gone, this device ends the
account on itself as `tlmaccess state end-account` does. The `--json` form is a 2-step contract, as `key revoke --json` is:
a run without `--confirm-head` is the preview, which signs nothing, and a run with `--confirm-head HASH`, where HASH is
the `head.hash` that the preview printed, is the owner's yes. The terminal's form, `tlmaccess account close
--confirm-tenant T`, shows the same facts and asks once, with no as the default. A call into the app runs the `--json`
form alone, and it takes no app code.

```json
{
  "v": 1,
  "tenant": "123e4567-e89b-42d3-a456-426614174000",
  "head": {"version": 7, "hash": "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"},
  "created_at": "2026-11-02T09:30:00Z",
  "methods": [{"kind": "google", "name": "owner@example.test"}],
  "servers": 3,
  "agents": 1,
  "devices": 2,
  "need": {"threshold": 1, "signed_by": ["mac"], "met": true},
  "signs": "mac",
  "signed": ["mac"],
  "deleted": true,
  "ended": {"v": 1, "tenant": "123e4567-e89b-42d3-a456-426614174000", "ended": true, "removed": ["/home/me/.config/tlmaccess/owner-ended-20261126T020000Z"], "kept": [], "agent_joined": false, "failed": []},
  "stop": null
}
```

1. Exit 0 prints the document of a preview, of a run that signed and left the closure short of its need, of a run that
   signed nothing because the closure needs no signature that this device can give, and of a closed account. Exit 1 is a
   stop, which prints the document with `stop` set and 1 `tlmaccess:` line on stderr. An end before the head was followed,
   which is a device whose key that signs is a key file (rule 6), an account that has published no policy, a lapsed head,
   a coordination service that can't be reached or a read key that can't be opened, is exit 1 with nothing on stdout and
   only the `tlmaccess:` line. Exit 75 is as for
   `pending --json`, and exit 77 is a locked read key, each before anything was read.
2. Exit 2 prints nothing on stdout and 1 `tlmaccess:` line on stderr. It is a form that breaks its rule: no
   `--confirm-tenant`, an argument, a `--confirm-head` that is not `sha256:` and 64 lower-case hex digits, a
   `--confirm-head` without `--json`, and the terminal's form in a call into the app. It is also a T that is not the
   owner state's tenant, which is refused before anything is read from the coordination service, and a HASH that is not
   the hash of the head that the run followed, because the head moved under the owner's yes, which is refused before
   anything is signed. The app then runs the preview again.
3. The run follows the verified head, as every command that signs does. An account that has published no policy can't
   close, because a closure names the head that it closes, so that run says to publish the account's first policy
   first.
4. In the document, `v` is 1 and `tenant` is T. `head` is the version and the hash of the verified head that the closure
   names. `created_at` (RFC 3339, UTC) and `methods` are the coordination service's word, from its list of sign-in
   methods, which nothing signs. Each method has its `kind` and the `name` that the owner knows it by, which is the
   email, the GitHub login or the passkey's label. `created_at` is null and `methods` is `[]` when the run stopped before
   it read them. `servers`, `agents` and `devices` count what the verified head holds: its servers, its agents and its
   read keys, which are 1 for each owner device. `need` is what closing needs: `threshold` is the head's
   `admin_threshold`, `signed_by` is the labels of the head's admin keys whose signatures the closure holds, this run's
   included once it signed, and `met` is whether they meet the need. `signs` is the label of this device's key that the
   yes signs with, or null when the closure needs no signature that this device can give, which is when its key is a
   recovery key or has signed already. `signed` is the labels that this run signed with. `deleted` is true when the
   coordination service answered that the account is gone and the signatures that the run posted meet the need. `ended`
   is null until the run ends the account on this device, and then it is exactly the document of `tlmaccess state
   end-account --json` (its section, rule 5), with its 7 keys `v`, `tenant`, `ended`, `removed`, `kept`, `agent_joined`
   and `failed` and no other. Every key is always present, and a list with nothing in it is `[]`.
5. `stop` is null or 1 of the words below, and a reader shows a word that it doesn't know as `other`. The account is
   closed on this device only when `deleted` is true, `ended` is set and `stop` is null, and a reader acts on nothing
   else. A preview, a run that leaves the need short and a run that signs nothing are not stops, and the app reads
   `signed` and `need`. Of the words, `head-moved` to `refused` are the only ones that map a refusal of the coordination
   service, so a refusal that is new is `refused`.
   - `too-few-devices`: the head's closing keys, its admin keys that are neither recovery keys nor key files, number
     fewer than its threshold, so no set of signers meets the need, and nothing was asked or signed. The line says to add a device first.
   - `candidate-refused`: the coordination service holds a candidate closure that fails its check against the verified
     head or a signature under the head's keys. The run builds none over it, because the service holds at most 1 live
     candidate, which lapses within 300 seconds.
   - `methods-unread`: the list of sign-in methods could not be read, so the owner can't be shown which identities become
     free, and nothing was signed.
   - `declined`: the owner's no, at the terminal's question, the signer's window or the helper's approval. Nothing was
     posted.
   - `head-moved`: the coordination service refused the closure as `Head`, because the head that it names is not the
     stored one. The app shows the preview again, and its rerun builds on the new head.
   - `expired`: the refusal `Expired`, or the closure's 300 seconds passed before its post or its resend.
   - `clock-off`: the refusal `NotYetValid`, which is this device's clock ahead of the service's.
   - `service`: the post and its 1 resend got no verdict. The closure may have landed, and nothing was erased.
   - `refused`: any other refusal of the coordination service, a reason that this Tilism Access doesn't know included. It
     repeats until something changes, and the app shows the line.
   - `not-known`: the resend was answered `unauthenticated`, or the service answered `deleted` to signatures that don't
     meet the need. This device can't tell a closure from a service that is faulty or hostile, so nothing was erased, and
     the line names `tlmaccess state end-account --confirm-tenant T` for an owner who did close the account.
   - `end-failed`: the account is gone, and ending it on this device failed part way. `deleted` is true, `ended.failed`
     names each path that a rerun takes up, and the way on is `tlmaccess state end-account --confirm-tenant T`.
   - `other`: any other end after the head was followed.
6. Every closure signature takes a fresh user approval (spec/signin.md, "Signing a closure"), and a passphrase typed in
   a terminal is none (spec/signer.md, "Rules"). So a device whose key that signs is a key file is refused before
   anything is read or signed, with the line that closing needs the Tilism Access app or a security key, and only a
   security key, by its touch, or a signer helper whose platform draws the prompt signs a closure. The run signs only
   through the signing gate of that key, and only when the key is 1 of the head's closing keys, its admin keys that are
   neither recovery keys nor key files, and the closure lacks its signature. The key is opened after the owner's yes. Its signature is kept only when it
   verifies under the head's keys as that key's. The same key signs the post's call token, so a security key takes 2
   touches, the closure's and the token's, and 1 more for the token of rule 7's resend. The run says on stderr what each
   touch is for before it, as the other commands that sign do. A run with `--confirm-head` has no question that shows what
   the closure deletes, so it writes the same screen to stderr before the first touch, which the terminal's form shows with
   its question (spec/signin.md, "Signing a closure").
7. A post that gets no answer is sent once more with the same bytes while the closure's `exp` is ahead, and the
   coordination service answers that repeat of a closure that applied with `deleted`, from the row that it keeps. This
   device keeps no closure after the run, so a rerun builds a new one or fetches the candidate, and after a closure whose
   answer was lost twice, every read of the coordination service is `unauthenticated`, which `tlmaccess status --json`
   reports. Before it erases anything, the run checks that the signatures that it posted meet the need under its own
   verified head, because `tlmaccess state end-account` retires this device's keys. It then lets go of its locks and ends
   the account as that command does, which takes its own.

## `tlmaccess mode remove owner --json [--confirm-tenant T]`

This takes the owner mode off this machine, for the Tilism Access app when a setup stops because the owner state here
holds another account (the `state-in-use` stop of `init --recover --json`, and the refusal of `init owner` for a done
owner), so that the app offers it as 1 action and never sends the owner to Terminal. It is a 2-step contract, as
`account close --json` is: a run without `--confirm-tenant` is the preview, which changes nothing and shows the account
that the owner state holds, and a run with `--confirm-tenant T` is the owner's yes. It is the same removal as the terminal's
`tlmaccess mode remove owner`, which drops the mode from the mode file and deletes nothing else, so the owner state directory
stays where it is, and the account is not told. The form takes `owner` alone, and `--confirm-tenant` only with `--json`. It
needs no network and no key, and it is not offered in a call into the app, because the iPhone holds no other account's
owner state beside its own.

Preview, and the document of a run that took the mode off with the same keys but `removed` true:

```json
{
  "v": 1,
  "tenant": "123e4567-e89b-42d3-a456-426614174000",
  "service": "https://coordinator.example.com",
  "keys": ["mac", "recovery-1", "recovery-2"],
  "removed": false,
  "stop": null
}
```

A stop prints the same document with `stop` set:

```json
{
  "v": 1,
  "tenant": "123e4567-e89b-42d3-a456-426614174000",
  "service": "https://coordinator.example.com",
  "keys": ["mac", "recovery-1", "recovery-2"],
  "removed": false,
  "stop": "other-account"
}
```

1. Exit 0 prints the document of a preview or of a run that took the mode off (`removed` true). Exit 1 is a stop, which
   prints the document with `stop` set and 1 `tlmaccess:` line on stderr, and changed nothing. Exit 75 is as for
   `pending --json`: another tlmaccess command holds the lock, nothing was done, and the app tries again. It prints no
   document. A failure that read nothing of the owner state, such as a mode file that can't be used or written, is exit 1
   with only the `tlmaccess:` line.
2. Exit 2 prints nothing on stdout and 1 `tlmaccess:` line on stderr. It is a form that breaks its rule: a mode other than
   `owner` with `--json`, and `--confirm-tenant` without `--json`.
3. In the document, `v` is 1. `tenant` is the tenant that the owner state holds, `service` is its coordination service's
   URL, and `keys` is the labels of its admin keys, as the state holds them, in its order. They are the state's and never the
   caller's T, so that after a stop the app shows what is there. `tenant` and `service` are empty and `keys` is `[]` for an
   owner state that holds no account, as after `init owner --drop-account` or before a setup has made keys, and for a stop
   that read no state. `removed` is true only when this run dropped the owner mode from the mode file. Every key is always
   present.
4. The run takes the mode lock without a wait, reads the mode file under it, and then reads the owner state, so the
   account that the preview shows is the one that the yes removes. With `--confirm-tenant T` it removes the mode only when
   T is the tenant of the owner state, an empty T (`--confirm-tenant=`) for a state that holds no account included, so an
   app whose view is stale can't take another account off.
5. `stop` is null or 1 of the words below, and a reader shows a word that it doesn't know with the `tlmaccess:` line.
   - `other-account`: T is not the tenant of the owner state. The app shows the preview again.
   - `no-owner-mode`: this machine has no owner mode, for a preview and for a yes alike, so there is nothing to take off. An
     app that took the mode off and was cut off before the answer reads this on its rerun as done.
   - `state-unreadable`: the owner state can't be read, so the account can't be shown and nothing is taken off. The
     owner state is not the app's to repair, so the app says that this Mac's setup needs a look.
6. The owner state directory, the ssh config that Tilism Access wrote and the keys stay, as for the terminal's form, and
   `tlmaccess state end-account` (its section) is the command that deletes them.

## `tlmaccess init owner --signer-cmd CMD --read-signer-cmd CMD2 --label LABEL --pub FILE --recovery-pub FILE --recovery-pub FILE --json`

This is what the setup recorded when the Tilism Access app makes this device's first owner key and its 2 recovery keys, for a
program that shows it and hands the anchor flags to the operator. The app's signer helper CMD holds the key, and `--pub
FILE` holds its public line. `--read-signer-cmd CMD2` is the helper of this device's read key, as CMD is the admin key's.
The form requires it with `--signer-cmd` and takes it only with it, so a run without it is refused, a rerun included, and
the app passes both in every run. A state that already holds another read key, a sealed one that a setup before
`--read-signer-cmd` made included, refuses the flag, because a setup never replaces a device's read key. The refusal of an
owner whose setup is started says to use another state directory (`tlmaccess --state DIR`). A done owner is refused before the
state is read, because its mode mark stays beside the default owner directory whatever `--state` names, so its refusal starts
with `tlmaccess mode remove owner`, which leaves the owner files where they are, and then another state directory. The app does not
send the owner to Terminal for it: it offers `tlmaccess mode remove owner --json` (its section), and then runs this again with another
state directory. Tilism Access pins CMD2's answer to `pub` as this device's read key,
as it pins CMD's as the admin key, from the first answer, as a signer configuration with no pin does (spec/signer.md,
"Calling the helper"). It runs CMD2 without `--presence`, so a CMD2 whose `sign` could ask the owner for anything fails
its `pub` (spec/signer.md, "`pub` and the storage"), and the setup is refused with the helper's reason before any key
signs. It signs every read token of the device through CMD2's `sign --message-stdin`, and keeps no read key file and no
passphrase for it. Each `--recovery-pub FILE`, given exactly twice, is the public file of a recovery key file of
spec/recoverykey.md that the app wrote, and the private file is beside it, at FILE without `.pub`. The setup holds each
pair to the check that `tlmaccess init --recover` reads a recovery key file with, refuses 2 of the 4 keys that are 1 key,
pins the owner key to its line and the read key to CMD2's `pub`, has the helper sign a key check, and then saves the
owner key, the recovery keys as `recovery-1` and `recovery-2` of kind `recovery`, each with the absolute path of its
private file, and the read key as CMD2's, and waits for the account token, with no terminal. It asks no passphrase,
because no recovery key signs here and the read key is the helper's. It holds only public facts, and it never asks for a
touch itself, because the helper takes it.

The first publish, which may run long after this, has each recovery key sign the first key list from the private file whose
path the setup recorded, so the app keeps both files there until that publish. It asks each file's passphrase as Tilism Access
asks any passphrase: on the terminal when stdin is one, and otherwise from the `SSH_ASKPASS` program, with the prompt as its
1 argument. The prompt names the key by its number among the recovery keys, so that the app's dialog can say which
passphrase it wants: `Enter passphrase for recovery key 1 of 2 (PATH): `, and `recovery key 2 of 2` for the second, where
PATH is the recorded private file and the prompt ends with a space. A passphrase that does not open the file, or an empty
one, is asked again, up to 3 tries, and the prompt of a retry has the line `That passphrase does not open recovery key 1
of 2.` before it. After the third, the publish signs and sends nothing, and its `tlmaccess:` line says that the passphrase was
wrong 3 times for the key file at its path and to run `tlmaccess publish` again. An askpass program that fails, as one does
when the person cancels, ends the publish at the first try, and a file that is not at its recorded path is named by that
path.

In a call from the iPhone app (`TilismCall`), the phone as the account's first device makes its keys in the begin of the
sign-up, `tlmaccess init owner --begin … --label LABEL --recovery-passphrase-file PATH --recovery-key-out PATH --json` (its
section, step 3). The app's signer holds the admin key, its answer to `--key admin pub`, and the read key, its answer to
`--key read pub`, and Tilism Access makes the phone's 1 software recovery key, seals it under the passphrase that the app
passes in a file, and writes it to the app's PATH and PATH.pub, so the app makes and seals no key itself. A phone needs
that 1 recovery key, which is among its anchor's admin keys (spec/signin.md, "The anchor of a sign-up"), so its setup
never waits for `backup-key`. A call runs no other form of the key step.

`--replace-recovery-keys`, added to this form, replaces the 2 recovery keys of a device whose key step is done while the
state waits for the account token, for an owner who lost a recovery passphrase or file before the first publish, which
needs both. Its form is `tlmaccess init owner --signer-cmd CMD --read-signer-cmd CMD2 --label LABEL --pub FILE --recovery-pub
NEW1 --recovery-pub NEW2 --replace-recovery-keys --json`, with the owner key and LABEL that the state holds. It reruns the
key step, so it takes `--read-signer-cmd` by the key step's rule. The run holds NEW1 and NEW2 to what the key step holds the
recovery keys to before it changes anything: each pair to the check that `tlmaccess init --recover` reads a recovery key file
with, and it refuses 2 of the 3 keys that are 1 key and a new key that is this device's read key or another key that the
state holds. It then records NEW1 and
NEW2 as `recovery-1` and `recovery-2` of kind `recovery`, each with the absolute path of its private file, in place of the
pair that the state held, in 1 write of state.json, and prints the document with the new pair in `anchor_flags` at exit 3.
It runs no helper, so it asks neither CMD nor CMD2 for `pub`: the owner key and the read key stay pinned to the lines that
the key step pinned from them, and a helper that answers `pub` with another key is refused the next time that it runs. It
asks no passphrase and removes no file, so the app deletes the old files itself. The owner key, the read key and the seal
key stay. A rerun with the same new pair, on a state that holds that pair already, writes nothing and prints the key step's
document of the state that it is in at exit 3, as every run of the key step that prints a document ends. Once the account
token is imported the setup is done, because the app's key step saved the recovery keys, and `tlmaccess init` then refuses the
key step's flags, the swap's included, at exit 2 with 1 `tlmaccess:` line that says that this machine is already set up as
owner. So a swap is refused once the state records an account, because the account's anchor names the pair that the state
holds, and a run that stopped between recording the account and marking the setup done prints the key step's document
with the account in `recovery` at exit 3, and refuses another pair with the key step's line for other recovery keys. The
swap is refused on a device with no owner key too, which has no pair to replace, and on a state that stores a head, which
is exit 1 with 1 `tlmaccess:` line that says that the account is live.

The `anchor_flags` that the swap prints replace the ones before it, which name the old pair. A coordinator refuses a
tenant's first policy that lacks a recovery key of its stored anchor, and the anchor never changes (spec/proto.md, "The
`OwnerService` service"), so a tenant that the operator already made from the old line can't take this device's first
publish. So the app gives the operator the new line, says that a tenant made from the old one has to be made again from it,
and imports the token of the tenant made from the new line. The owner runs `tlmaccess publish` in a terminal, where the app
never sees that refusal, so the swap's write of state.json records that the swap was made, and a first publish that the
coordinator refuses as `REFUSAL_INVALID` on a state that records it says that the tenant's anchor may name the recovery
keys from before the swap and gives the steps to a new tenant, in the order that works, in place of the advice to reset the
signer's baseline: `tlmaccess change cancel` on the kept pair, the helper's `forget-first-publish` for a signer that keeps a
baseline, `tlmaccess init owner ... --drop-account`, which refuses while the pair is kept, the flags that `tlmaccess-coordinator
tenant create` takes, and the import of the new tenant's token. A first publish of a state with no swap keeps that advice. The document of the swap, with the
recovery keys of the files NEW1 and NEW2:

```json
{
  "v": 1,
  "key": {
    "label": "mac",
    "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=",
    "storage": "se"
  },
  "anchor_flags": "--anchor-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=' --anchor-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBLajIvTOwsmTOrA+gi/b8ykzueZnH3fL2u73r1NtCBUoXX4drOT2ElurhRrn6fOyZNgXZntZ4xZ2knstEqOScms=' --anchor-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBL04qhRsxtf06OSShgkV/00glQdgNU5bbnbl1OdkGipjMuyACVqlukFpxtq/CpTYUVo5tQP0hfW85PLudcZ7Y3w=' --anchor-recovery-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBLajIvTOwsmTOrA+gi/b8ykzueZnH3fL2u73r1NtCBUoXX4drOT2ElurhRrn6fOyZNgXZntZ4xZ2knstEqOScms=' --anchor-recovery-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBL04qhRsxtf06OSShgkV/00glQdgNU5bbnbl1OdkGipjMuyACVqlukFpxtq/CpTYUVo5tQP0hfW85PLudcZ7Y3w=' --anchor-read-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBMfETLiFMwFb3bokO6LtnIxG9XKY0ChuE5wYDnSZbReJg/Gs6RWPRQBmalYVGlpDkXT5jpMtlaiLgFIcnQXLwvo=' --anchor-threshold 1",
  "recovery": null,
  "waiting_for": ["account-token"]
}
```

`--drop-account`, added to this form in place of the 2 `--recovery-pub`, drops the account of a device whose first publish is
refused for good, so that the owner can take the token of a new tenant. That is the case of a tenant that the operator made
from the old line after a swap: once the app's Start over has run `tlmaccess change cancel` and the helper's
`forget-first-publish`, Tilism Access keeps no change and stores no head, and the account that the state records is the old
tenant's. Its form is `tlmaccess init owner --signer-cmd CMD --read-signer-cmd CMD2 --label LABEL --pub FILE --drop-account
--json`, with the owner key and LABEL that the state holds, which the run holds to the state's as the key step holds them, so
another key or label is refused with the key step's line. It runs under Tilism Access's owner lock, over a setup that is done
too. It refuses at exit 1, with 1 `tlmaccess:` line and nothing written, a state that stores a head, whose line says that the
account is live, a state whose account a device join recorded, whose line names `tlmaccess init --device-token-file`, a state
that keeps a change, whose line names `tlmaccess change cancel`, a state that holds no owner key, and a state that holds no
recovery key, which gives no `anchor_flags`. A recovery needs no line of its own, because it writes its first state with a
head. Otherwise it drops the account that the account step recorded, its tenant, URL and pin and the mark that this device made
it, in 1 write of state.json, and then clears the owner setup's done mark in the mode file, so that a stop between the 2
leaves a state that a rerun finishes. The owner key, the read key, the seal key and the recovery pair stay. It runs no
helper, so it asks neither CMD nor CMD2 for `pub`, and it asks no passphrase. It prints the key step's document of the state,
with `recovery` null and `waiting_for` `["account-token"]`, at exit 3, and its `anchor_flags` name the pair that the state
holds, which is the line that the operator makes the new tenant from. A rerun on a state that holds the owner key and
records no account, such as one after a drop that the app quit after, writes nothing to state.json and prints the same
document at exit 3, which the app relies on. `--drop-account` with `--replace-recovery-keys`, `--recovery-pub` or a token
exits 2.

The document, from a device whose key `mac` is held in the Secure Enclave, with the app's 2 recovery key files:

```json
{
  "v": 1,
  "key": {
    "label": "mac",
    "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=",
    "storage": "se"
  },
  "anchor_flags": "--anchor-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=' --anchor-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBir5guulFcHIsbxbAAUAJdMweCP+46GlBMS4e+i+NoFBuDRFZQ+w5ox66qr0+EWWW7PkIvBghm3sGxf1aRwkls=' --anchor-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCxWGCZkEU59ZWBoqfXP50UpCOV2lBddAdhCyoCnSsPdcOUpK4+WiCQ2lTYFEbjWcBgD/e7IblTp5Gyjqun3aC8=' --anchor-recovery-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBir5guulFcHIsbxbAAUAJdMweCP+46GlBMS4e+i+NoFBuDRFZQ+w5ox66qr0+EWWW7PkIvBghm3sGxf1aRwkls=' --anchor-recovery-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCxWGCZkEU59ZWBoqfXP50UpCOV2lBddAdhCyoCnSsPdcOUpK4+WiCQ2lTYFEbjWcBgD/e7IblTp5Gyjqun3aC8=' --anchor-read-key 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBMfETLiFMwFb3bokO6LtnIxG9XKY0ChuE5wYDnSZbReJg/Gs6RWPRQBmalYVGlpDkXT5jpMtlaiLgFIcnQXLwvo=' --anchor-threshold 1",
  "recovery": null,
  "waiting_for": ["account-token"]
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, and `waiting_for` is `[]` when nothing is waited for.
3. `pub` is the key line in its 1 spelling, and `storage` is what the signer helper declared: `software`, `sk` or `se`. `anchor_flags` is exactly the line that the text form of the command prints, the flags of `tlmaccess-coordinator tenant create` that name the anchor, each key quoted for a POSIX shell: 1 `--anchor-key` for each admin key, 1 `--anchor-recovery-key` for each recovery key that the state holds, in the order that they were made, 1 `--anchor-read-key` for this device's read key (the public key line that signs the first publish's call token, and that `policydoc.CheckAnchorReadKeys` accepts), which is CMD2's `ecdsa-sha2-nistp256` line, and `--anchor-threshold`. The read key's flag and the recovery keys' flag were added within version 1, which holds because a reader passes the line on whole, as the app does, and never reads a flag out of it. An anchor that `policydoc.CheckAnchorReadKeys` refuses, and a state with no recovery key, whose anchor a coordinator refuses from v0.2 (spec/proto.md), are failures of rule 5, with no document. `recovery` is the handoff of spec/recoverykey.md ("What the owner's tool hands the writer"): the account's `tenant`, `coordinator_url` and `coordinator_pin`, spelled as spec/policydoc.md spells the policy's tenant and its services object, which the app keeps beside each recovery key file because a recovery needs them before the device holds a head. It is null while the device records no account, which is every run that waits for `account-token`. It was added within version 1.
4. `waiting_for` holds values from `device-key`, `account-token` and `backup-key`, in that order, and a reader treats a value that it doesn't know as still waiting. `backup-key` is the 2 recovery keys, under the name that version 1 gave the backup key that they replace. This command saves them with the owner key, so its document never holds `backup-key`.
5. Exit 3, which is a setup that waits, prints the document. Exit 75 prints nothing on stdout and the lock's `tlmaccess:` line on stderr, and means that another tlmaccess command holds the lock and that nothing was done, so the app tries again. Any other non-zero exit prints nothing on stdout and 1 `tlmaccess:` line on stderr. The same key under the same label, with the same 2 recovery keys and the same read key, again is exit 3 with the same document, and any other key on the device is refused, other recovery keys and another key of CMD2 included, except that `--replace-recovery-keys` replaces the recovery keys while the state waits for the account token. Without that flag, a run with other recovery keys is refused even then, so that a stale path in the app never replaces the pair. `--read-signer-cmd` without `--signer-cmd` and `--signer-cmd` without `--read-signer-cmd`, a rerun included, are refused, and so is a `--read-signer-cmd` whose key is not the read key that the state holds, a sealed read key of an earlier setup included, so that a setup never replaces a device's read key. A CMD2 that answers the key of the owner key or of a recovery key is refused before any key signs, and so is a CMD2 whose `pub` fails, which is how a helper whose `sign` could ask the owner for anything refuses (spec/signer.md, "`pub` and the storage"). Once the account token is imported the setup is done, and the key step's flags are exit 2 (the swap, above), except with `--drop-account`. `--drop-account` is exit 3 with the document on a state that holds this owner key under LABEL and a recovery key, records no account or the one that its own account step recorded, stores no head and keeps no change, exit 1 on any other state, and exit 2 with `--replace-recovery-keys`, `--recovery-pub` or a token (the drop, above).
6. It never holds a token, a passphrase or a private key. The read key that it holds is the public line in `anchor_flags` and never the key itself.
7. The example in this section is real output, because a test of the CLI compares it to what `init owner --json` prints. Its `--anchor-read-key` is CMD2's `ecdsa-sha2-nistp256` line, which is the same in every run, so the test compares the whole document. The swap's example is real output too, of a state that the key step made and `--replace-recovery-keys` then changed, and a test compares it the same way.

## `tlmaccess init owner --token-file FILE --confirm-tenant T --confirm-url U --confirm-pin P --json`

This is what the setup recorded when the Tilism Access app imports the account token that the operator sent, for a program that
shows it. The app has shown the owner the account's tenant, URL and pin and has the owner's yes, so the 3 flags pass
what the owner confirmed, and the setup refuses a token that names another account before it writes anything. FILE holds
the token, or is `-` for stdin, which is allowed here because no question shares it. The token is `TENANT URL PIN` or
`TENANT URL PIN CONSOLE`, with white space allowed only at either end: the audience of spec/readauth.md ("The
audience"), and then, when the coordinator serves a console for the tenant, 1 space and the console's origin, written as
the `console_url` row of spec/policydoc.md ("The services object") allows. A token of any other shape, a 4th word that
is no such `console_url` included, is refused before anything is written. The setup records the console with the
account, and the first publish writes it as the policy's `console_url` (spec/policydoc.md, "The console's origin"). The
console is not part of the account, so the app shows it to the owner with the account and passes no flag for it. A token
whose origin was rewritten after the app showed it signs no browser in unseen, because the device shows the console's
origin before its touch and says when it is not the last one it signed in to (spec/signin.md, "Getting a challenge"). A
terminal's `tlmaccess init owner` reads the same token and shows the console before its y/N. The flags hold only the 3
public fields of the account. A secret of an account never goes on the command line. The device needs its owner key
first. The setup makes no key. The app's key step saves the 2 recovery keys with the owner key, so its device's setup is
done here, and a device that has no recovery key yet waits for the 2 that a terminal's `tlmaccess init owner` makes.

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
3. `tenant`, `url` and `pin` are the account that the device recorded, in the 1 spelling that state.json holds and that the token's audience has: a lower-case UUID, a service URL (spec/policydoc.md, "The services object") and a pin, `sha256:` or `ca-sha256:` with 64 lower-case hex digits. `recovery` holds the same 3 values as the key document's `recovery` (the section above) spells them, and is never null here. It was added within version 1.
4. `waiting_for` holds values from `device-key`, `account-token` and `backup-key`, in that order, and a reader treats a value that it doesn't know as still waiting. This command records the account and needs the device key, so it holds at most `backup-key`, which is the 2 recovery keys.
5. Exit 3, which is a setup that waits for its recovery keys, and exit 0, which is a setup that is done, print the document. Exit 75 prints nothing on stdout and the lock's `tlmaccess:` line on stderr, and means that another tlmaccess command holds the lock and that nothing was done, so the app tries again. Any other non-zero exit prints nothing on stdout and 1 `tlmaccess:` line on stderr, and no account was recorded by it. The same account again, while the recovery keys are still to make, is exit 3 with the same document, and is refused when its console differs from the one recorded, an absent one included. A token of another tenant, URL or pin than the flags confirm, another account than the device has, and a setup that is done are refused.
6. It never holds the token or its bytes other than the 3 fields of the account, a passphrase or a private key, and the token's console is recorded in the state and is not in the document.
7. The examples in this section are real output, because a test of the CLI compares each to what `init owner --json` prints.

## `tlmaccess init owner --begin --service URL --pin PIN --console ORIGIN --json` and `tlmaccess init owner --finish --app-code-stdin --json`

These make the account at a managed coordination service by a sign-in (spec/signin.md, "The sign-up signature"), for
the Tilism Access app's first run, in place of the operator's account token. The Mac app runs each as a child process
after `init owner --signer-cmd CMD … --json` has saved this device's owner key, its read key and its 2 recovery keys,
because every key of the account's first anchor exists before the sign-in starts (spec/signin.md, "The anchor of a
sign-up"). Neither asks a question. The app shows the coordination service and its Console before the begin, and the
identity that the coordination service verified beside the signer's window, and it runs the finish as soon as its
browser session brings the code, so that the code's 60 seconds are not spent on a screen. The signer's approval is the
1 yes, and its window describes the sign-up claims in the decoder's words. The terminal's `tlmaccess init owner --service
URL --pin PIN --console ORIGIN` runs the same steps behind a y/N in 1 run.

In a call from the iPhone app (`TilismCall`) the phone is the account's first device, and the forms are `tlmaccess init owner
--begin --service URL --pin PIN --console ORIGIN --label LABEL --recovery-passphrase-file PATH --recovery-key-out PATH
--json` and `tlmaccess init owner --finish --app-code-file PATH --recovery-key FILE --recovery-passphrase-file PATH --json`.
The begin is the phone's key step too, because a phone's anchor holds a software recovery key among its admin keys, which
signs the claims (spec/signin.md, "The anchor of a sign-up"), and Tilism Access makes and seals that key, so the app holds
no private key but its own.

The flags:

- `--service URL` and `--pin PIN` name the coordination service: a service URL (spec/policydoc.md, "The services
  object") and its pin, `sha256:` or `ca-sha256:` with 64 lower-case hexadecimal digits. `--console ORIGIN` is its
  Console's origin, as the `console_url` row of that section allows. The app takes all 3 from its build setting, and
  they come only with `--begin`.
- `--begin` starts a sign-up. It keeps what the finish needs in 1 file of the owner state, at mode 0600, which replaces
  the file of an earlier begin, so that only the newest begin can finish.
- `--finish` finishes the sign-up that the newest begin started. `--app-code-stdin` carries the code, which the app
  writes to stdin before the run starts: the first line, at most 64 bytes before its line ending, in the challenge
  grammar of spec/signin.md. A run in a call passes it with `--app-code-file PATH`, the first line of a file of the
  user's at mode 0600 at an absolute PATH, which is no link, and each refuses the other's flag at exit 2. The code never
  goes on the command line.
- `--recovery-passphrase-file PATH`, in a call only, is the passphrase of the phone's recovery key file: the exact bytes
  of a file of the user's at mode 0600 at an absolute PATH, which is no link, UTF-8, 1 to 1,024 bytes, with no newline
  stripped and no NUL. The run reads it and removes it before anything else, and a run that exits 2 removes it too. The
  flag comes at most once, and a repeat is exit 2 as it is for `console move --json`, with the line `--recovery-passphrase-file
  comes at most once, so each file that it named was removed and no key was opened` on stderr. The run reads every PATH and removes it before it opens anything
  else, so no file stays. What it removes is a regular file of this user, which it opened: a link, a directory or another
  user's file is refused and stays where it is. So the app writes a fresh file for each run that takes it, which are the first begin, the finish and the first `tlmaccess publish --json` (its step
  5), keeps the passphrase in memory only until that publish answers, and never sends it over the callback.
- `--label LABEL` and `--recovery-key-out PATH`, in a call only, come with `--recovery-passphrase-file` on the first
  begin, which makes the keys. LABEL is the phone's admin key's name, and PATH, absolute, is where the recovery key file
  goes, with its public file at PATH.pub (spec/recoverykey.md). A begin again once the keys exist takes none of the 3,
  reuses the state's keys, and reads no key file.
- `--recovery-key FILE`, in a call only, is the phone's recovery key file where the app keeps it now, with FILE.pub beside
  it, which the finish signs with.

Outside a call the 3 flags of the recovery key are exit 2, because a Mac anchors with its own recovery keys.

The begin goes in these steps.

1. It holds the flags to their rules before it opens anything, and removes the passphrase's file. Otherwise it is exit 2.
2. Under the owner lock it reads the state. A setup that is done and a state that records an account are refused at exit
   1 with nothing written, and so is a state, after step 4 in a call, with no owner key or no recovery key. Outside a call,
   a device whose admin key the app doesn't hold is the stop `terminal-signer` (rule 6).
3. It calls `GetSignUp` on `--service URL` with no token (spec/proto.md, "Sign-up"). `SIGN_UP_OFFER_SIGN_IN` goes on to
   step 4. `SIGN_UP_OFFER_OPERATOR` is the stop `operator` (rule 6), with no key made and no file written. An unspecified
   offer, one that this build doesn't know, `unimplemented`, any other error and no answer are exit 1 with nothing on
   stdout and nothing written, because a service that doesn't say how it makes accounts is read as neither offer.
4. In a call, a state with no keys is the phone's key step, and a first begin without its 3 key flags, or a begin again
   with any of them, is exit 2. It refuses a PATH or a PATH.pub that exists at exit 1 before any key is made. It takes
   the admin key from the callback's `--key admin pub` and the read key from `--key read pub`, as `init
   --device-token-file` does in a call (its step 3), makes the phone's software recovery key, an `ecdsa-sha2-nistp256`
   key, and seals it under the passphrase in the file of spec/recoverykey.md with `recovery-1` as its comment, refuses 2
   of the 3 keys that are 1 key, has the admin key sign its key check, writes PATH and PATH.pub, each at mode 0600
   through a temporary file that never replaces a file, and saves the admin key as LABEL, the read key as the app's and
   the recovery key as `recovery-1` of kind `recovery`, with PATH as its file, in 1 write of state.json. The account's
   first policy labels it `recovery-1`, because an anchor carries no labels. A key that can't be made or written ends the
   run at exit 1 before any URL is printed, so every key of the anchor exists before the browser opens.
5. It draws a PKCE verifier and writes the file, with the verifier and the 3 values.
6. It prints `url`, the Console's `/signin/app` with `client`, `purpose=signup` and `code_challenge`, in that order, and
   `client` is `mac` outside a call and `iphone` in one. The app opens `url` exactly as printed, in a session whose
   callback is `tlmaccess://signin/callback`, and never shows or logs it.

The finish goes in these steps.

1. It holds the flags to their rules, removes the passphrase's file in a call, and reads the code and holds it to its
   grammar, before it opens the owner state. Otherwise it is exit 2, and the file is kept. Input that ends before any
   text is no code, which only step 2's resume takes.
2. Under the owner lock it reads the state. A state that records the account that this device made, stores no head and
   waits for nothing else is a finish that ended before its document, or one that ended, so the run marks the setup
   done, prints that account's document at exit 0, reads no file and sends nothing, with or without a code. Any other
   setup that is done, and a state that records another account, are refused at exit 1. It takes the stop
   `terminal-signer` as the begin does, and a run with no code is then exit 2. Then it reads the file, and no file is the
   stop `start-again`.
3. It builds the anchor from the state (spec/signin.md, "The anchor of a sign-up"). Outside a call that is this device's
   key as its 1 admin key, threshold 1, this device's read key, and its recovery keys only among `recovery_keys`, which
   sign nothing here, and the admin key signs the sign-up claims for the file's coordination service. In a call it is the
   phone's key and its recovery key as the admin keys, threshold 1, the phone's read key, and the recovery key as the 1
   recovery key, and both admin keys sign the claims, because every admin key of an anchor signs them: the phone's key
   through the callback's `--key admin`, and the recovery key from FILE. The run reads FILE and FILE.pub, as `init
   --recover` reads a recovery key file, and opens FILE under the passphrase before the phone's key is asked anything. A
   key that is not the anchor's recovery key is the stop `other-key`, and nothing signs. The passphrase opens FILE only in
   memory, and the opened key is never kept in the state. A key that doesn't sign, or a passphrase that doesn't open
   FILE, ends the run at the stop `not-signed` with the file kept, so that the owner's no costs no sign-in.
4. It removes the file once the claims are signed and before the call, so that a code is sent at most once, and calls
   `SignUp` once, with no token. A tenant is recorded as the account with the file's Console, so the first `tlmaccess
   publish` writes that Console as the policy's `console_url`, and the setup is done.

The document of a begin, and of one that stopped:

```json
{"v": 1, "url": "https://console.example.com/signin/app?client=mac&purpose=signup&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "stop": null}
```

```json
{"v": 1, "url": null, "stop": "terminal-signer"}
```

```json
{"v": 1, "url": null, "stop": "operator"}
```

The document of a finish that made or found the account:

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
  "existing_created_at": null,
  "stop": null
}
```

The document of a finish whose identity already holds an account:

```json
{"v": 1, "account": null, "recovery": null, "existing_created_at": "2026-11-03T09:12:44Z", "stop": "existing-account"}
```

The rules, each of which holds for version 1:

1. `v` is 1, and any change to a key, a type or a meaning of version 1 is version 2, and so is a new stop. A reader
   refuses a `v` that it doesn't know. Every key is always present.
2. In the begin's document exactly 1 of `url` and `stop` is null. In the finish's, exactly 1 of `account` and `stop` is
   null, `recovery` is null exactly when `account` is, and `existing_created_at` is null except at the stop
   `existing-account`.
3. `account` and `recovery` are spelled as in `init owner --token-file FILE … --json` (its rule 3), so the app reads the
   account of both documents with 1 reader. `existing_created_at` is the creation time that the coordination service
   answered, in UTC in RFC 3339 to the second, and the app shows it in local time.
4. Exit 0 prints `url` or an account, and exit 3 prints a stop, with its `tlmaccess:` line on stderr, which leaves the
   setup waiting for its account with every key kept. Exit 2 is a flag that breaks its rule and prints nothing. Exit 75
   is as for `pending --json` (its rule 9). Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr, and
   comes only before the finish removed its file, so no code was sent. Every end after that is a document.
5. No key, `tlmaccess:` line or log holds the code, the verifier or a signature. The code's challenge is only in `url`.
6. The stops are these, and a reader takes a stop that it doesn't know as `refused`.
   - `terminal-signer`: outside a call, this device's admin key is not one that the app's helper holds, so no window
     would show the claims and nothing was signed. The app tells the owner to run the terminal's `tlmaccess init owner
     --service URL --pin PIN --console ORIGIN`.
   - `start-again` (finish): no begin of this device is waiting, or the coordination service answered that the code is
     spent or past its 60 seconds (`unauthenticated`, or `resource_exhausted` more than 60 seconds after the code
     arrived, by this device's clock from its read of the code). Nothing was made, and the app runs the begin again.
   - `answer-lost` (finish): `SignUp` got no answer that the coordination service sent, such as a dial failure, a reset
     or a timeout of this device's, or an answer that this device could not read and record, so the coordination service
     may have made the account. The finish never sends the request again. The app runs the begin again with the same
     keys, swapping none, the owner signs in with the same identity, and the same keys get the same account
     (spec/signin.md, "The answer of a sign-up").
   - `existing-account` (finish): the identity already holds an account, made at `existing_created_at`, and nothing
     was recorded. The app says that an account the owner didn't make means that their sign-in with that identity is
     compromised, offers another identity, and points an owner who made it and has lost every device to recovery from
     a recovery key file, never to a join (spec/signin.md, "The answer of a sign-up").
   - `limited` (finish, `resource_exhausted` at most 60 seconds after the code arrived): the coordination service is
     limiting sign-ups from this network or for now. Nothing was made.
   - `unchecked` (finish, `unavailable` that the coordination service sent): it couldn't check the signature. Nothing
     was made, and the app runs the begin again.
   - `not-signed` (finish): the signer didn't sign, by the owner's no or its own failure, which its answers don't tell
     apart (#1203), or in a call the passphrase didn't open the recovery key's file. Nothing was sent, and the file is
     kept.
   - `other-key` (finish, in a call): `--recovery-key FILE` holds another key than the anchor's recovery key, which the
     first begin made. Nothing was signed, and the app runs the finish again with the file that the first begin wrote.
   - `operator` (begin, and finish at `unimplemented`): this coordination service makes accounts through its operator,
     which its `GetSignUp` says at the begin, or its `SignUp` at the finish, because a service can change between the 2.
     Nothing was made, and the app goes to the token step, whose `anchor_flags` a rerun of `init owner --signer-cmd CMD
     … --json` prints.
   - `refused` (finish, `invalid_argument` or any other refusal): the coordination service refused this device's
     anchor, which is a fault of Tilism Access, and the `tlmaccess:` line on stderr says why. Nothing was made.
7. A rerun is a new run. A begin again replaces the file, and a finish again ends at `start-again`, except after a
   finish that recorded the account, when it prints that account at exit 0 (finish step 2).
8. The examples in this section are real output, because a test of the CLI compares each to what the forms print, with
   the example's coordination service, tenant and challenge in place of the test's.

## `tlmaccess init --recover --key FILE --signer-cmd CMD --read-signer-cmd CMD2 --label LABEL --pub FILE --confirm-tenant T --confirm-url U --confirm-pin P [--lost LABEL] [--confirm-drops HASH | --drop-carry] [--fresh-state] [--drop-method ID | --keep-methods] [--confirm-methods HASH] --json`

This is what a recovery recorded when the Tilism Access app recovers an account onto a device whose new admin key the app holds,
such as a Mac with its key in the Secure Enclave, for a program that shows it. `--key FILE` is 1 recovery key of the account,
a recovery key file of spec/recoverykey.md, with its public file beside it, at FILE with `.pub` added. In v0.2 this form takes
no security key's handle (#1141): a public file whose key is of an `sk-` type is refused at step 1, before any passphrase or
touch, with 1 `tlmaccess:` line that says to recover with the recovery key file, or with the terminal's `tlmaccess init --recover
--key FILE` on a machine whose OpenSSH has FIDO support. The app's signer helper CMD holds the new admin key, the file of
`--pub` holds its public line, and LABEL is its label. CMD2 is the helper of this device's read key, as in the key step's
form (the section of `init owner --signer-cmd`): Tilism Access pins CMD2's answer to `pub` as this device's read key, signs the
device's read tokens through it once a policy holds it, and keeps no read key file and no passphrase for it. The 3
`--confirm-*` flags pass the account that the owner confirmed in the app, from the values kept beside the recovery key file
(spec/recoverykey.md, "What the owner's tool hands the writer") or as typed, so the run asks no y/N and needs no terminal.
Every flag of the heading but `--lost`, `--confirm-drops`, `--drop-carry` and `--fresh-state` is required, they come
together, and they come with no token, no other mode and no `--recovery-pub`. `--json` is required because the form is the app's, and the terminal's
form stays `tlmaccess init --recover --key FILE` with the 3 flags. `--lost LABEL`, once for each device that the owner says is
lost, answers the question that the terminal asks of each device (step 6), `--confirm-drops HASH` is the owner's yes to the
drops of those devices (step 8), which the terminal asks as a y/N, and `--drop-carry` is the owner's 1 step that drops all
that the drops carry (step 8). `--drop-carry` with `--confirm-drops` is exit 2, so that 1 run makes 1 choice.
`--fresh-state` recovers into a new state directory and puts it in place of a state directory that holds the state of a
device that the account removed (the paragraphs of the fresh state, after the paragraph on reruns). From the
build of the keep choice (P4j), `--keep LABEL` and `--keep-none` (rule 11) are 2 more flags that the run does not
require, and the heading gains them in that build. `--drop-method ID`, once for each sign-in method that the owner picks
to drop, `--keep-methods`, which keeps every sign-in method, and `--confirm-methods HASH`, the owner's yes to the picked
methods, answer the `sign-in-methods` wait (the paragraphs of the drops of sign-in methods). ID is a method's `id` in
`methods` (rule 18), 32 lower-case hexadecimal digits, and HASH is `sha256:` and 64 lower-case hexadecimal digits. An
ID or a HASH of another form, 1 ID given twice, `--keep-methods` with `--drop-method` and `--confirm-methods` without
`--drop-method` are exit 2.

The run goes in these steps, and rule 7 alone gives each stop and each wait of them its exit.

1. It holds the flags to their rules before it opens a key: LABEL to the label rule of every admin key, the file of `--pub` to 1 `ecdsa-sha2-nistp256` key line, which is what an app's signer holds, FILE and its public file to what a recovery key file's are, as the terminal's form holds them, which here refuses a security key's handle (above), and HASH to `sha256:` and 64 lower-case hexadecimal digits, before any passphrase is asked. With `--fresh-state` it then decides which state directory the run takes its steps in (the paragraphs of the fresh state), and a run that keeps the old state apart takes none of the done check below. Then, before every other step and so before every refusal of the head, it checks whether this recovery is done. It is done when the owner mode is done and the state is this form's, with the account of the 3 `--confirm-*` flags, the app's key under LABEL with the line of `--pub` and CMD2's key as this device's read key in the head that the state holds, and FILE's public file as a recovery key of that head. The run then calls CMD's `follow` with no entries, and on `recovery` at the version and hash of that head it sends the head's document as the 1 entry, so that a stop between a recovery publish that landed and the `follow` after it never leaves the helper's window for a replacement open (spec/signer.md, "`sign-recovery-publish`", `tlmaccess`'s step 6). On that answer, on `policy` at the head and on `unknown command`, it prints the document of exit 0 again, from the state and its head, and ends, and on any other answer it goes on at step 2 as a recovery that is not done. It asks no passphrase, signs nothing and calls no service, and it holds `--lost` and `--confirm-drops` to their rules alone, because the choices that they gave were made and a recovery clears its record of them as it ends. So the same flags, `--lost` and `--confirm-drops` included, print the same document of exit 0 on every rerun, and a later loss of a device is `tlmaccess key revoke`'s. From the build of the keep choice (P4j), it holds `--keep`, `--keep-none` and `--drop-carry` to their rules alone in the same way, so the same flags with them print that document too. From the build of status (P4f), that document's `restore` is the 1 key that each rerun computes again (rule 16), and every other key stays the same.
2. It pins the app's key to the line of `--pub` before the helper first runs, so that a helper that answers `pub` with another key is refused, and has the helper sign a key check, as the key step of `init owner --signer-cmd` does. It pins CMD2's key from its first answer to `pub`, as that step does. `storage` is what the helper declares.
3. It opens the recovery key and has it sign a key check, which asks its passphrase (below).
4. It follows the account from the key list that the recovery key signed to the head, as the terminal's form does, with
   read tokens that the recovery key signs. The 3 `--confirm-*` flags are the account: the run calls only the
   coordination service at U under the pin P, and it refuses a key list of another tenant than T (the `other-account`
   stop of rule 12). The 1 thing written
   before that check is the owner mode's mark that a setup started, which `tlmaccess status --json` reads as a device that
   is not set up, and from which a run with the right flags starts as from nothing. Then it holds the head to 2 checks,
   before anything but that mark and the follower's record is written. A head whose `admin_threshold` is above 1 is
   refused, as spec/signer.md's "`sign-recovery-publish`" requires of `tlmaccess` before the drops. A head that gives LABEL
   to an admin key other than the app's key is the `label` wait, with the head's admin labels in `labels_taken`, and the
   run keeps the follower's record, so a rerun with another `--label` goes on from it. A head that gives LABEL to the
   app's key is no conflict, because it is a publish of this recovery that landed, so a rerun after it can still end
   done.
5. It writes the state in the order that a rerun repairs: the follower's record, then this device's read key, which is the key of CMD2 that step 2 pinned, then `policy.yaml`, and last `state.json`. The state holds the account, the head's keys, and the app's key under LABEL and the read key as keys that wait for the next publish. It copies no file of the recovery key, so every run signs from FILE, and the app passes the same FILE to each run.
   A state directory that holds the state of the terminal's form of this recovery (`tlmaccess init --recover --key FILE`, shown by
   `status --json` rule 15, item 1, as `form` `terminal`) for the account of the 3 `--confirm-*` flags and FILE's recovery key
   is taken over here, once steps 2 and 3 have pinned the helpers and opened FILE, in place of a new state. The state's form
   becomes this form's, the app's key under LABEL and CMD2's key replace the terminal's keys as the keys that wait for the
   next publish, FILE is the recovery key's signer in place of the terminal's copy of it in `keys/`, and the choice of lost
   devices and the IDs of the records that the terminal posted (rule 5) stay, so the run asks nothing that the owner answered
   at the terminal and step 8 posts no record for those keys again. The terminal's marks of keys to remove and its asked
   threshold are let go of, because step 8 builds the drops again from the kept IDs and the choice. Only once the new state is
   saved does the run end what the terminal's keys kept outside the directory, the holder of its sealed read key and the
   store items of its sealed keys, and a failure there is a `tlmaccess:` line on stderr and no stop. The files of the directory,
   `keys/` and the sealed key files included, stay as every retirement leaves them, and FILE is never touched. The takeover runs
   only while the terminal's keys can't be in the account: the head that the state holds has no key of this device (the test
   of the swap of `--fresh-state`, item 3 of its paragraphs), the state's read key still waits for a policy, and no signed
   policy waits in `pending-publish.json`, a pair that could still go out, or may have gone out with its answer lost. Any other
   case, and a state whose head can't be read, is the `terminal-published` stop (rule 12), found before any helper runs, with
   nothing changed. A state that records no form, or whose read key a signer helper holds, is not the terminal's.
6. It follows the head again, with read tokens that the recovery key signs as at step 4, because the read key of step 5
   is in no policy until step 8 publishes it and no service takes a token from it before then. It does so on every run
   of a recovery that is not done, the first included, and then holds the head that it reaches to the 2 checks of step 4
   before it records a choice, because the head can change between runs and a run that waits at `lost-device` waits for
   as long as the owner takes. A head that now gives LABEL to another admin key is the `label` wait of step 4, and a
   rerun with another `--label` records the app's key under that label, which no policy holds yet. Then it asks which
   devices were lost. The devices that could be lost are the head's admin keys, other than the recovery key, that a read
   key of the head names as its device, as in the terminal's form. While the state records no choice, a run with no
   `--lost` ends here at the `lost-device` wait, with those devices in `candidates`. A run whose `--lost` names 1 or
   more of them, each once, records the choice in the state before anything is revoked, as the terminal records its yes.
   While the state records no choice, a `--lost` that names another label is refused as a stop of rule 7, whose test of
   `posted` gives its exit, and not as a flag of rule 7's exit 2, because it is a check against the head. From the build
   of the done document (P4c), that stop is `choice-stale` (rule 12), whose document holds the head's candidates, so the
   app asks the choice again and runs with the new one rather than repeat the old. Once a choice
   is recorded, a run takes `--lost` as the paragraph on reruns below says, so the rerun with the same flags that rule 6
   prescribes is never refused here. Until the build of the keep choice (P4j), there is no choice that keeps
   every device, as in the terminal's form, and from it `--keep` (rule 11) gives that choice, and `--keep-none` records a
   choice that keeps none, the choice with no lost device included. A head that names no
   device that could be lost needs no `--lost` and goes on.
7. It pins each host that the head vouches for by the keys that stay, as the terminal's form does. A host that it can't pin is no failure of the run, and `tlmaccess status --json` shows it afterwards with `pin` `none` (that section, rule 5).
8. It publishes the drops of the lost devices and then the recovery publish by spec/signer.md's
   "`sign-recovery-publish`", whose `tlmaccess` steps 1 to 6 and recovery record decide what the run follows, sends to CMD,
   sends again, builds, publishes and stops on. This step adds only what the CLI chooses of the drops, what each key
   signs, and the waits. Each head that the run follows in this step is held to the 2 checks of step 4 before the
   recovery key signs anything for it.

   The drops are those of `tlmaccess`'s step 3. Until the build of the "What is kept" rule (P5c, #1410), they drop what
   the revoke of each lost device's admin key drops, so every candidate that `--lost` doesn't name stays, and from it
   they drop what rule 11 says. The keep choice (P4j) is built with P5c or before it and never after, so no build
   drops another device without offering the keep choice. Before P5c no other device is dropped, so the apps show the
   keep list from P5c's build on. The revoke drops: that admin key, every read key of the
   head whose device is its label, and each key that the revoke's review finds that only the lost key's versions
   added, which are admin keys other than a recovery key of the head, read keys, break-glass keys and agents, other
   than this device's read key. An agent leaves with each grant and each delegation scope entry that names it. A
   delegation whose scope named an agent that leaves, and names none after that, leaves with its keys, because a
   scope with no agents lets in every agent of the document (spec/policydoc.md, "What a delegate may sign"), and a
   delegation whose scope named no agent before the drops stays. Any other key that only those versions added stays
   in the drops policy (access#1410). The lines of the drops (rule 5) say so of each
   recovery key that only those versions added, and that stays because no record may revoke it, and say that each
   delegation that leaves is dropped, as the terminal's confirmation does. Every lost device is counted out before the first
   review, in this form and in the terminal's, so both drop the same keys whatever the order of the devices. An admin
   key past what the head's threshold leaves room for is kept, as in the terminal's form: the review drops at most as
   many admin keys as stay above the threshold once the lost keys and the keys already being revoked are counted out.
   The terminal asks about each key that the review finds, 1 question each with yes as the default. This form asks 1
   yes or no on the whole drops instead (the engine's paragraphs below). A break-glass key among them leaves
   `policy.yaml` too, and so does an agent when the file holds it with that key, with its grants, its scope entries
   and the delegations that they empty. With the policy it builds the records that the recovery key signs with it:
   the owner records that sign again what the owner keeps of the lost keys' records (spec/revocation.md, "What the owner's tool does", steps 5
   and 6), 1 record for each lost device whose review drops an agent, which revokes those agents, and the cut records of
   `tlmaccess`'s step 3. A cut is an owner record of scope `tenant` that revokes 1 key, and there is 1 for each admin key
   and break-glass key that the drops policy drops, other than a recovery key of the head. The cuts are the records
   that revoke the admin keys that the drops drop, the lost devices' own included, so a lost device's record names none
   of them, and a host on which 1 of them is still a recovery key skips only that key's cut. It records in the state
   the policy's bytes and each record's bytes, the cuts' included, in 1 write with the head that they were built on,
   because they carry an `expires` and a `ts` and so no rebuild has the same hash, signs nothing, and ends at the
   `drops` wait with the recorded drops in `drops` (rule 5). The owner's yes is a rerun with the same flags and
   `--confirm-drops` set to `drops`'s `policy`. That run signs exactly the recorded bytes, and only when the head that
   it follows is still the one that they were built on, the recorded policy hashes to HASH, its `expires` has not passed
   on this device's clock (spec/policydoc.md, "Following the head", check 4) and the test of the kept IDs (below) let go
   of no ID that they list. Otherwise it builds and records new drops in place of the old ones, signs nothing, and ends
   at the `drops` wait again, so that no yes ever signs bytes other than those that the owner saw. A no is the app not
   running the command again, which signs and posts nothing. The recovery key alone signs the drops policy, its key
   list, its records and the drops publish's grants documents, 1 for each server of the drops policy, with the key list
   and the grants documents under the opening of the file for the policy, and the helper signs none of them (`tlmaccess`'s
   step 3 and the recovery record). From that signature the recovery record holds the drops, and a run that sends them
   again by `tlmaccess`'s step 1 does so with or without `--confirm-drops`, compares a `--confirm-drops` with no hash and
   asks for no new review, because the owner's yes already signed those bytes. The state records the IDs of the drops'
   records, the kept IDs, in the same write as the recovery record and so before the run posts any of them (`tlmaccess`'s
   step 3), and keeps them apart from the recovery record until the recovery is done, so letting go of the recovery
   record (`tlmaccess`'s steps 1 and 3, and the record's deletion of its bytes and signatures) never loses them. While the
   state holds kept IDs, the run tests them each time it comes to `tlmaccess`'s step 3 with a head that holds a key of a
   lost device, before it builds drops or signs recorded ones, and so also after `tlmaccess`'s step 1 lets go of dead
   drops, and nothing else runs the test. The test only lets go of IDs. It reads every record that the coordinator
   serves, page after page to the end by the paging rule of `ListRecords` (spec/proto.md, "The `OwnerService` service"),
   and not only the records that step 1 of spec/revocation.md's "What the owner's tool does" takes. A kept ID counts
   only while its record is in force, so the test lets go of a kept ID only when the recovery record no longer holds the
   drops that carry it and that read either holds no record under the ID that verifies or, for the record of a lost
   device, holds a record that retires it (spec/revocation.md, "Retires"). The owner records that a run carried keep
   their IDs while the coordinator serves them, retired or not, because the owner chose their retires and a new copy
   would revoke again what the owner ended, or duplicate a record that holds a retire. A read that can't finish, such
   as a timeout or a failed page, is a stop of rule 7 with every ID kept. A record whose ID is kept is never signed or
   carried again, so drops that a run builds after the test list its ID and hold no record in its place, and they sign
   again only the records whose IDs the test let go of.
   Those drops wait for a new yes at `drops` (rule 5).

   This form takes step 4 of spec/revocation.md's "What the owner's tool does" with the terminal's default and no
   question, so the drops carry every entry and retire that the step offers, and `--drop-carry` is the 1 step of step 4
   that drops them all. A run with `--drop-carry` builds the drops again with no carry, after the test of the kept IDs
   as every build runs, records them with their new lines in place of the recorded drops, and ends at the `drops` wait,
   where `--confirm-drops` signs the drops recorded last, as it signs any drops. It reads the carry and packs none of
   it, so no stop of the carry reaches it, and each of those stops names `--drop-carry` as the way on. Up to
   16,777,216 bytes their lines headline each entry that lapses and give each dropped retire the lines of what it gives
   back. Past that size they hold, as the paragraph of spec/revocation.md that begins "A description by the paragraph"
   says, the floor's headline, the count headline, the headlines when they fit, the count of the records that are not
   listed and of their retires that stop acting, the words of each case, and the sentences of a dropped read key or
   narrowing key. The size is that paragraph's, which leaves out the floor's headline and those sentences. Until the
   build of the drops document (P4h), the choice belongs to that run and the state does not record it, so a later
   build without the flag, after the head moves or the drops expire, carries again and its lines show it. From that
   build the state records the choice with the recorded drops, in the same write, and
   every later build of this recovery's drops carries nothing, after a moved head or expired drops included, until the
   recovery is done, so a `--confirm-drops` after such a rebuild signs drops whose lines still say that the carry
   lapses, and the app passes `--drop-carry` once. A `--drop-carry` while the recovery record holds signed drops changes
   nothing, and a `tlmaccess:` line on stderr says so, because their signed bytes can't change. So the app offers it only
   at the `drops` wait and at the `carry` stop (rule 12), where the record holds no signed drops. When the owner records
   that keep the carry pass the 256 MiB of the file that keeps a change, the drops would offer none of it and every
   carried entry would lapse unasked, so a run without `--drop-carry` stops there as rule 7 says, and its `tlmaccess:` line
   names that limit. That
   stop is the owner's choice, because dropping the carry is always 1 step away, so a lost key that floods its records
   can't stall the recovery. Below that limit, a carry past the floor of 16,777,216 bytes (spec/revocation.md, the
   floor's paragraph) leads the lines with the floor's headline, which recommends that step. Drops that keep a carry are
   described in full, and lines past the same 16,777,216 bytes stop the run before anything is recorded. Drops that
   carry nothing, those of `--drop-carry` and those whose step 2 carries nothing, are described short past that size in
   the same way, and are recorded. A run without `--drop-carry` also stops when the lost keys' records could not be
   judged, because nothing then says that no record lapses. A run with it records drops whose lines say what those
   records' revocations can stop doing, because the owner chose to let the whole carry lapse. From the build of the done
   document (P4c), each of these 3 stops, the carry past 256 MiB, the lines past 16,777,216 bytes and the records that
   could not be judged, is the `carry` stop of rule 12, which the app answers with its carry question, so its next run
   gives `--drop-carry` in place of any `--confirm-drops`, which comes with no `--drop-carry` (step 1), and never
   repeats the flags that stopped.

   The recovery publish is that of `tlmaccess`'s step 4, which adds the app's key under LABEL and this device's read key,
   with CMD's answer to `seal-pub`, when it gives one, as the read key's `seal_key`. The run sends CMD
   `sign-recovery-publish` with its 5 chunks and nothing after them, the 4 chunks of the pair and the recovery key's
   signature over the policy as the chunk of signatures, and the helper signs the pair alone ("`sign-recovery-publish`",
   its stdin, and `tlmaccess`'s step 5). The recovery key alone signs the recovery publish's grants documents (`tlmaccess`'s
   step 4). The helper's 1 approval of `sign-recovery-publish`, which names every key by its label and fingerprint, the
   recovery keys apart, and the account's tenant, is where the owner reviews the recovery publish. This form never
   signs the pair each on its own. `tlmaccess`'s step 5 does so for a helper that answers `unknown command` to `follow` and
   to `sign-recovery-publish`, but Tilism Access signs a pair alone through a helper process only under a question of its own,
   because such a helper shows the owner nothing of a document that it signs alone, and this form has no terminal to
   ask it on. So a helper that answers `unknown command` to `sign-recovery-publish` ends the run at a stop of rule 7,
   before the recovery publish is published, whose `tlmaccess:` line says that the helper can't take a recovery, and whose
   `stop` is `helper-no-recovery` from the build of the done document (rule 12). The terminal's recovery signs
   no recovery publish (the terminal paragraph below), so a document of this form never reports one signed each on its
   own.

   Each stop of this step says in its `tlmaccess:` line what those steps of `tlmaccess` tell the owner, with a new key in the
   app where they say a new key on the device.
9. The recovery is done when `tlmaccess`'s step 2 or step 4 in spec/signer.md finds it done and the drops of sign-in methods
   (the paragraphs of those drops, after the paragraph on the passphrase) leave the coordination service listing none
   of the methods that the owner picked, and until then no document of this form says that it is done.

A recovery key file is asked its passphrase as Tilism Access asks any passphrase: on the terminal when stdin is one, and otherwise
from the `SSH_ASKPASS` program, with the prompt as its 1 argument, which is how the app's dialog gets it. The prompt is
`Enter passphrase for recovery key (PATH): `, where PATH is FILE made absolute, and it ends with a space. It names no number,
unlike the first publish's `recovery key 1 of 2`, because a recovery opens 1 recovery key, whose label it reads only from the
head. A passphrase that does not open the file, or an empty one, is asked again, up to 3 tries, and the prompt of a retry has
the line `That passphrase does not open the recovery key.` before it. After the third, the run signs nothing more, and its
`tlmaccess:` line says that the passphrase was wrong 3 times for the key file at its path. An askpass program that fails, as one
does when the person cancels, ends the run at the first try. The file is opened for each thing that it signs: its key check,
the read tokens of the run, each record of the drops, the drops policy and the recovery policy. The drops' key list and
the grants documents of both publishes are signed under the opening of their policy, so they add no question (step 8).
So a run that ends at step 4, at step 6 or at `drops` asks twice, and the run that recovers with no lost device asks 3
times. The run with `--confirm-drops` asks 5 times with 1 lost device and 6 times with 2, when the drops' only records
are the cuts of the lost devices' keys, and each other record of the drops is 1 more: an owner record that signs again
what the owner keeps of a lost key's records, a lost device's record of its agents, and the cut of a key that the review
drops. From the build of the "What is kept" rule (P5c), a run with no lost device whose drops take a device that the
owner did not keep, or another key that rule 11 does not keep, has drops too, and its run with `--confirm-drops` asks
4 times and once more for each record of the drops, as the runs above do. Each removal of a sign-in method that a run
signs opens the file once more (the paragraphs that follow), so each of those counts rises by the number of methods
that the run removes.

Once the recovery publish is the head, and before the run marks the recovery done, it drops the sign-in methods that the
owner picks. A state that holds the Done mark, which a build before these
drops may have written, drops none and asks nothing. The run reads the account's methods with `ListSignInMethods`
under read tokens that the recovery key signs, as at step 6, and a list that it can't read is the `service` stop (rule
12), never a list with nothing to drop. Every field of a listed method but `dropped` is the coordination service's
word, and the app shows it as such (rule 18). The terminal's `tlmaccess init --recover --key FILE` takes the same drops,
under the same rules, once the service has accepted its last publish and before it marks the mode done: it lists the
methods with the read key that that publish put in the head, shows each method's fields as the coordination service's
word with the 2 lines of rule 18, asks whether to drop it, with no as the default, and records the answers as this
form records its choice, with the recovery key, its device's signer, signing each removal.

While the state records no choice of methods, a run with neither `--drop-method` nor `--keep-methods` ends at the
`sign-in-methods` wait with the listed methods in `methods`, unless the list is empty. A run with `--keep-methods`,
or with an empty list and no `--drop-method`, records the choice that keeps every method. A `--drop-method` that names
an ID that the list doesn't hold is exit 2 before anything is signed. A run whose `--drop-method` flags name listed
methods ends at the `sign-in-methods` wait again, with `dropped` true for each of them and `confirm_methods` set to the
hash of the picked methods as the list gives them now, unless its `--confirm-methods` is that hash, and then it records
the choice in the state, as each picked method with the fields that the hash covers, and goes on to sign. So the owner's yes is a rerun with the same `--drop-method`
flags and `--confirm-methods` set to the `confirm_methods` of the document that the app showed, and a list whose
picked methods changed in any field since then gives another hash, so that run shows them again and signs nothing.
Once a choice is recorded, a rerun with neither flag, with the same set of `--drop-method` IDs, or with
`--keep-methods` when the choice keeps every method, goes on from the record without comparing `--confirm-methods`.
Any other set is exit 2 before any signature, and its `tlmaccess:` line names the IDs that the recorded choice drops,
because some of those removals may have been applied and a new choice can't undo them.

The run then removes the picked methods that the list holds, 1 at a time, because a removal's `exp` is at most 300
seconds after its `iat` and each asks for FILE's passphrase. The recovery key alone signs each removal, a `remove` of
signin.md's "The sign-in method change document" that holds the method's kind and every attribute that the recorded
choice holds of it, in the namespace `tlmaccess-signin-method`. Every list after the choice decides only which picks are
still to drop: a list that gives a pick with any field other than the recorded choice holds ends the run before anything
more is signed, in this form and the terminal's, because the recovery key signs only a removal of what the owner was
shown. That run lets go of the recorded choice and its removal and saves that before it ends, and the picks whose
removals the service applied stay removed. This form ends at the `sign-in-methods` wait (exit 3), and not at exit 2 which
the app reads as no document, with the list as it is now in `methods`, no method `dropped` and `confirm_methods` null, which
is the wait of a run with no choice and no flag, so the app shows the list again and the owner chooses again. The terminal's
run ends at exit 2 with a `tlmaccess:` line that says that nothing more was signed because the service lists a sign-in method
that the owner chose to drop with other details than the owner was shown, and that running the same command again shows the
sign-in methods so that the owner can choose again. A rerun of either form is a run with no recorded choice, and a
`--confirm-methods` that holds the hash from before signs nothing, because it is not the hash of the picked methods as the
list gives them now. The run verifies the signature under the recovery key before it
records the document with its signature in the state and sends both with `ApplyMethodChange`, after which the
coordination service ends that method's sessions. After each apply the run lists the methods again, and only that list
says that a pick is done. A removal that the service refuses or doesn't answer is the `method-kept` stop (rule 12),
with the choice and the removal kept, and so is a pick that the list still holds after the service applied its
removal. A rerun lists the methods again and counts a pick that the list no longer holds as done, whatever the last
answer was. It sends a recorded removal again with the same bytes while its `exp` is ahead of this device's clock, and
otherwise signs a new removal with a new change ID in its place, so no change ID is signed twice. The close lets go of
the choice and the removal with the rest of the recovery record.

A run that stops goes on from where it stopped when the app runs it again with the same flags, because each step reads what
the last one recorded. A stop before step 5 has written at most the owner mode's mark and the follower's record, which a
rerun from the same key list keeps, and a rerun after the `label` wait of step 4 gives another `--label`. A rerun after step 5
finds the state, holds CMD's and CMD2's `pub` to the pinned keys with no second key check, opens the recovery key again (step
3), and goes on at step 6, which follows the head again. A run that waits for the choice prints the same document until a run
gives `--lost`, or from the build of the keep choice `--keep` or `--keep-none`. Once the choice is recorded, a rerun asks
nothing and takes a `--lost` only when it names the recorded devices, and from that build a `--keep` only when it names
the recorded kept devices (rule 11). A run that waits at `drops` prints the same document while the head is the one that
the recorded drops were built on, their `expires` has not passed and the test of step 8 has let go of no ID that they
list, and a new one once any of those changes, so the app shows the owner the `lines` of the document that it read last and passes that document's
`policy`. A rerun that reaches step 8 with a recovery record takes it up by `tlmaccess`'s step 1 in spec/signer.md (step 8).
A rerun of a recovery that is done, with the same flags, `--lost` and `--confirm-drops` included, prints the document of
exit 0 again by the done check of step 1, which comes before the refusals of steps 4 and 6, and signs and sends nothing.
From the build of the keep choice the same holds with `--keep`, `--keep-none` and `--drop-carry` among the flags (step 1).

With `--fresh-state` the run recovers into a new state directory, so that the state directory, which the Mac app and the
terminal share as `~/.config/tlmaccess/owner` through `TLMACCESS_STATE`, keeps its path. It is for a device whose state directory
holds the state of a device that the account removed, as after the `new-key` stop (rule 12), and the app may pass it on
every run of the recovery, because a rerun with the same flags goes on from where the last one ended. After the rules of the
flags in step 1, the run reads the state directory, the default one or the one that `--state` or `TLMACCESS_STATE` names, and
its parent:

1. A state directory that holds no `state.json`, one that does not exist yet included, or that holds the state of this
   recovery, is where the run takes every step, as a run without the flag does, and it makes no other directory. The state
   of this recovery is the state of step 5 for the account of the 3 `--confirm-*` flags and FILE's recovery key, with the
   app's key of `--pub` under any label, because a rerun after the `label` wait gives another.
2. A state of another account is the `state-in-use` stop (rule 12) before the run writes anything, or at item 4's second
   read when it became one meanwhile. Any other state is of
   this account, and the run takes steps 2 to 4 in a directory beside the state directory, in the same parent, named for
   it with `-recovering-` and the UTC time of the run, such as `owner-recovering-20261123T110800Z`, or in the 1 such
   directory that an earlier run left. Each of the 2 directories must be a directory of the user's, and not a link, that
   the group and others can't reach, because the swap renames it, and a parent that is a link is no matter. It takes no
   done check, because the owner mode is the old state's. Steps 2 to 4 write nothing in that directory but its lock, the
   follower's record of step 4 and its scratch, so a stop at any of them, such as a helper that fails, 3 wrong passphrases
   or a head that the walk can't reach, leaves the old state and its owner mode as they were, and a rerun takes the same
   directory up and walks on from that record.
3. Step 4 walks to the head and verifies it. A head that holds an admin key that the old state's device signs with, or that
   device's read key, is the `state-in-use` stop, before the 2 checks of step 4, because the account has not removed that
   device. Keys are told apart by their secret, as in every other count of keys. A state of this account whose keys the
   account never published, such as a terminal recovery in progress on this device, counts as removed and is retired too,
   with its files kept in the retired directory.
4. Once the head passes, and while the run holds the mode lock, the state directory's own lock, which a command of another
   config base that shares it through `TLMACCESS_STATE` takes, and the lock of the login certificate in it, which `tlmaccess
   ensure` takes, the run reads the state directory's `state.json` again and holds it to items 2 and 3 again, because a
   command of another config base may have written it since the first read, and a state that fails them is the
   `state-in-use` stop with nothing renamed. Then it marks the owner mode started, renames the state directory to its
   name with `-retired-` and the time, such as `owner-retired-20261123T110800Z`, and renames the new directory to the state directory's name. Both are in
   1 parent, so each rename is atomic, and a first rename that fails puts the owner mode back as it was. Each lock is taken
   without a wait, so a held one is exit 75 before anything changes, as another tlmaccess command's lock is. Step 5 writes the
   state in the state directory from the head of step 4, and steps 6 to 8 follow there, from the keys that steps 2 and 3
   pinned and opened, so the run asks the passphrase as often as a run without the flag.
5. Once both renames are done, the run ends what the retired state kept of its device's keys outside its directory, other
   than the keys of this run: the holder of its read key under `$XDG_RUNTIME_DIR`, and the items of the Secret Service
   that kept its sealed read key, seal key and login key. systemd-creds and a passphrase keep no such item. A failure there
   is a `tlmaccess:` line on stderr and does not undo the swap, because the head of step 4 trusts none of those keys.
6. A rerun that finds no state directory and the directory where a recovery began, which a crash between the 2 renames
   leaves, does the 2nd rename, ends what the retired state kept of its device's keys as item 5 does, keeping the app's key
   of `--pub`, and goes on as a run without the flag does, with no new recovery. The retired state is the one in the
   retired directory with the latest name, and ending a state's keys again removes nothing more.

A run never deletes a retired directory, and its admin key files and recovery key files stay in it under their
passphrases until `tlmaccess state remove-retired DIR` (its section) removes it, from the build of the retired state (C1b).
The app offers that removal for each `retired` item of `status --json` (its rule 16) whose `removable` is true. The
stops of the flag before the swap are stops of rule 7 while `posted` is false, whose `tlmaccess:` line names what to move out
of the parent, and they leave the old state and its owner mode as they were. 4 of them are `other` (rule 12): 2 or more
directories beside the state directory where a recovery began, 1 of them that holds a `state.json`, which no run of Tilism Access
writes there, a state directory or 1 where a recovery began that is a link or that others can reach, and a `state.json`
that this Tilism Access can't read, which it does not keep apart, because nothing says whose it is.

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
    {"label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs", "kind": "se", "read_fingerprint": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q", "added": null, "signers": []},
    {"label": "phone", "fingerprint": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI", "kind": "se", "read_fingerprint": "SHA256:Q3dLx0r1m9cZp7Vb2eN4kT8sWj6yH5gU1oA0fR7iKqE", "added": null, "signers": []}
  ],
  "labels_taken": [],
  "chain_reached": null,
  "drops": null,
  "posted": false,
  "cut_refused": [],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": null,
  "waiting_for": ["lost-device"]
}
```

The document of the same recovery from a run with `--label mac`, a label that the head gives the lost device's key:

```json
{
  "v": 1,
  "key": {
    "label": "mac",
    "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=",
    "storage": "se"
  },
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "url": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "candidates": [],
  "labels_taken": ["mac", "phone"],
  "chain_reached": null,
  "drops": null,
  "posted": false,
  "cut_refused": [],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": null,
  "waiting_for": ["label"]
}
```

The document of the same recovery from a run with `--lost mac`, whose drops wait for the owner's yes, with the cut of the
key `mac` as their 1 record:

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
  "labels_taken": [],
  "chain_reached": null,
  "drops": {
    "policy": "sha256:2ee36d059fd938441bbfdc31703930de58796cd9fd20f13468220c78cc88c6b5",
    "records": ["sha256:a86475b8b8d18689e76f39b12eb74333ceb921eaedb61857c66205a0ec2407fa"],
    "lines": [
      "This removes the key \"mac\" from your account.",
      "That device is also signed out of your account once the removal is published.",
      "The admin threshold stays at 1."
    ],
    "devices": [],
    "keys": [
      {"field": "admin_keys", "label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"},
      {"field": "read_keys", "label": "mac", "fingerprint": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q"}
    ],
    "kept_break_glass": [],
    "agents": [],
    "revouched": [],
    "not_revouched": [],
    "carried": [],
    "regains": [],
    "loses_again": [],
    "short": false
  },
  "posted": false,
  "cut_refused": [],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": null,
  "waiting_for": ["drops"]
}
```

The document of the same recovery from a run with `--lost mac` and `--confirm-drops` whose drops did not land after their
records were posted, because the send got no verdict, which ends at the `service` stop:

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
  "labels_taken": [],
  "chain_reached": null,
  "drops": null,
  "posted": true,
  "cut_refused": [],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": "service",
  "waiting_for": ["publish"]
}
```

The document of the same recovery once its recovery publish is the head, from a run with `--drop-method` naming the
Google identity of an account that also has a passkey, and no `--confirm-methods`:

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
  "labels_taken": [],
  "chain_reached": null,
  "drops": null,
  "posted": false,
  "cut_refused": [],
  "retired": null,
  "methods": [
    {"id": "11111111111111111111111111111111", "kind": "google", "email": "owner@example.com", "login": "", "passkey_label": "", "subject": "109876543210", "credential": "", "key_hash": "", "dropped": true},
    {"id": "44444444444444444444444444444444", "kind": "passkey", "email": "", "login": "", "passkey_label": "iCloud Keychain", "subject": "", "credential": "q83vEjRWeJA", "key_hash": "sha256:abababababababababababababababababababababababababababababababab", "dropped": false}
  ],
  "confirm_methods": "sha256:38d0af940767c6b5e66a6cb0860a57711a01f1c3b89b65c4e4d5e4695b47da8f",
  "threshold": null,
  "stop": null,
  "waiting_for": ["sign-in-methods"]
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
  "labels_taken": [],
  "chain_reached": null,
  "drops": null,
  "posted": false,
  "cut_refused": [],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": null,
  "waiting_for": []
}
```

The document of a run over the state of a recovery that the terminal's form started, whose keys may be in the account (rule 12,
`terminal-published`), which is exit 1 before the helper declared its key's storage:

```json
{
  "v": 1,
  "key": {
    "label": "mac-2",
    "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=",
    "storage": null
  },
  "account": {
    "tenant": "123e4567-e89b-42d3-a456-426614174000",
    "url": "https://coordinator.example.com:8443",
    "pin": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "candidates": [],
  "labels_taken": [],
  "chain_reached": null,
  "drops": null,
  "posted": false,
  "cut_refused": [],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": "terminal-published",
  "waiting_for": []
}
```

The terminal's `tlmaccess init --recover --key FILE` is a different run from this form, and it prints no document. It
needs a terminal. It sets the device up with the backup key in FILE as the device's admin key, keeping that key's file
in the owner state, and makes no new admin key. It asks, in this order, the passphrase of FILE, "Is that your
account?", and for each device that the head names whether it was lost, with no as the default. The backup key signs
the read tokens, the record that revokes each lost key and the policy, and the passphrase is asked once for each thing
it signs. The run then pins the servers that the head vouches for and removes each lost device as the terminal's
`tlmaccess key revoke` does (that section): an owner record per lost key and a publish from `policy.yaml` that drops the
lost keys and holds the device's new read key. It builds no drops, asks no keep question and takes no `--keep`. A no at
the revoke's confirmation clears the recorded choice, so that the rerun asks again which devices were lost, and a rerun
with the same flags goes on from where the last one ended.

This form's yes to the drops is `--confirm-drops`, and its no is the app not running the command again, which keeps
the recorded choice and leaves the run at the `drops` wait. `tlmaccess key revoke [LABEL] --json`, which is the iPhone's
call form (its section), prints its drops as the `drops` of rule 13, whose `records` are the carry's owner records
alone, and `[]` when the drops carry nothing (that section, rule 4).

The document of the recovery of the first example, once every piece of rule 10 is built:

```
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
    {"label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs", "kind": "se", "read_fingerprint": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q", "added": 1, "signers": ["mac"], "keep": true},
    {"label": "phone", "fingerprint": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI", "kind": "se", "read_fingerprint": "SHA256:Q3dLx0r1m9cZp7Vb2eN4kT8sWj6yH5gU1oA0fR7iKqE", "added": 4, "signers": ["mac"], "keep": true}
  ],
  "labels_taken": [],
  "chain_reached": null,
  "drops": null,
  "posted": false,
  "cut_refused": [],
  "restore": [],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": null,
  "waiting_for": ["lost-device"]
}
```

The document of the same recovery from a run with `--lost mac` and `--keep phone`, on a head whose server `db1` has a
host key document that only `mac` signed, from the same builds:

```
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
  "labels_taken": [],
  "chain_reached": null,
  "drops": {
    "policy": "sha256:2ee36d059fd938441bbfdc31703930de58796cd9fd20f13468220c78cc88c6b5",
    "records": ["sha256:a86475b8b8d18689e76f39b12eb74333ceb921eaedb61857c66205a0ec2407fa"],
    "lines": [
      "This removes the key \"mac\" from your account.",
      "That device is also signed out of your account once the removal is published.",
      "The admin threshold stays at 1."
    ],
    "devices": [],
    "keys": [
      {"field": "admin_keys", "label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"},
      {"field": "read_keys", "label": "mac", "fingerprint": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q"}
    ],
    "kept_break_glass": [],
    "agents": [],
    "revouched": [],
    "not_revouched": ["db1"],
    "carried": [],
    "regains": [],
    "loses_again": [],
    "short": false
  },
  "posted": false,
  "cut_refused": [],
  "restore": [],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": null,
  "waiting_for": ["drops"]
}
```

The document of the same recovery from a run with `--lost mac` and no `--keep`, so that `phone` is dropped as a device
that the owner did not keep, on a head where `mac` alone added the agent `backup`, and where the lost key's records
revoke `deploy-bot` on `db1` and `web1`, revoke `ci-runner` on `db1` by a record that lapses, and retire a revocation of
`nightly` on `web1`, from the same builds:

```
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
  "labels_taken": [],
  "chain_reached": null,
  "drops": {
    "policy": "sha256:71c06ee1a48cfe649a301a45bebd78a62ceee8418cbf0462665b54ff3549333d",
    "records": [
      "sha256:9bd1568d637d60b0fb3b0bd52c122cbd30c1b1d662a908aa83f43d6ca5c711fc",
      "sha256:a86475b8b8d18689e76f39b12eb74333ceb921eaedb61857c66205a0ec2407fa",
      "sha256:8709f484e59f0a9618c30074031626b30a2ab4f2100bfa399aa7dc385288078e"
    ],
    "lines": [
      "ci-runner's key regains every login it gives on db1 when this takes effect.",
      "This removes the key \"mac\" from your account.",
      "It also drops the admin key \"phone\", a device that you did not keep, and the read keys of both devices.",
      "It removes the agent \"backup\", which only \"mac\" added.",
      "Your records sign again the revocations of deploy-bot on db1 and web1, so they stay in force.",
      "nightly's key loses every login it gives again on web1.",
      "The admin threshold stays at 1."
    ],
    "devices": [{"label": "phone", "kind": "se"}],
    "keys": [
      {"field": "admin_keys", "label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"},
      {"field": "admin_keys", "label": "phone", "fingerprint": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI"},
      {"field": "read_keys", "label": "mac", "fingerprint": "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q"},
      {"field": "read_keys", "label": "phone", "fingerprint": "SHA256:Q3dLx0r1m9cZp7Vb2eN4kT8sWj6yH5gU1oA0fR7iKqE"}
    ],
    "kept_break_glass": [],
    "agents": ["backup"],
    "revouched": [],
    "not_revouched": ["db1", "web1"],
    "carried": [{"who": "deploy-bot", "servers": ["db1", "web1"]}],
    "regains": [{"who": "ci-runner", "servers": ["db1"]}],
    "loses_again": [{"who": "nightly", "servers": ["web1"]}],
    "short": false
  },
  "posted": false,
  "cut_refused": [],
  "restore": [],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": null,
  "waiting_for": ["drops"]
}
```

The document of the same recovery from a run with `--confirm-drops`, whose drops' policy landed and whose cut record of
`mac` the coordinator refused, and whose next call then timed out, which is exit 3:

```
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
  "labels_taken": [],
  "chain_reached": null,
  "drops": null,
  "posted": true,
  "cut_refused": [
    {"field": "admin_keys", "label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"}
  ],
  "restore": [],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": "service",
  "waiting_for": ["publish"]
}
```

The document of a recovery from a run with `--lost mac` whose lost key's records could not be judged, which is exit 1:

```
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
  "labels_taken": [],
  "chain_reached": null,
  "drops": null,
  "posted": false,
  "cut_refused": [],
  "restore": [],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": "carry",
  "waiting_for": []
}
```

The document of the recovery with the refused cut when it is done:

```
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
  "labels_taken": [],
  "chain_reached": null,
  "drops": null,
  "posted": false,
  "cut_refused": [
    {"field": "admin_keys", "label": "mac", "fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"}
  ],
  "restore": [
    {"id": "devices", "name": "phone"},
    {"id": "agents", "name": "backup"}
  ],
  "retired": null,
  "methods": [],
  "confirm_methods": null,
  "threshold": null,
  "stop": null,
  "waiting_for": []
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, `candidates`, `labels_taken`, `methods` and `waiting_for` are `[]` when empty, `drops` is null unless `waiting_for` holds `drops`, and `confirm_methods` is null unless rule 18 sets it.
3. `key` is the app's key as the key step's document spells it: `pub` is the key line in its 1 spelling, and `storage` is what the signer helper declared, `software`, `sk` or `se`. From the build of the done document (P4c), a run that stops before the helper has declared it, as at a helper that fails in step 2, prints `storage` null, and `label` and `pub` are still LABEL and the line of `--pub`. `account` is the account that the device recorded, as the account token's document spells it (the section above, rule 3), which is the 3 `--confirm-*` flags.
4. `candidates` are the devices that could be lost, as step 6 finds them, each as the `label` of its admin key and the `fingerprint` of that key, the SHA256 form that `ssh-keygen -l` prints, in the head's order. `label` is an account name (spec/policydoc.md, "Grammars"), so it is a plain JSON string, as in `key list --json`, and it is what `--lost` takes. `candidates` is `[]` unless `waiting_for` holds `lost-device`, and from the build of the done document also at the `choice-stale` stop (rule 12). From the build of the drops document (P4h), each candidate has the keys of rule 11 beside these 2. `labels_taken` are the labels of the head's admin keys, in the head's order, each a plain JSON string for the same reason, and it is `[]` unless `waiting_for` holds `label`. At that wait an app either has the owner choose a label that is not among them and passes it in `--label`, or ends there and tells the owner that the label is taken, which suits an app whose label is derived from its new key, because a collision then needs a key that someone named so on purpose. The run keeps the follower's record (step 4), so a later run with another `--label` goes on from it.
5. `drops` is the recorded drops of step 8 that wait for the owner's yes. `policy` is the hash of the recorded drops
   policy, the SHA-256 of its canonical bytes as spec/policydoc.md's "Signing and verification" writes a `previous`,
   `sha256:` and 64 lower-case hexadecimal digits, and it is what `--confirm-drops` takes. `records` are the IDs of the
   drops' records (spec/revocation.md, "The record ID"), in the same spelling: the kept IDs of step 8 and the new
   records together, in the order that the run posts them, so the cuts come last, because they post after the drops
   policy (`tlmaccess`'s step 3 in spec/signer.md). They show that the records are fixed with the policy, because the run
   records and replaces them only together with it, so `--confirm-drops` takes the policy's hash alone.
   `posted`, beside `drops`, is true while the state holds a kept ID (step 8), and false otherwise and once the recovery
   is done. `lines` are spec/revocation.md's description of the change, headlines first, each a plain JSON string, which
   the app shows in their order and never edits. While `posted` is false, no record of `records` is in force. While it
   is true, those records may be in force, so a no leaves them as they are and signs nothing new. A `drops` whose
   `policy` differs from the one that the app showed is another change, which the owner reads again.
6. `waiting_for` holds at most 1 value, `label`, `lost-device`, `drops`, `sign-in-methods` or `publish`, and a reader treats a value that
   it doesn't know as still waiting. `label` is a LABEL that the head gives another admin key (step 4), which a rerun
   with another `--label` answers. `lost-device` is the choice of step 6, which the app gives with `--lost`, and from
   the build of the keep choice with `--lost`, `--keep` and `--keep-none` (rule 11). `drops` is
   the drops of step 8 that wait for the owner's yes, which the app gives with `--confirm-drops`. `sign-in-methods` is
   the choice of the sign-in methods to drop, which the app gives with `--keep-methods`, or with `--drop-method` and then
   `--confirm-methods` (the paragraphs of the drops of sign-in methods). `publish` is a stop
   while `posted` is true (rule 7), whose reason is the `tlmaccess:` line on stderr beside the document until the build of
   the done document, and its `stop` (rule 12) from that build, and a rerun with
   the same flags takes it up, with or without `--confirm-drops` (step 8). At every wait whose `posted` is true,
   `publish` among them, the app tells the owner that the posted records may have revoked the lost keys and each admin
   key, break-glass key and agent that they name already, which no run can undo, and that the recovery ends only when a
   rerun's publishes land.
7. This rule alone gives each end of a run its exit. Exit 2 is a flag that breaks its rule (the flags above and step 1),
   a security key's handle included, and exit 75 is another tlmaccess command's lock, after which the app runs the same
   command again, and each prints nothing on stdout and 1 `tlmaccess:` line, the lock's for exit 75, on stderr. Of every
   other end, a stop while `posted` (rule 5) is false is exit 1 with 1 `tlmaccess:` line on stderr, and with nothing on
   stdout until the build of the recovery engine and the document with its `stop` (rule 12) from it, and a stop while
   it is true is exit 3 at `publish` with the document, whatever its step and its cause. A wait of
   rule 6 is exit 3 with its document, and a recovery that is done is exit 0 with its document. A rerun with the same
   flags goes on from where a run ended, and a stop of a refusal repeats until the flags, the account's head, the helper
   or the state directory change, so the app shows the line to the owner and runs the command again only when the owner
   asks. The same keys under the same label, with the same FILE and the same account, are the same document for as long
   as the recovery is not done and the head is the same, and a recovery that is done prints its document of exit 0 by
   step 1 whatever the head is. Any other key on the device is refused, another key of CMD2 included, and so is another
   label except after a `label` wait, another account, and a state that holds a read key that no signer helper holds and
   that no recovery of the terminal's form wrote, such as a sealed read key of an owner setup, where this form's state signs
   with the app's key under LABEL. The state that the terminal's form wrote for this recovery is taken over (step 5), or
   is the `terminal-published` stop (rule 12). With `--json` stdout holds the document alone, and the sentences of the terminal's form, the hosts
   that it pinned included, are not printed. The `tlmaccess:` lines that step 8 prints beside a document are on stderr.
8. It never holds a passphrase, a private key or a token. `pub` is the public line of the app's key, and the recovery key and the read key are not in it. `drops` holds hashes and the description's lines, and no byte of the policy or the records.
9. The examples in this section are real output, because a test of the CLI compares each to what `init --recover --json` prints, from the build of this form on (#1114).
10. The recovery engine (#1114) is built in pieces, and the document gains the keys of rules 11 to 17 from the build
    of the piece that prints them. The done document (P4c) adds `cut_refused`, `threshold` and `stop` beside `posted`.
    The drops document (P4h) adds `chain_reached` beside `labels_taken`, `kind`, `read_fingerprint`, `added` and
    `signers` in each candidate, and `devices`, `keys`, `kept_break_glass`, `agents`, `revouched`, `not_revouched`,
    `carried`, `regains`, `loses_again` and `short` in `drops`. The keep choice (P4j) adds `keep` in each candidate,
    with the flags `--keep` and `--keep-none`. The "What is kept" rule (P5c) switches the drops to those of rule 11
    (step 8), and P4j is built with it or before it. In this form `chain_reached` is null until P5c, because until then
    its drops take no base, and `key revoke --json` sets it from P4g, which builds the base (that section, rule 3).
    Status (P4f) adds `restore` beside `cut_refused`, and the retired state (C1b) adds `retired` after `restore`.
    They are in version 1 because no release
    prints this document before them, and the apps that read them pin a build that holds every key that they read, so
    a reader of version 1 may require them. The examples fenced without `json` hold every key of those pieces, and
    each piece adds its keys to the `json` examples, which rule 9's test then compares. The drops of sign-in methods
    (F-13) add `methods` and `confirm_methods` after `retired` (rule 18), with the flags `--drop-method`,
    `--keep-methods` and `--confirm-methods` and the 6th `json` example. Rule 2 holds for them too:
    each is always present, each list is `[]` when empty, `chain_reached`, `threshold` and `stop` are null unless rules
    11 and 12 set them, `restore` is `[]` unless rule 16 sets it, and `retired` is null unless rule 17 sets it.
11. `--keep LABEL`, once for each device that the owner keeps, comes in this form and in `tlmaccess key revoke`, and the
    heading gains `[--keep LABEL | --keep-none]` with it, which rule 9's test changes with it. LABEL holds to the label rule of step 1,
    each label comes once, and a label that `--lost` names too is exit 2. `--keep-none` is the owner's choice that keeps
    no candidate, and it comes with no `--keep`, or the run is exit 2. A run with no `--lost` and no `--keep` can't be
    told from a run that waits for the choice, so `--keep-none` is how the app records that the owner kept none, with
    or without `--lost`, and so the choice that marks no device lost and keeps none, which the terminal records with a
    no to each keep question, is the same in both forms. From the build of the "What is kept" rule (P5c), the drops
    then drop every key of the head that the clause "What is kept" of spec/signer.md's "`sign-recovery-publish`" does
    not keep, in place of the review's keys of step 8, and until that build every candidate that `--lost` doesn't name
    stays, whatever `--keep` says (step 8). It keeps the keys
    of the base less any later version's drop of them, this device's admin key and read key, and the admin key and read
    key of each device that `--keep` names, and nothing that such a device added. The clause's step 1 finds the base
    only from version 1. When the chain that this device verified starts above version 1, the run first verifies every
    version below its oldest one by their `previous` hashes and their signers, and when the coordinator can't serve them
    all, or a version that it serves fails either check, the run takes no base, keeps only the keys of those devices,
    and never takes a later version as the base, whatever recovery key signed it. That is no stop: the drops' lines say
    how far back the chain reached, and `chain_reached` is the number of the oldest version that this device verified
    then. `chain_reached` is null when the run found a base, and at every wait and stop but `lost-device`,
    `choice-stale` and `drops`. While it is set, the app shows the owner, before the keep list and again beside the
    drops' lines, that the account's history could not be read back far enough, so only this device and the devices that
    the owner keeps stay, and everything else is set up again. A role that the drops empty takes with it every setting
    and line that is not valid without it, as step 8 says of an agent. A run whose `--lost` or `--keep` names 1 or more
    candidates, or that gives `--keep-none`, records the choice of step 6 with both lists in 1 write, and a rerun takes
    `--keep` and `--keep-none` as it takes `--lost`. While the state records no choice, a `--keep` whose label is not a
    candidate whose `keep` is true is the `choice-stale` stop, as a `--lost` of another label is (step 6). From P5c's
    build, each candidate that neither flag names is dropped, and `drops.devices` lists it. A run that keeps every
    candidate, on a head that holds no key that the clause would drop, has no drops, so it goes from step 6 to the
    recovery publish with no `drops` wait (spec/signer.md, `tlmaccess`'s step 5, a run with no drops).

    `kind` is the `kind` of the candidate's admin key in the head (spec/policydoc.md, "The policy object"), which is
    the device's own report and which nothing verifies, so the app shows it only as a hint beside the label: "Mac or
    iPhone" for `se`, "security key" for `sk`, "Terminal" for `software`, and no word for `device` or for a kind that
    it doesn't know. A candidate is never of kind `recovery`. `read_fingerprint` is the fingerprint of the read key
    whose `device` the candidate is. `added` is the number of the version that first listed the head's admin key under
    that label, matched as the clause matches keys, so a key that a later version put under an old label has the later
    version's number. `signers` are the labels that version gives the keys whose signatures this device verified when
    it followed that version, in that version's order. `keep` is true when the clause offers the label, which is when
    the head's admin key under it and its read key are the keys that the version that first listed the label listed,
    and no later version dropped either. When that version is below the oldest version that this device verified, as
    while `chain_reached` is set, nothing that this device verified shows which keys it listed, so `added` is null,
    `signers` is `[]` and `keep` is false. At the `lost-device` wait the app asks first which devices were lost, and then
    lists every other candidate in the order of `added`, because no policy version carries a signed date, with the
    head's order between candidates of the same `added` and the candidates whose `added` is null last. It ticks none of
    them, offers only those whose `keep` is true, shows with each the fingerprints, the version and its signers' labels
    that the clause requires, and says under the list that a device left unticked stops working for the account and
    needs a new key to come back. It passes the lost devices in `--lost` and the ticked ones in `--keep`, or
    `--keep-none` when it ticked none.
12. From the build of the done document (P4c), every end but exit 2 and exit 75 prints the document, and the `tlmaccess:`
    line of a stop stays on stderr beside it. `stop` is 1 id on exit 1 and at the `publish` wait, where it names the
    stop's cause, and null at every other wait and at exit 0. The app shows the owner its own words for the id in place
    of the `tlmaccess:` line, and shows an id that it doesn't know as `other`. The CLI writes `stop` in 1 place, the
    mapper of the done document that P4c builds, which reads the cause with `errors.Is` against 1 sentinel error for
    each id, and the steps of P4a and P4b return those sentinels, so each cause has 1 id, and an error that wraps none
    of them is `other`. Each id has a way on, which the app offers with its words. The ids, with the stop that each
    names and what the app says, are these:
    1. `service`: a call that failed or timed out. "Couldn't reach your account's service. Nothing is lost. Try again."
    2. `refused`: the coordinator refused a publish, and the run let go of its record. "Your account's service turned
       this step down, and nothing changed. Review it and try again."
    3. `head-behind`: the head is below a publish that the state recorded. "Your account's service is behind. Try again
       later."
    4. `helper-forget`: the helper matched bytes that it recorded, and its `forget-first-publish` is the way on. "This
       Mac needs to forget an earlier approval first.", with Forget and try again.
    5. `helper-anchor`: the helper holds a device invite's anchor, for up to 86,400 seconds. "This Mac is holding an
       invite to your account for up to a day. Try again tomorrow."
    6. `helper-no-recovery`: the helper answered `unknown command` to `sign-recovery-publish`, so it can't take a
       recovery (step 8). "This Mac's Tilism Access app can't recover an account. Update Tilism Access and try again."
    7. `declined`: the owner's no at the helper's approval. "You didn't approve this on your Mac, so nothing changed.
       Try again to approve it."
    8. `new-key`: the head lacks this device's key after a removal. "This device was removed from your account and needs
       a new key to join again." The Mac app's way on is this form again with `--fresh-state` and a new key of its
       helper in `--pub`, which recovers into a new state directory and retires the one that holds the removed key (the
       paragraphs of the fresh state above). Its `--label` may be the label of the removed key, because the removal
       freed that label, so the app passes the label that the device had and asks for no new name. A head that gives
       the label to another key since is the `label` wait, as on any run.
    9. `key-file`: FILE is a recovery key file that is not a recovery key of the account's head, which step 1 can't
       tell. The app says it in the words of its own check of the file.
    10. `passphrase`: 3 passphrases that did not open FILE. "That passphrase didn't open the file. Check it and try
        again."
    11. `lost-held`: the head still holds a lost key after the drops. "Your lost device isn't removed yet. Try again, and
        the change is sent again."
    12. `threshold`: a head whose `admin_threshold` is above 1 (step 4). `threshold` is then that `admin_threshold`, a
        JSON integer, and it is null at every other end. "This account needs N approvals for every change, so it can't
        be recovered here.", with `threshold` as N, and then the way on, which no device of the account can take,
        because no recovery signs at that threshold: "To use Tilism Access again, set up a new account and add your servers to
        it."
    13. `carry`: a stop of step 8 whose way on is `--drop-carry`, which is the carry past 256 MiB, lines past
        16,777,216 bytes and lost keys' records that could not be judged. "Your lost device turned off access that
        can't all stay off here. To go on, turn it all back on.", with "Turn them all back on", which runs the same
        flags with `--drop-carry` in place of any `--confirm-drops`, because the 2 never come together (step 1). So it
        never repeats the run that stopped, and the drops that it builds again wait at `drops` for a new yes.
    14. `choice-stale`: a `--lost` or `--keep` that the head's candidates no longer allow, while the state records no
        choice (step 6 and rule 11). `candidates` holds the head's candidates, and `chain_reached` is as at the
        `lost-device` wait. "Your devices changed since you chose. Choose again.", with the choice of the
        `lost-device` wait over those candidates, and the app runs with the new choice in place of the old.
    15. `lost-read-key`: the head holds a read key of a device that the choice marked lost, under a label that no admin key
        of the choice has, so the drops can't remove it (step 8). A thief's admin key under the lost device's label is
        such a head. The run signs nothing, and a rerun stops there until the head changes. Its way on, `tlmaccess key revoke
        LABEL`, needs another device of the account that can sign. "Your lost device's read key is still on your
        account, and this app can't remove it here. To go on, remove the device in the Terminal of another device of
        your account: `tlmaccess key revoke LABEL`, with the lost device's label for LABEL, which removes the admin key
        that the head gives that label and the read key of that device. This needs another device of your account that
        can sign. Then run this again."
    16. `state-in-use`: a run with `--fresh-state` whose state directory holds a state that it does not retire, which is
        a state of another account or a state of this account whose device's keys the head of step 4 still holds, at
        either read of the state directory and with the state directory left as it was (the paragraphs of the fresh
        state above). "This Mac still belongs to an account, so nothing changed. To set it up again, first remove this
        Mac from your account: on your other device, open your devices and choose Remove… on this Mac's row. Then try
        again here." When this Mac belongs to a different account, the app offers to take that account off it as 1 action,
        which is `tlmaccess mode remove owner --json` (its section): the preview names the account, and the owner's yes
        runs it again with that account's tenant, and then the app runs this again.
    17. `method-kept`: a sign-in method that the owner picked to drop and that the coordination service still lists,
        because it refused the removal, didn't answer, or applied it and still lists the method (the paragraphs of the
        drops of sign-in methods). The choice and the removal stay recorded, and the way on is a rerun with the same
        flags. "A sign-in method that you chose to drop is still on your account. Try again."
    18. `other-account`: the key list that FILE's key signed, or a head that the walk reaches, is for another tenant
        than the `--confirm-tenant` T (step 4). Nothing was written but the owner mode's mark, and the way on is a
        different FILE or different `--confirm-*` flags. "That recovery key belongs to a different account than the
        one you chose, and nothing changed. Choose the recovery key of this account, or choose the account of this
        recovery key."
    19. `terminal-published`: a run over the state of a recovery that the terminal's form started (`status --json` rule 15,
        item 1, `form` `terminal`) that the run does not take over (step 5), because the terminal's keys may be in the
        account: the head that the state holds has a key of this device, the state's read key is no longer waiting for a
        policy, a signed policy waits in the state directory's `pending-publish.json`, or the state's head can't be read.
        It stops before any helper runs or anything is written, so the state, the owner mode and the follower's record are as they were,
        and a rerun with the same flags stops there again. "This Mac's recovery was started somewhere else, and its keys may
        already be on your account, so nothing changed. To set up this Mac again, make new keys for it.", with Make new
        keys, which is the form of the `new-key` stop's way on: this form again with `--fresh-state` and a new key of its
        helper in `--pub`. A head that still holds a key of this device then ends that run with the `state-in-use` stop,
        whose words send the owner to Remove… on this Mac's row from another device, which is the in-app way to remove it.
    20. `other`: any other stop. "Something went wrong, and nothing more changed. Try again."

    A resend of the drops beside a recorded recovery publish (`tlmaccess`'s steps 1 and 3 in spec/signer.md's
    "`sign-recovery-publish`") that the coordinator refuses is `helper-forget` when the helper signed that publish by
    `sign-recovery-publish`, because the helper holds it as a baseline that only its `forget-first-publish` clears, and
    `refused` when the pair was signed each on its own, which only the terminal's form does (step 8), so this form
    prints `helper-forget` there. At every stop while `posted` is true, the app shows rule 6's words beside the id's,
    so that `declined` and `refused` there say that this step changed nothing, and not that the drops did nothing.
    The id `recovery-started` is kept for `tlmaccess init owner` over a recovery that is not finished, and this form never
    prints it.
13. `drops` keeps `policy`, `records` and `lines` (rule 5), and `key revoke --json` prints the same object, less
    `posted`, which is not in its document, because from the build of that form (P4g) a removal posts no record before
    its publish: the carry's owner records ride in the publish's own `sign-publish` request (spec/signer.md, "The
    dropped keys' records"), so a `declined` or a `refused` there changed nothing on the account. `devices` are the
    admin keys that the drops policy drops and that the owner did not mark lost, other than a recovery key, each
    `{"label", "kind"}` with `kind` as in `candidates`, in the head's order. So they are the candidates that neither
    `--lost` nor `--keep` names and also each admin key that no read key names as its device, which is no candidate.
    `restore`'s `devices` item (rule 16) names each of them that left with its read key, which is each candidate among
    them. `keys` are the keys that the drops policy drops, the lost devices' included, each
    `{"field", "label", "fingerprint"}`. `field` is the field of spec/policydoc.md's policy object that held the key:
    `admin_keys`, `read_keys`, `break_glass`, `routine_ca`, `ca_host` for its `relay_key`, `narrowing_key`, `sync_keys`
    or `delegations`. `label` is an admin key's label, a read key's `device` or a delegation's ID, and null for the
    other fields, and they come in the order of those fields and in the head's order within each. `kept_break_glass`
    are the break-glass keys of the head that the drops policy keeps, each `{"field", "fingerprint"}` with `field`
    `break_glass` and `fingerprint` in the SHA256 form of `keys`, because a break-glass key has no label, in the head's
    order. The app reads it after the first question of a removal or a recovery: when the owner answered that the
    device was taken and `kept_break_glass` is not `[]`, it says "Your break-glass key still works. If its file was on
    your Mac, replace it from your new Mac.", and when the drops drop a break-glass key, which `keys` names, it says
    that the key stops working too. `agents` are the
    names of the agents that the drops remove, in the order of their names. `revouched` are the servers whose host key
    document the change signs again, in its publish and under its approval, as a `tlmaccess-host-key` document with the
    same `key` and a newer `ts` (spec/hostreport.md, "The host key document"), each `{"server", "added",
    "listed_after_base", "uploaded_here"}`. `added` is the `ts` of the document that this device kept, in RFC 3339 and
    UTC to the second. `listed_after_base` is the number of the first version after the base that listed the server,
    a JSON integer, and null when the base lists it and when the change takes no base. In the 2nd case `chain_reached`
    is set and says why, and every server of `revouched` is one whose kept document this device uploaded (below).
    `uploaded_here` is true when this device uploaded the kept document itself and false when it kept one that another
    device uploaded. These are what rule 14 of spec/hostreport.md's "The rules of the host key document" has the tool
    name. Its items come from the build of `key revoke --json` (P4g), the only form that signs a host key document
    again, and `listed_after_base` and `chain_reached` read the base of rule 11 from that build, which builds the
    clause's step 1 as 1 function that the "What is kept" rule (P5c) reuses. `not_revouched` are the host
    names of the servers whose counting host key document only dropped keys signed and that the change does not sign
    again: a host whose own upload the coordinator refused with `NotNewer`, a host that a version after the base
    dropped and a later version listed again, a host of which this device kept no document, a host whose kept
    document this device did not upload when the change takes no base (`chain_reached` set), each document that
    would take the approval past the helper's floor of 16,777,216 bytes, and each document that the helper declined to
    sign beside the pair, which the recorded drops then name here. Both lists are in the order of the host names.
    A recovery signs no host key document again, in this form or the terminal's, because a device that recovers keeps
    none of the account's, so its `revouched` is `[]` and every such server is in `not_revouched`. The app says that
    the servers of `revouched` stay on the account, naming each with "added" and the date. Beside a server whose
    `listed_after_base` is set it says "listed in version N", with N that number, and beside one whose
    `uploaded_here` is false it says "added from another device", because this device can't tell such a server's
    document from one that a lost key uploaded. It says that those of `not_revouched` need adding again from a Mac.

    `carried`, `regains` and `loses_again` are the entries of the lost keys' records by who (spec/revocation.md, the
    paragraph that begins "A description of a change"), each `{"who", "servers"}`. `who` is the agent that the entry
    names, or else the principal, certificate or key that it names, and `servers` are the host names of the head on
    which the entry acts, in the order of the names, with 1 object for each `who` that joins the servers of all its
    entries. `carried` are the entries that the drops' owner records sign again, so they stay off. `regains` are those
    that lapse, whose `who` gets that access back once the drops land, and with `--drop-carry` every carried entry is
    among them. `loses_again` are the targets of a lost key's retire that stops acting, whose access is off again ("<who>
    loses <what> again on <servers>"). The app says of `carried` that it stays off, with "Turn them all back on", which
    is `--drop-carry`, and of `loses_again` that it goes off again and that the owner invites it again if it's theirs.
    `short` is false unless rule 14 sets it.
14. `short` is true when `lines` are the description shortened as spec/revocation.md's paragraph that begins "A
    description by the paragraph" says, which is drops that carry nothing whose full description would pass that
    paragraph's size of 16,777,216 bytes (step 8), and then `regains` and `loses_again` are `[]`, because the short
    lines count what they would list. Drops that keep a carry are described in full, as step 8 says. The size is the
    spec's. The whole document is at most 67,108,864 bytes (64 MiB) as `tlmaccess` writes it, which is the apps' reader
    cap, in 3 shares of its encoded bytes. `lines` take at most 53,477,378, 3 times the 17,825,792 bytes of their file
    (the 16,777,216 of the description and the 1,048,576 of the drop's own lines beside it) and their brackets, because
    each line of printable ASCII is at most 3 times its bytes and LF encoded. The keys that rule 13 adds to `drops`,
    `devices` to `short`, take at most 10,485,758. The rest of the document takes at most 2,097,152, which the policy
    decoder's limits and the carry's records in `records` bound, and that leaves 1,048,576 bytes spare. The policy's
    lists of rule 13 are under 1 MiB at the decoder's limits, but `carried`, `regains` and `loses_again` list every
    server of each `who`, so a lost key that floods its records can take them past any share. When they would pass
    it, `short` is true and all 3 are `[]`, the lines say what they would list, and the drops are recorded, so the
    flood can't stall the recovery (step 8).
15. `cut_refused` are the admin keys and break-glass keys whose cut record the coordinator refused (step 8, and the cut
    gate in spec/signer.md, "`sign-recovery-publish`", `tlmaccess`'s step 3), each `{"field", "label", "fingerprint"}` as
    in `drops.keys`, in the order of the drops' cut records, which is the head's order. It is `[]` at every wait but
    `publish`, because the cuts post only once the chain holds the drops' policy, and at `publish` and in the document
    of exit 0 it holds the keys from the first refusal. Until the recovery is done, a key leaves it when a later pass
    through the gate gets the answer that the coordinator stored that record or holds it already. `tlmaccess` keeps the
    keys after the recovery is done, until a new recovery starts, so every rerun of a recovery that is done (step 1)
    prints the same list. That rests on the change to the recovery record's paragraph of spec/signer.md's
    "`sign-recovery-publish`" (PR 1491, branch spec/replace-framing), which keeps the labels after the recovery is
    done, until a new recovery starts, and keeps each refused grants document's server the same way. Until that change
    merges, the
    paragraph at main deletes the labels once the report of step 3 has named them, and a build on it prints
    `cut_refused` as `[]` on every rerun after the first document that names them. The refused servers are in no key of
    this document: `status --json` names each server that has not taken the change in `restore`'s `servers` item (that
    section, rule 15). A key that the document of exit 0 names in `cut_refused` is cut on every host that takes the
    recovery's drops policy, because that policy removes it, and it still works on a host that refuses that policy
    until the host takes a document that drops it (spec/revocation.md, "Cutting an admin key by record" and its open
    cases). v0.2 has no further step for the owner, so the app names
    these keys and says that each still works on such a host, as spec/signer.md's report of the finished recovery
    requires, and offers no way to end that.
16. `restore` is `[]` unless the exit is 0, and then it is `status --json`'s `restore` (that section, rule 15) less its
    `servers` and `review` items, because their tests need calls to the coordination service, and the done check of
    step 1 makes none. Its items are `{"id", "name"}` as that rule says. It is the 1 key of the document of exit 0 that
    a rerun computes again, from the head that the state holds and this device's dismissals, so an item that has
    cleared or that the owner dismissed is gone from the next rerun's document. The write that ends the recovery
    records the dismissal of the `devices` item of each lost device, the labels of `--lost`, as `tlmaccess restore
    dismiss devices LABEL` records one, because the chain doesn't say which devices the owner marked lost (that
    section, rule 15). The app shows the done screen's "Set up N things again…" from it, and reads `status --json`
    for the whole list, servers included, as soon as the recovery is done. The lost keys' records stay listed after
    the app's recovery, and the next device that can sign them offers them through `tlmaccess key review --json`, so
    nothing is lost and nothing is retired unseen.
17. `retired` is null unless the exit is 0 and this recovery's swap retired a state directory (the paragraphs of the
    fresh state), and then it is `{"dir": D, "since": T}`, which are the `dir` and `since` of that directory's item in
    `status --json`'s `retired` (that section, rule 16). The state records D at step 5, so a rerun of the done
    recovery prints it again, and it is null again once D no longer exists, as after `tlmaccess state remove-retired D`.
    A stop after both renames of the swap and before step 5 leaves D with no record, so that rerun's `retired` is null
    while D exists, and `status --json` still lists D, which is where the app finds it.
    It carries no `removable`, because the head of step 4 lacked the retired state's keys, and the app reads `status
    --json` before it offers the removal.
18. `methods` is `[]` unless `waiting_for` holds `sign-in-methods`, and then it is every sign-in method that
    `ListSignInMethods` lists on the account, in the list's order, as `id`, `kind` (`google`, `github`, `apple` or
    `passkey`), `email`, `login`, `passkey_label`, `subject`, `credential`, `key_hash` and `dropped`. Each field but
    `dropped` is the coordination service's word, `""` where the list gives none, and the app shows each that is not
    empty as the coordination service's word, with "The coordination service says the provider verified this." and
    "This recovery started this removal." beside a method that it offers to drop, because these are the fields that a
    removal signed by the recovery key holds (signin.md, "Signing the document"). `dropped` is the run's own: true for
    each method that the run's `--drop-method` names, except for a run that let go of a recorded choice because the list
    gave a picked method with other details (the paragraphs of the drops of sign-in methods), which has no `dropped` true
    and a null `confirm_methods`. `confirm_methods` is null unless the run gave `--drop-method`,
    and then it is the HASH that `--confirm-methods` takes: `sha256:` and the lower-case hex SHA-256 of the JSON array
    of the methods whose `dropped` is true, in their order, each with the keys above in that order and no space. Each
    string of it escapes `"` and `\` with a backslash, writes `\b`, `\f`, `\n`, `\r` and `\t` in their short forms and
    every other control character, U+2028 and U+2029 as `\u` and 4 lower-case hex digits, and writes every other
    character, `&`, `<` and `>` included, as its UTF-8 bytes. The app passes the `confirm_methods` of the document that
    it showed, and never computes it.

## `tlmaccess init --device-token-file FILE --confirm-tenant T --confirm-url U --confirm-pin P [--signer-cmd CMD --read-signer-cmd CMD2 --pub FILE] --json [--wait-s N] [--scan-stdin | --scan-file PATH]`

This is what a join recorded when the Tilism Access app joins this device to the owner's account as a new owner device, from the
device token that `tlmaccess device add LABEL` made on another of the owner's devices (spec/pairing.md, "The device invite"),
for a program that shows it. It is the new device's side of a device invite, whose other side is `device add --json`
(#1122), and the 2 take their flags in the same style. The app reads the token in its own screen, has the owner compare it
(below), and writes it to FILE. The owner compares only the token's `TENANT`, its `VERSION` and its anchor check with what
the inviting device shows (spec/pairing.md, "The device invite object", and spec/signer.md, "`read-token`", step 5). The app
shows the token's URL and pin on the same sheet as the account that the join uses, which the owner reads and does not
compare. The 3 `--confirm-*` flags pass the token's tenant, URL and pin from that sheet, so the run asks no y/N and needs no
terminal. On the Mac, `--signer-cmd CMD` is the app's signer helper, which holds the new admin key, the file of `--pub` holds
its public line, which is 1 `ecdsa-sha2-nistp256` key line, as in `init --recover --json`, and `--read-signer-cmd CMD2` is
the helper of this device's read key, as in the key step's form (the section of `init owner --signer-cmd`). The run pins
CMD2's answer to `pub` as the join's `read_key`, signs this device's read tokens through it, and keeps no read key file and
no passphrase for it. In a call from the iPhone app (`TilismCall`) those 3 flags are refused, and the app's signer holds every
key, as in the call form of `init owner`: the admin key is its answer to `--key admin pub`, and the read key its answer to
`--key read pub`.
The form takes no `--label`, because the device's label is the invite's `label`, which an admin key signed, and the token's
LABEL is a word that the app may show and that nothing trusts (spec/pairing.md, "The device token"). `--json` is required,
because the form is the app's, and the terminal's form is below.

FILE is the 1 way that the token reaches a run. A call has no stdin, and its `args` and `env` can reach a log, so the token
travels in neither, and the flags hold only FILE's path and 3 public fields. The app writes FILE at mode 0600 in a directory
of its own before the first run, and keeps it unchanged until it stops calling, because every run reads it and the state
never holds the token's `SECRET`. Tilism Access never writes, moves or removes FILE. Before it reads anything else, a run holds
FILE to these checks, and a failure is refused with 1 `tlmaccess:` line that repeats no byte of the file. FILE is an absolute
path, and a relative one is refused, so that the file that a run reads never depends on the directory that it started in. It
is opened without following a symbolic link, and it is a regular file, owned by the user that Tilism Access runs as, with no
permission bit for its group or for others, which is mode 0600 or 0400. It holds at most 1,024 bytes (`machine.MaxToken`).
Its text, without the white space at either end, is 1 device token by `join.DecodeDeviceToken`, so that an account token and
an agent's join token are refused as text that is no device token. The token's `TENANT`, `URL` and `PIN` are then the
account of the 3 `--confirm-*` flags, compared as `init owner --token-file` compares the account token's, or the run is
refused before it writes anything.

The run learns from the signer, through the signer protocol and from no flag, whether the signer already holds the token's
anchor (spec/signer.md, "`read-token`"). Once step 3 has pinned the signer's key, which is the signer's first call, it
calls `follow` with no entries before it calls the signer for anything else, and the answer chooses the path:

1. `anchor <version> <hash>` is a signer that holds an anchor that it read from the owner itself. The iPhone app and the Mac
   app read the token in their own screens and hold it to steps 3 to 6 of "`read-token`" before the first run, with no
   `read-token` call, which signer.md allows a signer that is also the owner's app, so this is their answer. The run then
   calls no `read-token`, takes the token from FILE, and says nothing about a helper that can't read the token. It refuses
   an anchor whose version and hash are not the token's `VERSION` and `HASH`, because the owner then compared another
   token, so the app has the owner compare this one and runs the command again. The answer shows no `TENANT` and no
   `INVITE_HASH`, so the run compares only the version and the hash, and a token of another invite at the same head passes
   it. Holding the rest is the signer's duty: the app keeps the token's `INVITE_HASH` beside the anchor (step 6 of
   "`read-token`"), keeps an anchor for a token only when its `INVITE_HASH` is the one beside it and otherwise has the owner
   compare again (steps 4 and 5), and writes to FILE only the token whose anchor it holds.
2. `policy <version> <hash>` is a signer that holds a baseline. On a run whose state records this join, it is the baseline
   that step 7 of an earlier run had the signer take from the anchor, and the run goes on from FILE with no `read-token`. Any
   other run refuses it, because a key that already follows a chain can't be a new device's key, and a signer that reads the
   join refuses to sign one while it holds a baseline anyway (spec/pairing.md, "The device join object").
3. `policy none` is a signer that can hold an anchor and holds none, so the run calls `read-token`, which asks the owner on
   the signer's own surface. Its answer is the token, which has to be FILE's token, compared as its 10 words, or the run is
   refused. `refusing to read a token` stops the run with the helper's reason, and nothing is joined.
4. `unknown command`, to `follow` or to the `read-token` of 3, is a signer that keeps no baseline or reads no token, so the run
   takes the token from FILE itself. The key then never gets a baseline and signs no publish with this helper (signer.md,
   "`read-token`"). Every document of the join says so with `signer_follows` false, and the app tells the owner at the join,
   where the terminal's form says it in a sentence.

The run goes in these steps, which are pairing.md's "The new device's steps for a device invite" with the steps of the form
before them, and a step that refuses before step 5's record write ends the run with nothing on stdout, and one after it ends the run with the document of a stop (rule 13).

1. It holds the flags to their rules before it opens anything. `--wait-s N` is an integer from 1 to 270, and 60 when it is
   not given. Outside a call `--signer-cmd`, `--read-signer-cmd` and `--pub` are required, and the file of `--pub` holds 1
   `ecdsa-sha2-nistp256` key line. FILE and the 3 `--confirm-*` flags are held to the checks above. The scan of the role
   swap comes as `--scan-file PATH` in a call and `--scan-stdin` outside one, by the rule that `device add` holds its scan
   flags to, PATH is absolute and comes once, and both are refused without `--device-token-file`.
2. Before every other step it checks whether the join is done. It is done when the owner mode is done and the state is this
   form's, with the account of the 3 `--confirm-*` flags, the invite of the token's `INVITE_ID`, and a verified head that
   holds this device's keys. The run then prints the document of exit 0 again, from the state, and ends. It runs no signer,
   calls no service and signs nothing. A state that records the end `off-chain` prints that document again in the same way.
   A token of another invite replaces the record of a join that ended without joining, which is the `end` `cancelled`,
   `expired`, `reveal-refused` or `refused`, or `off-chain` with `fork_by` `"anchor"`, which takes a new invite with the same keys once
   the revoke of those keys has landed, because the approver refuses a second join while the head still holds them (rule 9).
   The run then goes on as a run with no record of this join and keeps the device's keys, and step 5 writes the new record
   over the old one, so that a run that ends or stops before that write leaves the old record as it was. The new invite's
   `label` has to be the label of the admin key that the state holds, because a join that ended `expired` with `join_sent`
   true may have that key in the owner's policy under that label already, so step 4 refuses another label with a line that
   names the state's, and writes nothing. A token of another account than the state records is refused when step 3 pins the
   keys, with a line that names the recorded account, because the state's account came from the earlier token. A record with
   no `end` is a join that still waits, and it is refused, so that a second token never cuts across a live join. A record
   that ended `joined` is refused, and so is an `off-chain` end with `fork_by` `"signer"`, whose signer keeps the baseline
   that its `follow` took from the anchor, which its `forget-first-publish` never forgets (spec/signer.md,
   "`forget-first-publish`", step 1), so that key can't join again. Its line says that `tlmaccess key revoke LABEL` on another
   of the owner's devices removes the device's keys, and that the device joins again only with a new admin key, which holds
   no baseline. Each of these refusals writes nothing, so the old record and its `fork_by` stay. Any other owner state is
   refused, a device that has an owner key already and a state that holds a sealed read key included, so that a run never
   replaces a device's keys.
3. The anchor (pairing.md, step 1). It loads the signer and pins its key before the signer first signs: to the line of
   `--pub`, or in a call to the answer of `--key admin pub`. Outside a call it pins CMD2's key from its first answer to
   `pub`, as the key step's form does. It then asks `follow` and takes the path that the answer gives,
   as above. The anchor is the token's `VERSION` and `HASH`, and the run fetches no policy before step 7.
4. The invite (step 2). It takes the invite with `GetInvite` under the invite key, by agentdoc.md's step 1 of "The agent's
   wait", with the token's `INVITE_HASH`, `TENANT` and `INVITE_ID`. The invite's `label` is the device's label, and its
   `expires` is the document's. The invite's wait ends at `expires` plus 30 seconds on this device's clock, or when
   `GetInvite` refuses the invite key, which the service does after `expires` on its own clock (spec/agentdoc.md, "The
   agent's wait", step 2), and that end is `expired`. An invite that reads `INVITE_STATE_CANCELLED`, or whose wait has
   ended, before this device sent a join ends the run at exit 3 with that `end` and `join_sent` false.
5. The join (step 3). The device join's `key` is the pinned admin key, its `kind` is the storage that the signer declared, its
   `read_key` is this device's read key, and its `seal_key` is the admin key's signer's answer to `seal-pub`, and it has none
   when the signer answers `unknown command` (pairing.md, "The device join object"). The
   run writes the state in the order that a rerun repairs: the owner mode's mark that a setup started, the keys, the account,
   the anchor and the invite, then the join's bytes, and then its 2 signatures, by the invite key and by the admin key, whose
   signer signs it through `sign --message-stdin` in `tlmaccess-device-join` and takes the app's approval for it. It sends the
   join with `JoinInvite` and records that the join stood. The bytes are recorded before they are signed, so that every run
   sends the same bytes, because a join of other bytes cancels the invite (agentdoc.md, "The rules of the invite").
6. The reveal and the code (steps 4 to 6). It waits for a reveal, takes the first, in the order that the service serves them,
   whose nonce meets the `commit` of the device that it names, and records that device and its nonce, so that every later run
   shows the same code and takes no other reveal (pairing.md, "The reveal it takes"). A reveal refused with `Commit`, which
   comes before the run has taken one, ends the run with no code at exit 3, with `end` `"reveal-refused"` (rule 9). It is a
   final document: the app tells the owner to cancel the invite on the inviting device and invite again, and calls no more.
   The code is computed with the flow `device-invite`, the device of the reveal, the join's `key`, the reveal's nonce and the
   token's `HASH`. The run that takes the reveal then ends at once, at exit 3 with `waiting_for` `["code"]`, the code in
   `code` and that device in `approver`, because pairing.md has the new device show the code here and a call returns only
   once. Beside the code, `payload` holds its scan payload of 7 fields, which the app draws as a QR code beside the text
   (spec/pairing.md, "Which way the owner is offered"). The app shows the code with the approver's name, as "Scan or type
   this on laptop", and runs the same command again to go on. A rerun that already holds the reveal goes on at step 7, and
   prints the document of `code` again only when its bound passes (below).
   The role swap is the 1 way in which this device reads anything: when the owner picks it on `approver`, that device shows
   a QR code alone, and this device's app tells the owner to scan the code on the other device, as for every way, and hands
   this run the bytes that its camera read with `--scan-stdin` or `--scan-file PATH`. A run that holds the reveal and is
   given a scan reads it, by pairing.md's "Reading a scanned payload", as a payload of 8 fields of this invite, `kind`
   `code` and the device in `approver`, in place of step 7's wait. When the code in it is this device's own, compared in
   constant time, it sends the proof of pairing.md's "The proof of the role swap" with `ProveInvite` under the invite key,
   keyed with the payload's secret, which it then forgets and puts nowhere else. It ends at once, at exit 3 with the
   document of `code` and what it found in `scan_result` (rule 14), and the app runs the command again with no scan to wait
   for the approval, which is step 7. A refused payload and a code that differs send nothing, and their `tlmaccess:` line says
   why. A run that holds no reveal reads no scan, because it has no code to compare, and goes on as if none was given. The
   new device never takes a confirmation code, because a device invite has none (pairing.md, "The invite flows").
7. Joined (step 7). A run that holds the code waits on `GetInvite` for `INVITE_STATE_APPROVED`, up to `--wait-s`, which only
   tells it when to look. The invite reads approved only once the service's head holds the device's keys (spec/proto.md, the invite
   procedures of `OwnerService`), so until the publish lands it reads joined, and the document stays `code`, with the code,
   while the owner types it on the approver and while the publish is on its way. This device can't tell those 2 apart,
   because a code that matched leaves no mark at the service, so the app keeps the code on screen and says under it that
   once the code matched, the join waits for the publish. Once the invite reads approved, the run follows the chain from
   the anchor under read tokens that its own read key signs, until a verified head holds the join's `key` as an admin key with the invite's `label`, and
   its `read_key`, with its `seal_key` when it sent one, as that device's read key, and the document is `publish` until it
   does. With `signer_follows` true it then brings the signer from the anchor to that head by signer.md's 4 steps of
   `tlmaccess` in "`follow`". Then the admin key signs that head's key list on its own, through `sign --message-stdin` in
   `tlmaccess-keylist`, as `tlmaccess` signs every SSHSIG that no batch carries (signer.md, "`sign --message-stdin`"), because
   the list goes with no new policy and so in no `sign-publish` pair. It is signed so whether `signer_follows` is true or
   false, because a key list is no publish and needs no baseline. The run sends it as a `PublishPolicy` of the same policy
   whose list gains a signer (spec/policydoc.md, "The rules of the key list"), and it takes the app's second approval. Before
   the list goes out, the run writes `policy.yaml` of that head, rendered as `init --recover` renders it, so that a state that
   follows the head never lacks it. Once the state records the head as this device's first head, the run pins each host of the
   head whose host certificate the head vouches for, by the checks of `init --recover`'s pins, and says nothing of them, because stdout holds the document
   alone. A host that it can't pin is no failure of the join, and neither is a stored head that has lapsed or that the state
   doesn't follow, which pins no host at all. `tlmaccess login` then follows the chain, and `tlmaccess host add` of each such
   server pins it. Last, the owner mode is done, and the run exits 0. A refusal of the
   chain is 1 of 2 kinds, which the run tells apart by pairing.md's step 7. The device is off the owner's chain, which is
   the end `off-chain` and no rerun changes, when the document that carries the anchor's hash fails a check that reads only
   its bytes, and when the signer refuses a version that this device verified and sent with
   `refusing to follow: fork at <version>`. Every other refusal of the chain can be retried, which is `waiting_for`
   `["follow"]` with its word in `retry` (rule 8), and another document at the anchor's version is `service` whatever keys signed it. The run prints the
   refusal's reason in 1 `tlmaccess:` line on stderr beside the document, which the app shows under its own sentence for
   the `retry` word, because pairing.md has a retryable refusal reported with its reason. An invite that reads `INVITE_STATE_CANCELLED`, or
   whose wait has ended by step 4's rule, with no verified head that holds the keys, ends the run at exit 3 with that `end`
   and `join_sent` true. A run whose wait has ended follows the chain once from the anchor and ends `joined`, `off-chain` or
   `expired`, and a retryable refusal then is `expired` too, so that the app's loop ends with the invite.

A run waits only at steps 6 and 7, for the coordination service's next event: a reveal, the approval, and then a head that
holds the keys. A call is capped at 300 seconds, and an invite lives up to 3,600 seconds (spec/pairing.md, "The device
invite object"), so 1 run never waits for the whole join. `--wait-s N` bounds how long 1 run waits in all, and when N seconds
have passed the run ends at exit 3 with the document of what it waits for. The app passes a `timeout_s` of at least N plus
30, which is 300 for the largest N, because a call's default of 30 seconds is below the default N and the run's signatures
and follow need the rest. A call that ends at its `timeout_s` first prints nothing, and its rerun goes on as after any other
stop. A `follow` document whose `retry` is `service` or `cannot-verify` is printed only once N seconds have passed, as a
document of a wait, because both can clear with no act of the owner's, so the rerun tries again at most once a bound.
While such documents repeat, the app shows the owner, on each one, its sentence for the `retry` word with the reason line
beside it, and that the join tries again on its own until the invite ends, so that a fault that never clears, such as an
anchor whose signatures don't verify, is never a silent wait. The app stops calling on its own only when `end` is set, which
by step 7 is at the latest the first call that starts after `expires` plus 30 seconds, and the owner can stop it before.
`helper-ahead` and `helper-refused` are printed at once, and a reader takes a word that it doesn't know as they are taken,
because no rerun clears them before the owner acts: the owner runs the same command again after another run moved the
helper, or deals with what the helper's reason names. The app calls again, as soon as the last call returns, until a
document has `end` set, the run exits 0, `retry` is a word that waits for the owner, or `waiting_for` holds a value that it
doesn't know (rule 8), after which it calls again only when the owner asks. The run sets `end` itself once the invite is
cancelled or its wait has ended, so the app keeps no clock of its own for the invite.

A run that stops goes on from where it stopped when the app runs it again with the same flags and the same FILE, because each
step reads what the last one recorded, and the done check of step 2 comes first, so a join that is done prints the document
of exit 0 again and signs and sends nothing. A stop before step 5 has written at most the owner mode's mark, from which a
rerun starts as from nothing. A stop after the join's bytes are recorded and before both its signatures are signs the same
bytes again, and a stop after that and before the join stood sends them. A rerun whose recorded join the service refuses with
`REFUSAL_WINDOW`, because the run that recorded it was more than 300 seconds ago, reads `GetInvite`, and an invite that is
still open ends the join `refused` (rule 9), with a `tlmaccess:` line beside its document, so the run records no new join and
never signs one. So does an invite that reads `INVITE_STATE_JOINED` when no run recorded that the join stood, because the
service refuses the window before it compares the bytes, and this device can't read the stored join before step 7. The line
says to cancel the invite on the inviting device and run the same command once more, which ends the join `cancelled`, and a
new invite's token replaces the record of either end by step 2. A join that the service refuses for another reason, such as
`REFUSAL_SCOPE`, ends the join `refused` with the same line, because every rerun meets that refusal while the invite is open.
After a cancel, the service refuses the invite key for `JoinInvite` before it reads the join, so the rerun reads `GetInvite`
instead, and that read ends the join `cancelled`. An invite that reads `INVITE_STATE_APPROVED` while no join of this device stood was approved
for another join, and it ends the run at exit 1 too. A cancel no longer moves it (spec/proto.md, `CancelInvite`), so its line
says to run the same command again once the invite has expired, which ends the join `expired`. When step 4 reads that state
before any join of this device was recorded, the run writes no record and its line asks for a new invite, whose token joins at
once. Once the record holds both of
the join's signatures, every end has `join_sent` true unless a send of them was answered `REFUSAL_STALE`, because a run may
have sent them and stopped before it recorded that the join stood (rule 4). A rerun after the join stood never signs a new
join. While the invite key works, it resends the recorded bytes, which the service answers as a duplicate, and goes on at
step 6, or at step 7 when the invite reads `INVITE_STATE_APPROVED`, with the reveal that it recorded, so the code is the same
on every run. Once the invite key no longer works, it runs step 7 alone from the anchor, and the device is joined when a
verified head holds its keys, so a rerun after the end `cancelled` or `expired` with `join_sent` true finishes the join if a
later publish added its keys. A stop at step 7 after the head and before the state records it goes on at step 7, which
follows the chain again, and the signer's `follow` and the key list's signature are each taken once. A stop between
`policy.yaml` and the state writes `policy.yaml` again, and a stop after the state records the head and before the owner mode is
done pins the hosts again, and a host that is pinned already counts as pinned. A signer holds the
anchor for at most 86,400 seconds after the owner approved it (spec/signer.md, "`read-token`"), so a rerun after that whose
signer has taken no baseline meets `policy none` at step 3 and asks the owner to compare against an invite that no longer
waits, and the owner then invites again. A rerun after the end `off-chain` prints the same document again, by step 2.

In a terminal, the form is `tlmaccess init --token` or `tlmaccess init --token-file FILE` with a device token, which init routes
here by the token's first word, as it routes an agent's join token to the agent's setup. It asks `Is that your account?`
with y/N about the token's tenant, URL and pin, where the app passes the 3 `--confirm-*` flags, so the token can't come from
stdin. It makes this device's keys as the key step of `tlmaccess init owner` does, unless `--signer-cmd CMD --pub FILE` names a
helper. With a helper it asks `follow` as above and asks the owner for the token only after an `unknown command`, and then
says in a sentence that the key can't sign a later publish with this helper. It prints the code in the line `Your pairing
code is PDD2-6SCP. Type it on laptop to approve this device.`, takes no `--wait-s`, and waits until the join is done or
ends, and Ctrl-C is a stop like any other, which a rerun takes up. Before it says that the device is joined it says which
hosts of the head it pinned, and for those that it could not pin, why and how the owner pins them, in the words of
`init --recover`. When it has no stored head to pin from, it says that it pinned none and that `tlmaccess login` and then
`tlmaccess host add` of each server pin them. Neither form has the owner type a code into this device,
because a device invite needs no confirmation code (spec/pairing.md, "The invite flows").

The examples are a join of the device `desktop` by the device token of pairing.md's worked example, whose invite `laptop`
approves, by an app whose admin key is held in the Secure Enclave. The document of a run whose join stood and that no device
has revealed for yet:

```json
{
  "v": 2,
  "key": {
    "label": "desktop",
    "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=",
    "storage": "se"
  },
  "account": {
    "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77",
    "url": "https://coordinator.example.test",
    "pin": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z"},
  "join_sent": true,
  "signer_follows": true,
  "approver": null,
  "code": null,
  "waiting_for": ["reveal"],
  "retry": null,
  "end": null,
  "fork_at": null,
  "fork_by": null,
  "stop": null,
  "payload": null,
  "scan_result": null,
  "payload_reason": null
}
```

The document once `laptop` has revealed, with the code that this device shows:

```json
{
  "v": 2,
  "key": {"label": "desktop", "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=", "storage": "se"},
  "account": {"tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "url": "https://coordinator.example.test", "pin": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z"},
  "join_sent": true, "signer_follows": true, "approver": "laptop", "code": "PDD2-6SCP",
  "waiting_for": ["code"], "retry": null, "end": null, "fork_at": null, "fork_by": null, "stop": null,
  "payload": "tlmaccess-pair:1:device-invite:3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f:laptop:code:PDD26SCP", "scan_result": null, "payload_reason": null
}
```

The document once the invite reads approved, because the service's head holds the device's keys, and before this device
has verified a head that holds them:

```json
{
  "v": 2,
  "key": {"label": "desktop", "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=", "storage": "se"},
  "account": {"tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "url": "https://coordinator.example.test", "pin": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z"},
  "join_sent": true, "signer_follows": true, "approver": "laptop", "code": null,
  "waiting_for": ["publish"], "retry": null, "end": null, "fork_at": null, "fork_by": null, "stop": null,
  "payload": null, "scan_result": null, "payload_reason": null
}
```

The document of a run that met a signature of the chain that it could not check to a verdict, which a rerun can retry:

```json
{
  "v": 2,
  "key": {"label": "desktop", "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=", "storage": "se"},
  "account": {"tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "url": "https://coordinator.example.test", "pin": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z"},
  "join_sent": true, "signer_follows": true, "approver": "laptop", "code": null,
  "waiting_for": ["follow"], "retry": "cannot-verify", "end": null, "fork_at": null, "fork_by": null, "stop": null,
  "payload": null, "scan_result": null, "payload_reason": null
}
```

The document of a join that is done:

```json
{
  "v": 2,
  "key": {"label": "desktop", "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=", "storage": "se"},
  "account": {"tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "url": "https://coordinator.example.test", "pin": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z"},
  "join_sent": true, "signer_follows": true, "approver": "laptop", "code": null,
  "waiting_for": [], "retry": null, "end": "joined", "fork_at": null, "fork_by": null, "stop": null,
  "payload": null, "scan_result": null, "payload_reason": null
}
```

The document of an invite that `laptop` cancelled after the 3rd code that differed:

```json
{
  "v": 2,
  "key": {"label": "desktop", "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=", "storage": "se"},
  "account": {"tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "url": "https://coordinator.example.test", "pin": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z"},
  "join_sent": true, "signer_follows": true, "approver": "laptop", "code": null,
  "waiting_for": [], "retry": null, "end": "cancelled", "fork_at": null, "fork_by": null, "stop": null,
  "payload": null, "scan_result": null, "payload_reason": null
}
```

The document of a join whose first reveal did not meet the `commit` of the device that it names:

```json
{
  "v": 2,
  "key": {"label": "desktop", "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=", "storage": "se"},
  "account": {"tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "url": "https://coordinator.example.test", "pin": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z"},
  "join_sent": true, "signer_follows": true, "approver": null, "code": null,
  "waiting_for": [], "retry": null, "end": "reveal-refused", "fork_at": null, "fork_by": null, "stop": null,
  "payload": null, "scan_result": null, "payload_reason": null
}
```

The document of an invite whose wait ended before a head held the device's keys:

```json
{
  "v": 2,
  "key": {"label": "desktop", "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=", "storage": "se"},
  "account": {"tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "url": "https://coordinator.example.test", "pin": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z"},
  "join_sent": true, "signer_follows": true, "approver": "laptop", "code": null,
  "waiting_for": [], "retry": null, "end": "expired", "fork_at": null, "fork_by": null, "stop": null,
  "payload": null, "scan_result": null, "payload_reason": null
}
```

The document of a join whose signer refused version 8 of the chain, which this device verified, as a fork:

```json
{
  "v": 2,
  "key": {"label": "desktop", "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=", "storage": "se"},
  "account": {"tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "url": "https://coordinator.example.test", "pin": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z"},
  "join_sent": true, "signer_follows": true, "approver": "laptop", "code": null,
  "waiting_for": [], "retry": null, "end": "off-chain", "fork_at": 8, "fork_by": "signer", "stop": null,
  "payload": null, "scan_result": null, "payload_reason": null
}
```

The document of a stop (rule 13), here a `service` stop of a join that stood, whose invite could not be read when the run went on:

```json
{
  "v": 2,
  "key": {"label": "desktop", "pub": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGLcmPpBE+o1FRjAOBZUsJY1POTc/sTtEGe999/mOLd5zhGkzJmMo4369xaCWAxxZaByW2fqoQFVbr/R12ug8iw=", "storage": "se"},
  "account": {"tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "url": "https://coordinator.example.test", "pin": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z"},
  "join_sent": true, "signer_follows": true, "approver": null, "code": null,
  "waiting_for": [], "retry": null, "end": null, "fork_at": null, "fork_by": null, "stop": "service",
  "payload": null, "scan_result": null, "payload_reason": null
}
```

The rules, each of which holds for version 2:

1. `v` is 2, which added `stop`, any change to a key, a type or a meaning of version 2 is version 3, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, `waiting_for` is `[]` when nothing is waited for, `invite.expires` is null when rule 3 gives it no value, and `approver`, `code`, `retry`, `end`, `fork_at`, `fork_by`, `stop`, `payload`, `scan_result` and `payload_reason` are null when rule 6, 7, 8, 9, 13 or 14 gives them no value.
3. `key` is the device's admin key as the key step's document spells it: `label` is the invite's `label`, an account name (spec/policydoc.md, "Grammars"), so a plain JSON string, `pub` is the key line in its 1 spelling, and `storage` is what the signer declared, `software`, `sk` or `se`, which is the join's `kind`. `account` is the account that the device recorded, as the account token's document spells it (that section's rule 3), which is the token's and the 3 `--confirm-*` flags'. `invite` holds the invite's `id`, the token's `INVITE_ID` in 32 lower-case hexadecimal digits, and its `expires`, in RFC 3339 and UTC to the second. `expires` is null when the run has no expiry to name, which is the end `expired` of an invite key that the service refused at step 4 before it served the invite.
4. `join_sent` is true when a run recorded that this device's join stood, or when the record holds both of its signatures and no answer of the service showed that those bytes are not the stored join, as `REFUSAL_STALE` does (spec/proto.md, "The `JoinInviteRequest` message"), because a send may have stood with its answer lost.
5. `signer_follows` is false when the signer answered `unknown command` to `follow` or to `read-token`, so that the key signs no publish with this helper, and true otherwise, which is a signer that holds this token's anchor or the baseline that it took from it.
6. `approver` is the device whose reveal the run took, the reveal's `device`, which is an account name and so a plain JSON string, and on which the owner types the code. It is null before a reveal is taken, and then stays set in every later document.
7. `code` is the pairing code as pairing.md's "The code" has the joiner show it: its first 4 characters, a hyphen and its last 4, from Crockford's base32 in upper case, as `PDD2-6SCP`. It is set only while `waiting_for` holds `code`, and null in every other document. `payload` is the scan payload of that code (spec/pairing.md, "The scan payload"), its 7 fields with the 8 characters of the code and no hyphen, as `tlmaccess-pair:1:device-invite:3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f:laptop:code:PDD26SCP`, and it is set exactly when `code` is. It holds no secret.
8. `waiting_for` holds at most 1 value, and a reader treats a value that it doesn't know as still waiting, and from the build of #764 on the app then calls again only when the owner asks, as for a `retry` word that waits for the owner. `reveal` is a join that stood and that no device of the invite's seal has revealed for. `code` is a code that this device shows, which the owner types on `approver`, and `waiting_for` stays `code` after the code matched until the publish lands, because the invite reads approved only once the service's head holds the device's keys (step 7). `publish` is an invite that reads approved while this device has verified no head that holds its keys, which is the run's walk of the chain from the anchor to that head, and a document shows it only when `--wait-s` runs out during that walk. `follow` is a refusal of the chain at step 7 that a rerun can retry, and `retry` then says which, with its reason in the `tlmaccess:` line on stderr. `service` is the service's fault, which can clear without the owner, and the run prints it after its bound: a fetch of the walk after the anchor that fails, a later version that fails its checks against the one before it, its signatures included, a document that the service served again that is not on the chain that this device verified, another document at the anchor's version signed by any keys, because this device holds only the anchor's hash, or an anchor whose signatures don't verify or don't meet its quorum, which the hash does not cover. `cannot-verify` is a signature that this device or the signer could not check to a verdict, which can clear without the owner, and the run prints it after its bound. `helper-ahead` is a signer whose baseline is above the head that this device followed, which waits for the owner, and the run prints it at once. `helper-refused` is any other refusal of the signer's `follow`, one that names no fork at a version that this device verified included, which waits for the owner, and the run prints it at once. `retry` is null unless `waiting_for` holds `follow`, and a reader treats a word that it doesn't know as `helper-refused`.
9. `end` is null while the join waits. `joined` is a join that is done, the only document of exit 0. `cancelled` is an invite that reads `INVITE_STATE_CANCELLED`, which the approver does on the 3rd code that differs and the owner can do on the inviting device, and `expired` an invite whose wait has ended, at `expires` plus 30 seconds on this device's clock or when `GetInvite` refuses the invite key (step 4), each with no verified head that holds the device's keys. With `join_sent` true, the app says that the join did not complete, that running the same command again with the same token finishes the join once this device verifies a head that holds the device's keys, and that `tlmaccess key revoke LABEL` on another of the owner's devices removes them, with LABEL the `label` of `key`. That head can come from a later publish, or be the service's head already, because step 7 reports a refusal of the walk that could be retried as `expired` once the wait has ended. The run then prints that refusal's reason in 1 `tlmaccess:` line on stderr beside the document, which the app shows, and when the reason is the signer's, as for `helper-ahead` and `helper-refused`, the app says that the owner deals with what it names before running the command again. With `join_sent` false, no join of this device stood, and the app says that the owner makes a new invite. `reveal-refused` is a reveal that step 6 refused with `Commit`, with `approver` and `code` null, and the app says that the invite can't complete, tells the owner to cancel it on the inviting device and invite again, and calls no more. `refused` is a join that the coordination service refuses in a way that every run of this token meets again, and once the join is recorded (step 5) it is its refusal of the join with no join of this device standing (`REFUSAL_WINDOW` at an open or joined invite, `REFUSAL_SCOPE` and the like), an invite that it served as other bytes than the token's, or its final refusal of the key list, and it is exit 3 with `stop` null, as `cancelled` is. An invite that it served as other bytes than the token's at step 4, before the record, is no `refused`: that run is exit 1 with 1 `tlmaccess:` line, no document and no record. The reason is the `tlmaccess:` line on stderr beside the document, and it says what the owner does. The app says that this join can't go on with this token and that every run of it meets the same refusal until the owner has done what the line says, shows the line, and calls again with this token only when the owner asks, as rule 10 says. Where the line has the owner cancel the invite and run the same command once more, that run ends the join `cancelled`, which the app reads as that end. For the key list's refusal the account's head holds this device's keys already, so the approver refuses a new invite until a `tlmaccess key revoke LABEL` on another of the owner's devices has landed, and the line says so. A new invite after `cancelled`, `expired`, `reveal-refused`, or a `refused` that is not the key list's has the same `label`, and its token replaces this join and keeps the device's keys (step 2), and after the key list's refusal it comes only once that revoke has landed. `off-chain` is a device that is not on the owner's chain, by step 7, and `fork_at` is then the version at which the 2 chains part: the version that the signer named for a fork, and otherwise the anchor's version. `fork_by` is the side that showed it, `"anchor"` when the document that carries the anchor's hash failed a check of its own bytes, and `"signer"` when the signer refused the chain, and it is null for every other `end`. The app says so and offers no retry. For `"anchor"` it says that `tlmaccess key revoke LABEL` on another of the owner's devices removes the device's keys, and once that revoke has landed it offers a new invite with the same `label`, whose token replaces this join and keeps the device's keys (step 2), because the signer takes no baseline before a verified head and the approver refuses a second join while the head still holds the keys. For `"signer"` it says that `tlmaccess key revoke LABEL` on another of the owner's devices removes the device's keys and that the device joins again only with a new admin key, which holds no baseline, because the old key's signer keeps the baseline that it took from the anchor, which no `forget-first-publish` clears, so a new token for that key is refused at step 2 and writes nothing. Every `end` is final, and a reader takes an `end` that it doesn't know as final, shows it as an end with no retry and calls no more.
10. Exit 0, which is a join that is done, and exit 3, which is a join that is not, print the document, and the app reads `waiting_for` and `end` to know which, so it needs no exit for each. Beside a document of `follow`, of `expired` after a refusal of the walk and of `refused`, stderr holds 1 `tlmaccess:` line with the refusal's reason (step 7 and rule 9). A call's answer carries stderr in its `stderr`, which may be cut and says so (cmd/tlmaccess/call.go), and the Mac app reads the process's stderr. Exit 75 prints nothing on stdout and the lock's `tlmaccess:` line on stderr, and means that another tlmaccess command held the lock and that nothing was done, so the app runs the same command again. Exit 77 is as for `pending --json`, at every step, even after the record. Any other exit is exit 1. Before step 5's record write (the `invite` write, which makes the join's record), and for a rerun before step 4, it prints nothing on stdout and 1 `tlmaccess:` line on stderr, and from there on it is a stop and prints the document (rule 13). A rerun with the same flags and FILE goes on from where it stopped, except after a refusal of the flags, FILE, the account, the signer's answer to `follow` or the state, which repeat until what they name changes, and a refusal by the coordination service that every rerun meets again once the join is recorded, which is the end `refused` (rule 9). So the app shows the line, or for a stop its words, and runs the command again only when the owner asks. A signer's refusal of the join (`refusing to sign this join`) or of its approval is one of those other exits, and nothing is sent after it. With `--json` stdout holds the document alone, and the sentences of the terminal's form are not printed.
11. It never holds the token or a word of it other than its account, its `INVITE_ID` and its label, a passphrase or a private key. `pub` is the public line of the admin key, and the read key and the seal key are not in it. The only code in it is the pairing code that this device shows, and never one that the owner types into this device or the approver's own. The app shows that code on this device's screen alone, and never puts it in a push or a log (spec/pairing.md, "The rules of every flow"), so it logs no stdout of the call.
12. The examples in this section are real output, because a test of the CLI compares each to what `init --device-token-file --json` prints, from the build of this form on (#764).
13. From the build of the stop document (#1565), every exit 1 of a run that holds this join's record prints the document, and the `tlmaccess:` line of the stop stays on stderr beside it. A run holds the record from step 5's `invite` write on, and a rerun of a join whose record an earlier run wrote holds it once steps 1 to 3 have held, so a refusal of steps 1 to 3 prints no document, as rule 10 says. So an exit 1 with no document is a run that wrote no join record, and a document is a record. A stop between the `keys` or `account` write and the `invite` write leaves a key and an account and no record, and the rerun starts over from them. A call that ends at its `timeout_s` and a Ctrl-C print nothing after the record either, because the process ends. The stops of a rerun include the last writes of a join whose first head the state records (step 7) and the print of a join that is done (step 2), whose state can fail to hold the device's key. Exit 75 and 77 print no document at any step, even after the record, as for `pending --json` (rule 9 of that section): each means that the run did no more, and the app runs the same command again, and after exit 77 it runs `tlmaccess key unlock --json` first. The app keeps the token on any stop document and on exit 75 or 77, and drops it only at any other exit with no document. The document is the record's as it stands, with `end` null and `waiting_for` `[]`, because a stop ends no join and waits for nothing, even when an earlier run recorded an end. `stop` is 1 id on exit 1 and null at every other end. The app shows the owner its own words for the id in place of the `tlmaccess:` line, shows an id that it doesn't know as `other`, and runs the same command with the same FILE again, which goes on from the record (the paragraph on reruns above). `key` holds the state's admin key of the record's label, and when the state holds none (the stop is then `other`), the key that the record's join names, with `pub` and `storage` "" for a record whose join is not written yet. The CLI writes `stop` in 1 place, which reads the id that the step that failed gave its error, and an error that no step names is `other`. The terminal's form prints no document. The ids, with the stop that each names and what the app says, are these:
    1. `service`: a coordination call that failed or timed out, which is a failed or timed out read of the invite, send of the join or of the role swap's proof, wait for a reveal, or send of the key list. A run that its caller cut short is `other`. "Couldn't reach your account's service. Nothing is lost. Try again."
    2. `signer`: a signer that failed to answer `seal-pub` or to sign the join or the key list, or to open this device's read key. "This device's key couldn't sign. Nothing is lost. Try again." The signer protocol has no answer for the owner's no at these 3, so a no is `signer` too.
    3. `state`: a read or a write of the owner state, the join record and the mode file included, that failed, and a save of the state after the key list's send. "This device couldn't read or save its own record of the join. Nothing is lost. Check that this device has room, and try again."
    4. `other`: any other stop. "Something went wrong, and the join is kept as far as it went. Try again."
14. `scan_result` is a plain JSON string, and it is what a run given the role swap's scan found of it (step 6), set only in the document of `code` that such a run prints, and null in every other document, because a run answers its own scan alone. `payload-refused` is a scan that pairing.md's "Reading a scanned payload" refused, which sent nothing, and its reason is in `payload_reason`, in the words of `device add`'s rule 5: `other-device-scans` for the 7 fields that the approver scans, which is this device's own code, `not-a-code` for bytes that are no payload of 8 fields, `other-run` for a payload of another invite or kind, and `device:` and the device's name for a code of another approver than `approver`, whose `tlmaccess:` line says to scan it on that device. `differs` is a payload whose code is not this device's own, which sent nothing either, and whose line says that the other device may hold another policy than the invite's. `proof-sent` is a code that is this device's own, whose proof the service stored, or had stored from an earlier run of the same bytes. `proof-refused` is a proof that the service did not store, because it holds another proof of this invite or the invite no longer waits for one, so the approver can't add the device by this run, and its line says to cancel the invite on the inviting device and invite again. After each the app runs the command again with no scan, which waits as step 7 says, and offers the scan again only when the owner asks. `payload_reason` is null beside every other `scan_result`. `payload`, `scan_result` and `payload_reason` were added within version 2, which holds because each is a new key and no key, type or meaning of version 2 changes. No document, line or log holds the role swap's secret or the proof (rule 11).

## `tlmaccess agent add NAME --token-out FILE --json [--wait-s N] [--continue | --code-stdin | --code-file PATH | --cancel]`

This is `tlmaccess agent add NAME` for a program that runs it, such as the Tilism Access app's Add agent sheet, which the Console's
Add agent opens by a deep link, and the iPhone's Add an agent… sheet. It makes the invite for the agent called NAME, writes the
agent's join token to FILE for the owner to carry to the agent's machine, approves the agent's join by spec/agentdoc.md's
"Approving a join" once the owner types the code that the agent shows, and publishes the agent's key. It takes the flags,
the record, FILE, the code on stdin or in PATH, the waits, the ends, the exits and the reruns of `device add --json` (the
next section), and that section's rules hold for it except where this one says otherwise. NAME is an agent name
(spec/policydoc.md, "Grammars"), and `--json` is required, because the form is the app's. The Mac app runs it as a child
process and the iPhone app runs it in a call, as `device add --json` says of both.

The terminal's `tlmaccess agent add NAME` (internal/client/publish/agentadd.go) is 1 process. It asks y/N to cancel each
open or joined invite for NAME, has an admin key sign the invite, prints the token on stdout, waits for the join until
the invite ends, asks for the code up to 3 well-formed tries, and publishes the agent through `tlmaccess publish`, with its
diff, its y/N and its touch, over everything that policy.yaml holds. It keeps the invite in that process alone, so a stop
leaves the invite for `tlmaccess agent approve NAME`. This form differs in 5 ways. It keeps a record of the invite for NAME
in the owner state, as `device add --json` does, so that each run goes on from the last. It writes the token to FILE and
never to stdout. It asks no question, so an open invite for NAME is the wait `open-invite`, which `--continue` answers.
It reads 1 code per run, from stdin or, in a call, from PATH. And it publishes the agent alone, behind the helper's
approval (step 7).

The flags are `device add --json`'s with these meanings. `--token-out FILE` is required on every run, because FILE names
the invite. `--wait-s N` is an integer from 1 to 270, and 60 when it is not given. `--continue` is the owner's yes to
cancel the open invites for NAME and invite again (step 3). `--code-stdin`, outside a call, and `--code-file PATH`, in a
call, carry the code that the owner typed from the agent's screen, under `device add --json`'s rules for each, PATH's
checks included. `--cancel` cancels the invite with `CancelInvite`. A run takes at most 1 of the last 4, in the setting
that takes it.

The run goes in these steps, and a step that refuses ends the run with nothing on stdout and 1 `tlmaccess:` line on stderr.

1. It holds the flags to their rules before it opens anything: NAME to the agent name grammar, N to 1 to 270, FILE to an
   absolute path, PATH to `device add --json`'s checks, and the last 4 flags to at most 1, in the setting that takes it.
2. It takes the done check of `device add --json`'s step 2 over the record for NAME.
3. The head. Under the owner lock it takes the terminal's refusals in the terminal's order: a device with no published
   policy, a policy.yaml that has NAME already or can't be read, a read key that is locked, a head that can't be followed,
   has lapsed or holds NAME, a device whose own read key has no `seal_key` in that head, and a helper that answers
   `seal-pub` with another key. Then it reads the records that the service lists once, before anything is signed, and
   refuses a NAME that an ID entry in force under a server's routine CA names, because that entry takes any agent called
   NAME (spec/revocation.md, "What the active entries take away"), with the line "NAME was revoked, and a revoked agent's
   name can't be used again while its revocation lasts, because its certificates would be refused. Add the agent under
   another name." A list that can't be read is refused too, and never reads as a NAME that nothing revokes. A FILE that
   exists is refused. When `ListInvites` holds an open or joined invite under
   NAME, a run without `--continue` ends at exit 3 with `waiting_for` `["open-invite"]` and `invite` null, and signs
   nothing. A run with `--continue` cancels each with the reason `OWNER`, and an invite that answers
   `INVITE_STATE_APPROVED` is refused, because the policy holds its key, with a line that says to run `tlmaccess agent revoke
   NAME` first.
4. The invite. It makes the invite as `device add --json`'s step 4 makes its own, with an `expires` 900 seconds after
   `ts` (`join.InviteLife`), sealed to each read key of the head that has a `seal_key`. The admin key signs it in
   `tlmaccess-agent-invite`, which is the run's 1st approval. The writes, the send and the end at `join` are that step's.
5. The approval up to the code. It takes `device add --json`'s steps 5 to 8 and 10, which are agentdoc.md's steps 1 to 7,
   and the end `approve-elsewhere` of step 10. It has no warning of step 9, because the agent's code is computed from no
   head (agentdoc.md, step 8), and the check of the join against the head is that neither the head nor policy.yaml holds
   an agent NAME.
6. The code. It takes `device add --json`'s step 11, with the flow `agent-invite`, its own `device`, the join's
   `agent_key` and E.
7. The publish. On a match, under 1 hold of the owner lock, a run while anything is staged ends at exit 3 with
   `waiting_for` `["other-changes"]`, signs nothing and keeps no match, and the grants that policy.yaml holds for NAME are
   not such a change, because they compile only once the agent is there. The app has the owner publish or drop those
   changes and asks for the code again. Otherwise the run writes NAME with the join's key into policy.yaml and publishes
   it as `publish --json --change policy-edit` does, by that form's steps 4 to 7, so the helper's prompt is the run's 2nd
   and last approval, and the grants for NAME ride in it. A publish kept for more admin keys ends at `co-signers` with
   policy.yaml kept. A head that moved before the publish landed ends at exit 3 with `waiting_for` `["head-moved"]`, as
   that form's step 6 does, restores policy.yaml and keeps no match, and the app asks for the code again and runs the
   form again, which builds on the new head. A signer that fails or declines, which signer.md's answers do not tell apart (#1203), is refused,
   restores policy.yaml and cancels nothing, and the app asks for the code again, as `device add --json`'s step 12 does.
   A publish that the service takes records `joined` before the lock is released.
8. Joined. It takes `device add --json`'s step 13, with a verified head that holds the join's `agent_key` as agent NAME's
   key. It then reads the invite, and an invite that the service shows cancelled, which it does when a join token was used
   twice, still ends at `joined`, beside 1 `tlmaccess:` line that says to run `tlmaccess agent revoke NAME` unless the owner
   knows that the agent joined.

A run with `--cancel` is `device add --json`'s. The app calls again at once while `waiting_for` is `join` or `follow`,
and on `open-invite`, `code`, `other-changes`, `co-signers`, `head-moved` and a value that it doesn't know it waits for
the owner.

The document of the run that made the invite, and of a run that waits for the join:

```json
{
  "v": 1,
  "name": "agent-m",
  "invite": {"id": "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", "expires": "2027-01-15T08:15:00Z"},
  "approver": null,
  "code_result": null,
  "tries_left": null,
  "waiting_for": ["join"],
  "retry": null,
  "end": null
}
```

The document once this device has revealed, and the app asks for the code that `agent-m` shows:

```json
{
  "v": 1,
  "name": "agent-m",
  "invite": {"id": "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", "expires": "2027-01-15T08:15:00Z"},
  "approver": "laptop", "code_result": null, "tries_left": 3, "waiting_for": ["code"], "retry": null, "end": null
}
```

The document of an agent that is added:

```json
{
  "v": 1,
  "name": "agent-m",
  "invite": {"id": "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", "expires": "2027-01-15T08:15:00Z"},
  "approver": "laptop", "code_result": null, "tries_left": null, "waiting_for": [], "retry": null, "end": "joined"
}
```

The rules of `device add --json` hold, with these changes, and each holds for version 1:

1. `name` is NAME in place of `label`, an agent name and so a plain JSON string. `invite` holds only `id` and `expires`,
   because no agent's signer asks the owner to compare a tenant, a version or an anchor check, and it is null only at
   `open-invite` (step 3), where no invite was made.
2. `waiting_for` adds `open-invite`, `other-changes` and `co-signers`, and its `head-moved` is step 7's, of the
   publish, and never `device add --json`'s warning, which this form doesn't have (step 5). `joined` is a verified head
   that holds the join's `agent_key` as agent NAME's key.
3. The examples are not yet the output of a built command, and the build of this form adds the test that compares each
   to what `agent add --json` prints.

The ids and the words that the app shows are these, with the agent's name in place of agent-m. `join`: "Put the token on
agent-m's machine and run tlmaccess init agent --token-file FILE there. Waiting for agent-m to join…" `open-invite`: "An
invite for agent-m is already open. Approve it on another device with tlmaccess agent approve agent-m, or cancel it and
invite again." `code`: "Type the code that agent-m shows." A `code_result` of `typo`: "That isn't a code. Check it and
type it again." Of `differs`: "That code didn't match. Check the code that agent-m shows and type it again."
`other-changes`: "Publish or drop your other changes first, then type agent-m's code again." `co-signers`: "agent-m
waits for your other admin keys to sign." `head-moved`: "Your policy changed on another device. Type agent-m's code
again." `follow`: "Checking your policy…" `joined`: "Added agent-m. On its machine,
tlmaccess init agent finishes the setup." `mismatch`: "3 codes didn't match, so the invite was cancelled and nothing was
added. Invite agent-m again." `refused`, with "This iPhone" in place of "This Mac" when the iPhone runs the call
form: "This Mac refused agent-m's join, so the invite was cancelled and nothing was
added. Invite agent-m again." `cancelled`: "The invite was cancelled, and nothing was added." `expired`: "The invite
expired, and nothing was added. Invite agent-m again." `approve-elsewhere`, with `approver` in place of
phone: "agent-m shows the code for phone. Approve it on phone with tlmaccess agent approve agent-m."

## `tlmaccess init --join-signin (--begin --label LABEL --confirm-url U --confirm-pin P --console ORIGIN [--signer-cmd CMD --read-signer-cmd CMD2 --pub FILE] | --finish (--app-code-stdin | --app-code-file PATH) | --finish --confirm-tenant T | --finish [--code-stdin | --code-file PATH | --scan-stdin | --scan-file PATH]) --json`

These are the forms with which the Tilism Access app joins this device to the owner's account by a sign-in
(spec/pairing.md, "Device sign-in", and the sign-in design, section 8). Only the app runs them, in a call from the iPhone
app or in a child process of the Mac app, because the app holds the browser session of the sign-in, and the terminal joins
a device by invite alone (`tlmaccess device add` on another device). The begin runs before the browser opens. The finish runs
in 2 calls: the first with the code that the sign-in's completion brought the app, and the second, `--confirm-tenant T`,
once the owner has said yes to the account that the first found. Every finish after that takes no code of the sign-in and
no tenant, and goes on with the join request that the second sent, until the join ends.

The begin takes the coordination service that the owner confirmed on the app's screen, `--confirm-url U` and
`--confirm-pin P`, with no `--confirm-tenant`, because the sign-in names the tenant, the console's origin, `--console
ORIGIN`, which the hand-off's address names, and the new device's label, `--label LABEL`, an account name, because a
sign-in join has no invite to name the device. It takes no recovery flag, because the account already has its recovery
keys. The keys are made and pinned as in `init --device-token-file`: outside a call `--signer-cmd`, `--read-signer-cmd`
and `--pub` give the admin key's helper, the read key's helper and the admin key's public line, and in a call those 3 are
refused and the app's signer holds both keys. The begin refuses an owner state that is published, that sets up a new
account, or that holds a device invite's join or an earlier sign-in join with no end.

The begin then draws a PKCE verifier, keeps it with the service, the console and the label in the private file
`signin-join-verifier.json` of the owner state, which only the finish reads and which a later begin replaces, so that only
the newest begin's code can redeem, and prints the hand-off's address for the app's client: `client=iphone` in a call and
`client=mac` outside one, with `purpose=join` and the verifier's S256 challenge. The verifier is in no output. The app
opens `url` in its own browser session, and passes nothing else from the document to it.

```json
{"v":1,"url":"https://console.example.com/signin/app?client=mac&purpose=join&code_challenge=…"}
```

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | The document's version, 1. |
| `url` | string | The console's hand-off page for a sign-in join, which the app opens. |

A begin that is refused prints no document, exits 2 for a flag that its form refuses and 1 otherwise, and writes its reason
as 1 `tlmaccess:` line on stderr.

The finish's first call takes the code by the code flag of its setting, `--app-code-stdin` outside a call and
`--app-code-file PATH` in one, as `signin add --finish` takes it, and nothing else, because the begin's file holds the
service. It removes the begin's file before it sends anything, so its verifier is used once, and redeems the code with
`RedeemJoinCode`. It keeps the one-use handle that the service answers, with its tenant, the end of its 60 seconds by this
device's clock and the head that the service named, in the private file `signin-join-handle` of the owner state, which a
new redeem replaces. The handle is in no output. It prints the account that the service found and exits 3 at the stop
`confirm-account`:

```json
{"v":1,"account":{"verified":false,"tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","name":"0b9c7a0e","created_at":"2023-11-14T22:13:20Z","admin_labels":["\"laptop\"","\"phone\""]},"stop":"confirm-account"}
```

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | The document's version, 1. |
| `account` | object or null | The account that the service found, null at the stop `expired`. Every field is the coordination service's word, which `verified` false marks, as the server add's `offer` is marked before its code matches. |
| `account.tenant` | string | The tenant ID in full, which the app passes back as `--confirm-tenant T` once the owner says yes. |
| `account.name` | string | The account's name, the first 8 hexadecimal digits of its tenant ID, which the app shows (spec/signer.md, "Approval headlines"). |
| `account.created_at` | string | When the account was made, in UTC to the second. |
| `account.admin_labels` | list of strings | The labels of the account's admin keys, Go-quoted by rule 4, because the service writes them. |
| `stop` | string | `confirm-account` or `expired`. |

The handle lives 60 seconds from the redeem at the coordination service, so the app shows the account as soon as the first
call answers. Its words at `confirm-account`: "This joins your Tilism Access account `name`, made `created_at`, whose
devices are `admin_labels`. If you didn't make this account, your sign-in is compromised: don't join it, and secure that
sign-in with its provider." At `expired`, which a code that the service no longer takes and a finish with no begin's file
both stop at, stderr holds "Start the sign-in again", and the app runs the begin again.

The finish's second call, `--confirm-tenant T`, is the owner's yes, with T the `account.tenant` of the first call's
document. A T other than the tenant that the first call kept is refused as `state end-account --confirm-tenant` refuses one:
exit 2, nothing on stdout, nothing sent, and the handle file stays, so an app whose view is stale can't join another
account. Otherwise the call removes the handle file before it sends anything, so the handle is sent once, and stops at
`expired` when there is none or its 60 seconds have passed by this device's clock. It then makes the join request of this
device's keys at the head that the first call named (spec/pairing.md, "The join request"), with the admin key's kind, the
state's read key, and the seal key of the signer's `seal-pub`, or the state's for a signer that answers `unknown command`.
The admin key signs it in `tlmaccess-join-request`, which is the signer's window in the app. The call records the request,
its signature and its N in the owner state's `signin-join.json` before it sends, and sends it with `CreateJoinRequest`
under the handle in the `Tlmaccess-Handle` header and no token. It prints `{"v":1,"account":null,"stop":S}` and exits 3,
with S 1 of these:

- `request-sent`: the service holds the request, and the owner approves it on another of their devices.
- `already-open`: the service answered `already_exists`, and nothing else was sent. stderr says "tlmaccess: an earlier request to
  join from this sign-in is still open, so nothing was sent. A Reject on one of your devices, or 600 seconds after that
  request was made, ends it".
- `expired`: as above.

A request that the service refuses ends the run at exit 1 with the refusal on stderr. A send that fails before the service
answers ends the run at exit 1 too, with stderr saying that the request may not have reached the service and to run
`tlmaccess init --join-signin --finish --json`, whose read below finds the request when the service holds it.

Every later finish is `--finish --json` with at most 1 input of the owner's: the confirmation code that the owner typed,
`--code-stdin` outside a call and `--code-file PATH` in one, or the bytes that the camera read, unchanged, `--scan-stdin`
outside a call and `--scan-file PATH` in one. Each picks up from `signin-join.json` by spec/pairing.md's "The new device's
steps", steps 2 to 7. It reads the request with `GetJoinRequest` under a token of the request's own key, which is also how a
run whose `CreateJoinRequest` answer was lost finds the request that the service holds. It takes the first answer that it
reads, reveals N with `RevealJoinRequest` once, and never once the request's `ts` plus 600 seconds has passed by this
device's clock, and then takes the input or shows the code. A scan of 8 fields is the approver's role-swap QR code, whose
proof the run sends with `ProveJoinRequest` when the code in it is this device's own, and every other scan is read as the
confirmation's payload. The confirmation crosses only by typing or by the scan (spec/pairing.md, "How a code crosses"), so
the form has no `--compare`, `--swap` or `--approve`: each is exit 2 before anything is read, as is a run given 2 inputs or
the input flag of the other setting. Only a confirmation that matches takes the head that the request committed to as this
device's first baseline, and from there the run walks the owner's chain to a head that holds this device and ends as
`init --device-token-file` ends at step 7: the key list's signature, which the record keeps, the head's `policy.yaml`, the
key list's send and the pins of the head's hosts.

The confirmation is read only by the admin key's signer helper (spec/signer.md, "`read-join-confirm`"). The run that
reveals shows the code. For a signer helper, every later finish that is given no input, or a typed confirmation, or a scan
that is not the role swap's, first fetches the head that the request committed to with `GetPolicy` under this device's read
key, held to the request's hash, and calls the signer's `read-join-confirm` with the request, its signature, N, E and that head. The signer shows the
head's keys and reads the code on its own surface, and the run takes the code from its answer alone, never the owner's input
beside it, and holds it to its own confirmation. So an app whose signer reads the confirmation runs the finish again with no
input once it has shown the code, and gives the owner no field or camera for the confirmation. A signer's answer that matches
takes the baseline as above, and the signer holds the head as its anchor and is sent the chain only once a verified head
holds this device, so it holds an anchor and no baseline while the publish waits. A signer's refusal, and an answer that is
not this device's confirmation, end the run `refused`. While the service refuses the head's read because no head holds this
device's read key yet, the run shows the code again, and stderr says "tlmaccess: your other device has not published this device
yet, so its signer can't show the keys to check the confirmation code against. Run the same command again once it has".
Co-signers may sign that publish late, so a signer helper may read the confirmation past the run's 600 seconds, until the
request's `ts` plus 86,400 seconds, for a run that revealed N: such a finish reads no request, reveals nothing and takes no
input of the owner's, and only fetches the head and asks the signer (spec/pairing.md, "The new device's steps", step 5). The
run never judges a confirmation code itself, because the coordination service can compute the code of a run of its own. A
signer that answers `unknown command` ends the run `refused`, and so does an admin key that is not a signer helper, a key file
or an sk key, which is asked nothing and for which no head is fetched, at the first finish that would take a confirmation.
stderr then says "tlmaccess: this device's signer can't show you the keys of your policy to check the confirmation code
against, so the join was refused. Join this device with the Tilism Access app, or by an invite from a device that you
already use". Each run prints 1 document:

```json
{"v":1,"label":"desktop","code":"7K2M-9QXD","payload":"…","input_result":null,"payload_reason":null,"retry":null,"stop":"show-code"}
```

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | The document's version, 1. |
| `label` | string or null | The new device's label, which the begin took, and null at the stop `expired` of a device that holds no record. |
| `code` | string or null | The code that this device shows, set only at `show-code`. |
| `payload` | string or null | The code's scan payload of 7 fields, which the app draws as a QR code beside `code`, set exactly when `code` is. |
| `input_result` | string or null | What the run found of the input that it was given, and null for a run given none. |
| `payload_reason` | string or null | The reason of a refused payload, in the words of `device add`'s rule 5, set only beside `payload-refused`. |
| `retry` | string or null | At `waiting-follow`, the word of the walk's refusal, `service` or `cannot-verify`, as rule 8 of `init --device-token-file` spells them. |
| `stop` | string | 1 of the stops below. |

`input_result` is, for the role swap's scan, `proof-sent` (the service stored the proof), `proof-refused` (the service holds
another proof, or the request no longer waits for one), `differs` (the code in it is not this device's, so no proof was sent)
or `payload-refused`. The confirmation has none, because the signer reads it. After each the run shows the code again, and
the owner tries again until the run ends, because this device keeps no count. Each has 1 `tlmaccess:` line on stderr in the
owner's words, except `proof-sent`. A role-swap code that differs says to reject the request on the other device and sign in
again.

The stops, each at exit 3 but `joined`:

- `waiting-answer`: no device of the owner's has answered the request yet. The app runs the finish again.
- `show-code`: the app shows `code` with `payload` as a QR code beside it, offers the camera for the approver's QR code and a
  field for the confirmation code, and hands the next finish what the owner gave. Its words: "Enter or scan this code only
  in the Tilism Access app or the CLI on a device that you already use, never in a browser. The confirmation code comes
  only from the Tilism Access app or the CLI on another device that you already use, never from a browser or the Console.
  If the other device shows a QR code, scan the code on the other device with this one."
- `waiting-publish`: the confirmation matched, and the coordination service serves no head that holds this device yet, as
  while the other device waits for co-signers. The app runs the finish again.
- `waiting-follow`: the confirmation matched, and the walk of the chain was refused in a way that a rerun can retry, whose
  reason is on stderr.
- `joined`, at exit 0: this device took its first baseline, holds the head that holds it, and is an owner device.
- `second-answer`, `run-ended`, `off-chain` and `refused`: the join ended with no baseline, by a second answer from the
  coordination service, by the 600 seconds passing with no matching confirmation, or the 86,400 seconds of a signer helper
  that reads it, by a chain that the committed head is not
  on, or, at `refused`, by a key list that the service refuses every time, by the signer's refusal of `read-join-confirm`,
  whose reason stderr gives, by a signer's answer that is not this device's confirmation, which stderr says as "the
  signer answered a confirmation code that is not this device's own", or by a signer that reads no confirmation, as above.
  The record keeps the end, and every later finish prints it
  again. stderr says why, and then "This device took no policy from this join. Its key may already be in your policy,
  because your other device publishes it when the codes match: run tlmaccess key revoke LABEL on another of your devices to
  remove it", with LABEL the device's label.
- `expired`: this device holds no request, or the coordination service holds none of this device's key, and stderr says to
  start the sign-in again. Its document is this one, not the first finish's `{"v":1,"account":null,"stop":"expired"}`, with
  `code`, `payload`, `input_result`, `payload_reason` and `retry` null, and `label` null when this device holds no request.

No document, line or log holds the handle, N, the role swap's secret, the proof or the confirmation code.

## `tlmaccess device add LABEL --token-out FILE --json [--wait-s N] [--continue | --code-stdin | --code-file PATH | --scan-stdin | --scan-file PATH | --compare | --swap | --approve | --cancel]`

This is the inviting device's side of a device invite (spec/pairing.md, "The device invite"), for a program that runs it, such
as the Tilism Access app. It makes an invite for a new owner device called LABEL, writes the invite's device token to FILE for the
owner to carry to the new device, and approves the new device's join on this device by pairing.md's "The approver's steps
for a device invite". Its other side is the new device's `init --device-token-file FILE --json`, and the 2 take their flags,
exits and reruns in the same style, so that the 2 sides of 1 invite read as 1 design. Approving an invite that another owner
device made is `device approve LABEL --json` (the next section), which runs steps 5 to 13 of this form. LABEL is an account
name (spec/policydoc.md, "Grammars"), and it becomes the invite's `label`, which the new device's admin key and its read key's
`device` take. `--json` is required, because the form is the app's, and the terminal's form is below.

The Mac app runs the bundled CLI as a child process, gives it all of its stdin before it starts, and reads its stdout when it
exits. The iPhone app runs it in a call (`TilismCall`), which has no stdin, returns once, and lasts at most 300 seconds. Neither
has a terminal, so the form asks no question. Each run goes as far as it can without the owner, prints the document of where
it stopped, and the app runs the same command again with what that document asks for. The flags:

- `--token-out FILE` is where the run that makes the invite writes the device token (below). It is required on every run.
- `--wait-s N` bounds how long 1 run waits for the coordination service's next event. It is an integer from 1 to 270, and 60
  when it is not given, as in `init --device-token-file --json`.
- `--continue` is the owner's yes to step 9's warning that this device's head moved after the invite was made.
- `--code-stdin`, outside a call, and `--code-file PATH`, in a call, carry the code that the owner typed from the new device's
  screen (below). A call refuses `--code-stdin`, because it has no stdin, and a run outside a call refuses `--code-file`, so
  that each app has 1 way to pass a code.
- `--scan-stdin`, outside a call, and `--scan-file PATH`, in a call, carry the bytes that the app's camera read from the new
  device's QR code (below), by the same rule of the setting as the code flags.
- `--compare` is the owner's choice of compare and confirm: the run shows the code that it expects as text, in `code`, and
  from then on takes only the owner's Approve in this invite (spec/pairing.md, "How a code crosses").
- `--swap` is the owner's choice of the role swap: the run shows its QR code's payload, in `payload`, and from then on takes
  only the new device's proof in this invite.
- `--approve` is the owner's Approve, which the run takes after `--compare`, and after `--swap` once the new device's proof
  has matched.
- `--cancel` cancels the invite with `CancelInvite`. It is also the owner's Reject in every way, which the app asks the owner
  to confirm first (spec/pairing.md, "How a code crosses").

Every run takes LABEL, the same `--token-out FILE` and `--wait-s N`, and at most 1 of the last 9 flags. In a call the admin
key signs through the call's callback with `--key admin`, and `seal-pub` and `open-seal` go through the same callback
(spec/signer.md, "`seal-pub` and `open-seal`"). Every `tlmaccess` that opens seal entries under 1 seal key keeps its pins and
counts in 1 state directory (that section), so a call keeps them in the call's 1 state directory.

FILE is the 1 way that the token leaves a run. The token is the invite's bearer secret (spec/pairing.md, "The device token"), so
no document holds it, and FILE is an absolute path in a directory of the app's own. The run that makes the invite creates FILE
at mode 0600, without following a symbolic link and only when nothing is at that path, so a FILE that exists is refused before
anything is signed. FILE then holds the token's 1 line and a newline. Tilism Access writes FILE once, keeps no copy of the token or of
its `SECRET`, and never reads, moves or removes FILE. The app shows the token from FILE, as text or as a code for the new
device's camera, and removes FILE once the owner has carried the token or a document has `end` set. While the invite waits, it
also shows the token's tenant, version and anchor check, which are the document's `invite` (rule 3), because the new device's
signer asks the owner to compare them (spec/pairing.md, "The device token"). FILE's path also names the invite. A run with the
path of the invite that this device's record holds for LABEL goes on with that invite, whether FILE is still there or not, and
a run with another path makes a new invite once the recorded one has ended, so the app takes a new path for each invite.

A code reaches a run in 1 of 2 ways, and never on the command line. With `--code-stdin`, the run reads stdin, which the Mac app
writes before the run starts, and takes its first line without the line ending. With `--code-file PATH`, the run reads the
first line of PATH, which the iPhone app writes before the call, because a call has no stdin and its `args` and `env` can reach
a log. PATH is held to the checks that `init --device-token-file --json` holds its FILE to: an absolute path, opened without
following a symbolic link, a regular file owned by the user that Tilism Access runs as, with no permission bit for its group or for
others. Tilism Access never writes, moves or removes PATH, and the app removes it once the call returns. Either way the run reads at
most 64 bytes before the line ending, and a longer line is a typo, which counts for nothing. Input with no line is refused with
1 `tlmaccess:` line, and no `tlmaccess:` line repeats a byte of what was typed. The line is read by pairing.md's "Reading a typed
code", so a code that is not 8 characters of the alphabet, after its spaces and its 1 hyphen are dropped, is a typo too.

A scan reaches a run the same 2 ways, by `--scan-stdin` from stdin and by `--scan-file PATH` from PATH, which is held to the
same checks. The app hands over the bytes that its camera's QR decoder returned, unchanged, with no line ending added, and the
run reads at most 144 bytes of them and drops nothing, because pairing.md's "Reading a scanned payload" normalizes nothing.
Input with no byte is refused with 1 `tlmaccess:` line, and no `tlmaccess:` line repeats a byte of the scan except the device that a
scanned code is for.

The run goes in these steps, and a step that refuses ends the run with nothing on stdout and 1 `tlmaccess:` line on stderr.

1. It holds the flags to their rules before it opens anything: LABEL to the account name grammar, `--wait-s N` to 1 to 270,
   FILE to an absolute path, PATH to the checks above, and the 9 last flags to at most 1, in the setting that takes it.
2. Before every other step it checks whether this invite is done. This device's owner state keeps 1 record of a device invite
   for each label, which names its FILE. When the record for LABEL names this FILE and holds an end, the run prints that end's
   document again and ends, with exit 0 for `joined` and exit 3 for every other end. It runs no signer, calls no service and
   signs nothing, except that a run with `--cancel` over the end `approve-elsewhere` goes on to cancel the invite (rule 7). A
   record for LABEL that names this FILE and holds no end goes on at the step that it recorded, which is step 4
   or later. A record for LABEL that names another FILE and holds no end is refused, and the `tlmaccess:` line names that FILE and
   says that a run with it and `--cancel` cancels that invite, unless its invite has ended by this device's clock, at its
   `expires` plus 30 seconds. A record with another FILE whose invite has an end, or has ended so, is replaced at step 4.
   The end `refused` of an invite that the service refused at step 4 is such an end, because no invite exists then, so a
   run with a new FILE for LABEL makes a new invite at once and does not wait for `expires` plus 30 seconds.
3. The head. Under the owner lock it follows its head as `agent add` does, with its refusals: a device with no published policy,
   a read key that is locked, and a head that can't be followed or has lapsed. A recorded invite whose join's `key`, as step 7
   recorded it, that head holds as an admin key with LABEL, and whose `read_key` it holds as that device's read key, is joined,
   whoever published them, and the run goes on at step 13. When the run makes a new invite, it then holds the head to these
   refusals, in this order and each before anything is signed. A head that gives LABEL to an admin key is refused with `Invalid`, and a head that
   holds 16 admin keys is refused, each saying which (spec/pairing.md, "The device invite object"). A device whose own read key
   has no `seal_key` in that head is refused by `keys.State.InviteDevice`, whose line says what adds the seal key
   (spec/agentdoc.md, "The rules of the invite"). A device whose helper answers `seal-pub` with a key other than that
   `seal_key` is refused, and its line names the device and the publish that records the new seal key (spec/signer.md,
   "`seal-pub` and `open-seal`"). A tenant whose `ListInvites` holds an open or joined invite, of either kind, under the name
   LABEL is refused, and the line says that `tlmaccess device approve LABEL` approves it or cancels it with `--cancel`. A FILE that
   exists is refused.
4. The invite. It makes the device invite over that head with `agentdoc.SealDeviceInvite`: a fresh invite key, `ts` now,
   `expires` 900 seconds later (`join.InviteLife`), 1 commit for each read key of the head that has a `seal_key`, its own
   included, and the seal of those nonces with the head's `version`. This device's read key signs it in
   `tlmaccess-device-invite` with no touch (spec/pairing.md, "The device invite"), so the run asks for no approval before
   the code, and the publish of step 12 is its 1 approval. Still under the lock, the run then writes in the order that a
   rerun repairs: the record, with the invite's bytes, its signature, the seal's bytes and FILE's path, then FILE, then the record's mark that
   FILE was written. With no lock, it sends the invite and the seal with `CreateInvite`, the same bytes again once after a call
   that got no answer, and records that the invite stood. It keeps no nonce E, its own included (spec/agentdoc.md, "The
   rules of the seal"). The run then ends at once, at exit 3 with `waiting_for` `["join"]`, so that the app can show the
   token, because a child process and a call return only once. From the build of #764 on, when the service refuses the
   invite, no invite exists, so the run records the end `refused` in the record, prints its document at exit 3 with the
   service's reason in 1 `tlmaccess:` line on stderr, and sends nothing more. A rerun with the same FILE prints that document
   again by step 2, and the app removes FILE and invites again with a new FILE, which starts at once by step 2.
5. The join's wait. It waits with `WaitInvite` for the invite to read `INVITE_STATE_JOINED`, with no lock, for at most N
   seconds in all, and then ends at exit 3 with `waiting_for` `["join"]`. An invite that reads `INVITE_STATE_CANCELLED` ends the
   run with the end `cancelled`. An invite that reads `INVITE_STATE_EXPIRED`, or a clock at the invite's `expires` plus 30
   seconds, ends it with `expired`. An invite that reads `INVITE_STATE_APPROVED` goes on at step 13.
6. The invite and its count (pairing.md's approver steps 1 and 2). It reads the stored invite with `OwnerGetInvite` and verifies
   it under the admin keys of its own verified head, and the bytes are the record's. The service lists exactly 1 open or joined
   invite, of either kind, under the name LABEL, and it is this one. Otherwise the run is refused, reveals nothing and cancels
   nothing.
7. The join (steps 3 to 5). It verifies both signatures of the stored device join against that invite, checks that its own clock
   is before `expires`, and holds the device of the join, with LABEL, to its own verified head by step 5. A clock at `expires`
   or past it reveals nothing, asks for no code, and ends with `expired`. A join that fails step 3 or step 5 reveals nothing,
   asks for no code, and cancels the invite, because the invite takes only 1 join, and the run ends with `refused` and the
   reason in its `tlmaccess:` line. A join that passes has its `key` and `read_key` recorded in the invite's record, which step 3
   of every later run reads.
8. Its nonce and the pin (steps 6 and 7). When a helper holds the seal key, it first calls `seal-pub` again and refuses an
   answer that is not its read key's `seal_key` in its verified head, as step 3 does. It opens its own entry of the seal by
   agentdoc.md's "Opening a seal", steps 1 to 4 against its own head and step 5 through `open-seal` or its own seal key, and
   fetches the newer head first when the seal's `version` is above its head's. Step 7's check of the join's device then runs
   again under the head that it fetched, before the pin and before anything is revealed, and a refusal there is step 7's: it
   reveals nothing, cancels the invite, and the run ends with `refused`. A seal that has no entry for this device's seal
   key, or an invite whose `commits` has none for its device, is refused with `Scope`. Recipients that are not its head's are
   refused with `Chain`. Neither reveals or cancels anything, and the line names the next step: approve on a device that the
   seal names, or cancel and invite again. An entry that opens to an E that misses its `commit` is `Seal`, which reveals
   nothing and cancels the invite, and the run ends with `refused`. It then pins the join in `invite-pins/` of the owner state,
   by create-if-absent, and a pin of this invite for another join is refused with `Pinned`. It holds E in memory for this run
   only, so every run from here on opens the seal again.
9. The warning (step 8). When the `version` of its own verified head is not the seal's `version`, and the service holds no
   reveal of this device for the invite, a run without `--continue` reveals nothing and ends at exit 3 with `waiting_for`
   `["head-moved"]`. The app tells the owner that the policy changed after the invite was made, so the code that the new
   device shows will not match, and offers `--cancel` to invite again and `--continue` to go on. A run with `--continue`
   reveals. A reveal of this device that the service holds is the owner's earlier answer, so a later run is not warned again.
10. The reveal (agentdoc.md's step 7). A device whose admin key a helper holds, at an `admin_threshold` above 1, is refused
    here, before it reveals, because a helper signs only a pair whose `need` is 1 (spec/signer.md, "The checks"), until
    co-signing is built (access#801). Its line says that an owner device whose admin key Tilism Access holds can approve the invite.
    Otherwise the run sends E with `RevealInvite`, and the same bytes again once after a call that got no answer, which the
    service answers as a duplicate. When the first of the invite's reveals, in the order that the service serves them, is
    another device's, the new device shows that device's code (spec/pairing.md, "The invite flows"), so the run ends with
    `approve-elsewhere`, `approver` set to that device, and nothing cancelled. Otherwise `approver` is this device's own
    `device`, and a run with no flag of step 11 ends at exit 3 with `waiting_for` `["code"]`, `tries_left` set and `ways`
    set, unless the run showed the role swap's QR code, which step 11 takes on.
11. The code (step 9). A run with a flag of this step checks its clock against `expires` again, which ends with `expired`, and
    then takes the owner's input by the way that the flag names (spec/pairing.md, "How a code crosses"). Every way's input
    counts in the 1 count of the invite in `invite-pins/`, so that changing the way buys no tries.
    - The typed code. The run reads the code as above and compares it with the code that it computes with the flow
      `device-invite`, its own `device`, the join's `key`, its E and the hash of its own verified head. A typo ends at exit 3
      with `code_result` `typo` and the count unchanged. A well-formed code that differs adds 1 to the count, by
      create-if-absent, and ends at exit 3 with `code_result` `differs`.
    - The scan. The run reads the scan by pairing.md's "Reading a scanned payload", with the flow `device-invite`, the
      invite's `invite_id`, its own `device` and the kind `code`, and compares its code as a typed code's. A payload that
      the reader refuses ends at exit 3 with `code_result` `payload-refused`, its reason in `payload_reason` and its words in
      the `tlmaccess:` line, and the count unchanged. A scanned code that differs adds 1 to the count, and ends at exit 3 with
      `code_result` `stop-reading`, after which the app reads no further scan until the owner asks for one.
    - Compare and confirm. A run with `--compare` records, beside the invite's pin and by create-if-absent, that it shows
      its code as text, and ends at exit 3 with `waiting_for` `["code"]` and the text in `code`. A run with `--approve` after
      it is the owner's Approve, which is 1 input that matches.
    - The role swap. A run with `--swap` records beside the pin that it shows its QR code, draws the run's secret of 16 bytes
      the first time and keeps it there, and ends at exit 3 with `waiting_for` `["proof"]`, `proof_result` `waiting` and the
      payload of 8 fields in `payload`. A run with no flag after it waits with `WaitInvite` for the invite's `proof`, as step
      5 waits for the join, and judges the first proof that it reads under its secret and its own view of the run. A proof
      that verifies ends at exit 3 with `waiting_for` `["code"]` and `proof_result` `matched`, and a run with `--approve`
      then reads the proof again and goes on to step 12. A run with `--approve` before a proof is stored ends with
      `waiting_for` `["proof"]` and approves nothing, so no tap made before the proof landed counts. A proof that does not
      verify cancels the invite at once with `CancelInvite` and the reason `MISMATCH`, and ends with `mismatch` and
      `proof_result` `differs`.

    A run that has shown its code as text takes no typed code and no scan and no role swap, a run that has shown its QR code
    takes no other way, and a run with `--approve` that has shown neither crossed no code: each such input is refused with
    1 `tlmaccess:` line and exit 1, and counts nothing. The 3rd well-formed input that differs cancels the invite with
    `CancelInvite` and the reason `MISMATCH`, and ends with `mismatch`. A count at 3 that a stop left before its cancel is
    cancelled by the next run, which reads no input. A flag of this step on a run that ends before this step is not read.
12. The approval (step 10). On a match it builds, from its verified head, the publish that adds the device as 1 unit: an admin
    key with the join's `key` and `kind` and LABEL, and a read key with the join's `read_key`, whose `device` is LABEL and whose
    `seal_key` is the join's, or none when the join has none. The admin key signs it, through `sign-publish` when a helper holds
    it, which is where the owner approves the new device's keys, and the run sends it. A publish that the service takes goes on
    at step 13 with the head that this device built and verified, which holds the device, so step 12 has no wait of its own.
    The match is not recorded, so when the signer fails or declines, which signer.md's answers do not tell apart, or the
    publish is not sent, the run is refused, publishes nothing and cancels nothing. The app then asks the owner to type the
    code again and passes it by the same flag, `--code-stdin` on the Mac or `--code-file` in a call, because it keeps no code
    (rule 9), and the rerun takes it again, which counts for nothing because it matches. The step runs under 1 hold of the
    owner lock. Before it signs, keeps or sends the publish, the run reads the record again, and an end that another run
    recorded since this run read it, such as a `--cancel`'s, stops the publish with nothing kept, and the run prints that
    end's document. A publish's ID is the hash of its policy, so it is known before the publish is signed, and the run
    records it before the publish is kept. A stop at any point leaves no kept publish, or one whose ID the record holds. A
    publish that is not sent stays kept, and the rerun's step 12 sends it again with no new signature, unless a run records an
    end other than `joined` first, which drops it by that ID (rule 7). A publish that the service takes records `joined`
    before the lock is released, so no other run's end comes between them. So does a policy that the service takes when a
    grants upload after it fails, or when this device's save of it fails, because the head then holds the device: the run
    ends at `joined` and exit 0 with that failure as its `tlmaccess:` line. The servers' documents go with the next publish that
    can send them, as for any publish, and a policy that was not saved stays kept until the next follow records it. An owner
    who declined to stop the join cancels the invite with `--cancel`.
13. Joined. It follows its head. When a verified head holds the join's `key` as an admin key with LABEL and its `read_key` as
    that device's read key, it records the end `joined` and exits 0. A head that does not hold them after the service said
    `INVITE_STATE_APPROVED` is refused, and the line says that the service shows the invite approved while this device's head
    holds no such device. A refusal of the follow that can clear with no act of the owner's is `waiting_for` `["follow"]`, with
    `retry` `service` or `cannot-verify` by the words and rules of `init --device-token-file --json`, the new device's side
    (that section's rule 8). The run prints its reason in 1 `tlmaccess:` line on stderr beside the document, and prints the
    document only once N seconds have passed in all, so that a rerun tries again at most once a bound. A cancel of step 7, 8
    or 11 that reads `INVITE_STATE_APPROVED` cancelled nothing, so the run goes on here, as a run with `--cancel` does, and
    records no `refused` or `mismatch`. The refusal's reason still goes in its `tlmaccess:` line, whatever this step ends with,
    exit 0 included, because a join that carried another device's key is a sign of an attack. This step calls no
    signer `follow`, because it signs nothing, so `helper-ahead` and `helper-refused` don't arise here.

A run waits only at step 5, for the join, at step 11, for the role swap's proof, and at step 13, before it prints a
`follow` document, for at most N seconds in all,
a call that the service holds included. A call is capped at 300 seconds, so the app passes a `timeout_s` of at least N plus
30, which is 300 for the largest N, as for `init --device-token-file --json`, because the run's signatures and its follow
need the rest. A call that ends at its `timeout_s` first prints nothing, and its rerun goes on as after any other stop. The
app calls again, as soon as the last call returns, while `waiting_for` is `join`, `proof` or `follow`, unless `retry` is a word that
the app doesn't know, because each of those runs waited for its bound first, so the loop makes at most 1 call per bound. A `retry`
word that the app doesn't know waits for the owner, as in the loop of `init --device-token-file --json`, so the 2 sides of an
invite take the same words the same way. On `head-moved` and `code`, and on a `waiting_for` value that it doesn't know (rule
6), it waits for the owner and calls again only when the owner asks, in this form and in `device approve` alike, and it
stops calling once a document has `end` set. The run sets `end` itself once the invite is cancelled,
refused or expired, so the app keeps no clock of its own for the invite.

A run with `--cancel`, after step 2, cancels the invite that the record holds with `CancelInvite` and the reason `OWNER`, under
a call token of the read key, which needs no approval (spec/proto.md, "Who may call OwnerService"), records the end
`cancelled`, and prints its document at exit 3. An invite that answers `INVITE_STATE_APPROVED` is not undone, and the run goes
on at step 13. A run with `--cancel` and no record for LABEL that names this FILE is refused. When the record is marked that
FILE was written and not that the invite stood, the run first sends the recorded bytes, as a rerun does, and then cancels,
because the service answers the same bytes as a duplicate, while a `not_found` would prove nothing about a request still in flight.
A refusal of that send is exit 1 and records no end, for the same reason. A rerun with `--cancel` tries again, and a run with
the same FILE and no `--cancel` records the end `refused`, after which a new FILE makes a new invite at once.

A run that stops goes on from where it stopped when the app runs it again with the same LABEL, FILE and N, because each step
reads what the last one recorded, and the done check of step 2 comes first, so an invite that has ended prints its document
again and signs and sends nothing. A stop before step 4 has written nothing. A stop after the record and before its mark that
FILE was written leaves an invite that was never sent and whose token may be lost, so the rerun forgets it, sends nothing, and
is refused with a line that asks for a new FILE. A stop after the mark and before the invite stood sends the recorded bytes
again, with no second signature and no second seal. A rerun after the invite stood never makes another, and goes on at step 5,
or at step 6 when the invite reads joined. A stop at steps 6 to 10 goes on there, and the pin and the count are kept in
`invite-pins/` across runs. A rerun after the reveal sends it again as a duplicate and goes on to the code, so `approver` is
the same on every run. A stop at step 12 leaves the publish unsent or sent, and the rerun's step 3 finds the device in the head
by the join's keys that step 7 recorded when the publish landed. Otherwise the rerun takes the code again, and its step 12
sends the publish that this device kept with no new signature.

In a terminal, the form is `tlmaccess device add LABEL`, with no `--json` and none of these flags. It prints the token on stdout
once, as `agent add` prints a join token, and only after the service holds the invite and the invite has no end, so that a
send that fails prints nothing, because the terminal has no FILE and no rerun of its send, and the next `tlmaccess device add
LABEL` replaces the record of an invite that never stood and makes a new one (step 3 refuses it with the cancel hint when the
service holds the old invite). It says the tenant, the version and the anchor check on stderr, waits for the join until
it ends, asks `y/N` at step 9's warning, and asks for the code on the terminal, up to 3 well-formed tries. Ctrl-C after the
invite stood is a stop, which `device approve LABEL` on this device takes up, because the token is gone by then.

The examples are the device invite of pairing.md's worked example, made by `laptop` for the new device `desktop` at the head
of version 7, with the 2 entries of `laptop` and `phone`. The document of the run that made the invite, and of a run that
waits for the join:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {
    "id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f",
    "expires": "2023-11-14T22:28:20Z",
    "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77",
    "version": 7,
    "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"
  },
  "approver": null,
  "code_result": null,
  "tries_left": null,
  "waiting_for": ["join"],
  "retry": null,
  "end": null,
  "ways": [],
  "code": null,
  "payload": null,
  "proof_result": null,
  "payload_reason": null
}
```

The document of a run whose head had moved to version 8 when `desktop` joined:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": null, "code_result": null, "tries_left": null, "waiting_for": ["head-moved"], "retry": null, "end": null,
  "ways": [], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The document once `laptop` has revealed, and the app asks the owner for the code that `desktop` shows:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": "laptop", "code_result": null, "tries_left": 3, "waiting_for": ["code"], "retry": null, "end": null,
  "ways": ["scan", "swap", "compare", "typed"], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The document of a run whose code was well formed and differed:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": "laptop", "code_result": "differs", "tries_left": 2, "waiting_for": ["code"], "retry": null, "end": null,
  "ways": ["scan", "swap", "compare", "typed"], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The document of a run with `--compare`, which shows the code that `laptop` expects and waits for the owner's `--approve`:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": "laptop", "code_result": null, "tries_left": 3, "waiting_for": ["code"], "retry": null, "end": null,
  "ways": ["compare"], "code": "PDD2-6SCP", "payload": null, "proof_result": null, "payload_reason": null
}
```

The document of a run with `--swap`, which gives the role swap's payload of 8 fields and waits for the new device's proof:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": "laptop", "code_result": null, "tries_left": null, "waiting_for": ["proof"], "retry": null, "end": null,
  "ways": ["swap"], "code": null, "payload": "tlmaccess-pair:1:device-invite:3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f:laptop:code:PDD26SCP:5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c", "proof_result": "waiting", "payload_reason": null
}
```

The document of a run whose follow of the head at step 13 met a fetch that failed, which a rerun can retry:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": "laptop", "code_result": null, "tries_left": null, "waiting_for": ["follow"], "retry": "service", "end": null,
  "ways": [], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The document of an invite that is done:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": "laptop", "code_result": null, "tries_left": null, "waiting_for": [], "retry": null, "end": "joined",
  "ways": [], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The document of an invite that this device cancelled after the 3rd code that differed:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": "laptop", "code_result": "differs", "tries_left": 0, "waiting_for": [], "retry": null, "end": "mismatch",
  "ways": [], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The document of an invite whose first reveal was `phone`'s, so the owner approves on `phone`:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": "phone", "code_result": null, "tries_left": null, "waiting_for": [], "retry": null, "end": "approve-elsewhere",
  "ways": [], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The document of an invite whose join this device refused, or whose seal entry opened to a nonce that misses its commitment,
and which it cancelled:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": null, "code_result": null, "tries_left": null, "waiting_for": [], "retry": null, "end": "refused",
  "ways": [], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The document of an invite that no device joined before it expired:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": null, "code_result": null, "tries_left": null, "waiting_for": [], "retry": null, "end": "expired",
  "ways": [], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The document of an invite that a run with `--cancel` cancelled while it waited for the join:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": "0668b55b7b6def802a9fc267eb1304d3"},
  "approver": null, "code_result": null, "tries_left": null, "waiting_for": [], "retry": null, "end": "cancelled",
  "ways": [], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, `waiting_for` and `ways` are `[]` when nothing is waited for, and `approver`, `code_result`, `tries_left`, `retry`, `end`, `code`, `payload`, `proof_result` and `payload_reason` are null when rule 4, 5, 6 or 7 gives them no value. `invite` is never null, because every document comes from an invite that this device recorded, which stood in every document but the `refused` of step 4, whose `invite` holds what the run made and the service refused.
3. `label` is LABEL, an account name and so a plain JSON string. `invite` holds the invite's `id`, its `invite_id` in 32 lower-case hexadecimal digits, its `expires`, in RFC 3339 and UTC to the second, its `tenant`, a lower-case UUID, the seal's `version`, which is the token's `VERSION`, and `anchor_check`, pairing.md's anchor check of the invite and of the head that the token names, in 32 lower-case hexadecimal digits. The app shows `tenant`, `version` and `anchor_check` while the invite waits, which pairing.md asks of the inviting device. In `device approve LABEL --json`, `anchor_check` is null, because only the device that made the invite knows the head that it wrote in the token.
4. `approver` is the `device` of the first of the invite's reveals, which is the device that the new device shows the code for and on which the owner types it. It is this device's own `device` when this device revealed first, and the end `approve-elsewhere` holds it otherwise. It is null before a reveal is taken, and then stays set in every later document.
5. `code_result` is a plain JSON string, and it is what this run found of the input that it read at step 11: `typo` or `differs` for a typed code, and `payload-refused` or `stop-reading` for a scan, where `stop-reading` is a scanned code that differed, after which the app reads no further scan until the owner asks for one. It is null when this run read no input or the input matched. `payload_reason` is set beside `payload-refused` alone, with the reason of pairing.md's "Reading a scanned payload": `other-device-scans` for a payload that is the other device's to scan, `not-a-code` for bytes that are no payload, `other-run` for a payload of another invite or another step, and `device:` and the device's name for a code of another approver, whose `tlmaccess:` line says to scan it on that device. `ways` is the ways that step 11 still takes, in the order that the app offers them (spec/pairing.md, "Which way the owner is offered"): `["scan", "swap", "compare", "typed"]` before the run has shown its code, `["compare"]` after `--compare` and `["swap"]` after `--swap`, set while `waiting_for` holds `code` or `proof`. `code` is the text of the code that this device expects, set after `--compare` alone, which compare and confirm shows, and `payload` is the role swap's payload of 8 fields, which holds the run's secret, set after `--swap` alone. Every later document of the run sets them again, so the app draws its screen from the last document. `proof_result` is what the run found of the role swap's proof: `waiting`, `matched` or `differs`. These 5 keys were added within version 1, which holds because each is a new key and no key, type or meaning of the ones before them changes. The `code` of `init --device-token-file --json` is the pairing code that the new device shows, so `code` means the pairing code in every document that has it, and an app decodes the 2 sections' documents apart. `tries_left` is an integer, 3 less the well-formed codes that differed, as `invite-pins/` counts them for the invite on this device, across runs and across `device add` and `device approve`. It is set while `waiting_for` holds `code`, and in the document of the end `mismatch`, where it is 0.
6. `waiting_for` holds at most 1 value, and a reader treats a value that it doesn't know as still waiting, and from the build of #764 on the app then calls again only when the owner asks, as for a `retry` word that it doesn't know. This holds for `device approve` too. `join` is an invite that no new device has joined, which the app waits for by calling again. `head-moved` is step 9's warning, which waits for the owner's `--continue` or `--cancel`. `code` is a reveal of this device, which waits for the owner's input by a way that `ways` lists: the code that the owner types, passed with `--code-stdin` or `--code-file`, the scan, passed with `--scan-stdin` or `--scan-file`, the owner's choice of `--compare` or `--swap`, or the owner's `--approve`. `proof` is a role swap that waits for the new device's proof, which the app waits for by calling again with no flag of step 11, as for `join`. `follow` is a refusal of step 13's follow of the head that a rerun can retry, which the app waits for by calling again, and `retry` then says which with the words and rules of `init --device-token-file --json`'s rule 8, `service` or `cannot-verify`, with its reason in the `tlmaccess:` line on stderr. `retry` is null unless `waiting_for` holds `follow`, and a reader treats a word that it doesn't know as one that waits for the owner, as that rule's reader does.
7. `end` is null while the invite waits. `joined` is a verified head of this device that holds the new device's keys under LABEL, the only document of exit 0. `mismatch` is the 3rd code that differed, after which this device cancelled the invite. `refused` is a join or a seal entry that this device refused at step 7 or 8 and after which it cancelled the invite, or an invite that the service refused at step 4, which therefore does not exist, with the reason in that run's `tlmaccess:` line. A `refused` from step 4, from the build of #764 on, has `approver` null, and a new FILE for LABEL makes a new invite at once, with no wait for `expires` plus 30 seconds (step 2). `cancelled` is an invite that reads `INVITE_STATE_CANCELLED` for any other reason: a `--cancel` on this device or another, or a token that was used twice (spec/agentdoc.md, "The rules of the invite"). `expired` is an invite whose `expires` has passed, at step 5, 7 or 11. Before either is recorded, the run follows its head again, and it records neither, with a `tlmaccess:` line that says to run `tlmaccess status` and exit 1, while that head gives LABEL to the join's key, to a key that the head of step 3 did not give LABEL to, or, with no join recorded, to any key, because the device may then be added. On `device add --cancel`, which follows no head at step 3, every key under LABEL counts as one that the head of step 3 did not give LABEL to. A follow that fails records no end and is exit 1. `approve-elsewhere` is a first reveal of another device, which `approver` names, and which this device does not cancel. Every end but `joined` drops the change that this device kept for the device, the publish of step 12 that it did not send, by the ID that step 12 recorded, with `tlmaccess change cancel`'s drop. For `cancelled` and `expired` the drop comes before the head is followed, so a refused end or a follow that fails has dropped it already. For every end it comes before the end is recorded, so no later `tlmaccess publish` can add the device. It drops no other change, because a kept change that holds the device can be another device's publish that the owner imported, or a later change over a head that holds the device, and with no recorded ID it drops nothing. A drop that fails records no end and is exit 1, and the rerun drops again. No run replaces an end that another run recorded, `joined` included, with 1 exception: `approve-elsewhere` is the 1 end that leaves the invite open at the service, so a run with `--cancel`, of either form, over a record that holds it cancels the invite, and when the service answers `CANCELLED` it records `cancelled` over `approve-elsewhere` by the guard of every other `cancelled` (the head check above) and prints that document at exit 3. An answer of `EXPIRED` leaves `approve-elsewhere`, and `APPROVED` is step 13's. For every end but `joined` and `approve-elsewhere`, the app says that nothing was added and that a new invite, which is a run with a new FILE, starts again. On `approve-elsewhere` it says to approve on `approver`, with `tlmaccess device approve LABEL` there. A reader shows an `end` that it doesn't know as an end with no retry.
8. Exit 0, which is an invite that is done, and exit 3, which is every other document, print the document, and the app reads `waiting_for` and `end` to know which, so it needs no exit for each. Exit 75 prints nothing on stdout and the lock's `tlmaccess:` line on stderr, and means that another tlmaccess command held the lock and that nothing was done, so the app runs the same command again. Exit 77 is as for `pending --json`. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr, and a rerun with the same flags goes on from where it stopped, except after a refusal of the flags, FILE, PATH, the head of step 3, the gates of step 3, the invite of step 6, `Scope`, `Chain`, `Pinned` or an input of a way that step 11 no longer takes, which repeat until what they name changes. So the app shows the line and runs the command again only when the owner asks. With `--json` stdout holds the document alone, and the sentences of the terminal's form are not printed.
9. It never holds the device token or a word of it other than its label, its tenant, its `INVITE_ID` and its version, a passphrase, a private key or a nonce E, and it holds the pairing code only in `code` after `--compare` and in `payload` after `--swap`, which are the 2 ways that pairing.md lets an approver show it ("The rules of every flow"). The code that the owner typed and the scan reach the run by stdin or PATH and are not echoed. The app keeps those, `code`, `payload` and the token out of every push and every log, and so logs no stdin, no PATH, no FILE and no document of a run.
10. The examples in this section are real output, because a test of the CLI compares each to what `device add --json` prints, from the build of this form on (#764).

## `tlmaccess device approve LABEL --json [--wait-s N] [--invite-id ID | --request-id ID] [--continue | --code-stdin | --code-file PATH | --scan-stdin | --scan-file PATH | --compare | --swap | --approve | --cancel | --reject | --not-me]`

This approves, on this device, the open device invite for LABEL, for a program that runs it, such as the Tilism Access app. Every
owner device with an entry in the invite's seal can approve, the device that made the invite included (spec/pairing.md, "The
approver's steps for a device invite"), so the iPhone app approves an invite that the Mac app made with this form, and a device
whose terminal `device add` stopped finishes its own invite with it. The app goes on with an invite that its own `device add
--json` made by running that form again with its FILE. It takes `device add`'s
flags but `--token-out`, by the same rules, and also `--invite-id ID` (below), and prints `device add`'s document, with
its rules, exits and reruns, except where this section says otherwise. `invite` comes from the invite that this device
verified, and `anchor_check` is null (that section, rule 3).

`invite` also holds 2 keys that `device add`'s document does not have. `invited_by` is the device that made the invite,
the `device` of the read key of this device's head that signed it at step 4, which is an account name and so a plain JSON
string. `invited_at` is the invite's `ts`, the time at which that device signed it, in RFC 3339 and UTC to the second. The
app shows both before it asks the owner for the code, so that an invite that the owner did not make stands out
(spec/pairing.md, "The approver's steps for a device invite", step 1), and the terminal form says both before its
question. Both come from the record of step 4, so every document of 1 invite names the same device and time, an end's
included, even after the head drops that read key. The 2 keys were added within version 1, which holds because each is a
new key and no key, type or meaning of the ones before them changes, and the app reads the document of the CLI that it
bundles, which holds both.

The run goes in these steps, and a step that refuses ends the run with nothing on stdout and 1 `tlmaccess:` line on stderr.

1. It holds the flags to their rules, as step 1 of `device add` does, with no FILE.
2. The record. This device's owner state keeps 1 record of an approval for each invite that step 4 verified, keyed by the
   invite's `invite_id`, which names LABEL and holds what the run recorded, the join's `key` and `read_key` and an end among
   them. LABEL alone does not name an invite, because a new invite for LABEL can follow one that joined, as after `tlmaccess key
   revoke LABEL`, so the run finds its record at step 4 from the invite that the service lists, and a record that names
   another LABEL is not this run's record. A new invite therefore has no record and starts from nothing, and a record
   that holds an end prints that end's document again at step 4, with no signer, no seal and no signature.
3. The head. Under the owner lock it follows its head as step 3 of `device add` does, with its refusals of a device with no
   published policy, a read key that is locked and a head that can't be followed or has lapsed, and with none of the refusals
   that step holds a new invite to. It calls no signer here, because signer.md asks for `seal-pub` before an invite is made and
   before each `open-seal`, and step 8 of `device add` calls it before its `open-seal`.
4. The invite (steps 1 and 2). It lists the tenant's invites with `ListInvites`, whose rows come newest first, and takes
   the rows of either kind under the name LABEL. With `--invite-id ID`, the row is the one that the paragraph on
   `--invite-id` names, and the 2 sentences after this one are for a run without it. More than 1 that is open or joined
   is refused, because this device can't tell which invite the owner means, and nothing is opened or revealed. The
   invite is the 1 open or joined row, or the newest row when none is open or joined, and its `invite_id` names its
   record. On the device whose `device add LABEL` made the invite, the record is that form's record, so that both forms
   read and write 1 record and an end in either stops the other's publish. A record that holds an end prints that end's document again, with exit 0 for `joined` and exit 3 for every
   other end, unless the run has `--cancel` and the invite is open or joined, which cancels an invite whose record holds
   `approve-elsewhere` and records `cancelled` over it (`device add`, rule 7). A record that holds no end, and whose
   join's `key` and `read_key` the head of step 3 holds as `device add`'s step 3 holds them, goes on at step 13 of
   `device add`. A record that holds no end, of an invite that is not open or joined, reads the invite with
   `OwnerGetInvite`, and its state gives the end `cancelled` or `expired`, at exit 3, while `INVITE_STATE_APPROVED` on a
   head of step 3 that does not hold the join's keys goes to step 13's head check. With no open or joined row and no
   record of the newest row, the run is refused, and the line says that no device invite for LABEL is open. Otherwise
   the run reads the invite with `OwnerGetInvite`, and it is a device invite whose `label` is LABEL and that verifies
   under the read keys of this device's own verified head and its tenant. Every invite that step 4 reads with
   `OwnerGetInvite` is refused unless its own `invite_id` is the row's, because a listing row is advisory and the
   invite's own bytes decide. An invite that no read key of that head signed is refused with `UntrustedKey`, an admin
   key's included, and an invite of another tenant with `Scope`. An agent's invite, which has no `label`, is refused, and the line says that
   `tlmaccess agent approve NAME` (#894) approves it. None of them reveals or cancels anything, and they repeat, as those
   of `device add`'s step 6 do, until the service's invites or this device's head change. A verified invite with no
   record gets one. The run then holds the invite's seal to steps 1 to 4 of agentdoc.md's "Opening a seal" against its
   own verified head, and fetches the newer head first when the seal's `version` is above its head's, as step 8 of
   `device add` does, so that a device that the seal leaves out never waits for the join. A seal with no entry for this
   device's `device` under its seal key, which is every seal on a device whose read key has no `seal_key` in its head,
   or an invite whose `commits` has none for it, is refused with `Scope`, and its line says that the owner approves on a
   device that the seal names. Recipients that are not its head's are refused with `Chain`. Neither reveals or cancels
   anything.
5. It then runs steps 5 to 13 of `device add` with that invite, with these changes. Step 6 verifies nothing again, because
   step 4 did, and its count is the one of step 4. Step 8 holds the seal to steps 1 to 4 again after the join, in the order
   of "Opening a seal", before it opens.
   Step 9's warning compares the seal's `version` with this device's own head, which an approver that did not make the
   invite can be ahead of too.

A run with `--cancel` takes step 4 only as far as the verified invite, and holds it to none of the seal's checks after that,
so that a device that the seal leaves out, which step 4 otherwise refuses with `Scope` or `Chain`, can still cancel. Once
step 4 has verified the 1 open invite for LABEL, it cancels it with `CancelInvite` and the reason `OWNER`. It records the end
`cancelled` when the invite's record holds no end, or holds `approve-elsewhere`, which is the 1 end that leaves the invite open
at the service and which `cancelled` replaces (`device add`, rule 7), and then prints that document at exit 3. A record that
holds any other end keeps it, because no run replaces an end, so the run prints that end's document, with exit 0 for `joined`
and exit 3 for every other. With no open invite for LABEL it is step 4's.

From the build of this form (#764) on, `--invite-id ID` names the invite that a run acts on. ID is the `id` of the
`invite` of a document that this form printed, or the `id` of an invite that `device pending --json` listed, in 32
lower-case hexadecimal digits, and it comes from nothing else, a `tlmaccess:` line included. An ID in another spelling is
exit 2. An app that starts the run from a `device pending` entry passes that entry's `id` on the first run too, so that 2
open invites of 1 LABEL are told apart. The app passes it on every run after the first document,
the plain rerun with no act flag included, because an invite can end between 2 runs and another open for LABEL, and a
run without it would then reveal on the newer invite, at step 10 of `device add`, with no act of the owner's, or spend 1
of that invite's tries on a code that was typed for the older one. With ID, step 4 takes the row whose `invite_id` is ID
in place of the 1 open or joined row, and it takes it under the owner lock, where exit 75 is the lock's, as for `device
add`. The run ends at exit 1, with nothing on stdout and 1 `tlmaccess:` line, in 4 cases, each decided from the listing and
this device's records alone. The first is a listing that holds ID twice under LABEL, a fault of the listing, and the
line says so. The second is a listing with an open or joined row of LABEL other than ID, whether ID is itself open,
joined, ended or not listed, and the line gives the ID of the newest such row, except for `--cancel` with an ID that is
open or joined, which goes on because a cancel only narrows. The third is a listing with no such row in which no row of
LABEL has the `invite_id` ID, and the line says so. The fourth is a listed ID, open, joined or ended, with no record for
LABEL, because only an ID from a document that this form printed has one. Each refusal comes before step 4 writes a
record, holds the seal to any check, calls a signer, pins, reveals, reads a code, cancels or reads an invite with
`OwnerGetInvite`, and it repeats until the service's invites change. After one the app ends that approval, as for a
document with `end` set, and passes no ID from the line. Its next act is a new approval, a run with no `--invite-id` and
no act flag, which acts on nothing that a first run does not, and whose document names the invite that it found, which
the app shows the owner before it acts on that invite with that document's ID.

When no case applies, a row ID that is open or joined goes on as step 4 says. A row ID that has ended goes through step
4 as the newest row does when none is open or joined: it prints its end from its record, or from the state that
`OwnerGetInvite` gives, as step 4 says. It prints `joined`, with exit 0, only from a head
that this device verified and that holds the device, as rule 7 of `device add` says, and never from that state alone.
With `--cancel`, a run with ID cancels only the invite ID, so an ended ID prints its end and cancels nothing. A run
without `--invite-id` takes step 4 as it is, which is the first run of an approval and the form that a terminal user
runs.

A run that stops goes on from where it stopped when the app runs it again with the same LABEL, N and `--invite-id`, as
for `device add`. The pin and the count are in `invite-pins/`, so a device that approves with this form after its own
`device add` stopped keeps the tries that it had. Once an invite has ended, a later run with the same flags but no
`--invite-id` approves the next open invite for LABEL, if the service lists exactly 1, so the app stops calling once a
document has `end` set and runs the form again, with no `--invite-id`, only when the owner asks to approve a new invite.
That invite has its own `invite_id` and so no record, so it starts from nothing, and no end of an earlier invite for
LABEL is printed for it, the `joined` of a device that `tlmaccess key revoke LABEL` has since removed included.

From the build of #908 on, `--request-id ID` approves a join request in place of an invite: a new owner device that signed
in and asks the owner's devices to add it (spec/pairing.md, "Device sign-in"). ID is the `request_id` of an entry of
`device pending --json`'s `requests`, in 32 lower-case hexadecimal digits, and an ID in another spelling is exit 2. LABEL is
the device's name as the owner typed it. The run takes `--wait-s N`, `--code-stdin` or `--code-file PATH` by the rules of
`device add`, and `--reject` and `--not-me`, which come only with `--request-id`. Every other flag of this form is exit 2
beside `--request-id`, because a join request's code crosses only by typing in this build, and `--reject` or `--not-me`
without `--request-id` is exit 2 too, as are the 2 of them together, since a run takes at most 1 act flag. The run goes by pairing.md's "The approver's steps", and each refusal below ends it with nothing on stdout and 1
`tlmaccess:` line on stderr, at exit 1.

1. It follows its head under the owner lock, as step 3 does, and reads the request with `GetJoinRequest`, or, when the
   service answers `not_found`, takes the request that step 9 kept, if this device kept one. The request is
   verified by pairing.md's "Verifying a join request" for this device's tenant, so another tenant's is refused with `Scope`
   and a signature that fails with its reason. A request whose `label` is not LABEL is refused, and the line names the
   request's label, because the owner typed the name of the device that they mean, and the device that a match publishes
   then has that name. None of these keeps, answers or asks anything.
2. It keeps the request's `request_id` with the SHA-256 of its bytes in `join-request-pins/`, beside `invite-pins/` and apart
   from it, until 630 seconds after the request's `ts`. Other bytes under a kept `request_id` are refused with `Stale`. A run
   that matches its code also keeps the signed request, the new device's reveal and the sign-in identity there, which are what
   its confirmation code is computed from with its answer, until 86,430 seconds after the request's `ts` (step 9).
3. A `ts` more than 630 seconds behind this device's clock, or more than 30 ahead of it, is refused with `Window`, except
   for a rerun of a request whose device this device published, which step 9 shows again.
4. A request whose `version` and `head` are not those of the head that this device follows is refused with `Head`, and the
   line says that this device sees another policy.
5. A device that the head does not take, a 16th admin key, a label that an admin key holds or a key that the head holds
   already, is refused with the head's own reason.
6. It draws its answer once, keeps it beside the pin, and posts it with `AnswerJoinRequest`. A request that holds the answer
   of another device ends `approve-elsewhere`, with a `tlmaccess:` line that says to approve it there.
7. It waits up to N seconds for the new device's reveal with `GetJoinRequest`, and with none prints the document that waits
   for `reveal`. A request that ended with no reveal ends `cancelled` or `expired`, and one that the service says is approved,
   or in no state, with no reveal is refused, because no approval can come before a reveal. A reveal served with other bytes than the
   kept ones, or one that does not meet the request's `commit`, cancels the request with `CancelJoinRequest` and the reason
   `MISMATCH`, and is refused with `Stale` or `Commit`.
8. It takes the code that the owner typed, as step 11 of `device add` takes a typed code, and counts every code that
   differs in `join-request-pins/`, across runs. The 3rd cancels the request with `MISMATCH` and ends `mismatch`.
9. On a match it publishes the device that the request carries, its admin key with the request's `key`, `label` and
   `kind`, and its read key with its `read_key` and `seal_key`, as 1 unit, as step 12 of `device add` publishes a device,
   and ends `joined` with the confirmation code. It keeps what the confirmation code is computed from, as step 2 says, before
   it publishes.

A rerun for a request whose device this device published, with the same LABEL and ID, ends `joined` with the same
confirmation code until 86,430 seconds after the request's `ts`, as long as the head that this device follows holds the
device. It runs steps 1 and 2 and then no more, so it posts nothing, signs nothing and counts nothing, whatever step 3 says
of the clock and whatever the service says of the request, and it still reads the request kept in `join-request-pins/` when
the service no longer holds it (`not_found`). A LABEL other than the kept request's is refused at step 1 as before. Once
86,430 seconds have passed the kept request is gone, and the run ends as a run of a request that ended: with `Window`
when the service still serves the request, and with step 1's refusal to read it when it does not.

`--reject` is the owner's Reject. After step 1 it cancels the request at once with `CancelJoinRequest` and the reason
`OWNER`, and ends `cancelled`, or `expired` when the service says that the request had ended. A request that the service
says is approved already is exit 1, with a line that says how to revoke the device. A request that the service no longer holds is
exit 1 with nothing cancelled, even when this device kept it, because only the run that approves reads a kept request.

`--not-me` is the owner's "I didn't do this", which the terminal asks as the 2nd question after a no. After step 1 it calls
`BlockJoinIdentity` with the request's `request_id` and nothing else, under a call token of the read key, which the service
answers by blocking the sign-in identity that made the request from the account, ending that identity's sessions and deleting its join
codes, handles and join requests, the request of this run included. So the run cancels nothing of its own, keeps no pin, answers
nothing and publishes nothing, and it ends `blocked`, with `confirm` null. A block only moves toward no, so a request that the service says is approved,
or whose device this device's head holds already, is exit 1 with nothing blocked, and a line that says to run `tlmaccess key revoke
LABEL` and `tlmaccess signin block --method ID`, with the request's `identity.method_id` for ID. A request that the service no
longer holds is exit 1 with nothing blocked, and a line that names the same `tlmaccess signin block`. The block is listed by
`tlmaccess signin blocks --json`, and `tlmaccess signin unblock BLOCK_ID --json` lifts it.

A run of `--request-id` prints a document of its own, `v` 1, in which every key is always present:

- `label` is LABEL, an account name and so a plain JSON string.
- `request` is an object, the entry of `device pending --json`'s `requests` for the request, with the same keys, types and
  meanings (that section, rules 4 to 6): `request_id`, `label`, `kind`, `ts`, `version`, `head`, `own_head` and `identity`.
  `identity` is the coordination service's word, and the app shows it as that beside the request.
- `code_result` is a string or null, `typo` or `differs` for the code that this run read, as in `device add` (its rule 5).
- `tries_left` is an integer or null, the codes that this device still takes for the request, set while `waiting_for` holds
  `code` and on the end `mismatch`, where it is 0.
- `waiting_for` is a list of at most 1 string: `reveal` while the new device has not revealed, which the app waits for by
  calling again with no act flag, and `code` while the run waits for the owner's code. A reader treats a value that it
  doesn't know as still waiting.
- `end` is a string or null: `joined`, `mismatch`, `cancelled`, `expired` or `approve-elsewhere`, as `device add`'s rule 7
  names them for an invite, with `joined` the only end of exit 0, and `blocked`, which only `--not-me` reaches, at exit 3. A
  reader shows an end that it doesn't know as an end with no retry.
- `confirm` is an object or null, set on the end `joined` alone, which only a match reaches. `confirm.code` is a string, the
  confirmation code (spec/pairing.md, "The confirmation code") as a code is shown, 4 characters, a hyphen and 4 more.
  `confirm.payload` is a string, the scan payload of 7 fields of the kind `confirm` that the app draws as a QR code beside
  the text. The owner types the code, or the new device's camera reads the payload, on the new device. Neither is printed in
  any other document or line, and the app shows them only on the screen of this approval.

The exits are those of `device add`'s rule 8, and a run goes on from where it stopped when the app runs it again with the
same LABEL and ID, because each step takes the result of the run before it: the pin, the kept answer and the count.

In a terminal, the form is `tlmaccess device approve LABEL`, with no `--json` and none of these flags, which waits for the join
until it ends, asks `y/N` at the warning, says which device made the invite and when, and asks for the code on the
terminal. From the build of #908 on, when exactly 1 live join request of the tenant verifies, has the `label` LABEL and has a device that the head does not hold yet, it
approves that request in place of an invite: it says the device's `kind`, when it signed, and the sign-in identity that
made it, as the coordination service's word, asks `y/N` whether it is the owner's new device, of which a no is the Reject
and is asked once more `y/N` whether it was not the owner who signed in, of which a yes is `--not-me` and ends at exit 0 with
a line that says the sign-in is blocked, waits for the reveal, asks for the code, and on a match says the confirmation code for the owner to type on the new
device. More than 1 such request is exit 1, with each one said and a line that says to reject the others in the Tilism
Access app. When the head that this device follows holds the device of exactly 1 request that asks for LABEL, whether the
service still lists that request or this device published it and kept it, the form says that request's confirmation code
again and asks nothing, until 86,430 seconds after the request's `ts`.

The examples are the invite of `device add`'s examples, which `laptop` made, approved on `phone`. The document once `phone`
has revealed first, and the app asks the owner for the code that `desktop` shows:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": null, "invited_by": "laptop", "invited_at": "2023-11-14T22:13:20Z"},
  "approver": "phone", "code_result": null, "tries_left": 3, "waiting_for": ["code"], "retry": null, "end": null,
  "ways": ["scan", "swap", "compare", "typed"], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The document of the same invite on `phone` when `laptop` revealed first:

```json
{
  "v": 1,
  "label": "desktop",
  "invite": {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "expires": "2023-11-14T22:28:20Z", "tenant": "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "version": 7, "anchor_check": null, "invited_by": "laptop", "invited_at": "2023-11-14T22:13:20Z"},
  "approver": "laptop", "code_result": null, "tries_left": null, "waiting_for": [], "retry": null, "end": "approve-elsewhere",
  "ways": [], "code": null, "payload": null, "proof_result": null, "payload_reason": null
}
```

The join request of `device pending`'s example from `phone`, approved with `--request-id`, once the new device revealed and
the app asks the owner for the code:

```json
{
  "v": 1,
  "label": "phone",
  "request": {
    "request_id": "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f", "label": "phone", "kind": "se", "ts": "2023-11-14T22:13:40Z",
    "version": 7, "head": "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658", "own_head": true,
    "identity": {"method_id": "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a", "method": "apple", "email": "ada@example.com", "login": null, "passkey_label": null}
  },
  "code_result": null, "tries_left": 3, "waiting_for": ["code"], "end": null, "confirm": null
}
```

The same request once the code matched and the device is published:

```json
{
  "v": 1,
  "label": "phone",
  "request": {
    "request_id": "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f", "label": "phone", "kind": "se", "ts": "2023-11-14T22:13:40Z",
    "version": 7, "head": "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658", "own_head": true,
    "identity": {"method_id": "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a", "method": "apple", "email": "ada@example.com", "login": null, "passkey_label": null}
  },
  "code_result": null, "tries_left": null, "waiting_for": [], "end": "joined",
  "confirm": {"code": "1FVD-K9QF", "payload": "tlmaccess-pair:1:device-signin:2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f::confirm:1FVDK9QF"}
}
```

The same request after `--not-me`, which exits 3:

```json
{
  "v": 1,
  "label": "phone",
  "request": {
    "request_id": "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f", "label": "phone", "kind": "se", "ts": "2023-11-14T22:13:40Z",
    "version": 7, "head": "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658", "own_head": true,
    "identity": {"method_id": "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a", "method": "apple", "email": "ada@example.com", "login": null, "passkey_label": null}
  },
  "code_result": null, "tries_left": null, "waiting_for": [], "end": "blocked", "confirm": null
}
```

The examples in this section are real output, because a test of the CLI compares each to what `device approve --json` prints,
from the build of this form on (#764).

## `tlmaccess device pending --json`

This lists what waits for one of the owner's devices to approve a new device, for a program that shows it, such as the
Tilism Access app: the open device invites that any of the owner's devices made, and the join requests of new devices that
signed in, and the join requests whose device this device published already and whose confirmation code it can show again. The
app calls it on each push and each poll, and starts the run that an entry names: `device approve LABEL
--invite-id ID --json` for an invite, and for a request the approver of a join request (`device approve LABEL --request-id
ID --json`), which also shows the code of a kept request again. It has no terminal form. It signs nothing, keeps no record or
pin and reveals nothing, so any number of calls leaves this device as it was, except that it follows its head as every command
that reads the owner's policy does, and that it removes a kept request past its `until`, as every run that opens the store does.

The document of a device with 1 open invite, 2 join requests, 1 kept request whose confirmation code it can show again, and a
third entry of the service's list of requests that this device refused:

```json
{
  "v": 1,
  "read_at": "2023-11-14T22:14:00Z",
  "invites": [
    {"id": "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", "label": "desktop", "expires": "2023-11-14T22:28:20Z", "invited_by": "laptop", "invited_at": "2023-11-14T22:13:20Z"}
  ],
  "requests": [
    {
      "request_id": "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f", "label": "phone", "kind": "se", "ts": "2023-11-14T22:13:40Z",
      "version": 7, "head": "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658", "own_head": true,
      "identity": {"method_id": "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a", "method": "apple", "email": "ada@example.com", "login": null, "passkey_label": null}
    },
    {
      "request_id": "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c", "label": "ipad", "kind": "software", "ts": "2023-11-14T22:12:00Z",
      "version": 6, "head": "sha256:2f69e1c0473f581e3384a5fa3215f054c087816ec244cd93287be46a7c7e958e", "own_head": false,
      "identity": {"method_id": "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b", "method": "passkey", "email": null, "login": null, "passkey_label": "Ada's iPad"}
    }
  ],
  "kept": [
    {"request_id": "7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d", "label": "tablet", "ts": "2023-11-14T21:50:00Z", "until": "2023-11-15T21:50:30Z"}
  ],
  "refused": [{"of": "request", "n": 3, "why": "invalid"}]
}
```

The document when nothing waits:

```json
{"v": 1, "read_at": "2023-11-14T22:14:00Z", "invites": [], "requests": [], "kept": [], "refused": []}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present and every list is `[]` when empty. `read_at` is this device's clock, in RFC 3339 and UTC to the second, as is every other time here.
3. `invites` holds each open or joined device invite of the tenant, in the coordination service's order, which is newest first. Each is read with `GetInvite` and verified under this device's own head by step 4 of `device approve`, which is what the entry's keys come from and not from the service's list. `id` is the invite's `invite_id` in 32 lower-case hexadecimal digits, `label` is the new device's label, an account name and so a plain JSON string, and `expires` is the invite's own time. `invited_by` is the device whose read key of this device's head signed the invite, and `invited_at` is the invite's `ts`, the same facts that `device approve` shows before it asks for the code. An agent's invite is never listed. An invite that is joined and not yet approved is listed as an open one, because the run that approves it is the same.
4. `requests` holds each live join request of the tenant that verified, in the service's order, which is newest first by `ts`. Each is verified by spec/pairing.md, "Verifying a join request", for this device's tenant, and the keys that follow come from its signed bytes except `identity`. `request_id` is the request's `request_id` in 32 lower-case hexadecimal digits, which the run that answers it names. `label` is the label that the new device asks for, which is the device's own claim: the owner types it as LABEL, and a run whose LABEL differs from it is refused. `kind` is how the new device says that it holds its admin key, `se`, `sk`, `software` or `device`, which is also the device's own report, and nothing here relies on it. `ts` is the time at which the new device signed. `version` and `head` are the version and the hash that the request names as the policy head that its new device holds. `kept` holds each join request whose device this device published and whose confirmation code `device approve LABEL --request-id ID` shows again from what this device kept, newest first by `ts`, and an app offers "Show the code again" on exactly these. Each is read from the kept file by the code that the rerun reads it with, and listed only while this device's head holds the device that the request asks to add, so that a device that a revoke removed is not. `request_id`, `label` and `ts` are those of the request, and `until` is `ts` plus 86,430 seconds, after which this device removes the kept file and a rerun shows no code. A request that is still live, which is the 600 seconds after the publish, is in `requests` and in `kept` under 1 `request_id`. A kept file that does not decode is not listed, and the command says 1 line of it on stderr, as the terminal form of `device approve` does, and still exits 0.
5. `own_head` is true when `version` and `head` are both those of the head that this device follows, and false otherwise, which includes a request that names the same `version` with another `head`. A request with `own_head` false is not one that this device approves, because it sees another policy (spec/pairing.md, "The approver's steps", step 4), and the app says so and offers no Approve.
6. `identity` is the sign-in identity that made the request, and it is the coordination service's word, which no signature backs. The app shows it as that. `method_id` is the method's ID in 32 lower-case hexadecimal digits, and `method` is `apple`, `github`, `google` or `passkey`. `email` is set for `apple` and `google` only, `login` for `github` only and `passkey_label` for `passkey` only and always for it, and each is null otherwise. All 3 are the service's text, shown as it is and never run. They are plain JSON strings, as status's identity fields are (its rules 18 and 19), because their grammars are printable ASCII checked on the wire, and they become Go-quoted if a grammar ever admits more.
7. `refused` holds each entry of the service's lists that this device did not offer, and nothing of it but where it was and why. `of` is `invite` or `request`, `n` is the entry's position, from 1, in the service's list of that kind, an invite counted among every row of the invite list, and `why` is `tenant` for a request of another tenant and `invalid` for an invite that does not verify under this device's head and for a request whose bytes or signature fail their check. A refused entry has no `id` or `request_id` that an app could act on, and an app that shows `refused` says only that the service listed something that this device did not accept.
8. No key, nonce, commitment or seal key of a request appears here, and no code. `head` is the hash of a public policy, and the keys of rule 4 and rule 6 are all that a request shows. Nothing that a kept file holds appears but the `request_id`, `label` and `ts` of its request, so the new device's reveal that the confirmation code is computed from is never shown, and the stderr line for a kept file that does not decode names the file and nothing of what is in it.
9. Exit 0 prints the document. A list that can't be read, a signature check that could not run and a request that the service lists with no identity are each an error and never an empty list. Exit 75 prints nothing on stdout and the lock's `tlmaccess:` line on stderr, and means that another tlmaccess command holds the lock and that nothing was done, so the app keeps its last list and retries. Exit 77 prints nothing on stdout and 1 `tlmaccess:` line on stderr, and means that this device's read key is locked, as for `pending --json`. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr.
10. The `json` examples in this section are real output, because a test of the CLI compares each to what `device pending --json` prints.

## `tlmaccess signin block --method ID --json`

This is the owner's "I didn't do this" for a sign-in that is not a join request that waits: a sign-in whose request has aged
out, or that made none, which the app shows as a row of the account's activity or of its sign-in methods. It blocks the sign-in
identity that the method names from the account, for a program that runs it, such as the Tilism Access app, and it runs in a
call into the app, because it reads nothing from stdin. For a sign-in that has a waiting join request the app runs `device
approve LABEL --request-id ID --not-me --json`, which is the same act under the request's own ID.

ID is the `method_id` of the row, 32 lower-case hexadecimal digits, which is the `identity.method_id` of `device pending`'s requests
and of the sign-in rows that name a method. This command has no
other form, so `--json` and `--method` are both required, and an ID in another spelling, a 2nd `--method`, a positional argument
and a missing `--json` are each exit 2 with nothing on stdout, before any state is read. The command sends `BlockJoinIdentity`
with that `method_id` and nothing else, under a call token of the read key, because a block only moves toward no. The service
then blocks the identity from signing in to the account in any way, ends the identity's sessions, and deletes its join codes,
handles and join requests. It writes the account's activity row `identity.blocked`, and this command writes none.

The document, with every key always present:

```json
{
  "v": 1,
  "block": {
    "block_id": "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c",
    "identity": {"method_id": "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a", "method": "apple", "email": "ada@example.com", "login": null, "passkey_label": null},
    "blocked_at": "2023-11-14T22:13:20Z"
  }
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. `block` is the block that the coordination service holds for the identity, which for an identity that was blocked already is
   the block that it held. `block_id` is the service's random ID of the block in 32 lower-case hexadecimal digits, which `signin
   unblock` takes. `identity` is the sign-in identity that the block holds out, with the keys and the meanings of `device
   pending`'s rule 6, and it is the service's word. `blocked_at` is when the service stored the block, in RFC 3339 and UTC.
3. Exit 0 prints the document. A method that the service does not hold is exit 1 with 1 `tlmaccess:` line that says that nothing was
   blocked, and so is an account that holds the most blocks, 64, whose line says to lift one with `signin unblock`. Exit 2 prints
   nothing on stdout, as above. Exit 75 and exit 77 print nothing on stdout and mean that nothing was done: another tlmaccess command
   holds the lock, or this device's read key is locked. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on stderr.
4. The `json` example in this section is real output, because a test of the CLI compares it to what `signin block --json` prints.

## `tlmaccess signin blocks --json`

This lists the sign-in identities that are blocked from the account, newest first, for a program that shows them, such as the
Tilism Access app's list of blocks, from which an owner lets a sign-in in again with `signin unblock`. It takes no
argument and no other flag, has no terminal form, signs nothing, and reads under a read token. The Mac app runs it as a child
process, and the iPhone app runs it in a call into the app, because it reads nothing from stdin. A flag that is missing or an
argument that is given is exit 2 with nothing on stdout.

```json
{
  "v": 1,
  "blocks": [
    {
      "block_id": "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c",
      "identity": {"method_id": "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a", "method": "apple", "email": "ada@example.com", "login": null, "passkey_label": null},
      "blocked_at": "2023-11-14T22:13:20Z"
    },
    {
      "block_id": "5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d",
      "identity": {"method_id": "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b", "method": "passkey", "email": null, "login": null, "passkey_label": "Ada's iPad"},
      "blocked_at": "2023-11-13T08:00:00Z"
    }
  ]
}
```

The document when nothing is blocked:

```json
{"v": 1, "blocks": []}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. `blocks` holds each block in the coordination service's order, which is newest first, at most 64, and is `[]` when there is none.
   Each entry has the 3 keys of `signin block`'s rule 2 with the same types and meanings, and all of it is the service's word but
   `block_id`.
3. Exit 0 prints the document. A list that can't be read is an error and never an empty list. Exit 75 and exit 77 print nothing on
   stdout and mean that nothing was done, as for `signin block`. Any other exit prints nothing on stdout and 1 `tlmaccess:` line on
   stderr.
4. The `json` examples in this section are real output, because a test of the CLI compares each to what `signin blocks --json`
   prints.

## `tlmaccess signin unblock BLOCK_ID --json`

This lets a blocked sign-in identity sign in to the account again, for a program that runs it, such as the Tilism Access app, from its list of blocks.
BLOCK_ID is the `block_id` of an entry of `signin blocks --json`, 32 lower-case hexadecimal digits, and it is
the only argument: this command takes `--json` and no other flag, and an ID in another spelling, no ID, a 2nd argument and a
missing `--json` are each exit 2 with nothing on stdout, before any state is read. The Mac app runs it as a child process, and
the iPhone app runs it in a call into the app, because it reads nothing from stdin.

A lift moves toward yes, so it is the one call of these 3 commands that no read key may sign. An admin key of this device's
policy signs the call token for `LiftJoinBlock`, which is the key that signs for this device, and the owner approves it with that
key's own touch or prompt. Before the key is asked, this command says on stderr what the touch is for, in 1 line that ends "which
lets the sign-in that it holds out sign in to your account again", and the signer shows the call as its own window shows it. The
service takes the lift only from an admin key of the account's head, and answers a token of a read key with `unauthenticated`.
It writes the account's activity row `identity.unblocked`, and this command writes none.

The document, which only a lift that the service took prints:

```json
{"v": 1, "block_id": "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. `block_id` is BLOCK_ID, the block that the service deleted.
3. Exit 0 prints the document. A lift that is refused is exit 1 with nothing on stdout and 1 `tlmaccess:` line on stderr, and it is
   never a document: a block that the service does not hold says that nothing was lifted, a token that the service refused says so
   and that the clock should be right, and a key that the owner declined is an error too. A lift that the owner declined at the
   key leaves the block as it was. Exit 2 prints nothing on stdout, as above. Exit 75 prints nothing on stdout and means that nothing
   was done, as for `signin block`.
4. The `json` example in this section is real output, because a test of the CLI compares it to what `signin unblock --json`
   prints.

## `tlmaccess host join NAME --json [--addr ADDR]... [--ca [--no-tpm]] [--wait-s N] [--code-stdin | --code-file PATH | --cancel]`
`tlmaccess host join --peek --json [--wait-s N] (--code-stdin | --code-file PATH)`

This is the owner's side of adding a server that installed Tilism Access by the install command, for a program that runs it,
such as the Tilism Access app. The server prints a code such as `4F7K-29QD-M3XP` on its own terminal, and the owner types it
here. The command follows `device add --json` in style: each run goes as far as it can, prints its document, and the
app runs it again with what the document asks for. Its other form, the `--peek` line under the heading, takes no NAME
and no `--addr` and is the first run below. The Mac app runs the bundled CLI as a child process with no terminal and
reads its stdout when it exits, and the iPhone app runs it in a call (`TilismCall`), which has no stdin. Each shows
the sheet, the approval window and every sentence below itself. The sentences below name the server `db2`, and the
app puts `server` there, which is NAME, or the words "the server" when `server` is null, as it is in a peek.

A server is added in these runs, and a run that stops goes on from where it stopped when the app runs it again:

- `--peek` with a code claims the code's handle at the coordination service, keeps what the server offered
  under that handle in the owner state, and prints the offer marked unverified, so that the sheet can prefill the
  server's name and addresses. It signs nothing, and a claimed code can be answered only from this account. A claim
  lapses after 300 seconds unanswered, so the answering run claims again first when it must.
- A run with NAME and a code answers the code from the kept claim, waits for the server's confirmation, records
  the verified offer under NAME, and goes on to the approval. NAME and the repeatable `--addr ADDR` are what the owner
  confirmed in the sheet, and the run checks them against the head before it answers (rule 8's `name-taken` and
  `addr-taken`), so the sheet confirms them before this run and not after it. The run needs at least 1 `--addr`, and
  without one it is exit 2. The app passes the addresses that the owner confirmed, which the sheet prefills from
  `offer.addrs`.
- A run with NAME and no code goes on from the record, and when this device holds no record for NAME it is the stop
  `no-record`. The app keeps the typed code only for the peek and the answering run, and passes it to no later run.
- `--cancel` sends `CancelHostJoin` and ends the record with the end `cancelled` (rule 7), and the server reads the
  cancel and shows a new code. It is harmless on a record that doesn't exist, and it ends every other record
  `cancelled`, except a record at the `report` wait or one that holds an end, any end. On those it sends nothing and
  prints that record's document again, at that document's exit, because an end is final (rule 7), and at `report` and
  `joined` the approval has published the server, which picks its document up when it next fetches. So the app runs
  `--cancel` whenever the sheet closes, even when it couldn't read the last document, nothing past the approval is
  undone, and `declined` stays the owner's no. An owner who closes the sheet before the approval abandons the join,
  and nothing resumes a closed sheet's record by NAME.
- `--wait-s N` bounds each wait of 1 run on its own, the wait for the server's report included, and not the run as a
  whole. It is an integer from 1 to 270,
  and 60 when it is not given, as in `init --device-token-file --json` (its rule 1).
- `--ca` is the sheet's choice "This server signs my agents' certificates". The approval then also makes the server
  the routine CA with the key that its offer carries, which the server starts once it applies that policy, so adding
  a server that is also the routine CA is still 1 approval. `--no-tpm` accepts a routine CA key that the server holds
  in a file and not in a TPM (rule 4), and it comes only with `--ca`. Both come only with NAME, so a peek or a
  `--cancel` with either is exit 2. The approval publishes by the flags of the run that reaches it. A run after a CA
  stop (rule 8) has NAME and no code, so it takes NAME and the addresses from the record that the answer bound, and
  it may change only `--ca` and `--no-tpm`.

A code reaches a run in 1 of 2 ways, and never on the command line. `--code-stdin` reads it from the first line of
stdin. `--code-file PATH` reads it from the first line of the file at the absolute PATH, which the app creates with mode
0600 for the run, and the CLI refuses a link and a file that anyone but its user may reach. The Mac app passes the code with
`--code-file`, and so does a call, which has no stdin. The run reads the code by the code's own reader (spec/pairing.md,
"Reading a typed code"), and the CLI stores it nowhere.

The document of a join that is added and waits for the server's first report, which is the example of the server-enrol
design (#395):

```json
{
  "v": 2, "server": "db2", "handle": "4F7K", "account_check": "X7RM-2KQ9-H4TW-8NCE", "answered": true,
  "offer": {
    "verified": true, "hostname": "\"db2\"", "suggested_name": "db2", "addrs": ["10.0.0.12"],
    "fingerprint": "SHA256:mU8+Z5mR4ub1b1BpemOxa35dDXwY0UAX4KZTm3GdrMI",
    "os": "linux", "arch": "amd64", "build": "v0.2.0",
    "root_login": "account", "install_user": "\"aarajh\"", "delegation": true,
    "ca_custody": "tpm", "ca_fingerprint": "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"
  },
  "gets": {
    "root_account": "tlmaccess-root", "break_glass_account": "\"aarajh\"", "delegation": true, "host_cert": true,
    "root_login": "tlmaccess-root", "routine_ca": true, "ca_moves_from": null
  },
  "waiting_for": ["report"], "end": null, "reason": null, "detail": null, "stop": null
}
```

The rules, each of which holds for version 2:

1. `v` is 2, any change to a key, a type or a meaning of version 2 is version 3, and so is a new id of an `end`, a
   `stop`, a `reason` or a `waiting_for`. Version 2 is version 1 with the keys `offer.ca_custody`,
   `offer.ca_fingerprint`, `gets.root_login`, `gets.routine_ca` and `gets.ca_moves_from`, the stops `no-ca-key` and
   `ca-key-in-file` and the `reason` `ca-key-in-use` added, and every key of version 1 keeps its meaning. A reader refuses a `v` that it doesn't know. Every key is present. `end` is
   null unless the document is an end (rule 7), `stop` is null unless it is a stop, `reason` is null unless `end` or
   `stop` is `offer-refused` (rule 8), `detail` is null unless the id is `root-blocked`, `apply-refused`, `addr-taken`
   or `offer-refused` with the `reason` `host-key-in-use` (rule 7), and `waiting_for` holds the id of the wait that the
   run stopped at (rule 6).
2. Text that came from the server is Go-quoted, as in `pending --json` (its rule 4), and a reader shows it as it is and
   never unquotes it. `hostname` and `install_user` are the only free text that the server sends, so `offer.hostname`,
   `offer.install_user` and `gets.break_glass_account` are always quoted. The other keys of `offer` are shown raw,
   because the format check of rule 4 has closed their grammar, and so is `offer.suggested_name`, which the CLI
   checked. `detail` is a sentence that the CLI wrote and is not itself quoted, and any text from the server inside it
   is Go-quoted (rule 7).
3. `server` is NAME, and `handle` is the code's first group, which the coordination service assigned and which is not
   secret. `account_check` is the account check of this device's own verified head: the first 80 bits of the SHA-256 of
   the anchor's tenant, admin keys and threshold, as 16 Crockford characters in 4 groups. The sheet shows it, and the
   server prints the same value on its terminal, so that the owner can see that both name the same account. A check on
   the server that differs from the sheet's means that the code was answered from another account. A server that shows
   its code on a terminal asks root there whether the 2 checks match before it sends Ta (spec/hostjoin.md, "The
   server's steps", step 6), and the app shows `account_check` in every document that waits or stops after the claim,
   `used` included, so that the owner can compare (that file, "The account check"). `answered` is true once this
   device's answer reached the coordination service for the current record, and false before.
4. `offer` is what the server reported about itself, and the sheet prefills from it. `verified` is true once the
   server's confirmation has verified the offer (rule 8), and it is false in a `--peek` document and in a document that
   waits at `answer`, because the server's confirmation hasn't come then. The `--peek` runs the format check of rule 8
   on the offer too, so that every document that holds an offer holds one that passed its format, and a peek whose
   offer fails it is the stop `offer-refused` with the `reason` `format` (rule 12). After that check `addrs` holds
   only well-formed IP addresses, `fingerprint` is `SHA256:` and unpadded base64, `os` and `arch` are Go's GOOS and
   GOARCH names, and `build` is the release string that spec/hostjoin.md defines, so those keys are shown raw.
   `hostname` and `install_user` are the only free text from the server, and they stay Go-quoted. `addrs` are the
   addresses that the server claims, so a server could claim another machine's address, and the owner's confirmation
   of NAME and the `--addr` values in the sheet is the check. `suggested_name` is the offer's hostname when it fits the
   server name grammar and is free in the head, unquoted because the CLI checked it, and null otherwise. The sheet
   prefills NAME from `suggested_name` and never from `hostname`. `fingerprint` is the SHA-256 fingerprint of the host
   key in the offer. `os`, `arch` and `build` are the release that the server installed, and its version part must be
   at or above the floor that this build of Tilism Access holds (rule 8). `root_login` is `direct`
   when the server's sshd lets root in with keys, `account` when it doesn't and the account `tlmaccess-root` can log in,
   and `blocked` when neither holds. `install_user` is the account that ran the install under sudo, and it is null when
   the offer has none. `delegation` is true when the offer asks for a delegation by carrying `delegate_pub`, and false
   when it doesn't. `ca_custody` is how the server holds the routine CA key that it made when it started the join:
   `tpm` in its TPM, `file` in a 0600 file on its disk, which is not encrypted, and null when the offer carries no
   such key, as from a server that can't run a routine CA (spec/hostjoin.md, "The offer"). `ca_fingerprint` is the
   SHA-256 fingerprint of that key, null exactly when `ca_custody` is. Both are shown raw, because the format check
   closed their grammar. The sheet offers the choice "This server signs my agents' certificates" only when
   `ca_custody` is not null, and for `file` it says that the key sits unencrypted on db2's disk and passes `--no-tpm`
   only once the owner accepts that.
5. `gets` is null until the server's confirmation verifies. After that it is what the server gets, or would have got at
   an end before the approval, and the approval window also shows it. `root_account` is the account that Tilism Access
   creates on the server for the owner's root logins. It is `tlmaccess-root` when `offer.root_login` is `account`, and
   null when it is `direct` or `blocked`. `break_glass_account` is the account that carries the owner's emergency keys:
   `root` when `offer.root_login` is `direct`, and the offer's `install_user` when it is `account`, Go-quoted in both.
   It is null when `offer.root_login` is `blocked` or the head has no break-glass keys. `delegation` is true when the
   server gets its delegation, and
   false when the offer asks for none, or when its `ek_issuer` is not trusted, which gives no delegation and is not a
   refusal. `host_cert` is true when the server gets a host certificate. `root_login` is the account that the owner's
   root login on the server logs in as once the approval's policy applies: `root` when `offer.root_login` is `direct`
   and `tlmaccess-root` when it is `account`. The approval adds that grant, which `tlmaccess host setup-root` adds on its
   own, unless the policy already gives the owner that login. It is null when `offer.root_login` is `blocked`. A head
   whose `admin_threshold` is above 1 never reaches the approval, because every publish that enrols a server needs
   that many keys, as `host add`'s does. `routine_ca` is true when the run has `--ca`, and false otherwise, and past
   the approval it is true when the approval's publish made db2 the routine CA, whatever the flags of the run that
   prints it. `ca_moves_from` names the routine CA that db2 replaces, which signs nothing once the approval's publish
   is stored: the name of the server that the head's `ca_host` names when the head's `routine_ca_operator` is
   `customer`, the id `@hosted` when the head has a `routine_ca` that the vendor runs, and null when `routine_ca` is
   false or the head names no CA that runs. Past an approval whose publish an earlier run stored and did not record, as
   after a crash, `routine_ca` is true when the current head names db2 as its CA, and `ca_moves_from` is null, because
   the head that the publish replaced is gone. The head is the one that the
   approval's publish was built on, so a CA that another device moved while the join waited is the one that it names.
   A server name has no `@`, so the id is never a server. The name is the head's own, which the CLI verified, so it is
   shown raw. With a name, the app shows "Your routine CA moves from web1 to db2." once the run ends, as rule 9 says,
   with the name in place of web1, and with `@hosted` it shows "Your routine CA moves from Tilism Access's hosted CA to db2,
   which then signs your agents' certificates in its place."
6. `waiting_for` is `answer` or `report`. `answer` is a join whose answer is out and whose confirmation hasn't come,
   which on a server with a terminal waits for root to answer db2's question. The app shows `account_check` beside its
   words (below), which ask the owner to compare it with the check on db2's terminal and to answer db2's question
   there, and it runs the command again with NAME and no code. db2 reads only `y` or `yes` as a yes, and any other
   answer, no answer within the code's 900 seconds less 60, or a terminal that closes is a refusal in message 3, which
   ends the run at `wrong-code`. A closed terminal also ends db2's join, so db2 shows no new code, and the refusal
   comes only when db2 can still send it, so the run may wait until the code expires instead. `report` is an
   approval that landed on a server that hasn't reported, and the app shows "db2 is added and will pick it up when it
   next checks in." It doesn't run the command again, because the server picks the document up when it next fetches,
   and `tlmaccess status` shows the server as not reported until then. A pending join survives the server's reboot, and
   the server drops it after 7 days, so that the owner runs the install's join again.
7. `end` is the id of an end in the list below, and an end is final for the record, so the words of the id say what the
   owner does next. `joined` is the server's first verified report, after which the app shows "Added db2.", and it is
   the only end of exit 0. `expired`, `wrong-code` and `used` are final ends of the run, and the owner's next code is
   a new run. `cancelled` is the end of a `--cancel`, and `declined` stays the owner's no at the approval.
   A record before the approval also lapses on its own. One whose answer went out and that hasn't reached the approval
   is the end `expired` 930 seconds after the answer, the code's 900 seconds and 30 more, and one whose answer never
   went out, because a peek kept it or a stop before the answer left it, is `expired` 900 seconds after its claim.
   Neither counts toward `too-many-joins` after that, so every record that a run leaves before the approval ends on its
   own within about 15 minutes. A record past the approval waits at `report` until `joined`.
   `offer-refused` is a failure of rule 8's offer checks, and it carries `reason`. `detail` is the whole sentence that
   the app shows after the id's opening words, written by the CLI (rule 2) and never a bare value, with any text from
   the server inside it Go-quoted, and `detail` itself is not quoted. It is set at `root-blocked`, `apply-refused`,
   `offer-refused` with the `reason` `host-key-in-use`, where it names SERVER, the host that `hosts.json` pins that key
   for, and `addr-taken`, stop and end alike (rule 8), where it names the address and the host that holds it, such as
   "10.0.0.12 is held by web1.", so that no id's words name ADDR. It is null at every other end and stop. For
   `root-blocked` it is, for example, `It lets only "aarajh" log in (AllowUsers, sshd_config line 12). Add
   tlmaccess-root there, then add db2 again.`, which is printed in the JSON string with its quotes escaped.
   `stop` is the id of a stop in the list below, which is a run that did not finish and changed nothing more on the
   server, and the words say what to try. `stop` is 1 id on exit 1 and null at every other exit, and a stop prints this
   document, as `key revoke --json` does (its rule on `stop`).
8. Before any prompt the run holds the join to these checks, and a failure of one signs nothing. The CLI runs every
   check, so `tried` and `mismatch` are ends of the CLI's run, and where the design says "the app" in these checks it
   means the owner's device. A coordination call that fails, or that times out on its own deadline, the head's follow
   included, is the stop `service`, and a wait that reaches `--wait-s` is the wait, not a stop. A `service` stop with
   `answered` true leaves the record, and the app goes on with a run that has NAME and no code, because a run with the
   code again ends `tried`. One with `answered` false has nothing to resume, so the app answers again from the code.
   The code reads as
   well-formed, or the stop is `bad-code`, which sends nothing and burns nothing, and this
   device has not answered that code's secret before, or the end is `tried`. The device keeps the 8 secret characters
   of each code that it answered for at least 930 seconds (spec/hostjoin.md), and `tried` means that this device
   answered the same secret before, whatever handle comes with it, since a coordinator that served 1 secret under a
   second handle would otherwise get a second guess. The head follows
   and verifies, and a head that doesn't verify is the stop `other`, with 1 `tlmaccess:` line on stderr. NAME is free in
   that head, or the stop is `name-taken`. Every `--addr` is free in that head too, or the stop is `addr-taken`. The
   run checks NAME and the addresses before the answer, so that nothing is sent, and again at the approval. After the
   answer the 2 are ends and not stops, because the answer binds NAME and the approval would publish the addresses, so
   the record ends and the owner starts again with a new code. Before the answer they stay stops of the sheet. The
   offer passes its format, and neither its host key nor its report key is one that this device holds for another
   server (spec/hostjoin.md, step 4), or the end is `offer-refused` with the `reason` `format` or `host-key-in-use`.
   The server's confirmation verifies, or the end is `mismatch`. The offer's KRL listing is true, or the end is
   `offer-refused` with the `reason` `krl-listing`. The root login check passes, or the end is
   `root-blocked`, and a server with no `install_user` whose sshd refuses root, in a head that has break-glass keys, is
   `no-break-glass-account`. The certificate's principals are NAME and the addresses that the owner confirmed. The
   version of `build` is at or above the floor, or the end is `old-build`. With `--ca`, the verified offer carries a
   routine CA key, or the stop is `no-ca-key`, and its `ca_custody` is `tpm` or the run has `--no-tpm`, or the stop is
   `ca-key-in-file`. These 2 are stops and not ends, because the flags are not in the answer, so the record stays. The
   peek's `ca_custody` lets the sheet avoid both, and the run checks the verified offer because a coordinator can
   change an unverified one. So the app asks the owner at both stops, by their words below, and never drops `--ca`
   on its own, which would let a coordinator that changed the peek drop the owner's choice unseen. Neither of the
   offer's routine CA keys is a key that the head holds (spec/hostjoin.md, step 12), or the end is `offer-refused`
   with the `reason` `ca-key-in-use`, because a server that offers another's key is not the server that it claims to
   be. A failure that no id here or in the list names reads `other`.
9. The approval is the signer's window "db2 wants to join" with what the server gets, and it costs 1 touch. The run
   that answers goes from the server's confirmation to the approval with no document between, so the app holds no
   `gets` before the window opens. The window shows the change of the routine CA's key and of the CA host, with the
   server that stops being the CA, in the lines that it shows for any publish, so signer.md has no rule of its own for
   it. With `--ca`, once the run ends the app shows "db2 is your routine CA, so it signs your agents' everyday
   certificates. Its key is SHA256:…", with `offer.ca_fingerprint` in full, and the line of `ca_moves_from` (rule 5).
   At `apply-refused` the publish is stored, so the head names db2 as the CA, but nothing signs, and removing db2
   leaves no routine CA, because host remove puts back none. So there the app shows instead "db2 is your routine CA,
   but it refused the policy, so nothing signs your agents' certificates until it applies it. If you remove db2, choose
   another server to sign them.", followed by "web1 can sign them again if you make it your routine CA." when
   `ca_moves_from` names a server, and by "Tilism Access's hosted CA doesn't come back by itself." when it is `@hosted`.
   Adding a server is this 1 approval, and the owner's first ssh to db2 uses
   the session of `tlmaccess login`, because the approval signs no login certificate. The
   coordination calls before it sign with the read key and need no touch. After the approval the run waits for the
   server's report, as long as `--wait-s` allows, and ends at `joined`, at `apply-refused`, or at the wait `report`. A
   publish that fails after the touch is the stop `service`. The run keeps the signed publish, and the next run posts
   it before it signs anything else, so the stop still changed nothing more on the server.
10. Exit 0 is `joined` or a `--peek` document (rule 12), exit 1 is a stop, which prints the document (rule 7), exit 2
    is a run with NAME and a code and no `--addr`, a run with `--addr` and no code, `--no-tpm` without `--ca`, or
    either of them with `--peek` or `--cancel`, exit 3 is a wait or another end, and exit 75 and 77 are as for
    `pending --json` (its rule 9). Exit 2 and any other exit print nothing on stdout and 1 `tlmaccess:` line on stderr.
11. No document holds the code or any part of it, except `handle`, which is the code's public first group and is not
    secret (D2). The app keeps the code out of every push and every log, and so logs no stdin of a run.
12. A peek follows and verifies the head before it shows `account_check`, as every run does (rule 3). The `--peek`
    document is the same document, with `server` null, `answered` false, `gets` null, `offer.verified` false,
    `waiting_for` empty, and `end` and `stop` null, at exit 0. Its stops are `bad-code`, `tried`, `no-server`,
    `in-use`, `claimed-twice`, `used`, `too-many`, `too-many-joins`, `offer-refused`, `service` and `other`, and a
    peek whose offer fails its format is the stop `offer-refused` with the `reason` `format`, whose `offer` is null. A
    peek has no record to end, so `tried`, `no-server`, `in-use`, `claimed-twice` and `used` are stops there and ends
    in every other run.
13. A key whose value the run hasn't reached when it ends or stops is null: `handle` before the code reads,
    `account_check` before the head verifies, `offer` before the claim and when it fails its format, and `gets` before
    the server's confirmation verifies. The document of a `--cancel` that ends `cancelled` holds `v`, `server` and
    `end`, its `waiting_for` is empty, `answered` is false, and every other key is null. A `--cancel` at `report` or
    over a record that holds an end prints the record's own document.
14. The example is the output of the built command (#1553), which TestHostJoinJSONMatchesTheExampleOfJSONMd holds byte
    for byte. Its version 2 keys were written before the build of #1660, whose run with `--ca` the test then holds to
    it, and its `ca_fingerprint` is that of the corpus key `ecdsa-p256`.

The ids and the words that the app shows are these.

- Waits. `answer`, beside `account_check`: "Check that db2 shows this account check, and answer y on db2 if it
  does. Waiting for db2…" `report`: "db2 is added and will pick it up when it next checks in."
- Ends of a code. `expired`: "That code expired. db2 shows a new one." `wrong-code`: "db2 didn't take that answer, because
  the code didn't match or the account check was declined on db2. Type the new code that db2 shows, or run the
  install's join on db2 again if it shows none." `tried`: "This Mac already tried that code. When db2 shows a new one, type that."
  `no-server`: "No server is waiting with that code." `in-use`: "Someone else is entering this code. If that wasn't
  you, type it again in 5 minutes." `claimed-twice`: "This account already tried this code twice. Type the new code
  that db2 shows after this one expires." Another account never reads it, because the coordination service counts each
  account's claims of 1 code apart (spec/proto.md, "Host joins", `HOST_JOIN_CLAIM_CLAIMED_TWICE`). `used`: "Another
  account answered this code. If db2 shows a new code, type that. If it shows an account, that account isn't yours,
  so reinstall db2." The server's terminal is the truth for `used`,
  because a hostile coordination service can say either.
- Ends of a join. `joined`: "Added db2." `lost`: "db2's answer was lost on the way, and db2 wasn't added. Run sudo
  tlmaccess-apply join on db2 again." `old-build`: "db2 installed a Tilism Access release older than this Mac accepts. Copy
  the install command again and run it on db2." `declined`: "db2 wasn't added. Nothing changed on it." `cancelled`:
  "db2 wasn't added. Nothing changed on it." `mismatch`: "This Mac couldn't confirm the code with db2, so nothing was
  signed. Someone between db2 and this Mac may have changed what db2 sent. Run sudo tlmaccess-apply join on db2 again
  for a new code." It has no override, and the activity record keeps it. After the answer, `name-taken`: "Another
  server took the name db2 before this one was added, so it wasn't. Run sudo tlmaccess-apply join on the server again
  and give it another name." `addr-taken`: "Another server now holds an address of db2, so it wasn't added. Run sudo
  tlmaccess-apply join on db2 again and confirm its addresses." followed by its `detail`. `publish-refused`: "Your
  policy refused this server, so it wasn't added. Start a new join on the server to try again." It is a refusal at the
  approval that no later run can get past, such as a head that moved since the answer gave db2 its anchor, and the run
  ends the join with the coordination service, so that db2 drops it.
- Ends of the offer. `offer-refused`: "db2 sent something this Mac can't accept, so it wasn't added." followed by the
  sentence of its `reason`, which is 1 of these and null at every other end. In a peek it is a stop, with the `reason`
  `format`. `format`: "Reinstall Tilism Access on db2." `host-key-in-use`: the `detail`, which is, for example, "db2 has
  the same SSH host key as web1, as a cloned image does. Give db2 its own host keys, then run the install's join
  again." `krl-listing`: "db2 couldn't check its own SSH key revocation list. Run the install's join again on db2."
  `ca-key-in-use`: "db2 offered a routine CA key that your account already uses. Reinstall Tilism Access on db2, then run
  the install's join again." Nothing is signed.
- Ends of the account. `root-blocked`: "db2's sshd won't let tlmaccess-root log in." followed by its `detail`.
  `no-break-glass-account`: "Run the install with sudo from your own account on db2, so your emergency keys have an
  account there." `apply-refused`: "db2 refused its first access." followed by its `detail`, which is, for example,
  `It says "tlmaccess-root can't log in (AllowGroups, sshd_config line 8)". Fix that on db2, then remove db2 and add
  it again.`, with db2's own words Go-quoted. The first 2 sign nothing. `apply-refused` comes from the server's report, because 3 sshd rows depend on
  groups that `tlmaccess-root` has only after apply creates it, so no check before the approval can see them.
- Stops. `bad-code`: "That isn't a code that db2 showed. Check it and type it again." Nothing is sent and nothing is
  burned. `name-taken`: "There's already a server called db2. Choose another name." `addr-taken`: "An address of db2
  already belongs to another server, so nothing was sent to db2. Remove that address from db2's addresses, or remove the
  other server first." followed by its `detail`, such as "10.0.0.12 is held by web1." `no-record`: "There's no join
  of db2 waiting on this device. Type the code that the server shows." `no-ca-key`: "db2 has no key for a routine
  CA, so it can't sign your agents' certificates. You can add db2 without that choice, and make it your routine CA
  later once it has a key." The app asks whether to add db2 without it, and runs the command again without `--ca` on
  a yes and `--cancel` on a no. `ca-key-in-file`: "db2 has no TPM, so its routine CA key would sit unencrypted in a
  file on its disk. Add db2 that way only if you accept that." The app runs the command again with `--no-tpm`,
  without `--ca`, or with `--cancel`, by the owner's choice. It may ask 1 question with those 3 choices, or ask
  whether to accept the file key and, on a no, whether to add db2 without that choice, as at `no-ca-key`, and either
  form meets this rule. The app's words
  name no command. The CLI puts the command in 1 `tlmaccess:` line on stderr, which the app doesn't show: `tlmaccess ca host
  db2` at `no-ca-key`. `too-many`: "Too many codes didn't match. Try
  again in a few minutes.", because the
  coordination service gives back 1 try every 180 seconds (spec/proto.md, "Host joins", the limits).
  `too-many-joins`: "This account has 10 servers waiting to join. Finish adding one, or cancel it, then type the code
  again.", which is `HOST_JOIN_CLAIM_TOO_MANY_JOINS`, and it spends no miss and burns no code. `service`: "Couldn't
  reach your
  account's service. Nothing is lost. Try again." `other`: "Something went wrong, and nothing more changed. Try
  again."

## `tlmaccess host install-command [--json] [--os OS]`

This prints the command that the owner pastes on a server to install Tilism Access there, for a program that shows it, such
as the Tilism Access app's copy row. It prints the command for this account's coordinator, with the SHA-256 that is built into
this `tlmaccess`, which release prep builds from the signed `SHA256SUMS` of the release that the app bundles.

1. The command downloads the installer into a fresh directory that only the installing user can write, checks the
   installer's SHA-256, and only then runs it under sudo:

   ```
   d=$(mktemp -d) && curl -fsSLo "$d/install" https://get.tilism.example/server/install-v0.2.0.sh &&
     echo "9c41…e07a  $d/install" | sha256sum -c - && sudo sh "$d/install"
   ```

   The hash in the printed text is all 64 hexadecimal characters. The example shortens it and wraps the command over 2
   lines to fit, where the printed command is 1 line, and the URL is a placeholder of the design. That is the command
   for Linux, which is the default. `--os freebsd` prints the command for FreeBSD and OPNsense, which checks the hash
   with their own tool in place of the `echo` and `sha256sum` words, as `sha256 -c 9c41…e07a "$d/install"`, because
   FreeBSD has no `sha256sum` before 14.0. The device can't tell what OS a server runs, so the program that shows the
   command asks for each form it shows. Any other `--os` value exits 2.
2. A self-hosted coordinator adds `--coordinator URL --pin PIN` after the last word, and every command then adds
   `--expect-account CHECK`, with each value single-quoted for a POSIX shell, so that a pasted command can't run
   anything that they hold. `CHECK` is the account check (spec/hostjoin.md, "The account check") of the policy head
   that this device last verified and stored, which it reads without the network. The server's join takes only an
   answer from the account with that check (spec/hostjoin.md, "The server's steps", step 6), so a stranger who sees the
   server's code can't join it to their own account, on a server with a terminal or with a code file. The command holds
   nothing per device, but the check changes whenever the account's admin keys or `admin_threshold` change, as when an
   owner device is added or removed. A server given a command from before such a change declines the owner's answer,
   and the owner copies a new command, so the app takes its copy row afresh as rule 4 says. This `tlmaccess` knows no
   coordinator that isn't self-hosted, so every command it prints names the account's coordinator, pin and check.
3. The app shows the text as the command prints it and changes none of it, because the hash pins the installer byte
   for byte. A server that is given another installer fails the check before anything runs under sudo.
4. The installer refuses a release whose signed version is below its own, and it checks each newer release under the
   key that it carries, so an old command installs a current release. A release that fixes a flaw on the host side
   says in its notes to copy a new command, and this command prints the new one from that release on, so the app
   takes its copy row from this command each time and keeps no copy of its own.
5. `--json` prints `{"v": 1, "command": "..."}` at exit 0, where `command` is the command of rule 1 as 1 string. Without
   `--json` it prints the command alone on 1 line, also at exit 0. A device with no account exits 1 with 1 `tlmaccess:`
   line on stderr and nothing on stdout, in either form, and so does a development build, which has no installer hash
   built in and says so, and a device that has stored no verified head or whose stored head has expired, which has no
   check to give. Exit 75 and 77 are as for `pending --json` (its rule 9).

## `tlmaccess console [--path PATH] --json`

This signs 1 browser in to the account's Console (spec/signin.md, "The console sign-in token"), for a program that runs
it, such as the Tilism Access app's Open Console…. It runs the flow of spec/signin.md's "Getting a challenge" and "The sign-in
code": it opens the system's default browser at the Console, waits on a loopback port for the browser's challenge, asks
for the code that the browser shows, and signs the token with this device's admin key, through the signer that its
state records, as `tlmaccess login` does. The terminal form, `tlmaccess console [--path PATH]`, asks the same questions in
sentences.

The run can't be resumed like `device add --json`. Its listener on 127.0.0.1 has to stay up from opening the browser
until the browser's request comes, for up to 300 seconds. So it is 1 run that streams. Its stdout is JSON Lines, with 1
document per line, and the app answers each question with 1 line on stdin. The app shows every sentence itself. Every
line ends with a newline and is at most 4,096 bytes, and a run's whole stdout is at most 32,768 bytes.

`--path PATH` is the Console page that the browser opens once it is signed in, in the return path grammar of
spec/signin.md ("The console claims object"), and `/` when it is not given. A path outside the grammar is exit 2, before
anything opens. The Console's origin comes only from the `console_url` of this device's verified head. No flag,
environment variable or page sets it.

A run prints these lines in this order, which are the 4 examples below. `code` comes again after each wrong entry, and
`new-origin` comes at most once:

```json
{"v": 1, "stage": "new-origin", "origin": "https://console.example.com", "previous": null}
```

```json
{
  "v": 1, "stage": "code", "origin": "https://console.example.com", "tenant": "t-4k2",
  "service": "https://coord.example.com", "path": "/", "lifetime_seconds": 300, "expires_in_seconds": 287,
  "tries_left": 3, "last": null
}
```

```json
{"v": 1, "stage": "signed", "origin": "https://console.example.com", "path": "/"}
```

```json
{"v": 1, "stage": "done", "origin": "https://console.example.com", "path": "/", "another_browser": false}
```

The rules, each of which holds for version 1:

1. `v` is 1 on every line, and any change to a key, a type or a meaning of version 1 is version 2, and so is a new
   `stage` or a new `stop` id. A reader refuses a `v` that it doesn't know. Every key of a stage is present on its
   line.
2. Each run prints exactly 1 final line, whose `stage` is `done` or `stop`, and it is the run's last line. A run that
   prints none ended outside this contract, at exit 2 for its flags, or at exit 75 or 77 with 1 `tlmaccess:` line on
   stderr and nothing on stdout, as in `pending --json` (its rule 9).
3. `new-origin` asks before the touch whether to sign for a Console that this device has not signed a browser in to
   last (#1061). `previous` is the origin of the last Console that this device signed a browser in to, and null when it
   has signed in none. The app shows both origins, and writes `yes` or `no`. Any line other than `yes` is a no, and a
   no ends the run at the stop `declined`. A closed stdin is the stop `cancelled`, as before any touch (rule 6). The
   device records `origin` as the last Console only after a run reaches `signed`.
4. `code` asks for the code that the browser shows. The run never shows its own code (spec/signin.md, "The sign-in
   code"). `tenant` and `service` are the account and the coordination service that the token is for, `path` is
   `--path`, and `lifetime_seconds` is the token's lifetime, which the touch signs. `expires_in_seconds` is the time
   that the browser's challenge has left, counted when the line prints, for the app's countdown. `tries_left` is 3, 2
   or 1. `last` is null on the first `code` line, `wrong` on a line after an entry that didn't match, and `unreadable`
   on a line after an entry that isn't a code at all. The app writes the code as the owner typed it, and the run reads
   it by spec/pairing.md's "Reading a typed code", so an unreadable entry counts no try and leaves `tries_left` as it
   was. The 3rd entry that doesn't match ends the run at the stop `codes-mismatch`.
5. After a matching code, the signer's own approval is the touch, so its window describes the sign-in in the
   decoder's words. `signed` says that the browser has its token, and the app shows that the browser is signed in.
   The run then keeps listening until 300 seconds after it opened the browser, because a 2nd browser that comes with
   the same state may hold the session (spec/signin.md, "Getting a challenge", step 3.3). A repeat of the request that
   the run acted on, the same query that a browser sends when it fetches 1 navigation twice, is the same browser, gets
   the same answer, and is no 2nd browser, before the token or after it (step 3). `done` comes when that
   window ends, or when the app closes stdin or sends SIGTERM, whichever is first. `another_browser` is true when such
   a browser came, and the app then says that another browser may hold a Console session.
6. `stop` carries `"stop": ID` with `origin` and `path`, at exit 1. `origin` is null on a stop that comes before the
   run has read a Console origin from the verified head. `path` is always a string, from `--path` or `/`. A close or SIGTERM after `signed` is `done`, not a
   stop. The ids are:
   - `refused`: the Console turned a browser away (spec/signin.md, "Getting a challenge", step 3.1).
   - `two-browsers`: 2 browsers came with the same state and different challenges before the token, and the run
     signed nothing (the same section, step 3.2).
   - `codes-mismatch`: 3 entries didn't match (rule 4).
   - `console-moved`: the verified head that the device holds before the touch names another `console_url`, so the
     run signed nothing.
   - `declined`: a `no` to `new-origin`, or the signer's own no to its approval.
   - `timeout`: no browser came within 300 seconds.
   - `cancelled`: the app closed stdin or sent SIGTERM before the touch. The run closed its listener and signed
     nothing.
   - `other`: any other end, whose `tlmaccess:` line on stderr says why.
7. The examples in this section are real output, because a test of the CLI compares each to what `tlmaccess console --json`
   prints, from the build of this form on (#910).

## `tlmaccess signin add PROVIDER --begin --json`, `tlmaccess signin add --finish --app-code-stdin --json`, `tlmaccess signin remove --method-id ID --json` and `tlmaccess signin providers off|on --json`

These change the account's sign-in methods (spec/signin.md, "The sign-in method change document"), for the Tilism Access
app's Sign-in methods section. The Mac app runs each as a child process, and the iPhone app runs each in a call
(`TilismCall`), where the admin key signs through the call's callback with `--key admin`. None asks a question. The
signer's approval is the 1 yes of each change, and its window describes the signed document in the decoder's words,
which show what spec/signin.md's "Signing the document" says a device shows. The terminal's `tlmaccess signin add
PROVIDER`, `tlmaccess signin remove` and `tlmaccess signin providers off|on` run the same steps behind a y/N, and a call
refuses them at exit 2. An add is 2 runs, because the owner signs in to the provider in the app's own browser session
between them, and a removal or a switch is 1.

The flags:

- PROVIDER is `google`, `github`, `passkey` or `apple`, and comes only with `--begin`.
- `--begin` starts an add. It keeps what the finish needs in 1 file of the owner state, at mode 0600, which replaces the
  file of an earlier begin, so that only the newest run can finish.
- `--finish` finishes the add that the newest begin started, with the code that the app's session completed with. The
  code is the first line of stdin with `--app-code-stdin` outside a call, and the first line of the file at PATH with
  `--app-code-file PATH` in a call, which has no stdin, as `device add --json` takes its pairing code. Each flag is exit 2
  in the other setting. The line is at most 64 bytes before its line ending, and the code is in the challenge grammar of
  spec/signin.md. PATH is held to the checks of `device add --json`'s PATH: an absolute path, opened without following a
  symbolic link, a regular file owned by the user that Tilism Access runs as, with no permission bit for its group or for
  others. Tilism Access never writes, moves or removes PATH, and the app removes it once the run returns. The code never
  goes on the command line, because a call's `args` can reach a log. The app runs the finish as soon as its session
  completes, because the code lives 60 seconds (spec/signin.md, "The run of an add").
- `--method-id ID` is the `id` of a method that `status --json`'s `sign_in` lists, 32 lower-case hexadecimal digits.
- `off` and `on` turn the provider methods (Google, GitHub and Apple) off or on.

The begin goes in these steps.

1. It holds the flags to their rules before it opens anything. Otherwise it is exit 2.
2. Under the owner lock it follows the head. A head with no `console_url` is the stop `no-console`. A device whose admin
   key signs with no window is the stop `terminal-signer`, and one whose admin key the head doesn't hold is the stop
   `not-admin` (rule 5), so the owner never signs in to a provider for an add that this device can't sign.
3. It draws a change ID and a PKCE verifier, calls `StartMethodAdd` under a call token of its read key, and writes the
   file.
4. It prints `url`, the console's `/signin/app` with `client`, `purpose=add`, `code_challenge`, `tenant` and `run`, in
   that order. `client` is `iphone` in a call and `mac` outside one. The app opens `url` exactly as printed, in a
   session whose callback is `tlmaccess://signin/callback`, and never shows or logs it.

The finish goes in these steps.

1. It holds the flags to their rules, reads the code and holds it to its grammar before it opens the owner state.
   Otherwise it is exit 2, and the file of the begin is kept.
2. Under the owner lock it follows the head, takes the stops `terminal-signer` and `not-admin` as the begin does, and
   reads the file of the begin and removes it before any call, so that a run is redeemed at most once. No file, and a
   file that the begin of another tenant made, is the stop `start-again`.
3. It calls `FinishMethodAdd` with the run, the code and the verifier. A run that the coordination service doesn't hold,
   a code that is not the run's live code, and a call that got no answer are the stop `start-again`, and it never calls
   `FinishMethodAdd` for that run again.
4. It builds the add from the record alone, with the omission rule applied, and a record for another provider than the
   begin's is the stop `bad-record`. It signs with an admin key of the verified head, or ends at the stop `not-admin`,
   and applies the change (rule 6).

The removal follows the head, reads the account's methods with `ListSignInMethods`, builds the `remove` from the method
whose `id` is ID, or ends at the stop `not-listed`, and signs and applies it as the finish does. The switch builds
`disable-providers` for `off` and `enable-providers` for `on`, and signs and applies it the same way. Both take the
stops `terminal-signer` and `not-admin` before they sign.

The document of a begin:

```json
{"v": 1, "url": "https://console.example.com/signin/app?client=mac&purpose=add&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&tenant=123e4567-e89b-42d3-a456-426614174000&run=Zm9vYmFyYmF6cXV4cXV1eGNvcmdlZ3JhdWx0Z2FycGx", "stop": null}
```

The document of a finish, a removal or a switch that applied, and of one that the coordination service refused:

```json
{"v": 1, "end": "applied", "stop": null}
```

```json
{"v": 1, "end": null, "stop": "method"}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and so is a new stop. A reader refuses
   a `v` that it doesn't know. Every key is always present.
2. In the begin's document exactly 1 of `url` and `stop` is null, and in the others exactly 1 of `end` and `stop`.
   `end` is only ever `applied`.
3. Exit 0 prints `url` or `applied`, and exit 3 prints a stop and its 1 `tlmaccess:` line on stderr. Exit 2 is a flag that
   breaks its rule and prints nothing on stdout. Exit 75 and 77 are as for `pending --json` (its rule 9). Any other exit
   prints nothing on stdout and 1 `tlmaccess:` line on stderr, and comes only before the run signed anything, so nothing
   changed. Every end after the signature is a document.
4. No key, `tlmaccess:` line or log holds the code, the verifier or a signature. The run's ID is only in `url`, which the
   coordination service's page needs, and a process that reads it gets a code that it can't redeem without the
   verifier, which never leaves Tilism Access (spec/signin.md, "The run of an add"). The change ID is no secret, and no
   key holds it because the app has no use for it.
5. The stops are these, and a reader takes a stop that it doesn't know as `unknown`.
   - `no-console` (begin): the verified head names no Console.
   - `terminal-signer`: outside a call, this device's admin key is not signed for by the Tilism Access app's helper, so
     it signs with no window that shows the change, and the form signs nothing. The app tells the owner to run the
     terminal's command.
   - `busy` (begin): the account has 16 adds under way or 64 sign-in methods (`resource_exhausted`).
   - `not-offered` (begin): this coordination service doesn't add `apple` yet (`failed_precondition`).
   - `start-again` (finish): no run of this device can finish with this code, and nothing was added.
   - `bad-record` (finish): the coordination service answered a method of another provider, so nothing was signed.
   - `not-listed` (removal): the account lists no method with `id` ID now.
   - `not-admin`: the verified head doesn't hold this device's admin key, so nothing was signed.
   - `not-signed`: the signer didn't sign, by the owner's no or its own failure, which its answers don't tell apart
     (#1203). Nothing changed.
   - `method` (`REFUSAL_METHOD`): the coordination service's record doesn't match what this device signed, or another
     account holds the method. Nothing changed.
   - `clock` (`REFUSAL_EXPIRED`, `REFUSAL_WINDOW`): this device's clock and the coordination service's differ by more
     than 5 minutes.
   - `untrusted-key` (`REFUSAL_UNTRUSTED_KEY`): the coordination service doesn't hold this device's key as an admin key
     of the account.
   - `full` (finish, `resource_exhausted`): the add would give the account a 65th method.
   - `refused`: any other refusal, `REFUSAL_SPENT` and `REFUSAL_SCOPE` included, whose `tlmaccess:` line on stderr says
     why. Nothing changed.
   - `unknown`: the change was signed and sent, and no answer that says whether it applied came, the resend's included,
     so the app reads `status --json`'s `sign_in` for what the account holds.
6. A change is sent with `ApplyMethodChange` under a call token of the read key. A send that gets no answer is resent
   once with the same bytes, because its change ID makes the second apply harmless: a change that the first send
   applied answers `UPLOAD_VERDICT_DUPLICATE` (spec/proto.md, "Sign-in method changes"), which is `applied`. A run
   never signs twice.
7. A rerun is a new run. A begin again starts a new run, a finish again ends at `start-again`, a removal of a removed
   method ends at `not-listed`, and a switch to the state the account has already applies and changes nothing
   (spec/signin.md, "Checking the document", step 6(c)).
8. The examples in this section are real output, because a test of the CLI compares each to what the forms print.

## `tlmaccess console move URL --json [--recovery LABEL] [--recovery-key FILE] [--recovery-passphrase-file PATH] [--confirm-move HASH]`

This moves the account's Console to URL, for the Mac app's Move (access-apps#483), from #1714. It publishes the policy that
follows the head with `console_url` set to URL and nothing else changed (spec/policydoc.md, "The console's origin"), and a
policy that moves the console needs the signature of a recovery key of the head as well as the head's threshold (its
"Recovery keys"). The Mac app runs it as a child process, and it is also marked to run in a call. The terminal's form,
`tlmaccess console move URL`, shows the same keys and asks y/N where this form stops at `confirm-move`. The app passes `--`
before URL, so that no URL is read as a flag.

The run goes in these steps.

1. It holds the flags to their rules before it opens anything: 1 URL, which is a `console_url` in its 1 spelling, so
   `https://Console.example.com` is refused, each flag at most once, and HASH as `sha256:` and 64 lower-case hexadecimal
   digits. `--confirm-move` without `--json` is exit 2, and so is the form without `--json` in a call. In a call,
   `--recovery-key FILE` and `--recovery-passphrase-file PATH` come together, both as absolute paths, and either without
   the other is exit 2, as is `--recovery-passphrase-file` outside a call. In a call both are required, so a call with
   neither is exit 2 and never takes step 5's recovery key file that this device records. PATH is held to the checks of
   `device add --json`'s PATH: opened without following a symbolic link, a regular file owned by the user that Tilism
   Access runs as, with no permission bit for its group or for others. Its bytes as they are, with no line ending
   stripped, are the passphrase, which is UTF-8 of 1 to 1,024 bytes with no NUL, or the run is exit 2. Tilism Access
   reads PATH and removes it before it opens anything else, so the app writes a fresh one for each run. The passphrase
   never goes on the command line, because a call's `args` can reach a log.
2. Under the owner lock it follows the head, as `tlmaccess publish` does. A state that never published, a pair that an
   earlier run kept, which is the `console-pair-first` stop, a head that has lapsed and a head whose `admin_threshold` is
   above 1 end the run before anything is signed, because co-signing is not built (spec/signer.md, #801). A URL that is
   the head's `console_url` signs nothing and is exit 0 with `policy` null.
3. It compiles the policy, which must differ from the head in `console_url` alone, so staged keys, a raised threshold or
   an edit of policy.yaml end the run before anything is signed, and the owner publishes those first.
4. Under a head that holds a recovery key, it lists each key of the policy that a recovery today would not keep, which
   the recovery key's signature keeps (spec/signer.md, step 2 of "What is kept"), and the run with no `--confirm-move`,
   or with a HASH that is not the one of this policy and list, stops at `confirm-move` with `confirm_move` set to the
   fresh hash and `keeps` set to that list. The app shows the owner `keeps` and the move, and on the owner's yes runs the
   form again with `--confirm-move` set to `confirm_move`. HASH is over the policy with no `expires`, which each run sets
   from its own clock, and over the list, so the rerun's policy of the same move on the same head matches, and a head
   that moved or a list that changed stops again with a new hash and signs nothing. `chain_reached` is the lowest
   version that the coordination service served when the chain reached no base, and a recovery then keeps only this
   device's keys, and null when a base was found.
5. On a matching HASH the recovery key signs the policy: `--recovery LABEL` names it by its label in the head, and
   `--recovery-key FILE` names its file, as `init --recover --key FILE` takes one, in a call and outside one. With
   neither, it is the first recovery key of the head whose file this device records. Outside a call a file is asked its
   passphrase through the `SSH_ASKPASS` program with the prompt `Enter passphrase for recovery key LABEL (PATH): `, up to
   3 times, and in a call the passphrase is PATH's. A key that is not a recovery key of the head, or not the one that
   LABEL names, is the stop `other-key`, a passphrase that does not open the file, PATH's or 3 wrong answers, is the stop
   `not-signed`, and a file that is gone is the stop `other`. Each ends the run before the admin key is asked, so nothing
   is signed or kept.
6. The admin key then signs through its helper's approval, or in a call through the call's callback with `--key admin`,
   as in `publish --json`, the pair is kept with both signatures, and it is sent. A pair whose upload fails stays kept,
   and the next `publish --json` or `tlmaccess publish` sends it with no new approval, as a move and as this device's.

The document of the run that stops for the owner's yes, on the device `mac`, whose head added the admin key `spare` after
the chain's base:

```json
{
  "v": 1,
  "from": "https://console.example.com",
  "to": "https://console2.example.com",
  "policy": null,
  "confirm_move": "sha256:5f0b2a14a6c0b0b2b5d6e0f0d68e4b8f4e3f7d7c4b4f0a3a9b6c2e1d0c9b8a7f",
  "keeps": [{"role": "admin", "name": "spare", "fingerprint": "SHA256:tzYM0qXEnYSluFPRX8nQaJFLs1hbRlsk+7p4f0k/1xA"}],
  "chain_reached": null,
  "stop": "confirm-move"
}
```

The document of the rerun with that `--confirm-move`, once the coordination service holds the move:

```json
{
  "v": 1,
  "from": "https://console.example.com",
  "to": "https://console2.example.com",
  "policy": {"version": 8, "hash": "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658"},
  "confirm_move": null,
  "keeps": [],
  "chain_reached": null,
  "stop": null
}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and so is a new `stop` id. A reader
   refuses a `v` that it doesn't know. Every key is always present, and `keeps` is `[]` when empty.
2. `from` is the `console_url` of the head that the run followed, and null when it has none or the run ended before it
   followed one. `to` is URL. `policy` is the version and hash of the policy that the coordination service holds once it
   took the move, spelled as in `status --json`, and null when the run published nothing. `keeps` is each key that the
   recovery key's signature keeps, in the policy's order, as `role` (`admin`, `read`, `agent` or `break-glass`), `name`,
   which is the key's label, the device of a read key or the agent, and null for a break-glass key, and `fingerprint`,
   its SHA256 fingerprint. `confirm_move`, `keeps` and `chain_reached` are filled only at `confirm-move`.
3. Exit 0 is a move that the coordination service holds, or a URL that the head names already, and exit 1 is a stop,
   and both print the document, the stop's with 1 `tlmaccess:` line on stderr that says why. Exit 2 is a flag that breaks its
   rule (step 1), and exit 75 and 77 are as for `pending --json`, and they print nothing on stdout. `stop` is null at
   exit 0 and 1 of these ids at exit 1:
   - `confirm-move`: the owner has not approved the keys that the recovery key's signature keeps, or HASH was for
     another policy or list (step 4).
   - `console-pair-first`: a signed pair waits, which `publish --json` sends or `tlmaccess change cancel` drops first.
   - `declined`: the owner's no at the helper's approval.
   - `other-key`: the recovery key that would sign is not a recovery key of the head, or not the one that `--recovery`
     names (step 5).
   - `not-signed`: the recovery key's file did not open with the passphrase given, PATH's in a call or 3 wrong answers
     outside one (step 5).
   - `other`: any other end, whose `tlmaccess:` line says why.
4. Nothing is signed before the stops of steps 1 to 5, so a rerun after any of them starts over. A stop after the admin
   key signed leaves the pair kept with both signatures, which `status --json`'s `kept_change` names.
5. It never holds a passphrase, a private key or a token.
6. The examples in this section are real output, because a test of the CLI compares each to what `console move --json`
   prints, from the build of this form on (#1714).

## `tlmaccess ca host SERVER --json [--no-tpm]`

This makes SERVER, a server that `host add` or `host join` added, the routine CA that signs the agents' certificates, with the
CA key and relay key of its latest verified report, for the apps' move of the CA to one of the owner's servers (access-apps#559).
The Mac app runs it as a child process, and the iPhone app runs it in a call (`TilismCall`), where the admin key signs through the
call's callback with `--key admin`, as in `publish --json`'s step 5. It asks no question: the helper's prompt, rendered from the
decoder's diff, which names the new routine CA and the one that it replaces, is the owner's 1 approval of the whole move. A call
runs only this form. The terminal's `tlmaccess ca host SERVER` asks y/N where this form does not, and `--no-tpm` is the owner's
yes to a CA key that the server keeps in a file that only the CA's own user reads, which the app gives only after it showed
that. The app lists a server for this move only when `status --json` says that its newest verified report carries a CA key that
this command would take.

The run goes in these steps.

1. It holds the flags to their rules before it opens anything: 1 SERVER, which is a host name in lower case, and `--json`. A
   call without `--json` is exit 2, and so is any other flag. Nothing is printed on stdout.
2. Under the owner lock it follows the head, as `publish --json` does. An account with no published policy, a head that has
   lapsed and a head that does not name SERVER are the stop `other`, with nothing signed. A signed pair that waits for the
   coordination service or for more of the head's admin keys is the stop `pair-first`: the app has the owner publish or cancel
   it first (`publish --json`, `change cancel`).
3. It holds SERVER to what `ca host` holds it to, with no ssh and no login. This device added SERVER, and the pin of its record
   vouches for SERVER's key, and policy.yaml still names it. SERVER's latest report verifies under the key document that the
   head vouches for, and its `ts` is within 10 minutes of this device's clock on either side, or the stop is `old-report`. The
   report holds a routine CA key and relay key, and neither is a key that `ca uninstall` removed from SERVER or a key that the
   head already holds. A key in a file with no `--no-tpm` ends the run. Each of these ends but `old-report` is the stop `other`,
   whose `tlmaccess:` line says which. A head that names the report's keys on SERVER as its routine CA already is `unchanged` and
   signs nothing.
4. It compiles the policy, which must differ from the head in its routine CA, the CA's operator and its host alone, so a staged
   change, an edit of policy.yaml or a raised threshold is the stop `other-changes`, and the owner publishes those first.
5. The admin key signs the policy, its key list and the grants document of every server, through its helper's approval or the
   call's callback, and they are sent as `publish --json` sends them. The owner's no at the helper is the stop `declined`. A
   pair whose upload fails stays kept, and the next `publish --json` sends it with no new approval.

The document of a move that the coordination service holds:

```json
{
  "v": 1,
  "policy": {"version": 9, "hash": "sha256:0f8a5c3e7d1b4a6c92e0b8d4f6a1c3e5b7d9f0a2c4e6b8d0f1a3c5e7b9d1f3a5"},
  "end": null,
  "confirm_move": null,
  "warnings": [],
  "grants": [],
  "grants_more": 0,
  "stop": null
}
```

The document of a run for a server that the head names as the CA already:

```json
{
  "v": 1,
  "policy": null,
  "end": "unchanged",
  "confirm_move": null,
  "warnings": [],
  "grants": [],
  "grants_more": 0,
  "stop": null
}
```

The document of a run whose server has not reported in 10 minutes:

```json
{
  "v": 1,
  "policy": null,
  "end": null,
  "confirm_move": null,
  "warnings": [],
  "grants": [],
  "grants_more": 0,
  "stop": "old-report"
}
```

The rules, each of which holds for version 1 of this document and of `ca managed --json`'s:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and so is a new `stop` id or `end`. A reader
   refuses a `v` that it doesn't know. Every key is always present, and each list is `[]` when empty.
2. `policy` is the version and hash of the policy that the coordination service holds once it took the move, spelled as in
   `status --json`, and null when the run published nothing. `end` is `unchanged` for a CA that the head names already and null
   otherwise. `confirm_move` and `warnings` are filled only at the stop `confirm-move`, and `grants` and `grants_more` only at
   the stop `blocking-grants`, which `ca managed --json` alone gives, so every document of this command has them empty, null and
   0.
3. Exit 0 is a move that the coordination service holds and a CA that the head names already. Exit 1 is a stop, which prints the
   document with `stop` set and 1 `tlmaccess:` line on stderr that says why. Exit 2 is a flag that breaks step 1 and prints nothing on
   stdout. Exit 75 and 77 are as for `pending --json` (its rule 9) and print nothing on stdout. `stop` is null at exit 0 and 1 of
   these ids at exit 1:
   - `confirm-move`: `ca managed --json`'s preview (its step 4).
   - `blocking-grants`: `ca managed --json`'s refusal of grants (its step 2).
   - `hosted-refused`, `hosted-unanswered` and `not-hosted`: `ca managed --json`'s hosted CA that refuses, does not answer or
     does not exist (its steps 3 and 5).
   - `old-report`: SERVER's latest report is more than 10 minutes from this device's clock (step 3).
   - `pair-first`: a signed pair waits on this device (step 2).
   - `other-changes`: the compile differs from the head in more than the CA (step 4).
   - `declined`: the owner's no at the helper's approval (step 5).
   - `other`: any other end, whose `tlmaccess:` line says why.
4. Nothing is signed before the stops of steps 1 to 4, so a rerun after any of them starts over. A stop after the admin key signed
   leaves the pair kept with both signatures, which `status --json`'s `kept_change` names.
5. It never holds a passphrase, a private key or a token.
6. The examples in this section are real output, because a test of the CLI compares each to what `ca host --json` prints, from
   the build of this form on (#559).

## `tlmaccess ca managed --json [--confirm-move HASH]`

This gives the routine CA to Tilism Access's hosted CA, for the apps' move of the CA back to Tilism Access (access-apps#559), and
it is the move that heals a hosted CA that answers `Released` for the account (spec/hostedca.md, rule 5 of "The pending slot").
It runs as `ca host --json` runs, in a child process of the Mac app and in a call of the iPhone app, with no question and the
helper's prompt as the 1 approval, and its document is `ca host --json`'s, with its rules and its exits. Its stops that `ca host
--json` lacks are `confirm-move`, `blocking-grants`, `hosted-refused`, `hosted-unanswered` and `not-hosted`.

The run goes in these steps.

1. It holds the flags to their rules before it opens anything: no argument, `--json`, and `--confirm-move` at most once, only with
   `--json`, and as HASH in the form `sha256:` and 64 lower-case hexadecimal digits, or the run is exit 2.
2. Under the owner lock it follows the head as `ca host --json`'s step 2 does, and it reads policy.yaml. Every grant of the file
   that rule 15 of spec/policydoc.md refuses under a routine CA that the vendor holds is the stop `blocking-grants`, with the
   first 10 in `grants` as `line`, which is its line in policy.yaml, and `message`, which is the finding's words, and the count
   of the rest in `grants_more`. The owner drops them from policy.yaml and publishes first. Nothing is asked of the hosted CA.
3. It refuses a coordination service that this release has no vendor relay key for, or that answers `unimplemented`, as the stop
   `not-hosted`, and a compile that differs from the head in more than the routine CA as the stop `other-changes`, both before the
   hosted CA is asked for a key.
4. The preview. The helper's prompt shows the policy's difference and not what the hosted CA's key can sign under the owner's
   grants, so a head whose grants give an agent a plain shell on a server, which is a routine grant with no command, for an
   agent with no `from` address, and which the hosted CA's key did not open before, ends the run at the stop `confirm-move`. Its
   `warnings` are 1 sentence for each such grant, in the policy's order, and `confirm_move` is the hash of the head and those
   sentences. The app shows the owner `warnings`, and on the owner's yes runs the form again with `--confirm-move` set to
   `confirm_move`. A head that moved or a list that changed gives another hash, so a yes covers only what the owner saw. A head
   with no such grant never stops here, and `--confirm-move` is not read for it. The hosted CA is not asked before the owner's yes.
5. It asks the hosted CA for a key under the head's own admin keys and threshold, and checks the answer under the vendor relay
   key that this release carries (spec/hostedca.md, "Where a binding runs"). A hosted CA that refuses the account is the stop
   `hosted-refused`, and one that does not answer in the 330 seconds that the coordination service keeps the job is
   `hosted-unanswered`, which the owner can run again. A call has a time limit, and the form gives up at 5 seconds before it (or
   at a fifth of the time left, when less than 25 seconds are left), so a hosted CA that is still silent then is also
   `hosted-unanswered`, and the document is written within the limit. A binding that fails its check, or a head whose admin keys moved while the
   hosted CA made its key, is the stop `other`.
6. The admin key signs and sends the policy as `ca host --json`'s step 5 says. A run that ends after step 5 and before the policy
   is held, by the owner's no or by a failure, leaves a key in the hosted CA's pending slot, where it signs nothing and is
   destroyed within 24 hours.

The document of the run that stops for the owner's yes, for a head whose grant gives `bot` a plain shell as `deploy` on `web1`:

```json
{
  "v": 1,
  "policy": null,
  "end": null,
  "confirm_move": "sha256:6b0d3f5a7c9e1b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b8d0f2a4c6e8b0d",
  "warnings": ["The grant to \"bot\" as \"deploy\" on \"web1\" opens a plain shell, so Tilism Access's hosted CA can sign a certificate that turns on a terminal as that account. A command on the grant, or a from address on the agent, bounds it."],
  "grants": [],
  "grants_more": 0,
  "stop": "confirm-move"
}
```

The document of the run that policy.yaml's grants refuse:

```json
{
  "v": 1,
  "policy": null,
  "end": null,
  "confirm_move": null,
  "warnings": [],
  "grants": [
    {"line": 9, "message": "grants[0].ttl_s: policydoc: breaks a rule of the format: 7200, and the routine CA is run by the vendor, whose certificates last at most 3600 (Invalid)"},
    {"line": 10, "message": "grants[1].as: policydoc: breaks a rule of the format: \"ops\" gives the account \"ops\", which reaches root (role \"ops\" has sudo), and the routine CA is run by the vendor (Invalid)"}
  ],
  "grants_more": 0,
  "stop": "blocking-grants"
}
```

The document of the move that the coordination service holds is `ca host --json`'s first example. The rules of this section are
those of `ca host --json`, and these:

1. `hosted-refused` is the hosted CA's own refusal of the bind (spec/hostedca.md, "The pending slot", rule 1), which it gives only
   for an anchor that no tenant has, and a move is never `unchanged`, because each run asks for a new key.
2. The examples in this section are real output, because a test of the CLI compares each to what `ca managed --json` prints, from
   the build of this form on (#559).

## `tlmaccess audit --json`, `tlmaccess audit dismiss ID` and `tlmaccess audit restart`

This is what the owner device's check of the coordinator's activity log found, for a program that shows it, such as the
Tilism Access app. The check is spec/auditlog.md, "What an owner's device checks". It shows and never acts: nothing that it
finds is refused or revoked, and it decides nothing from the coordinator's word, because it verifies every head, row and
report that it reads. The app shows this document and reimplements no verdict, so that the app and the CLI cannot disagree.
The document names verdicts and the app words them itself (auditlog.md 95). Everything in this section is from the build of
`tlmaccess audit` (#1347).

There are 3 commands.

- `tlmaccess audit [--json]` runs 1 check, which is a run of "A run" in auditlog.md, under the owner lock, and then prints what
  the device holds. With `--json` it prints the document below. Without it the command prints the same facts in sentences,
  which the app never reads. The run takes the device's clock, the coordinator's answers and the device's own audit state
  and nothing else, and it calls only read procedures.
- `tlmaccess audit dismiss ID` removes the open group that ID names, which `open` or `overflow` gave (rules 8 and 12), so that
  the next document no longer lists it. It is not `tlmaccess check --dismiss`, which hides a warning of policy.yaml in the file
  `dismissed.json` and is another command with another file, so the app never sends one for the other. It needs no network
  and no key.
- `tlmaccess audit restart` is the restart of auditlog.md, "The chain check", step 6. In 1 action it drops the held head,
  reads the log as step 2 of "A run" does, sets the start and lists the gap, and it keeps everything else that the device
  holds, so it is not a first check. It runs only while a refusal stands (rule 5). It sets the bound of every key that the
  device has seen dropped to 0 (rule 15).

`dismiss` and `restart` have no document to print, so they take no `--json`, and a run that gives it is exit 2. The app reads
their outcome from the exit and then runs `tlmaccess audit --json`. Their stdout, at exit 0, is 1 line for a terminal, which the
app ignores.

The full document, from a device whose policy lists the hosts `s1`, `s2`, `s3` and `s4`, and whose check has the groups that
the kinds of rule 9 can give while the check is complete (a refusal and a clock alarm are the next 2 examples):

```json
{
  "v": 1,
  "read_at": "2027-01-15T08:00:00Z",
  "completed_at": "2027-01-15T08:00:00Z",
  "not_checked": null,
  "seen": {"outside_tilism": 2},
  "hosts": [
    {"host": "\"s1\"", "verdict": "covered", "why": null, "since": null, "clock_ahead": false, "pending": 1},
    {"host": "\"s2\"", "verdict": "not-covered", "why": "stale", "since": "2027-01-13T22:00:00Z", "clock_ahead": false, "pending": 0},
    {"host": "\"s3\"", "verdict": "not-checkable", "why": null, "since": null, "clock_ahead": true, "pending": 0},
    {"host": "\"s4\"", "verdict": "not-covered", "why": "reused-numbers", "since": "2027-01-13T20:00:00Z", "clock_ahead": false, "pending": 0}
  ],
  "open": [
    {
      "id": "a-28dcb41dbcad4af804cebc78b3b99e38", "kind": "gap", "tier": null, "host": null, "day": "2026-11-20", "count": 1,
      "entries": [{"at": "2026-11-20T10:00:00Z", "to": "2026-12-10T09:00:00Z"}]
    },
    {
      "id": "a-bbf291ee6888cdd3a1a98666da72b26c", "kind": "not-covered-run", "tier": "unverified", "host": "\"s1\"", "day": "2026-12-01", "count": 1,
      "entries": [{"report_key": "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI", "seq_from": 12, "seq_to": 14, "at": "2026-12-01T03:00:00Z", "to": "2026-12-01T09:00:00Z"}]
    },
    {
      "id": "a-8ae319cbfd7723381c2541aaafeba280", "kind": "not-covered-period", "tier": null, "host": "\"s1\"", "day": "2027-01-05", "count": 1,
      "entries": [{"at": "2027-01-05T01:00:00Z", "to": "2027-01-06T10:00:00Z"}]
    },
    {
      "id": "a-bc9155f7e8cae9a360e8c0114f72b412", "kind": "row-unverifiable", "tier": "unverified", "host": null, "day": "2027-01-08", "count": 1,
      "entries": [{"key_id": "\"agent-m\"", "serial": "17", "at": "2027-01-08T11:00:00Z", "reason": "key"}]
    },
    {
      "id": "a-996c724eb5b20e612cdc25e478108f90", "kind": "withheld", "tier": "alarm", "host": "\"s2\"", "day": "2027-01-12", "count": 1,
      "entries": [
        {
          "report_key": "SHA256:Gctq16L4fFP6ccALbz70EyPoBlPiKWszsuPZxUa22nw", "seq_from": 43, "seq_to": 43, "at": "2027-01-12T03:00:00Z", "to": "2027-01-12T05:00:00Z",
          "late": [{"account": "\"deploy\"", "key_id": "\"agent-m-3\"", "at": "2027-01-12T03:30:00Z", "tier": "alarm", "reason": null}]
        }
      ]
    },
    {
      "id": "a-53dea190b5fc335effb6edc374fe2e73", "kind": "reused-numbers", "tier": "alarm", "host": "\"s4\"", "day": "2027-01-13", "count": 1,
      "entries": [{"at": "2027-01-13T20:00:00Z"}]
    },
    {
      "id": "a-48edfe20d032547954e4da9d599f83b6", "kind": "lost-login", "tier": "alarm", "host": "\"s1\"", "day": "2027-01-14", "count": 1,
      "entries": [{"report_key": "SHA256:0hb3T8dKVMXYseWVErce3LwfWKZeXmgf8IshVts4ABY", "seq_from": 57, "seq_to": 57, "at": "2027-01-14T06:00:00Z", "to": "2027-01-14T10:00:00Z"}]
    },
    {
      "id": "a-85599c0ec7763e3001e28dccc9fb46e6", "kind": "login-alarm", "tier": "alarm", "host": "\"s1\"", "day": "2027-01-14", "count": 1,
      "entries": [{"account": "\"deploy\"", "key_id": "\"agent-m-7\"", "at": "2027-01-14T23:58:00Z"}]
    },
    {
      "id": "a-e5fcf27073d6c5ab77bc12dcd62c2f2b", "kind": "login-unverified", "tier": "unverified", "host": "\"s1\"", "day": "2027-01-14", "count": 3,
      "entries": [
        {"account": "\"deploy\"", "key_id": "\"agent-m-7\"", "at": "2027-01-14T01:10:00Z", "reason": "before-start"},
        {"account": "\"root\"", "key_id": "\"agent-m-9\"", "at": "2027-01-14T01:12:00Z", "reason": "row-dropped"},
        {"account": "\"deploy\"", "key_id": "\"agent-m\"", "at": "2027-01-14T01:15:00Z", "reason": "not-tied"}
      ]
    },
    {
      "id": "a-8b9e938c9ab3055110c6a13f75550917", "kind": "row-alarm", "tier": "alarm", "host": null, "day": "2027-01-14", "count": 1,
      "entries": [{"key_id": "\"agent-m\"", "serial": "4096", "at": "2027-01-14T12:00:00Z", "reason": "lifetime"}]
    },
    {
      "id": "a-b76deb5b5ea37876cd9e7703d5089316", "kind": "drop-notice", "tier": "notice", "host": null, "day": "2027-01-14", "count": 1,
      "entries": [{"at": "2027-01-14T15:30:00Z"}]
    },
    {
      "id": "a-ed45f94e5834caf931427a98ba760cf9", "kind": "drop-alarm", "tier": "alarm", "host": null, "day": "2027-01-14", "count": 1,
      "entries": [{"at": "2027-01-14T16:00:00Z"}]
    }
  ],
  "overflow": null
}
```

The document of a check that found nothing to list, on a device whose policy lists no host:

```json
{"v": 1, "read_at": "2027-01-15T08:00:00Z", "completed_at": "2027-01-15T08:00:00Z", "not_checked": null, "seen": {"outside_tilism": 0}, "hosts": [], "open": [], "overflow": null}
```

The document of a run whose chain check ended in a refusal, when the held head's `ts` is 2027-01-14T19:59:30Z and the owner is
offered the restart:

```json
{
  "v": 1,
  "read_at": "2027-01-15T08:00:00Z",
  "completed_at": "2027-01-14T20:00:00Z",
  "not_checked": {"since": "2027-01-14T19:59:30Z", "why": "refusal"},
  "seen": {"outside_tilism": 0},
  "hosts": [{"host": "\"s1\"", "verdict": "covered", "why": null, "since": null, "clock_ahead": false, "pending": 0}],
  "open": [
    {
      "id": "a-c1e2f0bdada7323dd5632ca594f499f1", "kind": "refusal", "tier": null, "host": null, "day": "2027-01-15", "count": 1,
      "entries": [{"at": "2027-01-15T08:00:00Z", "since": "2027-01-14T19:59:30Z"}]
    }
  ],
  "overflow": null
}
```

The document of a run that ended early, because the coordinator's head was 30 minutes past the device's clock, after a run that
completed at 2027-01-14T20:00:00Z:

```json
{
  "v": 1,
  "read_at": "2027-01-15T08:00:00Z",
  "completed_at": "2027-01-14T20:00:00Z",
  "not_checked": {"since": "2027-01-14T20:00:00Z", "why": "ended"},
  "seen": {"outside_tilism": 0},
  "hosts": [{"host": "\"s1\"", "verdict": "covered", "why": null, "since": null, "clock_ahead": false, "pending": 0}],
  "open": [
    {
      "id": "a-da71829c5c694f84a1fb206d49b88993", "kind": "clock", "tier": "alarm", "host": null, "day": "2027-01-15", "count": 1,
      "entries": [{"at": "2027-01-15T08:30:00Z"}]
    }
  ],
  "overflow": null
}
```

The document of the first run of a device, which ended early because the coordinator did not answer and so has no run that
completed:

```json
{"v": 1, "read_at": "2027-01-15T08:00:00Z", "completed_at": null, "not_checked": {"since": null, "why": "ended"}, "seen": {"outside_tilism": 0}, "hosts": [], "open": [], "overflow": null}
```

The rules, each of which holds for version 1:

1. `v` is 1, any change to a key, a type or a meaning of version 1 is version 2, and a reader refuses a `v` that it doesn't know.
2. Every key is always present, every list is `[]` when empty, and every entry of a group has every member that its kind gives in rules 9 and 10. A reader shows a `kind`, a `verdict`, a `why`, a `tier` or a `reason` that it doesn't know as one that it can't name, and never as clean.
3. A time is RFC 3339 and UTC to the second. A time that the log gives in microseconds, such as a head's `ts`, is cut to the second and never rounded up. `day` is a UTC date, `YYYY-MM-DD`.
4. `host` (here and in `hosts`), `account` and `key_id` are exactly the quoted text of the host's or the coordinator's own words (a Go-quoted string), and a reader shows them as they are and never unquotes them. The other text is a plain JSON string, because each is in a grammar with no character to escape: `serial` is a decimal string, `report_key` is the `SHA256:` fingerprint that `ssh-keygen -l` prints, and `kind`, `tier`, `verdict`, `why` and `reason` are the words of this section.
5. `read_at` is this device's clock when the run ended. `completed_at` is when the last run that completed ended, and null when none has, and a run that ends early leaves it as it was. `not_checked` is null when this run completed and no refusal stands. Otherwise it names the time since which issuances and logins are not checked (auditlog.md, "A run", after step 4, and "The chain check", step 6). `why` is `refusal` while a refusal stands, which is a run whose chain check refused and that no later completed run or restart has cleared, and then `since` is the held head's `ts`, and null when the device holds no head, as for a refused first check, and the owner is offered `tlmaccess audit restart`. `why` is `ended` when this run ended early, which is a coordinator that did not answer, a head that failed its check twice, a head more than 10 minutes past the device's clock, or another read that failed, and then `since` is `completed_at`, and null when none has. A refusal that stands wins over `ended`.
6. `seen.outside_tilism` counts, among the logins of the login reports that this run read, each `LoginID` once that is under a CA that no verified policy version named as a routine CA, which auditlog.md shows as outside Tilism Access with no alarm (step 1 of "The login check"). A login that the check skips, as one under an admin key, a delegation's key or a customer's routine CA, is not counted. The count is no group of `open`, and it is 0 when the run read no report.
7. `hosts` lists each host that step 1 of "A run" read, in the policy's order, so that a host that step 3 adds is listed from the next run, with the verdict of "Coverage", step 1, from the newest verified applied report that the device holds and the device's clock at `read_at`. A run that ended early adds no report. `verdict` is `covered`, `not-checkable` or `not-covered`. `why` is null unless `verdict` is `not-covered`, and then it is `stale` for a newest report over 24 hours old, `lost-proof` for a newest report that lacks `login-proof` after an earlier one had it, `no-report` for a host that has not reported (`GetHostReport` answered `not_found`), and `reused-numbers` for a host that reused report numbers (step 5 of "Coverage"). `since` is where that not-covered period runs from, which is 1 hour before the `ts` of the host's last report with `login-proof` for `stale` and `lost-proof`, the `ts` of its newest report for `stale` when no report had it, and the `ts` of the held report for `reused-numbers`, and it is null for `no-report` and for every other verdict. `clock_ahead` is true when the newest report that this run read was past the device's clock by more than 10 minutes, so that nothing was taken from it, and `verdict` is then the one of the report that the device holds. `pending` is the number of the host's login reports that the device needs, lacks and still waits for ("Coverage", step 3).
8. `open` lists the open groups, which are the groups of 1 host, 1 kind and 1 UTC day that auditlog.md, "The device's state", keeps until the owner dismisses them, in the order in which the groups were made, which is the order that the cap of 4,096 keeps. `id` is `a-` and 32 lower-case hexadecimal digits, the first 32 of the SHA-256 of the group's host name as the policy spells it (empty for none), 1 NUL byte, its kind, 1 NUL byte and its `day`, so that a group has the same `id` whenever it exists, and `tlmaccess audit dismiss` takes it. The app reads it as an opaque name, and the CLI holds an ID to this grammar before it reads the state. `host` is the group's host or null, `day` is the UTC date of the `at` of every entry in it, and `tier` is `alarm`, `unverified`, `notice` or null (rule 9). `count` is the number of the group's entries, and `entries` holds the details of the first 64 of them, in the order that the device listed them, which is ascending report `seq`, then the order of the logins in a report, within 1 run. So `entries` is at most 64 long, and `count` is above its length once the group has more, which the app shows as a count with no detail for the rest.
9. A group has the `kind`, `tier` and entry members of 1 row of this table. Each kind is a spelling of a case that auditlog.md gives, with the lines that give it, and no other kind exists in version 1.

   | `kind` | `tier` | `host` | entry members | auditlog.md |
   |---|---|---|---|---|
   | `login-alarm` | `alarm` | the host | `account`, `key_id`, `at` | 95, 186 |
   | `login-unverified` | `unverified` | the host | `account`, `key_id`, `at`, `reason` | 95, 183, 187 to 189 |
   | `row-alarm` | `alarm` | none | `key_id`, `serial`, `at`, `reason` | 172 to 174 |
   | `row-unverifiable` | `unverified` | none | `key_id`, `serial`, `at`, `reason` | 174 |
   | `withheld` | `alarm` | the host | `report_key`, `seq_from`, `seq_to`, `at`, `to`, `late` | 97, 161 |
   | `not-covered-run` | `unverified` | the host | `report_key`, `seq_from`, `seq_to`, `at`, `to` | 97, 129, 161, 162 |
   | `lost-login` | `alarm` | the host | `report_key`, `seq_from`, `seq_to`, `at`, `to` | 95, 162 |
   | `not-covered-period` | null | the host | `at`, `to` | 127, 158 |
   | `reused-numbers` | `alarm` | the host | `at` | 163 |
   | `clock` | `alarm` | none | `at` | 136 |
   | `gap` | null | none | `at`, `to` | 146, 149 |
   | `refusal` | null | none | `at`, `since` | 144 to 149 |
   | `drop-alarm` | `alarm` | none | `at` | 176 |
   | `drop-notice` | `notice` | none | `at` | 176 |

   An entry that names no host, which is every row's alarm, gap and refusal and the other kinds with host none, is grouped by its kind and day alone. A group with a host never names another.
10. The entry members are these. `account` is the login's `user`, `key_id` is the login's or the row's key ID, and `at` is the login's time, the row's `ts`, the head's `ts` for `clock`, the device's clock for `refusal`, `drop-alarm` and `drop-notice`, the held report's `ts` for `reused-numbers`, and the start of the period, the gap or the run for the kinds that have a `to`. `to` is the end of that period, gap or run. For `gap` it is the new start that the gap sets, and `at` is the `ts` of the held head that it follows, or of the head that a restart dropped. For `withheld` and `not-covered-run` it is the `ts` of the report above the run or of the first applied report that named it, and for the not-covered run of a new host entry (auditlog.md 129) it is the `ts` of the new entry's first report. For `lost-login` it is the `ts` of the report with `lost`. For `not-covered-period` it is the `ts` of the report that made the host covered again. `since` of a `refusal` is the held head's `ts`, and null when the device holds none. `seq_from` and `seq_to` are the first and last `seq` of the missing login reports, as JSON integers, and both are the `seq` of the report with `lost` for `lost-login`. `reason` of a `login-unverified` is the first that holds of `not-tied` for a login with no `cert_fp` that a kept row matches in the rest (step 2), `row-dropped` for a login at or below the host's drop mark, `before-start` for a login too old for the start, and `first-check-row` for a login whose row is a row of the first check at or below its first head, when the login fails the issuance step only because that row failed or fails the account step. `reason` of a `row-alarm` and a `row-unverifiable` is the first that holds of `key` for a row whose `cert_fp` is no key of the agent in its scope, `lifetime` for a row over 86,460 s, and `ahead` for a row whose `ts` is more than 10 minutes past the device's clock.
11. `late` is `[]` when no report of the run has arrived since the run was listed. A report that was listed in a `withheld` run and that a later run reads is judged then, and what the login check lists for its logins goes into that run's entry as an element of `late` and not into a group of its own, so the run keeps its tier `alarm`. An element is `{"account": ..., "key_id": ..., "at": ..., "tier": ..., "reason": ...}`, where `tier` is `alarm` with `reason` null, or `unverified` with a `reason` of `login-unverified`. An entry past the first 64 of its group has no detail, as rule 8 says, and so no `late`.
12. `overflow` is null, or `{"id": "...", "count": N}` once more than 4,096 groups would be open. It is the 1 overflow alarm: `count` is the number of entries that the groups past the cap would have held, and it names no host, account, key ID or time, so that a flood can't push out what was listed first. Its `id` is the one that rule 8 gives for the host none, the kind `overflow` and an empty `day`, `a-2f38017c792a0e2f657a587b55210865`, and `tlmaccess audit dismiss` takes it. The overflow of 12 entries is, in a document:

   ```
   "overflow": {"id": "a-2f38017c792a0e2f657a587b55210865", "count": 12}
   ```
13. `tlmaccess audit --json` exit 0 prints the document, whatever it holds: an alarm, a refusal that stands and a run that ended early are shown and are never a failure of the command, so the app reads `open` and `not_checked` and needs no exit for each. Exit 75 prints nothing on stdout and the lock's `tlmaccess:` line on stderr, which is "another tlmaccess command is changing this machine's setup. Wait for it to finish, then try again.", and means that another tlmaccess command holds the lock and that nothing was done, so the app keeps its last document and tries again. Exit 77 prints nothing on stdout and 1 `tlmaccess:` line on stderr that says that this device's read key is locked and names `tlmaccess key unlock`, and means that nothing was done, so the app keeps its last document, runs `tlmaccess key unlock --json`, and then runs the same command again. Exit 2 prints nothing on stdout and 1 `tlmaccess:` line that names the rule that the flags broke. Any other exit prints nothing on stdout and 1 `tlmaccess:` line, and the device's audit state is as it was. Its causes are a device with no admin key or no published policy, which has nothing to check, and an audit state that can't be read whole or has a version that this build does not read, which the run refuses and never treats as a fresh state, because a fresh state would make its next run a first check.
14. `tlmaccess audit dismiss ID` removes the group that ID names and nothing else, and the entries in it are not listed again unless the check finds them again. ID is `a-` and 32 lower-case hexadecimal digits, and any other spelling, a count of arguments other than 1, and `--json` are exit 2 with 1 `tlmaccess:` line. Exit 0 removes the group. Exit 75 is as in rule 13, and exit 77 does not occur, because the command needs no key. An ID that no open group has, and so that a document of an earlier run named, is exit 1 with 1 `tlmaccess:` line that says that no open group has that ID, and nothing changed, so the app runs `tlmaccess audit --json` again and acts on what it lists.
15. `tlmaccess audit restart` takes no argument and no flag. Exit 0 is a restart whose read completed, which has dropped the held head, set the start and listed a gap, and the next document shows the gap and no `refusal` in `not_checked`. A restart sets the bound of every key that the device has seen dropped to 0, so a row that the device reads after it for such a key fails the issuance check, and the honest rows of a key dropped before the restart, and the logins with their certificates, are listed as alarms that the owner dismisses (auditlog.md 203). Exit 75 and 77 are as in rule 13. Exit 2 is an argument or a flag. Exit 1 prints 1 `tlmaccess:` line and drops no head, and it is a run with no refusal standing, whose line says so and that there is nothing to restart, or a restart that ended early or refused again, whose line says that it ended before it stored anything, and which keeps only the head bytes that a run keeps ("A run", step 2, and "The chain check", step 6). The app offers the restart only while `not_checked` has `why` `refusal`.
16. The command never holds a passphrase, a private key or a token, and the document holds no key and no certificate, only the facts above.
17. The examples in this section are real output, because a test of the CLI compares each `json` example to what `audit --json` prints, from the build of this command on (#1347). The overflow fragment of rule 12 is no document and no test compares it.
