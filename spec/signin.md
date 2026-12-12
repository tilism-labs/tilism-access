# Sign-in documents

An owner's device signs 4 things for sign-in, and the coordinator is the only verifier that acts on them. The console sign-in token opens a console session in 1 browser. The sign-in method change document adds or removes a way to sign in to the console, or turns the provider methods off or on. The sign-up signature proves, when a managed coordinator makes a tenant, that the caller holds each admin key that it anchors the tenant with. The account closure document closes the account, and the coordinator then deletes everything that it holds for the tenant at once. Each is signed with SSHSIG as `sshsig.md` defines it, in its own namespace. A sign-in itself grants nothing: no session can sign, approve, grant, add a device or a server, recover, or close the account.

The first 3 formats are v0.2, so that no device holds an older form when the sign-in flows arrive, and the account closure document is v0.2.1. A coordinator serves the console sign-in token and the console's sessions from v0.2, and the method changes, the sign-up, the sign-in providers, the passkeys and the closure from v0.2.1. The provider `apple` is v0.2.2. It is in the grammar from v0.2.1 so that no format changes then, and a v0.2.1 coordinator MUST NOT store, list or write a method of `apple`, and MUST refuse a `StartMethodAdd` that names `apple` with `failed_precondition` (`proto.md`, "OwnerService refusals"). From v0.2.2 a coordinator holds `apple` to every rule that it holds `google` to. (no vector: the coordinator's store, which the corpus does not hold) The console's pages, and how a session authenticates the console's calls, are the coordinator's own, and this file gives only what every coordinator holds a session to ("What a session may do"). Until v0.2.1 no coordinator accepts a method change, a sign-up or a closure, and `SignUp` answers `unimplemented` (`proto.md`, "Sign-up"). The requirement words and the annotations are used as `README.md` says, and the corpus holds no case of these formats, so every requirement ends with a reason that no vector exists.

## Terms

The console is the coordinator's web page, on a name of its own. Its origin is the `console_url` of the services object of the device's verified policy head (`policydoc.md`), which the owner's admin keys sign, so moving the console is 1 publish and no device is re-pointed by hand. That publish needs the head's admin threshold and, when the head has a recovery key, a recovery key's signature, the first `console_url` of a tenant included (`policydoc.md`, "How many signatures a change needs" and "Recovery keys"). A device whose head has no `console_url` starts no console sign-in, and it never derives an origin from another field. A console session is a session of 1 browser in the console, which the coordinator makes after a sign-in and records with the method or the device-signed token that made it. A sign-in method is a provider identity or a passkey. A provider identity is the pair of a provider, which is `apple`, `github` or `google`, and the provider's stable subject for the person, which is the `sub` of Apple and Google and the numeric user ID of GitHub. A passkey is a WebAuthn credential that the coordinator registered, named by its credential ID and its public key. The provider methods are the 3 providers together. A method's ID is 32 lower-case hexadecimal digits that the coordinator draws at random when it stores the method for a tenant, and it is never a function of the subject or of the credential ID, so that it is no stable pseudonym of the person. `proto.md` carries it as `method_id`, and as the `id` of a listed method.

The run of an add is the provider sign-in or the passkey registration that the owner's device starts to add a method, and in which the coordinator verifies the method and its attributes.

The audience of a document is the audience of `readauth.md`: the tenant, the URL of the coordination service on the `api` name and its pin, in the 1 spelling that `readauth.md` gives. A device writes it from the services object of its verified head, and the coordinator compares it with the audience that it writes itself, byte for byte.

## The console sign-in token

A device of the owner, such as `tlmaccess console` or the Mac app, signs a token with an admin key, and the browser that asked for it presents it to the coordinator. The token carries a challenge that the coordinator gave that browser, so a token works in that browser only, once, and only for 300 seconds after the challenge was made. It also names the console origin that the device opened, so a token made through any other origin is refused.

### How it travels

A token is written as a token of `readauth.md` is, `BASE64URL(D) "." BASE64URL(S)`, by the spelling rules of its section "How a token travels" (the 2 parts, the 1 spelling of each, the cap of 4,096 bytes on `S`, and verifying over the decoded bytes), except that `D` is at most 768 bytes after decoding. Its rules for a header, 1 line of it and the kinds of header, are not taken, because the token travels in no header. `D` is the console claims object and `S` is the armored SSHSIG signature over `D` in the namespace `tlmaccess-console`. The token takes the travel form, the audience and the limits of the document from `readauth.md` because it is a token of that kind that a browser carries instead of a request, so a later change to that form changes both together. The token travels in the fragment of the console's address, as "Getting a challenge" says, and so it reaches no server log and no `Referer` header.

### The console claims object

The document `D` is 1 canonical JSON object with every field required. It holds no other field, and a document that is not canonical, repeats a key, has an unknown or missing key, has a value of the wrong type or breaks a limit is `Malformed`.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `aud` | string | required | Audience, at most 224 bytes | The tenant and the coordination service that the token is for. Absent is refused. |
| `chal` | string | required | Challenge | The challenge that the coordinator gave the browser that presents the token. Absent is refused. |
| `exp` | integer | required | Greater than `iat` by 1 to 300 | The Unix time in seconds at which the token stops being valid, as in a read token. Absent is refused. |
| `iat` | integer | required | Less than `exp` by 1 to 300 | The Unix time in seconds at which the device made the token, as in a read token. Absent is refused. |
| `key` | string | required | Key fingerprint | The fingerprint of the admin key that signed, in the grammar of `readauth.md`. Absent is refused. |
| `path` | string | required | Return path | The console page that the browser opens once it is signed in. Absent is refused. |
| `site` | string | required | Service URL, at most 224 bytes | The console origin that the device opened in step 1 of "Getting a challenge", in the 1 spelling of a service URL in `policydoc.md`. Absent is refused. |

The document has the limits of a call token in `readauth.md`, "Limits of the document", except for its size and its counts: it is at most 768 bytes, and it holds 7 entries and at most 8 values, counting the object itself. A document at the limit of every field is at most 766 bytes, counting an audience and a site of 224 bytes each, both times at 17 bytes, which is a minus sign and 16 digits, and a path of 128. The audience, the key fingerprint and the lifetime have the grammars of `readauth.md`, and so do the numbers. The `console_url` of a policy is at most 224 bytes (`policydoc.md`), so every console can be named in a token.

A challenge is the unpadded base64 of exactly 32 bytes in the URL-safe alphabet of RFC 4648 section 5, in its 1 spelling, so it is 43 characters and the 2 unused bits of its last character are zero.

A return path is 1 to 128 bytes. Its first byte is `/`, and its second byte, when it has one, is neither `/` nor `\`. Every byte is printable ASCII from 0x21 to 0x7E other than `"`, `#` and `\`, so the path names a page of the console's own origin and needs no escape in JSON. A device writes `/` when the owner names no page.

A verifier MUST refuse a document or a claim that breaks any rule of this section with `Malformed`. (no vector: the corpus holds no token, and no open implementation verifies one)

### Getting a challenge

The challenge starts in the browser that will hold the session and reaches the device by a loopback redirect, as RFC 8252 section 7.3 describes for a native app. `CONSOLE` below is the console's origin as "Terms" gives it. A device that runs this flow MUST open the system's default browser, the one that will hold the session, and not a browser of its own, as RFC 8252 section 8.12 advises. (no vector: the device's behaviour, which no corpus case holds)

1. The device makes a state of 32 random bytes, written in the challenge grammar, and listens for HTTP on the address `127.0.0.1` alone, on a port that the system gives it. It opens the browser at `CONSOLE/signin/device?port=P&state=S`, where `P` is the port in decimal and `S` the state.
2. The console reads a request of `/signin/device` whose query is exactly `port=P&state=S` in that spelling. It refuses, and redirects nowhere, a request whose query is not, whose `port` is not a decimal number from 1024 to 65535 written with no leading zero, or whose `state` is not in the challenge grammar. It refuses a request that carries a `Sec-Fetch-Site` header whose value is not `none`, or that is past the bound of its live challenges, with a redirect (303) to exactly `http://127.0.0.1:P/console?state=S&error=refused` and no challenge, so that the device learns that a browser with its state was turned away. Otherwise it makes a challenge of 32 random bytes, binds it to the browser that made the request, and answers with a page that shows the code of the challenge ("The sign-in code") and then navigates the browser to exactly `http://127.0.0.1:P/console?state=S&chal=C`, where `C` is the challenge in its grammar.
3. The device reads a `GET` of `/console` whose query is `state=S&chal=C` or `state=S&error=refused` in that spelling, with `S` equal to its own state byte for byte and `C` in the challenge grammar, as a request with its state. It answers any other request with status 400, and it keeps listening until 300 seconds after step 1. The state is in the address that the device opened, which another user of the machine or malware may read from the process list, and the owner's own browser sends 1 request with the state, a refused one included, unless something holds it back, so a race usually shows as a second one. A browser may send 1 navigation twice, as a preload and then the load it shows, so a request with the state and the same query as the first request with the state is a repeat of it and not a second one. The device MUST answer each repeat exactly as it answers the first request, with the same redirect and token once it has signed and the same status 400 once the sign-in has ended, and MUST NOT count it as a second request, because a repeat carries the challenge that the console bound to 1 browser, and a token for that challenge works only in that browser, and once. A repeat that comes before the device answers the first request waits, and the device answers it when it answers the first request, with the same answer. (no vector: the device's loopback behaviour, which no corpus case holds)
   1. The device acts on the first request with its state when that request has a challenge. A first request with `error=refused` ends the sign-in, the device answers it with status 400 and a page that says the sign-in ended, and it tells the owner that the console refused a browser.
   2. When a second request with its state, one that is not a repeat, comes before the device answers with the token, the device answers both with status 400, discards any signature that it made, and tells the owner that 2 browsers asked for the same sign-in.
   3. When such a request comes after the device answered with the token, the device answers it with status 400 and a page that says the sign-in ended, and tells the owner that another browser may hold the session.
4. The device signs the console claims object for that challenge, with `CONSOLE` as `site`, with an admin key, and answers the request with a redirect (303) to `CONSOLE/signin/device/done#T`, where `T` is the token.
5. The console page reads the token from the fragment, removes the fragment from the browser's history, and presents the token to the coordinator from its own origin, so the browser's binding goes with it.

A device that runs this flow MUST take the console's origin only from the `console_url` of its verified head, and never from a flag, an environment variable or a page, so that what it opens and what `site` names is the console that the owner's keys signed. It reads `console_url` once, at step 1, and that origin is `CONSOLE` for every later step. When the verified head that it holds before the touch has another `console_url`, it ends the sign-in and tells the owner that the console moved, so it never signs for an origin other than the one it opened. (no vector: the device's behaviour, which no corpus case holds) A device that runs this flow MUST act on no request whose state is not its own, so that a challenge of another browser is never signed. (no vector: the device's behaviour, which no corpus case holds) A device that runs this flow MUST read requests as step 3 says, its sub-steps included. (no vector: the device's behaviour, which no corpus case holds)

Before the touch, a device that runs this flow MUST ask for the code as "The sign-in code" says, and show that it signs 1 browser in to the console, with the console's origin, the tenant and the coordination service of `aud`, the return path and the lifetime, so that the owner sees what the touch is for. A device keeps the origin of the last console that it signed a browser in to. When `CONSOLE` differs from it, the device says so before the touch, names both origins, and signs only when the owner confirms the new one, so that a console that a stolen device moved, in a tenant with a threshold of 1 and no recovery key, shows at the owner's next sign-in on every other device, even after the owner removes the stolen key and carries `console_url` forward. A device that has signed no browser in to a console yet treats `CONSOLE` as new in the same way, so a device that joined after a move still asks. (no vector: the device's display, which no corpus case holds) A signer MUST NOT sign in `tlmaccess-console` with a read key, because a read key signs with no prompt. (no vector: a property of the signer, which no corpus case holds)

A console MUST make every refusal of step 2, the one of a `Sec-Fetch-Site` that is not `none` included, so that a page of another site can't start a sign-in in the owner's browser. (no vector: the console's behaviour, which no corpus case holds) A browser sends `none` for an address that the device opened, and it sends no header at all when it is too old to know the header, which the console lets through. A console MUST send a browser to no address other than the ones step 2 gives, so that a sign-in can't be steered to another host. (no vector: the console's behaviour, which no corpus case holds) A console MUST bind each challenge to the browser that it gave it to, so that a token for that challenge is refused in any other browser. (no vector: needs a browser and the coordinator's store) How it binds a challenge, such as by a cookie, is the coordinator's design. A console MUST bound the live challenges that it holds and refuse a request past its bound as step 2 says, so that requests from anywhere can't fill its store, and the device of a turned-away browser hears of it. (no vector: the console's behaviour, which no corpus case holds; the bounds are the coordinator's design, #906)

### The sign-in code

The console shows the owner a code, and the owner types it into the device before the touch, so that the device signs only for the challenge of the browser in front of the owner. The code is a function of the challenge alone, so it changes no format. Its label is fixed, and a change to the code would be a new console flow, because a device and a console have no way to agree on another.

```
code = first 5 bytes of SHA-256(S("tlmaccess-console-code-v1") || S(chal))
```

`chal` is the 32 bytes that the challenge spells. `S` is that of `pairing.md`, "Encoding", and the code is written and shown as `pairing.md`, "The code", writes a code. Every implementation MUST compute the code by this formula and no other. (no vector: the corpus holds no console case, and the example below gives its bytes)

A console MUST show the code of the challenge that it bound to a browser on the page of step 2, before that page navigates to the device, and MUST keep it shown while the navigation is pending, until the device answers. (no vector: the console's behaviour, which no corpus case holds) The sign-in code is neither a pairing code nor a confirmation code of `pairing.md`, so its rule that a console shows neither doesn't apply.

The device checks the code in these steps, once it acts on a request with a challenge (step 3.1 of "Getting a challenge").

1. It asks the owner for the code that the browser shows, and never shows its own.
2. It reads the entry by `pairing.md`'s "Reading a typed code".
3. It compares the entry with the code of the challenge in the request that it acts on, and signs when they are equal.
4. An entry that differs signs nothing and counts 1 try, and the device asks again.
5. At the 3rd entry that differs, the device MUST end the sign-in, answer the request with status 400 and a page that says the sign-in ended, and tell the owner that the codes didn't match.

A device MUST make these steps, and MUST NOT show its own code. (no vector: the device's behaviour, which no corpus case holds)

When another browser's request reached the device first, by any way of holding the owner's browser back, the device holds the code of that browser's challenge, and the owner types the code that their own browser shows, or none, so the device signs nothing. The owner can't sign by clicking through, because the device never shows its code. That holds whether the owner's browser was refused, rate-limited at the console's edge, or kept from the device's port. The second-request rule of step 3 and the refused redirect of step 2 stay as defence in depth.

For the challenge of the example below, the 32 bytes 0x00 to 0x1F, the hash is `26a2f2682a9034113a3ad3799847a53e3351b57f778c43cd51044e039f6734be`, its first 5 bytes are `26a2f2682a`, and the code is `4THF-4T1A`.

### Checking a token

The coordinator checks a token in these steps, in this order, and the first that fails gives its refusal.

1. It reads the token by the rules of "How it travels" and of "The console claims object". Otherwise `Malformed`.
2. The `TENANT` of `aud` names a tenant that it holds, and `aud` equals, byte for byte, the audience that it writes for that tenant and 1 of its coordination services, as step 1 of "What a call holds a token to" in `readauth.md` says. Otherwise `Audience`.
3. `site` equals, byte for byte, the `console_url` of the tenant's stored head, which is the origin that the console serves for that tenant, and the `Origin` header of the request that presents the token equals `site`. Otherwise `Audience`.
4. The time holds by step 3 of the same section of `readauth.md`. Otherwise `Expired` or `NotYetValid`.
5. `chal` names a challenge that the coordinator made at most 300 seconds ago, that it gave the browser presenting the token, and that is not spent, and the coordinator spends it, testing and spending it in 1 atomic step. Otherwise `Challenge`.
6. `key` names an admin key of the tenant, by the rules of the key fingerprint in `readauth.md`. The admin keys are those of the tenant's stored policy head, whether or not it has expired. A tenant with no head has no `console_url`, so step 3 has refused its tokens already. A read key, a delegate key and an agent key are not among them. A key that is no such admin key is `UntrustedKey`, and a key whose fingerprint differs from the claim is `Key`.
7. The signature verifies by `sshsig.md` as 1 signature of a list, in `tlmaccess-console`, with that key as the only trusted key and a need of 1, both checks included. Otherwise the reason that `sshsig.md` gives.

A coordinator MUST run these steps in this order. (no vector: the coordinator implements this, and the corpus holds no token) Step 5 comes before the signature, so that a browser with no live challenge never costs an `ssh-keygen` run. The challenge is spent there, and not after the signature, because only the browser that it was given to can present it, so nobody else can spend it, and a token that fails a later step costs that browser only a new sign-in.

A coordinator MUST make a console session only from a token that passes every step, and MUST record on the session that a device-signed token made it, which admin key signed, the token's `site` and the version of the head that step 6 read. (no vector: the coordinator's sessions, which the corpus does not hold) It MUST end the session at the first of these, so that a stolen session ends by itself and a recovery that drops a lost device ends every session. (no vector: the coordinator's sessions, which the corpus does not hold) A coordinator MAY end a session sooner by a rule of its own, such as an idle time.

1. 43,200 seconds (12 hours) after the earlier of the `iat` of the token that made it and the time at which the coordinator made the session.
2. A head move of the tenant's policy, by whatever path it happens (proto.md, "Candidate documents"), to a version after the one recorded on the session drops any admin key or any read key of the head that it follows, whichever key it is, the key that made the session included. A coordinator that recorded the session after such a move ends it at once. A head drops a key of a role when the head that it follows holds the key in that role and the new head does not, compared by encoding.
3. The session's `site` is no longer the `console_url` of the tenant's stored head, so that a session made through a console that has since moved does not outlast the move.

A session that a provider sign-in or a passkey made comes from no token, and the steps above don't check it. A coordinator MUST open such a session only at the origin of the `console_url` of the found tenant's stored head, or at its own configured console origin when that head names no `console_url` or the tenant has no head, and a sign-in that finishes at any other origin MUST open no session, so that a sign-in at a console that has moved opens nothing there. (no vector: the coordinator's sessions, which the corpus does not hold) It MUST record on such a session its method and the method's ID, and MUST end the session at the first of these: 43,200 seconds after it made the session, as end 1 counts, the console move of end 3, an applied removal of its method, a recovery's included, or for a provider identity an applied `disable-providers` ("Checking the document"), a block of its identity by an owner device (`proto.md`, "Join requests"), and the account's closure ("The account closure document"). (no vector: the coordinator's sessions, which the corpus does not hold) A head move that drops a key, end 2, doesn't end it, because no key made it.

A coordinator answers every refusal of a token with the same result to the page and keeps the reason for its own log, as `readauth.md` says of its tokens. A provider or passkey sign-in page MAY tell its refusals apart by fixed words, because each is about the browser's own state or about an identity that the person has just proved they hold, and none reveals a key check, so none helps a forger. The device-token page keeps the 1 result.

### What a session may do

A console session is no key, so it grants nothing, as the opening of this file says, and changes no sign-in method ("The sign-in method change document"). A console session MUST NOT show or take the code of a host join (hostjoin.md, "The code"), a pairing code (pairing.md, "The code") or a confirmation code (pairing.md, "The confirmation code"). (no vector: the console's behaviour, which no corpus case holds)

A coordinator MUST let a session read only what a read key of the tenant's stored policy head may read through `OwnerService` (proto.md, "Who may call OwnerService"), and nothing else, so that, for example, a session reads an activity event's `detail` as `ListActivity` gives it, and what the sealed `detail` of an audit row holds (auditlog.md, "The row"), which a read key gets only sealed, never reaches a session. (no vector: the coordinator's sessions, which the corpus does not hold) A session MAY also read, through the coordinator's own service, 4 things: its own method, its identity's display fields, its limits, the acts that it may take and the tenant's creation time; the tenant's console sessions, each with its method and its display fields or the admin key that made it, its `site` and when it began, so that it can end one; the tenant's sign-in methods, with the fields that `ListSignInMethods` gives each (proto.md, "Sign-in method changes"); and the admin keys and the read keys of the tenant's stored head. Only the list of sign-in methods shows a provider subject or a credential ID, and none of the 4 shows an IP address. A session reads only its own tenant, so the attributes that it sees are those of methods that it already shares the account with.

A coordinator MUST let every session take the acts of the first list below, MUST let a session that a device-signed token made also take those of the second, and MUST let no session take any other act. (no vector: the coordinator's sessions, which the corpus does not hold)

- Every session: a denial of an agent's request or of an owner change, as `DenyRequest` makes it, and an end of its own session.
- A session that a device-signed token made, also: a cancel of an invite, as `CancelInvite` makes it; a narrowing, as `Narrow` makes it, limited as `Narrow` limits a call whose token a read key signed (proto.md, the paragraph on `Narrow` in "The `OwnerService` service"); posting an owner change (proto.md, "Owner changes"), which grants nothing until an owner device builds the change from its own head, signs it and publishes it; and an end of any other console session of the tenant, which ends access and grants none.

A session that a provider sign-in or a passkey made takes no act of the second list, so that a person who phished a provider sign-in can't narrow an agent, cancel an invite, press the owner's devices with owner changes or sign the owner out. What a session keeps for the console's own pages, such as an item that it dismissed from its view, is not an act, and it MUST NOT change what a device, a host or an agent reads from the coordinator. (no vector: the coordinator's sessions, which the corpus does not hold) A coordinator MUST make a dismissal by a session that a device-signed token made the tenant's, MUST make a dismissal by a provider or passkey session hide the item only in that session's own view, and MUST let no session dismiss an item that says that a server runs a document off the head's chain, which the owner sees at every sign-in. (no vector: the coordinator's sessions, which the corpus does not hold)

A coordinator MUST hold each act except posting and ending a session to what a call token of the `OwnerService` procedure that makes the same change may do when a read key of the tenant's stored policy head signs it (proto.md, "Who may call OwnerService"). (no vector: the coordinator's sessions, which the corpus does not hold) A coordinator MUST record each act in the tenant's activity log with the kind that its `OwnerService` procedure writes, or for posting the kind that proto.md, "Owner changes", gives, with the actor `console`, and with the fingerprint of the admin key that made the session for a session that a device-signed token made, or for a provider or passkey session a `detail` of `by console session `, the session's method, 1 space and the session's public ID. (no vector: the coordinator's sessions, which the corpus does not hold) A coordinator MUST record each provider or passkey sign-in as `ACTIVITY_KIND_SESSION_STARTED` and each end of another session as `ACTIVITY_KIND_SESSION_ENDED` (proto.md, "The `ActivityKind` enum"), and an end of a session's own self only in its own log and never in the tenant's activity log. (no vector: the coordinator's sessions, which the corpus does not hold)

### Example

The values are those of the worked example of `readauth.md`: the same key, tenant, coordination service and time. The console's origin is `https://console.example.com`. The challenge is the 32 bytes 0x00 to 0x1F, which is `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8`, and the path is `/servers`. The document is 356 bytes long, written on 1 line, and its SHA-256 is `f26743b6e0e95063ed8bd616be27bba534d85bf64f4fd362d5e5c9fe3431c31e`.

```
{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","chal":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","exp":1800000300,"iat":1800000000,"key":"SHA256:9gIzsw7roRdNb8iLFq7S4J3YLFNbHhf7Ky5D8v+rHIY","path":"/servers","site":"https://console.example.com"}
```

Its `BASE64URL(D)` is these 475 characters.

```
eyJhdWQiOiIwYjljN2EwZS01ZDQxLTRjMWUtOWEzYi0yZjZkOGUxYzRhNzcgaHR0cHM6Ly9jb29yZGluYXRvci5leGFtcGxlLmNvbTo4NDQzIHNoYTI1NjphYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiIiwiY2hhbCI6IkFBRUNBd1FGQmdjSUNRb0xEQTBPRHhBUkVoTVVGUllYR0JrYUd4d2RIaDgiLCJleHAiOjE4MDAwMDAzMDAsImlhdCI6MTgwMDAwMDAwMCwia2V5IjoiU0hBMjU2OjlnSXpzdzdyb1JkTmI4aUxGcTdTNEozWUxGTmJIaGY3S3k1RDh2K3JISVkiLCJwYXRoIjoiL3NlcnZlcnMiLCJzaXRlIjoiaHR0cHM6Ly9jb25zb2xlLmV4YW1wbGUuY29tIn0
```

## The sign-in method change document

Adding or removing a sign-in method needs 1 signature by an admin key of the owner, made on an owner device, and so does turning the provider methods off or on. A session alone can't do any of these, so a person who stole 1 sign-in method can't add a method of their own and keep access after the owner secures the first, and can't remove the owner's methods to keep the console to themselves. An add starts on the owner's device, which runs the add in its own sheet and signs the method that the coordinator verified there. A removal starts only on an owner device, which signs it, and no session starts one. `OwnerService.ApplyMethodChange` carries the document to the coordinator (`proto.md`, "Sign-in method changes"), and it gives the coordinator the document, 1 signature and the tenant of the call.

### The method change object

The document is 1 canonical JSON object as `canonical-form.md` defines it. The fields that a document holds depend on `op` and `provider`, as the rules below the table say.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `aud` | string | required | Audience, at most 224 bytes | The tenant and the coordination service that the change is for. Absent is refused. |
| `change` | string | required | 32 lower-case hexadecimal digits | The change ID, which the device chooses at random for each change and the coordinator spends once. Absent is refused. |
| `credential` | string | optional | Credential ID | The passkey's credential ID. Present only for a passkey. |
| `email` | string | optional | Email | The email address that the provider verified for the identity. Absent means the device shows none. |
| `exp` | integer | required | Greater than `iat` by 1 to 300 | The Unix time in seconds at which the document stops being valid. Absent is refused. |
| `iat` | integer | required | Less than `exp` by 1 to 300 | The Unix time in seconds at which the device signed the document. Absent is refused. |
| `key_hash` | string | optional | `sha256:` and 64 lower-case hexadecimal digits | The SHA-256 of the passkey's public key, as the COSE_Key bytes that the registration's attested credential data holds. Present only for a passkey. |
| `login` | string | optional | GitHub login | GitHub's login for the identity when the coordinator read it. It is for display only, because a login can be renamed and reused. Absent means the device shows none. |
| `op` | string | required | `add`, `remove`, `disable-providers` or `enable-providers` | What the change does. Absent is refused. |
| `provider` | string | optional | `apple`, `github`, `google` or `passkey` | The kind of method. Present for `add` and `remove` only. |
| `subject` | string | optional | Subject | The provider's stable subject. Present for a provider identity only. |

The fields that each document holds are these, and a document with any other set is `Malformed`.

- `aud`, `change`, `exp`, `iat` and `op` are in every document.
- A document whose `op` is `disable-providers` or `enable-providers` holds no other field.
- A document whose `op` is `add` or `remove` holds `provider`, and then:
  - for `google` or `apple`, `subject`, and `email` when the provider verified one;
  - for `github`, `subject`, and `login` when the coordinator read one;
  - for `passkey`, `credential` and `key_hash`.

The grammars are these.

- A subject of Google or Apple is 1 to 255 bytes of printable ASCII from 0x21 to 0x7E other than `"` and `\`. A subject of GitHub is the decimal user ID, 1 to 20 digits with no leading zero.
- An email is 3 to 254 bytes of printable ASCII from 0x21 to 0x7E other than `"` and `\`, with exactly 1 `@` that is neither its first nor its last byte. An address outside this grammar is left out, and not written another way. This is the omission rule, and the device and the coordinator both apply it.
- A GitHub login is 1 to 39 ASCII letters, digits and hyphens.
- A credential ID is the unpadded base64 of 1 to 1,023 bytes in the URL-safe alphabet of RFC 4648 section 5, in its 1 spelling, so it is 2 to 1,364 characters.
- The audience and the lifetime are those of `readauth.md`.

The document is at most 2,048 bytes, and the caps of `canonical-form.md` for a revocation record hold for the rest. A document at the limit of every field is at most 1,826 bytes for a passkey, 893 bytes for a provider identity and 351 bytes for a toggle of the provider methods, counting an audience of 224 bytes and both times at 17 bytes, a minus sign and 16 digits, since a time is an integer of canonical-form.md and may be negative. A verifier MUST refuse a document that breaks any rule of this section with `Malformed`. (no vector: the corpus holds no method change, and no open implementation verifies one)

An email comes only from what the provider verified. For Google it is the ID token's `email` when its `email_verified` is true, for Apple the ID token's `email` when its `email_verified` is true, which Apple writes as the boolean or as the string `"true"`, and GitHub gives none. Apple may leave an email unverified for an account of Sign in with Apple at Work & School. A name, a label that the requester typed and Apple's unsigned `user` form field never appear in the document.

### The run of an add

The device chooses `change` before it starts the run, and starts the run by `StartMethodAdd`, which names `change`, the kind of the method and the `S256` challenge of a PKCE verifier that only the device holds, authenticated by an admin key or a read key of the tenant's owner devices, as `readauth.md` authenticates a call. The run ends in a one-use code that is bound to that challenge and lives 60 seconds, which only the device's fixed target receives, and the device redeems it under its verifier by `FinishMethodAdd`, which answers the verified method and attributes. The coordinator records them under the tenant and `change`, with the omission rule applied, and step 6 of "Checking the document" compares the document with that record. A run that a session started is never such a record. A coordinator MUST make a record only from a run that `StartMethodAdd` started, only when `FinishMethodAdd` redeems the run's code under the verifier whose challenge `StartMethodAdd` named, and MUST refuse a second completion of a run, so that a process that reads the run's address and finishes the run in another browser gets a code that it can't redeem. (no vector: the coordinator's store, and the call that starts the run is `StartMethodAdd`, which proto.md's `OwnerService` rows specify) A coordinator MUST refuse a call that starts a run under a change ID that already has a run or a record, MUST drop a record 10 minutes after its run ends, and MUST hold at most 16 runs and records of a tenant at once, refusing a start call past them. (no vector: the coordinator's store, which the corpus does not hold) The device writes the method and its attributes as the coordinator reported them for the run, with the omission rule applied, and step 6 refuses any other.

### Signing the document

1 admin key of the owner signs the document in the namespace `tlmaccess-signin-method`, whatever the tenant's admin threshold is. A signer MUST NOT sign in `tlmaccess-signin-method` with a read key. (no vector: a property of the signer, which no corpus case holds) A device MUST show the provider, the subject or the credential ID and every attribute before it signs, MUST say that the provider verified the attributes, and MUST show what the coordinator said started the change as the coordinator's word. (no vector: a property of the signer's display, which no corpus case holds) A device MUST mark an `email` whose domain, the part after its `@` compared ASCII case-insensitively, is a relay domain of its provider in the list below as a relay address, with the fixed line that the list gives the provider, because a relay address names no mailbox that the owner would recognise. (no vector: a property of the signer's display, which no corpus case holds) This list is the 1 list of relay domains and of their lines, and every reader of it holds these rows.

- `apple`: `privaterelay.appleid.com`, with the line "This is a relay address that hides the real one. Check it against the relay addresses in your Apple ID settings."
- `google` and `github`: none.

### Checking the document

The coordinator checks a document in these steps, in this order, and the first that fails gives its refusal.

1. The document is at most 2,048 bytes, before it is read or its signature checked. Otherwise `Malformed`.
2. The signature verifies by `sshsig.md` as a list, in `tlmaccess-signin-method`, under the admin keys of the tenant's stored policy head, whether or not it has expired, or before the tenant has a head under the admin keys of its anchor, with a need of 1, both checks included. Otherwise the reason that `sshsig.md` gives. A read key, a delegate key and an agent key are not among the trusted keys.
3. The document reads by the rules of the method change object. Otherwise `Malformed`.
4. `aud` equals, byte for byte, the audience that the coordinator writes for the tenant of the call and 1 of its coordination services. Otherwise `Audience`.
5. The time holds by step 3 of "What a call holds a token to" in `readauth.md`. Otherwise `Expired` or `NotYetValid`.
6. The change applies, by the sub-step for its `op`. Otherwise `Method`.
   - (a) An `add` names a provider identity that no tenant holds, or a passkey whose credential ID no tenant holds, and its method and attributes equal the record that "The run of an add" gives for the tenant of the call and `change`.
   - (b) A `remove` names a method that the tenant holds, and its attributes equal those of the latest applied `add` document of the method, or, for a method that the tenant got when it was made and that no document added, those that the coordinator recorded for it with the omission rule applied.
   - (c) `disable-providers` and `enable-providers` always apply, and one that asks for the state the tenant has changes nothing.
7. It spends the change ID for the tenant, testing and spending it in 1 atomic step, and keeps it spent at least until `exp`. A change ID that is already spent is `Spent`.

A coordinator MUST run these steps in this order, MUST apply a change only when every step passes, and MUST make step 6, step 7 and the apply 1 atomic step, so that 2 concurrent adds of 1 method can't both find that no tenant holds it. (no vector: the coordinator implements this, and the corpus holds no method change)

A run of an add is no sign-in, so it runs while the provider methods are off. An `add` of a provider identity applies while the provider methods are off. The identity is stored, and it can't sign in until an `enable-providers` applies. This is the safer of the 2 readings, because the off switch then holds for every provider identity whatever order the owner signed the changes in, and turning the providers back on is itself a signed change. Refusing the add instead would make the coordinator's answer to a signed change depend on a state that the device may not know, and would gain nothing, since a stored identity that can't sign in opens no way in.

An applied removal ends the sessions of the removed method, and an applied `disable-providers` those of every provider identity, as "Checking a token" gives the ends of such a session. A coordinator MUST refuse a sign-in by a removed method or, while the provider methods are off, by any provider identity. (no vector: the coordinator's sign-in, which the corpus does not hold) A coordinator MUST keep each applied document with its signature, so that an owner's device can list the signed changes and find a method that no signature added. (no vector: the coordinator's store) `ListMethodChanges` lists them, and `ListSignInMethods` lists the methods that the tenant holds (`proto.md`, "Sign-in method changes").

### Examples

The values are those of the worked example of `readauth.md`. An add of a Google identity is 326 bytes, and its SHA-256 is `4b92d785b966ccd4f145aab3c2594c19bf4ec40104a2eafcee556191f6be7ba7`.

```
{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","change":"5f2b8c1d9e7a4036b1c2d3e4f5a69788","email":"owner@example.com","exp":1800000300,"iat":1800000000,"op":"add","provider":"google","subject":"110169484474386276334"}
```

A removal of a passkey whose credential ID is the 16 bytes 0x00 to 0x0F is 391 bytes, and its SHA-256 is `d2fea19f5d0f834dda11719ce38bd7e381a320a60edbfd31c308ccd1414c952b`. Its public key is the 77-byte COSE_Key of a P-256 key whose x is 32 bytes of 0x11 and whose y is 32 bytes of 0x22, which is `a5010203262001215820` followed by those 32 bytes, `225820` and those 32 bytes, in hexadecimal.

```
{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","change":"c0ffee00c0ffee00c0ffee00c0ffee00","credential":"AAECAwQFBgcICQoLDA0ODw","exp":1800000300,"iat":1800000000,"key_hash":"sha256:dbe9294bd0f0c2a9d0fec4885af43d4726b4447ade7d23d9e42849542af5a881","op":"remove","provider":"passkey"}
```

## The sign-up signature

A managed coordinator makes a tenant in 1 call, `SignUp` (`proto.md`, "Sign-up"), which carries a one-use sign-up code with its PKCE verifier and the anchor that the tenant starts with. Every admin key of the anchor signs the sign-up claims in the same call, which name the coordination service, the code's hash and the whole anchor, so the caller proves that it holds each key that it anchors the tenant with, for that service and that anchor. A self-hosted coordinator has no sign-up, and its operator makes a tenant with `tlmaccess-coordinator tenant create` and gives the owner an account token, which `SignUp` does not replace there. That anchor holds 1 to 4 recovery keys too, and its first document meets the same check (`proto.md`, "The `OwnerService` service").

### The sign-up code

The sign-up code is the one-use code with which the coordinator's sign-in ends a sign-up, and the device carries it to `SignUp` with no exchange first. The device starts the sign-in with the PKCE challenge of a verifier that it alone holds, by RFC 7636 with the method `S256`, and the coordinator binds the code to that challenge, to 1 provider identity and to a lifetime of 60 seconds from when it makes the code. The sign-in that gives the code and its providers are v0.2.1's, and who may get a code is "Who may sign up".

The code is the unpadded base64 of exactly 32 bytes in the URL-safe alphabet of RFC 4648 section 5, in its 1 spelling, which is the challenge grammar of "The console claims object", so it is 43 characters. A coordinator MUST make each code from 32 random bytes, and MUST bind it only to an `S256` challenge. (no vector: the coordinator's sign-in, which the corpus does not hold) The verifier is 43 to 128 characters, each a letter, a digit, `-`, `.`, `_` or `~`, as RFC 7636 section 4.1 gives it. Its challenge is the unpadded URL-safe base64 of the SHA-256 of its ASCII bytes, as section 4.2 gives it for `S256`. For the verifier `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8`, which spells the 32 bytes 0x00 to 0x1F, the SHA-256 is `ea866a757e4c38babfa8127cbe9a409d3e1f93a00ff1488ff735fcf917afffd0` and the challenge is `6oZqdX5MOLq_qBJ8vppAnT4fk6AP8UiP9zX8-Rev_9A`.

### Who may sign up

A managed coordinator gives a sign-up code only to a provider identity that its operator's allowlist admits, and the allowlist names each person by what the operator can know before that person signs in. An entry is a provider and an email for Apple and Google, and a provider and a subject for GitHub, whose identity carries no email ("The method change object").

A coordinator decides whether an identity may get a sign-up code in these steps, and the first step that fails refuses the identity, with no code made.

1. A GitHub identity is admitted when the allowlist holds the entry of its provider and subject, and refused otherwise.
2. An Apple or Google identity MUST carry an email that its provider verified, after the omission rule of "The method change object". An identity with none is refused, whatever the allowlist holds.
3. The allowlist MUST hold the entry of the identity's provider and that email, where 2 emails are equal when they are equal with every ASCII letter in lower case.
4. When the provider and that email are already bound to a subject, it MUST be the identity's subject.

A coordinator MUST bind the provider and the email to the identity's subject in the same transaction that makes the tenant, and MUST make no tenant when by then another subject holds that binding (`proto.md`, "Sign-up", step 5 (c)), so 2 codes for 2 subjects with 1 email make at most 1 tenant. A binding outlives the tenant's closure, so the same subject may sign up again and no other subject may. A sign-in after the sign-up matches the method by its provider and subject alone, never by its email. (no vector: the coordinator's allowlist and bindings, which the corpus does not hold)

### The sign-up claims object

The sign-up claims are 1 canonical JSON object as `canonical-form.md` defines it, with every field required. It holds no other field, and an object that is not canonical, repeats a key, has an unknown or missing key, has a value of the wrong type or breaks a limit is `Malformed`. Each admin key of the anchor signs the object's bytes in the namespace `tlmaccess-signup`, which nothing else is signed in.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `admin_keys` | array of strings | required | 1 to 16, each a key line | The admin keys of the anchor. Absent is refused. |
| `aud` | string | required | Sign-up audience, at most 187 bytes | The coordination service that the sign-up is for. Absent is refused. |
| `code_hash` | string | required | `sha256:` and 64 lower-case hexadecimal digits | The SHA-256 of the sign-up code, taken as its 43 ASCII bytes. Absent is refused. |
| `read_keys` | array of strings | required | 1 to 4, each a read key's key line | The read keys of the anchor. Absent is refused. |
| `recovery_keys` | array of strings | required | 1 to 4, each a key line | The keys that the tenant's first document designates as recovery keys, each 1 of `admin_keys` or a key that the first document adds ("The anchor of a sign-up"). Absent is refused. |
| `threshold` | integer | required | 1 to 15, and at most the number of `admin_keys` | The admin threshold of the anchor. Absent is refused. |

A sign-up audience is the audience of `readauth.md`, "The audience", without its `TENANT` and the space after it: the `URL` and the `PIN` of the coordination service joined by 1 space, in the spellings that section gives. It names no tenant, because the sign-up is what makes the tenant. It is at most 187 bytes, which is 224 less a tenant of 36 bytes and its space, so every service that a token can name can be named here. A device writes `aud` from the URL and the pin of the coordination service that it calls `SignUp` on.

A key line is one of `policydoc.md`, "Key lines", and a read key's key line is the `key` of "The read key object" there. Each array holds the lines of the request's field of the same name, in the request's order, each byte for byte with its comment, and no 2 of `recovery_keys` have 1 identity, nor does a recovery key outside `admin_keys` share the identity of an admin key, where a key and its FIDO twin are 1 identity (`policydoc.md`, "Key lines"), because the first document must hold every one of them and holds no 2 keys of 1 identity. Only the keys of `admin_keys` sign the object. The anchor's own rules, rule 3 of "A tenant's first document" in `policydoc.md` and that section's rule for an anchor's read keys, also hold, and `proto.md`, "Sign-up", checks them before any signature.

The object is at most 49,152 bytes. It nests to a depth of 2, its top object holds 6 entries and each array at most 16, and it holds at most 31 values, counting the object itself. The caps of `canonical-form.md` for a revocation record hold for the rest. An object at the limit of every field is 47,625 bytes: 24 key lines of 1,024 bytes whose comments are backslashes, which JSON writes in 1,969 bytes each with their quotes, an audience of 187 bytes, the code's hash, a threshold of 15, and 105 bytes of names and separators. A reader of the object, such as a device's decoder that shows it before the touch, MUST refuse an object that breaks any rule of this section with `Malformed`. (no vector: the corpus holds no sign-up, and no open implementation reads one)

The coordinator reads no object. It builds the object from the request that it received and the audience of 1 of its coordination services, and verifies the signatures over those bytes, so the request carries no object and the coordinator acts on nothing but what the keys signed. Every implementation MUST build the object by this section and no other. (no vector: the corpus holds no sign-up, and the example below gives the bytes) A code is made for 1 sign-up and spent by it, so a signature over its claims is no use after that sign-up.

A signer MUST NOT sign in `tlmaccess-signup` with a read key, because a read key signs with no prompt and a sign-up signature stands for the holder of an admin key. (no vector: a property of the signer, which no corpus case holds) What a device shows before the touch is v0.2.1's, with the sign-in.

### Example of the sign-up claims

The coordination service is that of the worked example of `readauth.md`, so the audience is these 108 bytes.

```
https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab
```

The code is `KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio`, which is 32 bytes of 0x2A, and its hash is `sha256:2d6d16ecb328525103fcfd98e032ae2512337b2e5c208a603380bab8643fdd29`. The anchor has 2 admin keys, the corpus's `ed25519` key, which the device holds, and its `ed25519-other` key, which is the device's software recovery key, a threshold of 1, and the corpus's `ecdsa-p256` key as its read key. The object is 772 bytes long, written on 1 line, and its SHA-256 is `9b0165f14021b104aea44d04a6670be96579b36b58bd136cebe85d0bb9d383ee`.

```
{"admin_keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519","ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP testvectors-ed25519-other"],"aud":"https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","code_hash":"sha256:2d6d16ecb328525103fcfd98e032ae2512337b2e5c208a603380bab8643fdd29","read_keys":["ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO0U1qK4DR5AU8bKKflWrpMMsbbt/1IvS8+WewHWwJgShLeAn6pKcVr2193+D6jUpcV9GIKAgpMfaDeRmkKDils= testvectors-ecdsa-p256"],"recovery_keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP testvectors-ed25519-other"],"threshold":1}
```

### The anchor of a sign-up

The anchor that `SignUp` carries is the one that `proto.md`, "Who may call OwnerService", says a coordinator holds for a tenant: admin keys and a threshold under rule 3 of "A tenant's first document" in `policydoc.md`, the read keys of that section, and the recovery keys of a sign-up. An anchor has no kinds of key, so its recovery keys, 1 to 4, travel in a list of their own, which the tenant's first document designates with the kind `recovery`. A recovery key is either 1 of the anchor's admin keys, which signs the claims, or a key that the first document adds, which signs nothing in the sign-up, because only the anchor's admin keys sign the claims. A device MUST NOT build, and a coordinator MUST refuse, claims whose recovery key has the identity of 1 of the anchor's read keys, because the first document would then hold 1 key in 2 places, which `policydoc.md`, "The rules of the key list", refuses. (no vector: the corpus holds no sign-up claims case) The coordinator stores the recovery keys with the anchor, never changes them, and refuses a tenant's first document that does not designate each of them (`proto.md`, "The `OwnerService` service"). That check matters because in a tenant with no recovery key only the first document can designate one (`policydoc.md`, "Recovery keys"), so a miss there can never be mended.

A phone that makes a tenant MUST make a software recovery key as `recoverykey.md` says, put it among the anchor's admin keys and among its recovery keys, and sign the claims with it, so that a tenant made from a phone never has 1 admin key and no backup. (no vector: the device's behaviour, which no corpus case holds) The coordinator then refuses a first document that does not designate it. A Mac or the command line anchors with its own device key and lists among the recovery keys the FIDO recovery keys that the tenant's first document adds, which sign nothing in the sign-up, so that no touch of a security key has to fit in the 60 seconds. A sign-up lists at least 1 recovery key, so that no tenant starts with no backup, and the owner's tool lists 2 where it can (`policydoc.md`, "Recovery keys").

Every admin key of the anchor signs within the 60 seconds of the code. A device MUST make every key of the anchor, its recovery keys included, and take the passphrase of a software recovery key's file, before it starts the sign-in, so that those 60 seconds hold only the signatures. (no vector: the device's behaviour, which no corpus case holds)

### The answer of a sign-up

`SignUp` answers with a tenant's ID, or with the creation time of the tenant that the code's provider identity already holds (`proto.md`, "Sign-up"). The ID comes for a new tenant, and for the identity's tenant when the request's anchor is that tenant's own, so a device whose answer was lost signs in again for a fresh code, sends the same anchor and gets its tenant. A device whose `SignUp` call fails in transport MUST start a fresh sign-in and send the same anchor with the new code, and MUST NOT send the request again, because a code that the lost call spent and signatures that fail both answer `unauthenticated`, so a resend can't tell the device which happened. (no vector: the device's behaviour, which no corpus case holds)

A coordinator that can't track the device's source answers a code that is no longer live `resource_exhausted`, because the code has no bucket then (`proto.md`, "Sign-up"). So a device that gets `resource_exhausted` more than 60 seconds after it got the code, which the coordinator made earlier, MUST treat the code as expired and start a fresh sign-in. (no vector: the device's behaviour, which no corpus case holds)

A device that gets a creation time MUST show it, say that the identity already holds an account, say that an account the owner didn't make means that the owner's sign-in with that identity is compromised, as TM-4 of the sign-in design asks, and point an owner who made it and has lost every device to recovery from the recovery key file (`recoverykey.md`), never to a join, which needs a device that is in the account. (no vector: the device's display, which no corpus case holds) An owner who made the account and still holds a device of it joins it from that device, and an owner who didn't make it signs up with another identity.

## The account closure document

An owner closes the account from an owner device, and the coordinator then deletes everything that it holds for the tenant at once, with no window in which the account can be opened again. The closure is a document that the owner's admin keys sign, often on different devices, so it travels between them as a candidate closure (`proto.md`, "Candidate documents") until its signatures meet its need. `OwnerService.PostClosure` carries it and `GetClosure` reads the candidate (`proto.md`, "Closing an account"). No session closes the account, because no session signs.

### The closure object

The document is 1 canonical JSON object as `canonical-form.md` defines it. It holds the fields of the table, with exactly 1 of its 2 forms, and no other field, and a document that is not canonical, repeats a key, has an unknown or missing key, has a value of the wrong type, holds both forms or neither, or breaks a limit is `Malformed`.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `anchor` | array of strings | in the anchor form | 1 to 16, each a key fingerprint | The fingerprints of the admin keys of the tenant's anchor, in the grammar of `readauth.md` and in the anchor's order. A closure of this form is always refused at step 5 of "Checking a closure". Absent in the head form. |
| `aud` | string | required | Audience, at most 224 bytes | The tenant and the coordination service that the closure is for. Absent is refused. |
| `exp` | integer | required | Greater than `iat` by 1 to 300 | The Unix time in seconds at which the document stops being valid. Absent is refused. |
| `head` | string | in the head form | `sha256:` and 64 lower-case hexadecimal digits | The Hash of the stored policy head that the closure closes, as `policydoc.md` gives it. Absent in the anchor form. |
| `iat` | integer | required | Less than `exp` by 1 to 300 | The Unix time in seconds at which the device made the document. Absent is refused. |
| `version` | integer | in the head form | 1 to 2^53-1 | The version of the head that `head` names. Absent in the anchor form. |

The head form holds `aud`, `exp`, `head`, `iat` and `version`, and the anchor form holds `anchor`, `aud`, `exp` and `iat`. The audience and the lifetime are those of `readauth.md`. The document is at most 2,048 bytes, and the caps of `canonical-form.md` for a revocation record hold for the rest. A document at the limit of every field is at most 1,141 bytes in the anchor form, with 16 fingerprints, and 390 bytes in the head form, counting an audience of 224 bytes and both times at 17 bytes, a minus sign and 16 digits. A verifier MUST refuse a document that breaks any rule of this section with `Malformed`. [vector: closure/closure-refuse-both-forms] [vector: closure/closure-refuse-life-301] [vector: closure/closure-refuse-unknown-field]

Naming the head bounds the time that the signers have, because a closure of a head that the tenant has since moved past no longer applies. A tenant that has no head can't close until it publishes its first policy, because a device shows the owner what a closure deletes from its own verified head ("Signing a closure"), and a tenant with no head has none. A device MUST refuse to make a closure for a tenant that has no head, before any prompt, and tell the owner to publish the account's first policy first. (no vector: the device's behaviour, which no corpus case holds) A verifier still reads the anchor form, so that it refuses such a closure with `Head` at step 5 of "Checking a closure" and never as `Malformed`.

### Signing a closure

The owner's admin keys sign the document in the namespace `tlmaccess-closure`, which nothing else is signed in. A signer MUST NOT sign in `tlmaccess-closure` with a read key. (no vector: a property of the signer, which no corpus case holds) A device MUST show, before the touch, the account's creation time, how many servers, agents and owner devices its own verified head holds, the sign-in methods that `OwnerService.ListSignInMethods` lists as the coordinator's word, that everything is deleted at once and can't be undone, that each sign-in identity becomes free for a new sign-up, and that servers keep the access that they hold, because nothing tells them, so that the owner removes each server first. (no vector: a property of the signer's display, which no corpus case holds) A signer MUST take a fresh user approval, as `signer.md`, "Rules", defines it, for every signature in `tlmaccess-closure`, by a key that is configured without presence too, and every device that signs shows all of this first. (no vector: a property of the signer's user interface, which no corpus case holds)

### What a closure needs

A head's closing keys are its admin keys whose `kind` is neither `recovery` nor `software` (`policydoc.md`, "The admin key object"). A closure of a head needs `admin_threshold` signatures by closing keys of that head, and nothing else. A key of kind `se`, `sk` or `device` counts, a security key that the owner keeps as a backup included. A recovery key and a key of kind `software` neither count nor are needed. Neither is among the trusted keys of step 7 of "Checking a closure", so step 7 ignores its signature and refuses a list that only such keys signed with `Quorum`, which carries `UntrustedKey`.

A signer whose admin key has the storage `software` (`signer.md`, "`pub` and the storage") MUST refuse to sign in `tlmaccess-closure`, because nothing that it can ask, a passphrase typed in a terminal included, is a fresh user approval (`signer.md`, "Rules"), which "Signing a closure" requires of every such signature. (no vector: a property of the signer, which no corpus case holds) So only a security key's touch, or a helper whose platform draws the prompt, signs a closure. The coordinator leaves keys of kind `software` out as well, because a key file that is stolen signs with any SSH tool and never meets that signer, and a closure deletes what no recovery brings back. The kind is the owner's tool's record of the signer's own report (`policydoc.md`, "The admin key object"), and here it only takes keys away, so a wrong report can't let a key close that the owner's choice of kind left out. A key file whose signer reported `se`, `sk` or `device` still counts, which is what stays open. (no vector: the corpus holds no closure signed by a key of kind `software`, and pkg/policydoc's tests cover the count)

A head can't close when its closing keys number fewer than its threshold, because no set of its signers meets the need, and the check refuses it with `CannotClose` (`policydoc.md`, "Refusals"). A device MUST refuse such a closure before any prompt and tell the owner to add a device whose key the platform guards first. (no vector: the device's behaviour, which no corpus case holds)

### Checking a closure

The coordinator checks a closure in these steps, in this order, and the first that fails gives its refusal.

1. The document is at most 2,048 bytes, before it is read or its signatures checked. Otherwise `Malformed`.
2. The document reads by the rules of the closure object. Otherwise `Malformed`.
3. `aud` equals, byte for byte, the audience that the coordinator writes for the tenant of the call and 1 of its coordination services. Otherwise `Audience`.
4. The time holds by step 3 of "What a call holds a token to" in `readauth.md`. Otherwise `Expired` or `NotYetValid`.
5. The tenant has a stored policy head, and the document names it: `head` and `version` are the Hash and the version of that head. A closure of the anchor form therefore always fails here. Otherwise `Head`.
6. The named head can close, as "What a closure needs" says. Otherwise `CannotClose`.
7. The signatures verify by `sshsig.md` as a list of 1 to 16, in `tlmaccess-closure`, with a need of 1, both checks included, under the trusted keys: the closing keys of the stored head ("What a closure needs"). Otherwise the reason that `sshsig.md` gives. A recovery key, an admin key of kind `software`, a read key, a delegate key and an agent key are not among the trusted keys, so this step ignores a signature by one of them, as `sshsig.md` ignores every signature by a key that is not trusted, and refuses a list that only such keys signed with `Quorum`, which carries `UntrustedKey`.
8. The distinct trusted signers meet the need of "What a closure needs". When they fall short, the closure is no refusal, and the coordinator stores or merges it as the candidate closure (`proto.md`, "Candidate documents").

A coordinator MUST run these steps in this order and MUST close the account only when every step passes. (no vector: the corpus holds cases of steps 1, 2, 3 and 5, which testvectors/README.md's "The closure family" lists, and steps 6 to 8 and their order are the coordinator's, which pkg/policydoc's tests hold) Step 6 comes before the signatures, so that a closure of a head that can never close costs no `ssh-keygen` run.

### What a closure deletes

When a closure passes every step, the coordinator MUST delete every row that names the tenant in 1 atomic step, its sign-in methods, sessions, policies, grants, records, invites, requests, join requests and blocks, hosts, notification registrations, key handles, login reports and activity and audit rows included, and MUST keep, in the same step, 1 row outside the tenant that holds the tenant's ID, the time, the Hash and the version that the closure named, the SHA-256 of the closure document, its `exp` and the fingerprints of the keys that signed it, and no identity and no other tenant data. (no vector: the coordinator's store, which the corpus does not hold) A closure deletes no sign-up binding, which outlives it ("Who may sign up"), so the coordinator still holds each binding's provider, email, subject and time. (no vector: the coordinator's store, which the corpus does not hold) After it, a call that names the tenant gets what a call for an unknown tenant gets, except the repeat of `PostClosure` (`proto.md`, "Closing an account"), and each identity and passkey is free for a new sign-up, except that an email that a binding holds signs up again only under the binding's subject. The kept row gives a later dispute, such as a takeover by recovery followed by a closure, its evidence, and `exp` bounds the repeat of step 3 of `proto.md`, "Closing an account".

### What the owner's devices do

The device that sent the closure MUST remove the account from itself, its keys for the account included, once `PostClosure` answers that the tenant is gone, and only then. (no vector: the device's behaviour, which no corpus case holds) A device whose answer was lost MUST send the same signed document again within its life, and acts on that answer, and past the document's `exp` it does as the other devices do. (no vector: the device's behaviour, which no corpus case holds) Every other owner device then gets `unauthenticated` for every call, and it can't tell a closure from a coordinator that is faulty or hostile, so it MUST erase nothing by itself, MUST say that the coordinator no longer knows the account and that the owner can remove it from this device if the owner closed it, and MUST remove it only on the owner's yes. (no vector: the device's behaviour, which no corpus case holds)

### Example of a closure

The values are those of the worked example of `readauth.md`, with a head of version 7 whose Hash is `sha256:` and 32 bytes of 0xCD. The document is 282 bytes long, written on 1 line, and its SHA-256 is `c3487882ee19db552eb84a045ab81fbb146e18df364c7aa69463b1a39d2f5c30`.

```
{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","exp":1800000300,"head":"sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","iat":1800000000,"version":7}
```

## Evolving the formats

Each format is verified by the coordinator alone, and a reader refuses an unknown field. So a new field of a console token or a method change ships to the coordinator before any device writes it, and so does a new value of `op` or `provider`, such as a tenant's own identity provider. A device's decoder that shows a document before it is signed takes the new field or value in the same release as the coordinator. A change that a reader would read differently, and any change to the sign-up claims, is a new namespace, because the coordinator builds the claims itself and a device that signs other bytes is refused. A new field of the call that carries the sign-up signature ships to the coordinator before any device sends it, as `proto.md`, "Sign-up", says. A new field or form of the closure ships to the coordinator, and to every decoder that shows a closure before it is signed, before any device writes it, and a closure that a reader would read differently is a new namespace.

## Refusals

| Reason | When a verifier gives it |
|---|---|
| `Malformed` | A token or a document is not in its 1 spelling: over its size, not 2 strict base64 parts, not canonical JSON of the right fields, a field outside its grammar, a set of fields that the method change rules don't allow, or a lifetime outside 1 to 300 seconds. |
| `Audience` | `aud` is not the audience that the coordinator writes for the tenant and 1 of its coordination services, or names a tenant that it doesn't hold, or a console token's `site` is not the `console_url` of the tenant's stored head or the `Origin` of the request that presents it. |
| `Expired` | The coordinator's time, in whole seconds, is equal to or later than `exp`. |
| `NotYetValid` | `iat` is more than 30 seconds later than the coordinator's time. |
| `Challenge` | The challenge of a console token was not given to this browser, is more than 300 seconds old, or is spent. |
| `Key` | The admin key that the coordinator holds for a console token's `key` has another fingerprint than the claim. |
| `Method` | A method change does not apply: an add that differs from the coordinator's record of the run for its change ID, that has no such record, or of a method that a tenant already holds, or a removal of a method that the tenant does not hold or with other attributes than the tenant holds it with. |
| `Spent` | The change ID of a method change is already spent. |
| `Head` | A closure names a head that is not the tenant's stored policy head, or names an anchor, or is for a tenant that has no head. |

The verification of a signature also gives the refusals of `sshsig.md`, among them `UntrustedKey` for a key that is no admin key of the tenant, and `Quorum`, which carries `UntrustedKey`, for a closure that only recovery keys, admin keys of kind `software` or read keys signed (step 7 of "Checking a closure"). A closure of a head that can't close gives `CannotClose` of `policydoc.md`. A reader of the sign-up claims gives `Malformed`, and the coordinator answers a sign-up with the Connect codes of `proto.md`, "Sign-up", and with none of these.

## Security considerations

This file assumes an attacker who holds 1 of the owner's sign-in methods, another user of the owner's machine, an attacker who can make the owner's browser open a link, malware on the owner's machine that can use the read key, which signs with no prompt, and an attacker on the network. It does not defend against a hostile coordinator, which can make any session and add any method, nor against malware that the owner touches an admin key for.

- Only admin keys sign the 2 formats and the sign-up claims, and a signer refuses each namespace for a read key. So malware with the read key gets no session or method of its own signing, and every sign-in and change costs the owner a touch on the device.
- The console token's challenge is bound to 1 browser and spent once. So an attacker's token can't sign the owner's browser in to the attacker's tenant (login CSRF), a token copied from the owner's screen or history fails in another browser, and a replay fails once the challenge is spent or 300 seconds old. The state of the loopback redirect keeps a page from feeding the device a challenge of its own browser. Another user of the machine, or malware, that reads the state from the process list can race the owner's browser, and the sign-in code makes the device wait for that browser's code, which the owner can't type, because the owner's browser shows another one, so the device signs nothing. When the owner's browser's request comes before the touch, the device also sees 2 requests with different challenges and signs nothing, and a racer that sends the owner's own challenge gets a token that works only in the owner's browser.
- The console refuses to start a sign-in from a request that another site made, by its `Sec-Fetch-Site`. So a page can't make the owner's browser fetch a challenge for a port that the page's accomplice on the machine listens on.
- The console token names the console origin that the device opened, the device takes that origin only from its verified head, and the coordinator compares `site` with its own origin. So a link or a flag that points the device at another origin, which could fetch a real challenge for its own browser and relay it, gets a token that the coordinator refuses.
- An add matches the coordinator's record of a run that a call authenticated by an owner device's key started under the same change ID. So a person who holds only a session can't start a run whose result the owner's device will be asked to sign, and an add signed for 1 run can't apply another run's method.
- A removal needs the signature too. So a person who holds a session can't remove the owner's methods and keep the console with their own.
- The document names the tenant in `aud`, a one-use change ID and a lifetime of at most 300 seconds. So an old signed add can't come back after the owner removed the method, and a change for 1 tenant can't be used on another that shares the key.
- The document holds only the stable subject and attributes the provider verified, and the coordinator compares them with its own record after the same omission rule. So a person who started an add with their own account can't show the owner the owner's own address on the prompt.
- Ending a removed method's sessions means that removing a stolen method ends the thief's console access at once.
- Spending a change ID only after every other check passed keeps a junk signature from burning the owner's.
- Every admin key of a sign-up's anchor signs the sign-up claims, which hold the code's hash, the whole anchor and the audience of the coordination service that the device called. So nobody can anchor a tenant with a key that they don't hold. A service that the device was steered to, which could sign in with its own identity at the real coordinator and hand the device that code, gets signatures over its own audience, which the real coordinator refuses, so it can't place the owner's keys in a tenant that it made. Nobody who relays a sign-up can change its threshold, read keys or recovery keys either, because the coordinator builds the claims from the request it got. The claims name no tenant, since none exists yet, so they bind the service, the code and the anchor, and the PKCE verifier is what binds the code to the device that started the sign-in.
- The sign-up code is bound to the challenge of a PKCE verifier that only the starting device holds, lives 60 seconds and is spent once, and the 3rd request with the right verifier whose signatures fail spends it too. So a code that another program on the machine or a log caught on its way to the device makes no tenant, a replayed sign-up fails, and a live code pays for the signature checks of at most 3 failed requests.
- An allowlist entry names an email that the provider verified, and the first sign-up binds it to that identity's subject for good ("Who may sign up"). So the operator can admit a person before knowing their subject, a person who later takes over the address at the provider gets no tenant of their own with it, and a change of the owner's address doesn't move the tenant to whoever holds the old one.
- A sign-up never joins a tenant that exists, and 1 provider identity has at most 1 tenant. A sign-up whose anchor is that tenant's own gets its ID and changes nothing, and any other gets only its creation time. So a person who holds the owner's provider identity can't put a key of their own into the owner's tenant by signing up, or learn its ID without every key of its anchor.

A console session reads what a read key of the tenant's head may read through `OwnerService`, and nothing else, without holding the read key. Its pages are served by the coordinator, so everything that a console shows, its agents, its requests and the routine CA's state included, is the coordinator's word, and an act that grants something still comes only from an owner device, which checks the signed documents itself. A person who holds a provider or passkey session can deny the owner's pending requests and end that session, and nothing else, so a phished provider sign-in costs at most denials until it ends, and its sign-in leaves an `ACTIVITY_KIND_SESSION_STARTED` row that the owner's devices show. A person who holds a session that a device-signed token made can also cancel invites, narrow agents and end the owner's other sessions, which costs access and grants none, and each end of another session is in the activity log. Such a person can also post owner changes, which grant nothing, because every change that a device publishes is computed from its own head and shown to the owner before the owner approves it. A session that a device-signed token made ends at most 12 hours after its token was made, or sooner when a head drops the admin key that made the session or any other admin or read key, or when the console moves to another `console_url`, and a provider or passkey session ends at its 12 hours, at a console move, and when its method is removed, its identity is blocked or the account closes. Malware that can use the read key can block every sign-in identity of the tenant with `BlockJoinIdentity` (`proto.md`, "Join requests"), which a read key may sign because a block moves only toward no, so that no identity signs in to the console or joins a new device until that read key leaves the head, because it can block again with no touch right after an admin key lifts a block, and that costs denial only.

A closure names the tenant, its head and a lifetime of at most 300 seconds, and needs the head's threshold of its closing keys, which are neither recovery keys nor of kind `software`. So an old closure can't come back after the head moved, and a closure for 1 tenant can't be used on another. A recovery key can't sign a closure, because it is not a trusted key of one, and nor can a stolen key file that the owner's tool recorded as `software`. A recovery key can still replace every other admin key (`policydoc.md`, "Recovery keys"), so a takeover by recovery can close the account only after it publishes a head of its own, which the owner's devices see. Closing needs only device approval, and that has a cost: at a threshold of 1, a thief who holds 1 owner device and passes the fresh user approval that every closure signature takes ("Signing a closure"), such as its biometric prompt, can close the account, and so can a thief who holds the security key that the owner keeps as a backup. An owner who wants a closure to need 2 devices sets a threshold of 2. The coordinator answers a repeat of an applied closure with no token, from the row that it keeps, so the answer says only that this closure happened, to a caller that already holds the signed document.

These remain open. A person who signs up with the owner's provider identity before the owner does holds that identity's only tenant, and the owner's own sign-up with it is answered with that tenant's creation time and the warning of "The answer of a sign-up", so the owner signs up with another identity. A process on the owner's machine that listens on a loopback port can still get a challenge bound to the owner's browser, when it can open that browser itself, as the device does, which makes a request whose `Sec-Fetch-Site` is `none`, or when a page of another site starts step 2 in a browser too old to send the header. It then answers with a token of its own tenant, which signs the owner's browser in to that tenant. This needs code running on the owner's machine, such as another local user's, and the owner then sees a console of a tenant that isn't theirs, with no access to the owner's own. The coordinator alone keeps the list of methods, so a device learns of a method that no signature added only by comparing the signed changes that `ListMethodChanges` gives with the methods that `ListSignInMethods` gives, from v0.2.1. A hostile coordinator can delete a tenant without a closure, and the owner's other devices then see only `unauthenticated`, which is why they erase nothing by themselves.
