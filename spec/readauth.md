# Read tokens and call tokens

A read token and a call token are the signed credentials that a call to the coordinator carries. Each proves that a key the coordinator already trusts asked for 1 procedure of 1 tenant at 1 coordination service within the last 5 minutes. A token carries no role. The verifier finds the role in the policy entry of the key that signed the token, and the policy document that holds those keys is specified in policydoc.md.

This file is the reference for building a second implementation that makes and checks these tokens. It says how a token travels, what its document holds and how that is limited, which checks a verifier makes and in what order, which signature namespace each kind uses, and the rules for replay. It does not say which keys may call which procedure. Each service's section of proto.md gives the key set its verifier accepts.

A token is canonical JSON as canonical-form.md defines it, followed by a detached SSHSIG signature as sshsig.md defines it. This file does not restate either format. The reference implementation's tests cover most statements below. A note says where they do not. A verifier of tokens never appears in the decoders that the corpus under `testvectors/` exercises, and the corpus holds no token, so every statement here that holds a requirement word ends with a note that no vector exists and says why, in the form README.md describes.

## Terms

A coordination service is a service that tokens are made for. It is named by its origin, which is a service URL, and by a pin that identifies its certificate. Both are defined under the services object in policydoc.md. A tenant is 1 owner's deployment, and a token names it by a UUID. A procedure is a Connect procedure, which is 1 remote call of a service, written `/package.Service/Method`. A signer makes a token, and a verifier checks one.

## The 2 kinds

A read token authenticates a procedure that its service marks read-only. A call token authenticates every other procedure, and it also names the 1 request that it is for, by the hash of the request message. The 2 kinds are separate, and a token of 1 kind is never read as the other. They differ in the header, the namespace and the document. A read token travels in the header `Tlmaccess-Read`, and a call token travels in the header `Tlmaccess-Call`. "Signing a token" gives the namespace of each kind. A read token has 5 claims, and a call token has the same 5 and a sixth, `body`. "Limits of the document" gives the size limits of each document.

### Which procedure takes which token

A procedure is read-only when its method option `idempotency_level` is `NO_SIDE_EFFECTS`. Every other procedure takes a call token, including a procedure marked `IDEMPOTENT` and a procedure with no marking. The marking is part of the security of the format. A procedure marked `NO_SIDE_EFFECTS` accepts a token that does not cover the request, so a procedure that changes any state MUST NOT carry the marking. Nothing in a token or in the code that reads one can tell a read from a change, and review of the change to the procedure's definition is the only guard. (no vector: a property of the service definition, which no token shows)

Except for `GetKeyHandle`, `SignUp`, `RegisterHostJoin`, `GetHostJoinAnswer`, `ConfirmHostJoin`, `RedeemJoinCode` and the repeat of an applied closure, which the next paragraph gives, a verifier MUST choose the kind of token from the marking of the procedure being called, and MUST refuse a read token on a procedure that is not marked `NO_SIDE_EFFECTS` and a call token on a procedure that is. It MUST also refuse a request that carries the header of the other kind, whether or not the request carries the right one. (no vector: no open implementation holds this, because it needs the coordinator's service definitions, and the corpus holds no token)

`GetKeyHandle` is `NO_SIDE_EFFECTS` and takes no read token, because a recovering device has none. It looks up 1 handle by tenant and key fingerprint and never lists (proto.md). A token sent on it, in either header, is ignored, and so is the `Tlmaccess-Tenant` header, because the tenant is the one in the request's body. (no vector: the coordinator implements this, and proto.md gives the call) `SignUp` takes no call token, because the device that calls it has no tenant yet, and the sign-up code, its PKCE verifier and the anchor's signatures authenticate it (proto.md, "Sign-up"). A token sent on it, in either header, is ignored, and so is the `Tlmaccess-Tenant` header. (no vector: the coordinator implements this, and proto.md gives the call) `RegisterHostJoin`, `GetHostJoinAnswer` and `ConfirmHostJoin` take no token, because the server that calls them joins an account and holds no key that a tenant trusts, and `GetHostJoinAnswer` is `NO_SIDE_EFFECTS`. The poll secret of the record that the server registered authenticates the last 2 (proto.md, "Host joins"). A token sent on any of the 3, in either header, is ignored, and so is the `Tlmaccess-Tenant` header, because no tenant owns the record that a server registers. (no vector: the coordinator implements this, and proto.md gives the calls) `RedeemJoinCode` takes no call token, because the device that calls it holds no key that the tenant trusts yet, and the join code and its PKCE verifier authenticate it (proto.md, "Join requests"). A token sent on it, in either header, is ignored, and so is the `Tlmaccess-Tenant` header, because the code names the tenant. (no vector: the coordinator implements this, and proto.md gives the call) A `PostClosure` whose closure the coordinator already applied takes no token, because the tenant and its keys are gone, and the signed closure authenticates it (proto.md, "Closing an account"). A token sent on it, in either header, is ignored, and so is the `Tlmaccess-Tenant` header. (no vector: the coordinator implements this, and proto.md gives the call)

Connect can serve a procedure marked `NO_SIDE_EFFECTS` over an HTTP GET request. A server that mounts such a procedure MUST apply the POST-only rule of proto.md, so that the marking opens no GET form of the procedure. (no vector: proto.md gives the rule and pkg/proto/wire's tests cover it)

## How a token travels

A token is the value of the header of its kind, written as 2 parts joined by 1 dot.

```
BASE64URL(D) "." BASE64URL(S)
```

`D` is the document, which is the canonical JSON the signature covers. `S` is the armored SSHSIG signature over `D`, as sshsig.md defines the armor, with its header line and its footer line included. `BASE64URL` is the URL-safe alphabet of RFC 4648 section 5 with no padding.

A verifier accepts 1 spelling of a header value and nothing else. It finds the first dot and reads the text before it as `D` and the text after it as `S`. Each part has to be the text that encoding its decoded bytes writes. A part with `=` padding, a `+` or `/`, a space, a line break, or a non-zero bit in the unused trailing bits of its last character is therefore refused, and so is a second dot, which falls inside `S` and is outside the alphabet. A part that is empty is refused. `D` is held to the size limit of "Limits of the document", and `S` is at most 4,096 bytes, both counted after decoding. A verifier MUST refuse any header value that does not meet these rules, and the refusal is `Malformed`. (no vector: pkg/readauth's tests cover this, and the corpus holds no token)

A request carries exactly 1 line of the token header of its kind. A verifier MUST refuse a request with 2 or more lines of that header, or with the headers of both kinds, with `Malformed`, and it MUST NOT choose among them by taking the first, the last or a joined value. (no vector: no open implementation holds this, because it is a check of the request that the coordinator makes before it reads a header value, and the corpus holds no token)

A verifier MUST NOT re-encode `D` before it verifies the signature, and it verifies the signature over the bytes it decoded. (no vector: canonical-form.md owns the rule and pkg/readauth's tests cover it)

Reading a header value looks at no signature. The bytes of `S` are not examined until the signature is verified, so a header with a junk signature that is within the size cap parses.

## The document

The document `D` is a single canonical JSON object with every field required and no optional field. Its keys are written in the order `aud`, `body` (call token only), `exp`, `iat`, `key` and `proc`, which is the ascending order that canonical-form.md requires. A document is refused when it is not canonical, when a key is repeated, unknown or missing, when a value has the wrong JSON type, or when it breaks a limit. A document for a call token that has no `body`, and a document for a read token that has one, each break the rule about missing and unknown keys, so each kind is refused by the other's reader. A verifier MUST refuse each of these, and the refusal is `Malformed`, which carries the decoder's reason for the log. (no vector: pkg/readauth's tests cover this, and the corpus holds no token)

### Limits of the document

The limits are much smaller than those of the grants document and the policy document, because the signer of a token is a key that the verifier has not yet found. They apply before any signature is checked.

The document is at most 512 bytes for a read token and 640 bytes for a call token. Objects and arrays nest to a depth of 1, so the document is 1 flat object. A key is at most 8 bytes as written, and a string is at most 224 bytes as written, escapes included. The object has at most 5 entries for a read token and 6 for a call token, and the whole document holds at most 6 values for a read token and 7 for a call token, counting the object itself. The memory that the decoder charges for what it builds is at most 4 KiB, by the charging rule of canonical-form.md.

A verifier MUST refuse a document that exceeds any of these limits, and the refusal is `Malformed`. A verifier that does not use the reference decoder MUST bound the memory it spends on 1 document, as canonical-form.md requires of the held-memory cap. (no vector: pkg/readauth's tests cover this, and the corpus holds no token)

Every number in a document is a decimal integer that canonical-form.md accepts, with a magnitude of at most 2^53 - 1, and the times `exp` and `iat` can be written negative or as 0. The lifetime rule below is the only limit on their values.

### The read claims object

The document of a read token has these 5 fields. Each entry of the Limits column names a grammar or a limit that the section on claim grammars defines.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `aud` | string | required | Audience | The tenant, the coordination service and its pin that the token is for. Absent is refused. |
| `exp` | integer | required | Lifetime | The Unix time in seconds at which the token stops being valid. The token is expired at this second. Absent is refused. |
| `iat` | integer | required | Lifetime | The Unix time in seconds at which the signer made the token. Absent is refused. |
| `key` | string | required | Key fingerprint | The fingerprint of the key that signed. It selects which key to verify with and grants nothing. Absent is refused. |
| `proc` | string | required | Procedure | The procedure the token is for. Absent is refused. |

### The call claims object

The document of a call token has the 5 fields of a read token, with the same limits and the same meaning, and the field `body`.

| Field | Type | Required | Limits | Meaning, and what absent means |
|---|---|---|---|---|
| `aud` | string | required | Audience | As in a read token. Absent is refused. |
| `body` | string | required | Body hash | The hash of the 1 request message the token is for. Absent is refused. |
| `exp` | integer | required | Lifetime | As in a read token. Absent is refused. |
| `iat` | integer | required | Lifetime | As in a read token. Absent is refused. |
| `key` | string | required | Key fingerprint | As in a read token. Absent is refused. |
| `proc` | string | required | Procedure | As in a read token. Absent is refused. |

## Claim grammars

Each grammar below is a byte-level rule. A verifier checks a claim against it after the document is read and before any time or signature is looked at, and a claim outside its grammar is refused as `Malformed`.

### The audience

An audience is 3 fields joined by single spaces, which are the byte 0x20.

```
TENANT URL PIN
```

The whole audience is at most 224 bytes, and splitting it at each space gives exactly 3 fields. `TENANT` is a UUID written as 36 bytes, which are lower-case hexadecimal digits with a hyphen at the byte offsets 8, 13, 18 and 23 counted from 0. No byte of the version or the variant is checked. `URL` starts with `https://`. `PIN` is the text `sha256:` or the text `ca-sha256:` followed by exactly 64 lower-case hexadecimal digits.

The grammar only keeps junk out of what a verifier logs. What makes an audience right is the comparison in the checks below, which is a comparison of bytes with an audience that the verifier writes itself.

The audience that a verifier writes for a tenant and a coordination service has the `TENANT` of the tenant, the `URL` that the service writes as its origin, and the `PIN` of the service, in that order. The origin is the 1 spelling that the service URL rules of policydoc.md give: the lower-case scheme `https`, a host, and a port only when it is not 443, with no path, no user information, no query and no fragment. The pin is the 1 spelling that the same file gives. A signer that writes an audience MUST write it by these rules, and MUST refuse a tenant that is not a lower-case UUID, a service that has no URL or no pin, and an audience that is longer than 224 bytes. The refusal is `Audience`. (no vector: pkg/readauth's tests cover this, through its function `Audience`, and the corpus holds no token)

The cap of 224 bytes leaves a URL of at most 115 bytes beside a `sha256:` pin and at most 112 bytes beside a `ca-sha256:` pin, once the tenant and the 2 spaces are counted. A service whose origin is longer cannot be named in a token.

### The key fingerprint

The `key` claim is the text `SHA256:` followed by the unpadded base64 of the 32 bytes of the SHA-256 hash of the signing key's public key in the SSH wire format, which is what `ssh-keygen -l` writes for a key. The base64 uses the standard alphabet of RFC 4648 section 4, has no padding, and is the text that encoding the decoded bytes writes, so the 2 unused bits of its last character are zero. The claim is therefore 50 bytes long.

A verifier computes the fingerprint of the key it found for the claim in the same way, and compares the 2 texts byte for byte. A verifier MUST NOT verify a token with any key whose fingerprint is not equal to its `key` claim, and a mismatch is `Key`. (no vector: pkg/readauth's tests cover the fingerprint, no open implementation holds the key store, and the corpus holds no token)

The claim says which key a verifier looks for and nothing else. The verifier looks for it among the keys that it holds for the tenant of the call and that may call the procedure, and it MUST try that key alone and no other key, and MUST NOT take a key from the token or from the signature. A key that no entry holds is refused with the sshsig reason `UntrustedKey`. (no vector: needs the verifier's own key store and the corpus holds no token)

### The procedure

A procedure is a slash, a service name, a slash and a method name, and it is at most 128 bytes in all, counting both slashes. The service name and the method name are each 1 or more bytes from the ASCII letters, the digits, the dot and the underscore. The service name holds at least 1 dot, because every service is in a package. The text after the first slash that follows the leading one is the method name, so a method name never holds a slash.

A verifier compares the `proc` claim with the name of the procedure being called, byte for byte, and a difference is `Procedure`. (no vector: pkg/readauth's tests cover this, and the corpus holds no token)

### The body hash

The body hash is the text `sha256:` followed by the 64 lower-case hexadecimal digits of the SHA-256 hash of the request message. It is 71 bytes long. The request message is the exact bytes of the message after any decompression and before they are unmarshalled, as the codec of the service receives them. It is not parsed, re-encoded or normalised first. A message of 0 bytes is hashed as an empty input, and its body hash is the one in the worked example below.

A signer of a call token hashes the message itself, and a function that takes a hash from its caller cannot be used to make a token. A verifier hashes the message it received, and compares the result with the `body` claim byte for byte. A difference is `Body`. A verifier MUST cap the size of the message before it hashes it, because the hash reads every byte, and it MUST hash it only after the signature of the token has been verified or accepted from the cache, as step 5 of the checks says. (no vector: pkg/readauth's tests cover the hash, no open implementation holds the cap on the message, and the corpus holds no token)

### The lifetime

The lifetime of a token is `exp` minus `iat`, in seconds. It is from 1 to 300 inclusive, and 300 seconds, which is 5 minutes, is the longest a token lives. A signer in the reference implementation writes `iat` as its clock in whole Unix seconds and `exp` as 300 seconds after it, and a signer MAY write a shorter lifetime. A verifier MUST refuse a document whose lifetime is below 1 or above 300, and the refusal is `Malformed`, given when the document is read and not when the time is checked. (no vector: pkg/readauth's tests cover this, and the corpus holds no token)

## Signing a token

A read token is signed in the SSHSIG namespace `tlmaccess-read`, and a call token in the namespace `tlmaccess-call`. Nothing else is signed in either namespace. The message that is signed is `D` exactly as it is written in the header, so that the verifier checks the bytes it received and never a copy it wrote again. The signature is made and verified as sshsig.md says, so the signed data commits to the namespace and to the hash of `D`, and `S` is the armored result.

The namespaces are separate so that a read token can never be taken for a call token. A signer that shows a person what it is about to sign can describe a signature in `tlmaccess-call` as a change to the tenant, and it has no reason to describe one in `tlmaccess-read` as more than a read. A verifier MUST verify a read token only in `tlmaccess-read` and a call token only in `tlmaccess-call`, and a signature made in the other namespace is refused with the sshsig reason `Namespace`. (no vector: pkg/readauth's tests cover this, and the corpus holds no token)

A signer that registers the bytes it signs before it signs them, such as a signing gate that approves a preimage once and signs it once, composes `D` of a call token from claims it built, signs it in `tlmaccess-call`, and then builds the header from `D` and the signature. Building the header takes the signer's public key, parses the header and checks the signature under that key in `tlmaccess-call`, so it refuses what a verifier's reading or signature check would refuse, and a signer learns at once that a header cannot pass. It runs after the signature exists and holds the claims only to the claim grammars, so a signer's protection against signing claims it did not build is to compose `D` itself before it signs. A read token has no such split, because its meaning is fixed and a signer composes it itself. (no vector: pkg/readauth's tests cover this; its `CallPayload` composes `D` and is the only composer of call claims, its `AssembleCall` builds the header and refuses what `ParseCall` or the verifier would refuse, and its `MakeCall` is `CallPayload` and a signature of it, joined; the corpus holds no token)

The reference signer hashes `D` with `sha512` inside the signature. sshsig.md says that a verifier accepts `sha256` as well, and a token verifier accepts both.

## Checking a token

A verifier checks a token in 5 steps, in this order. The order keeps a hostile token cheap, because a token that fails an early step costs a few base64 decodes and no signature check.

1. It reads the header value with the rules of the sections above, and gives `Malformed` for a header value that does not meet them. The reference implementation reads `D` and then `S`, decodes `D` as canonical JSON, and then holds the claims to their grammars in the order audience, key, procedure, lifetime and, for a call token, body hash. All refusals of this step are `Malformed`, so the order inside the step does not change what a caller sees. This step reads no signature and no clock.
2. It holds the claims to this call, in the order of the next section. The first failure decides the refusal. This step reads no signature either, so a token that passes it is only a token that is for this call.
3. It finds the key that the `key` claim names, as the section on the key fingerprint says. When the verifier has cached an acceptance for this token, step 4 is already done, as the section on the cache key says.
4. It verifies the signature of the token in the namespace of its kind, for exactly the key it found.
5. For a call token only, it reads the request message, within the cap that the section on the body hash gives, and holds it to the `body` claim. When the body matches, the step yields the spend ID of the replay section for the key found in step 3, and it yields nothing otherwise. This step comes last, so that no caller without a valid signature can make the service read a request body. It runs after a verified signature and after a cache hit alike, because a cached acceptance does not know the message of this call.

A verifier MUST run these steps in this order. It MUST run steps 1 to 3 on every call, and step 5 on every call with a call token, including a call whose signature it verified before, because a cached acceptance does not know the tenant, the procedure, the message or the time of this call, and it does not know whether the key is still held. (no vector: pkg/readauth's tests cover the order of its checks, no open implementation holds the caller that runs them on every call, and the corpus holds no token)

A verifier MUST give the caller the same answer for every refusal of every step, which is the Connect code `unauthenticated`, and MUST keep the reason for its own log. There are 2 exceptions, both of which proto.md answers with `permission_denied`: a token that verifies under a key of a policy head that has expired ("Who may call AgentService"), and from v0.2 (access#1581) a token that passes every step under a key that the tenant trusted once and its current head does not ("Who may call OwnerService"). A reason MUST NOT hold the token, and any text from the token that a reason quotes MUST be clipped to a short length, so that a refusal does not grow with its input. (no vector: no open implementation holds this, because it is the coordinator's reply, and the corpus holds no token)

### What a call holds a token to

The verifier gives the check the tenant of the call, the coordination services it answers as, the procedure being called and the clock. A call token's request message is checked later, by step 5. The tenant is the value of the `Tlmaccess-Tenant` header of the request, and a verifier MUST hold that header to the spelling of a tenant in the audience grammar, so that the header and the audience never accept different spellings. (no vector: no open implementation holds this, because the coordinator reads the header, and the corpus holds no token)

The checks run in this order, and the first that fails gives the refusal named.

1. The audience. The `aud` claim MUST equal, byte for byte, the audience that the verifier writes for the tenant of the call and one of its coordination services. The list of services holds more than 1 service while a pin is rolled out, with the old pin and the new. A tenant that cannot be written into an audience, an empty list, and a service that cannot be written into one match nothing, so they refuse every token. The verifier MUST NOT normalise what arrived before it compares, because the 1 comparison binds the tenant, the service and the pin together. Otherwise `Audience`. (no vector: pkg/readauth's tests cover this, and the corpus holds no token)
2. The procedure. The `proc` claim MUST equal the procedure being called. Otherwise `Procedure`. (no vector: pkg/readauth's tests cover this, and the corpus holds no token)
3. The time. The verifier reads its clock in whole Unix seconds, dropping any fraction. When that time is equal to or later than `exp`, the token is expired, and the refusal is `Expired`. When `iat` is more than 30 seconds later than that time, the refusal is `NotYetValid`. A token whose `iat` is exactly 30 seconds ahead is accepted. (no vector: needs a clock, which a corpus case does not hold)

The tenant sits in the audience and not in a field of its own, and the audience check and the key lookup name the tenant for different jobs. The audience check binds the token to the tenant its signer meant, and the key lookup binds the key to a tenant that trusts it. A key that 2 tenants both hold passes the key lookup for either, so only the audience check stops its token for the first tenant from being used on the second, and neither check replaces the other. (no vector: a statement about the 2 checks together, which pkg/readauth's tests cover)

### What a signature is checked for

A verifier asks for 1 signature to be verified, with the key it found as the only trusted key, the namespace of the kind, `D` as the message, `S` as the only signature and 1 as the number of signers needed. The verification is the one of sshsig.md for a list of signatures, including the second check by `ssh-keygen` that sshsig.md describes, and a verifier MUST accept a token only when it accepts the signature. A key that is not held, and a key with another fingerprint than the claim, are refused as "The key fingerprint" says, and `Key` is given before any signature is read. A signature that does not verify gives the reason that sshsig.md gives, such as `BadSignature`. A signature made by another key than the one named gives `Quorum` with `UntrustedKey`, which is how sshsig.md refuses a list that no trusted key signed. (no vector: pkg/readauth's tests cover this, and the corpus holds no token)

A verifier MAY put its own gate in front of the verification, such as a rate limiter, if what it gates is the full verification of sshsig.md and not a shortcut. (no vector: a choice of the verifier's deployment)

## Replay

A verifier can avoid repeating the verification of a signature, and it has to stop a captured token from doing more than it could do before. The rules differ by kind.

### The cache key

The cache key of a token is the SHA-256 hash of the exact header value, which is the text of `D`, the dot and the text of `S`, both parts as they arrived. It is 32 bytes. A header value has 1 spelling, so the bytes that are hashed are the bytes that arrived. A token with the same `D` and another signature has another cache key, and that includes an ECDSA signature `(r, s)` and its twin `(r, n - s)`.

A verifier MAY cache acceptances keyed on the cache key of the token, and it checks the cache before it starts any `ssh-keygen` process. A cache hit skips the verification of the signature and nothing else. (no vector: pkg/readauth's tests cover the cache key, no open implementation holds the cache, and the corpus holds no token)

A verifier MUST NOT key a cache or a verdict on the identifier of what was signed, which is the hash of the key, the namespace and the document and leaves the signature out. Every byte of a document is predictable, so a cache keyed on a name that leaves out the signature would accept a guessed document with a junk signature. For the same reason a verifier MUST NOT key a cache on any part of the token that leaves out `S`. (no vector: pkg/readauth's tests cover the cache key, no open implementation holds the cache, and the corpus holds no token)

A verifier MUST cache acceptances only, and MUST NOT cache a refusal. A refused token that was cached could be used by anyone to block a victim's next token, by sending the same document with a garbage signature first. A junk signature over a cached document has another cache key, so it is verified and refused, and nothing of it is stored. (no vector: pkg/readauth's tests cover the cache key, no open implementation holds the cache, and the corpus holds no token)

### A read token

A read token can be sent again until it expires, and nothing of it is spent. A replay is a cache hit. There is no nonce, because a captured read token gives only what its key could already read, for 1 procedure, until `exp`. A read token does not cover the request body.

### A call token

A call token covers the 1 request it names, so a captured one can only repeat that request until `exp`. A handler that the service's spec names as unsafe to run twice with the same message goes further, and spends an identifier of the token, which this file calls the spend ID. The body check of step 5 is what yields the spend ID, and it yields it only when the body matches, so a handler cannot reach a spend ID for a call whose body check failed.

The spend ID is the lower-case hexadecimal SHA-256 hash of 3 strings, written one after the other. Each string is an RFC 4251 string, which is a 4-byte big-endian length and then the bytes. The first is the wire encoding of the public key that the verifier found for the `key` claim. The second is the namespace `tlmaccess-call`. The third is the 32 bytes of the SHA-256 hash of `D`. The signature is not part of it, so the 2 valid signatures of an ECDSA pair, `(r, s)` and `(r, n - s)`, give 1 spend ID, and that is why it names a replay record where the cache key could not. The spend ID is only compared inside the verifier, so a verifier that shares its record with no other implementation MAY use another injective function of the same 3 inputs. (no vector: a name that stays inside the verifier; pkg/readauth's tests compare it with the SSHSIG signed ID of pkg/sshsig, and pkg/readauth's example_values_test.go holds the worked example's values)

A handler that the service's spec names as unsafe to run twice with the same message MUST spend the spend ID of every call it accepts, whether the signature was verified for this call or the acceptance came from the cache. A cache hit skips the verification, so without the spend a replayed call would run again. The handler MUST refuse the call when the spend ID is already spent. (no vector: needs a record of spent identifiers, which a corpus case does not hold)

A handler MUST spend only the spend ID that step 5 yielded, and so only once the token is accepted, which includes the body check, so that a call whose body does not match spends nothing. It MUST NOT spend, or look at the record, to decide whether to accept a token. The spend ID leaves out the signature, and every byte of the document is predictable, so a spend made before acceptance would let anyone burn a victim's next call by sending its document with a junk signature. (no vector: needs a record of spent identifiers, which a corpus case does not hold)

A handler MUST test the record and spend the spend ID in 1 atomic step, so that 2 concurrent calls with the same token cannot both find it unspent. (no vector: needs a record of spent identifiers, which a corpus case does not hold)

A handler MUST keep a spent ID at least until the `exp` of the token. A token cannot be accepted at or past its `exp`, by the step that checks the time, so a record of a spent ID is of no use once the clock that the verifier checks with has passed `exp`. (no vector: needs a record of spent identifiers and a clock, which a corpus case does not hold)

A handler that can run twice with the same message and no harm MAY skip the spend, and then a captured call token repeats its request until `exp`. (no vector: a choice of the handler, which the corpus cannot show)

## A worked example

The values below were produced by the reference implementation, from a signer whose key is the P-384 key with the line `ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJZDHQQeOFpcLhL4n6wY0iWJuZzIpMw0hiU7P5pdlIQ860Ptd50uYzbYOS5sgIXSlh95cYvPF/WtYnEZDtAZI29+bNNKVmZdNy216PDjMgt5+fvKjiha5J1zxdgGW9vUMg==`, at Unix time 1800000000. The tenant is `0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77`. The coordination service has the URL `https://coordinator.example.com:8443` and a pin that is `sha256:` and 32 repetitions of `ab`, which is not the hash of any certificate. The procedure is `/tilism.access.owner.v1.OwnerService/ListHosts`. The call example reuses the procedure of the read example to show the difference between the 2 documents, and a procedure that is read-only takes a read token in use.

The fingerprint of the key is `SHA256:9gIzsw7roRdNb8iLFq7S4J3YLFNbHhf7Ky5D8v+rHIY`. The audience is 145 bytes long.

```
0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab
```

The document of the read token is 304 bytes long, written on 1 line with no whitespace.

```
{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","exp":1800000300,"iat":1800000000,"key":"SHA256:9gIzsw7roRdNb8iLFq7S4J3YLFNbHhf7Ky5D8v+rHIY","proc":"/tilism.access.owner.v1.OwnerService/ListHosts"}
```

The request message of the call token is the 27 bytes `{"host":"web1.example.com"}`, and its body hash is `sha256:ee172dd4119a11196f43bc4d0045f556ef48b498741c81a1fa5f3d523bf22a24`. The body hash of a message of 0 bytes is `sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`. The document of the call token is 385 bytes long, also written on 1 line.

```
{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","body":"sha256:ee172dd4119a11196f43bc4d0045f556ef48b498741c81a1fa5f3d523bf22a24","exp":1800000300,"iat":1800000000,"key":"SHA256:9gIzsw7roRdNb8iLFq7S4J3YLFNbHhf7Ky5D8v+rHIY","proc":"/tilism.access.owner.v1.OwnerService/ListHosts"}
```

The spend ID of that call token and that key is `337b1e9a74f9bd189eb0c3395c2a1e65f330af759f054aeafaabfc428f6353ce`.

## Refusals

Each row is a refusal that a verifier gives, written as the name of the refusal without its `Err` prefix. A refusal can carry another error that says more, and a verifier's caller tests for the refusal. The rows are not corpus reason codes, because the corpus holds no token.

| Reason | When a verifier gives it |
|---|---|
| `Malformed` | The header value is not the 1 spelling of a token of its kind. That covers a header that is too long, not 2 strict base64 parts, a document that is not canonical JSON of exactly the 5 fields of a read token or the 6 of a call token, a claim outside its grammar, and a lifetime outside 1 to 300 seconds. It is given when the header is read, before any claim is held to the call. It also wraps the decoder's reason when the canonical decoder refused the document. A signer's function that makes a token gives it for a claim that reading would refuse. |
| `Audience` | The `aud` claim is not the audience written for the tenant of the call and 1 of the coordination services, so the token is for another tenant, another service or another pin. It is also given when an audience cannot be written, as "The audience" says. |
| `Procedure` | The `proc` claim is not the procedure being called. It is given after the audience check. |
| `Body` | The `body` claim of a call token is not the body hash of the request message that was received. It is given by step 5, after the signature has been verified or accepted from the cache, and before the call is spent or run. |
| `Expired` | The verifier's time, in whole seconds, is equal to or later than `exp`. |
| `NotYetValid` | `iat` is more than 30 seconds later than the verifier's time. |
| `Key` | The key the verifier holds for the claim has another fingerprint than the `key` claim. It is given before the signature is read. |

The verification of the signature can give the refusals of sshsig.md as well, among them `UntrustedKey` for a verifier that holds no key for the claim, `Namespace` for a signature made in the namespace of the other kind, `BadSignature` for a signature that does not verify, and `Quorum` for a signature by another key than the one named. Those are not rows of this table, and sshsig.md describes them.

## Security considerations

This file assumes that anyone can send a coordination service a header value, and that an attacker on the network can capture a token and send it again. It also assumes that a coordination service other than the one a token names may receive the token, and that a signer may be asked to sign bytes that another party composed. It defends the question of whether a key that the verifier already trusts asked for 1 procedure of 1 tenant at 1 service just now, and for a call token, with this request. It does not decide which keys may call which procedure, which each service's section of proto.md gives.

- The limits and the 1 spelling of a header value apply before any signature is read, and the order of the checks puts the cheap ones first. A token that fails an early step costs a few base64 decodes. A token that passes steps 1 to 3 with a junk signature costs 1 signature verification, which "What a signature is checked for" lets the verifier gate. A verifier reads a request body only for a token whose signature it has accepted.
- The audience names the tenant, the service and the pin, and a verifier compares it byte for byte with an audience that it writes itself. So a token for another tenant, service or pin is refused, and a hostile coordinator that receives a token cannot use it on another service.
- A call token names the hash of its request, and a handler that the service's spec names as unsafe to run twice with the same message spends the spend ID. So a captured call token repeats only its own request, at most until `exp` and not at all once it is spent.
- A read token and a call token are signed in separate namespaces, and a verifier chooses the kind from the marking of the procedure. So a signature made to read cannot verify as a call token. A procedure that is marked read-only wrongly is the open item below.
- A cache is keyed on the whole header value and holds acceptances only. So a guessed document with a junk signature can neither be accepted from the cache nor block the next token of its victim, and a spend that waits for acceptance cannot be used to burn a victim's next call.
- Every refusal has the same Connect code, except for a token that verifies under a key of a policy head that has expired, and the reason goes to the log and never holds the token.

These remain open. A read token can be sent again until it expires, and it does not cover the request body, so a captured read token reads whatever its key could read, for its 1 procedure, until `exp`. A handler that skips the spend repeats a captured call until `exp`. A token that passes steps 1 to 3 with a junk signature costs the verifier 1 signature verification. The marking of a procedure as `NO_SIDE_EFFECTS` is held only by review of the service definition, and a wrong marking lets a token that does not cover the request change state. A verifier accepts an `iat` up to 30 seconds ahead of its clock, so a token can stay valid for up to 330 seconds of the verifier's own clock.
