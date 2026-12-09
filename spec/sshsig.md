# SSHSIG as Tilism Access uses it

Every signed object in Tilism Access is a message plus a detached signature in the SSHSIG format that OpenSSH defines in its `PROTOCOL.sshsig` file and that `ssh-keygen -Y sign` and `ssh-keygen -Y verify` read and write. This file says exactly which SSHSIG inputs a Tilism Access verifier accepts. It is written so that a verifier in another language reaches the same verdict as the reference implementation on every input, including the inputs that OpenSSH accepts and Tilism Access refuses.

OpenSSH stays the verifier of record on servers. A component that acts on a signature checks it twice, once by the rules in this file and once by a second check, and it acts only when both accept. This file specifies the first check, and [The second check](#the-second-check) says which second check a component makes and how the verdicts combine.

The signed documents themselves are specified in the files that [the namespace table](#namespaces) names, and the JSON they are written in is specified in `canonical-form.md`. The requirement words and the references to the corpus cases are used as `README.md` says. The corpus is the `testvectors/sshsig` family, and its cases are listed with their OpenSSH verdicts under [The corpus and the OpenSSH versions it pins](#the-corpus-and-the-openssh-versions-it-pins).

## Notation

A string is an RFC 4251 string, which is a 4-byte big-endian length followed by that many bytes. A uint32 is 4 bytes in big-endian order. A byte is 1 octet. "Parse a field" always means that the field has to fit inside the bytes that remain, so a length that points past the end of the input is a malformed signature.

## What a signature commits to

A signature is made over 1 sequence of bytes, which this file calls the signed data. The signed data is built from the namespace, the hash algorithm and the hash of the message. The message itself is never signed directly.

| Part | Encoding | Value |
|---|---|---|
| magic | 6 raw bytes, with no length | the ASCII text `SSHSIG` |
| namespace | string | the namespace the signature is made in |
| reserved | string | empty, which is 4 bytes of zero |
| hash algorithm | string | `sha256` or `sha512` |
| hash | string | the digest of the message under that algorithm, 32 bytes for `sha256` and 64 bytes for `sha512` |

A verifier builds the signed data from the namespace the caller asked for and the hash algorithm the blob names. Step 3 of [Verifying 1 signature](#verifying-1-signature) refuses a blob whose namespace is not the one asked for before the signature is checked, so the 2 are the same bytes.

A signer MUST write an empty reserved field into the signed data. [vector: sshsig/refusal-blob-reserved-tag-signed]

The reference signer hashes the message with `sha512`, and a verifier MUST also accept `sha256`. [vector: sshsig/ed25519-sha256-OpenSSH_9.6p1]

Whatever the signer's key type, the hash of the message is not the hash that the signature algorithm uses inside itself. An RSA signature that names `rsa-sha2-512` can cover a message that was hashed with `sha256`, and the reverse. A verifier MUST NOT require the 2 to match. [vector: sshsig/rsa-2048-sha256-OpenSSH_9.6p1]

## The signature blob

The armored text, once decoded, is the signature blob. It has this layout.

| Part | Encoding | Rule |
|---|---|---|
| magic | 6 raw bytes | the ASCII text `SSHSIG` |
| version | uint32 | exactly 1 |
| public key | string | the signing key in the SSH wire format, as `authorized_keys` carries it in base64 |
| namespace | string | the namespace the signature is made in |
| reserved | string | empty |
| hash algorithm | string | `sha256` or `sha512` |
| signature | string | the SSH signature of the signing key's type, laid out as described below |

A verifier MUST refuse a blob whose first 6 bytes are not `SSHSIG`. [vector: sshsig/refusal-blob-magic-is-not-sshsig]

A verifier MUST refuse a blob whose version is anything other than 1, whether the number is above 1 or below it. [vector: sshsig/refusal-blob-version-2] [vector: sshsig/refusal-blob-version-16777217] [vector: sshsig/refusal-blob-version-0] OpenSSH refuses a version above 1 and accepts version 0, and Tilism Access refuses both.

A verifier MUST refuse a blob that ends inside a field, including a field whose length runs past the end of the blob. [vector: sshsig/refusal-blob-cut-after-version] [vector: sshsig/refusal-blob-cut-inside-public-key] [vector: sshsig/refusal-blob-cut-inside-signature] [vector: sshsig/refusal-blob-length-runs-past-the-end]

A verifier MUST refuse a blob that has any byte after the signature field, including a second signature written after the first. [vector: sshsig/refusal-blob-second-signature-after-the-first]

A verifier MUST refuse a blob whose reserved field is not empty, whether or not the signature covers the text that the field holds. [vector: sshsig/refusal-blob-reserved-tag-unsigned] [vector: sshsig/refusal-blob-reserved-tag-signed] OpenSSH ignores the field when the signature does not cover it, and Tilism Access refuses it, because an unknown tag is a statement that the verifier cannot interpret.

The refusals in this section all give the reason `Format`.

### The signature field

The signature field is itself a sequence of parts, and the part list depends on the key type.

| Part | Encoding | Present for |
|---|---|---|
| format | string | every key type, and it names the signature algorithm |
| signature bytes | string | every key type |
| flags | 1 byte | FIDO keys only |
| counter | uint32 | FIDO keys only |

A verifier MUST refuse a signature field that has any byte after the last part that its key type has. [vector: sshsig/refusal-ed25519-byte-after-signature] [vector: sshsig/refusal-ecdsa-byte-after-s] [vector: sshsig/refusal-sk-ed25519-byte-after-counter] [vector: sshsig/refusal-sk-ecdsa-byte-after-counter] For every key type other than FIDO that is any byte after the signature bytes, and for a FIDO key it is any byte after the counter.

A verifier MUST refuse the signature field of a FIDO key that is shorter than the flags byte and the counter. [vector: sshsig/refusal-sk-ecdsa-no-counter]

## The armor

A signature travels as text, wrapped in a header line and a footer line.

```
-----BEGIN SSH SIGNATURE-----
<base64 text, any number of lines>
-----END SSH SIGNATURE-----
```

The header line is the text `-----BEGIN SSH SIGNATURE-----` and the footer line is the text `-----END SSH SIGNATURE-----`. Every line ends with a line feed (byte 0x0A). The base64 is the standard alphabet of RFC 4648 section 4, with padding.

A verifier MUST refuse input that is longer than 16,384 bytes. [vector: sshsig/refusal-armor-over-the-size-limit] A signature holds 1 public key and 1 signature, and that is under 5,120 bytes even for a 16,384-bit RSA key, so no valid signature is near the limit.

A verifier MUST refuse input whose first byte is not the first byte of the header line, so input with a byte, a blank line or text before the header is refused. [vector: sshsig/refusal-armor-text-before-header] [vector: sshsig/refusal-armor-blank-line-before-header] [vector: sshsig/refusal-armor-no-header]

A verifier MUST refuse a header or a footer that is altered in any way, including a footer that is cut short, and MUST refuse input that has no footer. [vector: sshsig/refusal-armor-header-altered] [vector: sshsig/refusal-armor-footer-altered] [vector: sshsig/refusal-armor-footer-cut-short] [vector: sshsig/refusal-armor-no-footer]

A verifier MUST refuse input that has any text after the footer line, other than 1 line feed that ends it. [vector: sshsig/refusal-armor-text-after-footer] [vector: sshsig/refusal-armor-blank-line-after-footer] A footer line that ends the input is accepted with that line feed and without it. A second line feed, a blank line or any other byte is refused. OpenSSH accepts text after the footer, and Tilism Access refuses it.

A verifier MUST refuse input that has no base64 line between the header and the footer. [vector: sshsig/refusal-armor-header-and-footer-only]

A verifier MUST refuse an empty line between the header and the footer. [vector: sshsig/refusal-armor-blank-line-inside-body] OpenSSH accepts it, and Tilism Access refuses it.

A verifier MUST refuse input that holds a carriage return (byte 0x0D) anywhere inside a base64 line, which includes input whose lines all end in a carriage return and a line feed. [vector: sshsig/refusal-armor-carriage-return-inside-line] [vector: sshsig/refusal-armor-crlf-line-ends] OpenSSH accepts a carriage return inside a line on every pinned version, and accepts carriage return and line feed line ends from 9.6p1 on, and Tilism Access refuses both.

A verifier MUST refuse a base64 line that has a character outside the standard alphabet, a space included, and MUST refuse base64 whose padding is not canonical. [vector: sshsig/refusal-armor-character-outside-base64] The base64 lines are joined with nothing between them and decoded as 1 text, so padding belongs only at the end of the last line, and the unused bits of the last quantum are zero.

A verifier MUST NOT take the width of the base64 lines into account. (no vector: every signature in the corpus is wrapped at 70 characters; pkg/sshsig's layout test covers the other widths) A signature that is wrapped at 64 or 76 characters, or written on 1 long line, carries the same statement as one wrapped at the 70 characters that `ssh-keygen` writes, and it is accepted.

A verifier MUST refuse an empty input. [vector: sshsig/refusal-armor-empty-input]

The refusals in this section all give the reason `Armor`.

Because the armor and the blob each have more than 1 valid encoding of the same statement, a program that deduplicates or records signatures MUST NOT compare them by their bytes. (no vector: this is guidance about records a program keeps, not a verdict on an input) The same statement can be wrapped at several widths, can end with or without a line feed, and an ECDSA signature (r, s) has a second valid twin (r, n minus s). A program that needs a stable name for a statement uses the key, the namespace and the message, and never the armored text.

## Keys, signature formats and hash algorithms

The key in the blob is a public key in the SSH wire format, and the same bytes are what `authorized_keys` carries in base64. The table lists every key type a verifier accepts, the signature format it requires and the checks that apply beyond a plain signature check.

| Key type | Signature format | How the signature bytes are checked |
|---|---|---|
| `ssh-ed25519` | `ssh-ed25519` | Ed25519 over the signed data, with a signature whose scalar part is below the group order |
| `ecdsa-sha2-nistp256` | `ecdsa-sha2-nistp256` | ECDSA on P-256 with SHA-256, and the 2 canonical integers described below |
| `ecdsa-sha2-nistp384` | `ecdsa-sha2-nistp384` | ECDSA on P-384 with SHA-384, and the 2 canonical integers |
| `ecdsa-sha2-nistp521` | `ecdsa-sha2-nistp521` | ECDSA on P-521 with SHA-512, and the 2 canonical integers |
| `ssh-rsa` | `rsa-sha2-256` or `rsa-sha2-512` | RSASSA-PKCS1-v1_5 with SHA-256 or SHA-512 as the format says |
| `sk-ssh-ed25519@openssh.com` | `sk-ssh-ed25519@openssh.com` | Ed25519 over the FIDO data described below, with the user-presence flag set |
| `sk-ecdsa-sha2-nistp256@openssh.com` | `sk-ecdsa-sha2-nistp256@openssh.com` | ECDSA on P-256 over the FIDO data, with the user-presence flag set |

A verifier MUST accept a signature by each key type in the table when the signature is good and the key is trusted. [vector: sshsig/ed25519-sha512-OpenSSH_9.6p1] [vector: sshsig/ecdsa-p256-sha512-OpenSSH_9.6p1] [vector: sshsig/ecdsa-p384-sha512-OpenSSH_9.6p1] [vector: sshsig/ecdsa-p521-sha512-OpenSSH_9.6p1] [vector: sshsig/rsa-2048-sha512-OpenSSH_9.6p1] [vector: sshsig/sk-ed25519-sha512-authored] [vector: sshsig/sk-ecdsa-sha512-authored] Every key type is covered by the corpus.

A verifier MUST refuse a signature whose format is not the format the key type requires, with the reason `SignatureAlgorithm`. [vector: sshsig/refusal-ed25519-key-ecdsa-signature-format]

A verifier MUST refuse a trusted key whose type is not in the table, such as `ssh-dss` and every certificate type, with the reason `SignatureAlgorithm`. (no vector: a key of that kind is no real key to give `ssh-keygen`, so the corpus holds no case; pkg/sshsig's refusal table covers both)

A verifier MUST refuse an RSA signature in the format `ssh-rsa`, which is RSA with SHA-1, whatever the key size, with the reason `SignatureAlgorithm`. [vector: sshsig/refusal-rsa-sha1]

A verifier MUST accept an RSA signature whose format is `rsa-sha2-256` and one whose format is `rsa-sha2-512`, for any hash algorithm of the message. [vector: sshsig/rsa-2048-sha256-OpenSSH_10.0p2] [vector: sshsig/rsa-2048-sha256-OpenSSH_9.6p1] The versions of `ssh-keygen` in the corpus differ here. Every version signs `rsa-sha2-512` by default. Versions from 10.0p2 on sign `rsa-sha2-256` when asked to hash with `sha256`, and the versions before that sign `rsa-sha2-512` over a message hashed with `sha256`.

A verifier MUST refuse a message hash algorithm other than `sha256` and `sha512`, with the reason `HashAlgorithm`, and the check happens when the message would be hashed, so a signature whose key is not trusted is refused for its key and not for its hash. [vector: sshsig/refusal-hash-sha384] [vector: sshsig/refusal-hash-sha1] [vector: sshsig/refusal-untrusted-key-hash-sha384]

The SSHSIG layer sets no minimum key size of its own. The caller decides what a trusted key is, and the documents that hold keys limit their types and sizes (see `bundle.md`). A verifier MAY refuse a key that its cryptographic library cannot verify with, such as a very short RSA key, and the reason is then `BadSignature`. (no vector: no corpus case has a weak key) A verifier MUST refuse a signature by an RSA key whose modulus is over 16,384 bits, the most that OpenSSH accepts, with `Format`. (no vector: no corpus case has such a key; pkg/sshsig's refusal tests cover it)

### ECDSA signatures

The signature bytes of an ECDSA key are exactly 2 SSH mpints, r and then s, as RFC 5656 section 3.1.2 writes them, in the shortest form, and nothing after them. A verifier MUST refuse an ECDSA signature whose integers carry a redundant leading zero byte, and MUST refuse one with any byte after s, with the reason `Format`. [vector: sshsig/refusal-ecdsa-redundant-leading-zeros] [vector: sshsig/refusal-ecdsa-byte-after-s] OpenSSH accepts the redundant zero, and Tilism Access refuses it.

### Ed25519 signatures

A verifier MUST refuse an Ed25519 signature whose scalar part s is not below the group order, so that adding the group order to s does not produce a second valid signature, with the reason `BadSignature`. [vector: sshsig/refusal-ed25519-s-plus-group-order] OpenSSH 10.3p1 and 10.6p2 also refuse it, and the versions before those accept it.

### FIDO keys

A FIDO key is a key whose type name starts with `sk-`. Its public key carries, after the key material, an application string, which is `ssh:` unless the owner chose another. The signature carries the flags byte and the counter after the signature bytes. What the key signs is not the signed data but this value, as `PROTOCOL.u2f` defines it.

| Part | Encoding |
|---|---|
| application digest | the SHA-256 of the application string, 32 bytes |
| flags | 1 byte, the flags byte of the signature |
| counter | uint32, the counter of the signature |
| data digest | the SHA-256 of the signed data, 32 bytes |

An ECDSA key signs that value with SHA-256 as its hash, and an Ed25519 key signs the value as it is.

A verifier MUST refuse a FIDO signature whose flags byte does not have the user-presence bit set, which is the bit with the value 0x01, with the reason `UserPresence`, and MUST NOT report it as `BadSignature`, so that a caller can tell a key that nobody touched from a forgery. [vector: sshsig/refusal-sk-ecdsa-no-user-presence] [vector: sshsig/refusal-sk-ecdsa-user-verification-without-presence] A flags byte that has only the user-verification bit set, 0x04, does not count as presence. OpenSSH accepts both.

A verifier MUST NOT refuse a FIDO signature for the value of any flag bit other than the user-presence bit, and it does not return the flags or the counter to its caller, so a caller cannot use the counter to detect a cloned key. (no vector: the corpus holds only signatures with the flags byte 0x01; pkg/sshsig's tests cover the others)

A verifier MUST refuse a FIDO signature whose format is the WebAuthn format, `webauthn-sk-ecdsa-sha2-nistp256@openssh.com`, on a `sk-ecdsa-sha2-nistp256@openssh.com` key, with the reason `SignatureAlgorithm`. [vector: sshsig/refusal-sk-ecdsa-webauthn-format] OpenSSH 8.4p1 and later accept it.

## Namespaces

A namespace is the interpretation domain of a signature. A signature made in 1 namespace is refused in every other, and a namespace that names a signer role fixes which keys may have signed an object before the object is read.

A verifier MUST refuse an empty namespace, and MUST refuse a namespace that has any character outside the ASCII letters, the digits, the dot, the underscore and the hyphen, since the namespace is written into the file that `ssh-keygen` reads and anything else would change what that file says, with the reason `Namespace`. (no vector: an empty namespace cannot be asked of `ssh-keygen`, and a namespace with a quote or a space needs code to build; pkg/sshsig's refusal table covers both) This file calls that the namespace grammar.

A verifier MUST refuse a signature whose namespace is not the one the caller asked for, with the reason `Namespace`. [vector: sshsig/refusal-namespace-other]

The table lists every namespace in which a Tilism Access component signs or verifies, and the ones that v0.2, v0.2.1 and later releases specify before their code is built, whose rows say "from v0.2", "from v0.2.1" or "newer than v0.2.1". `tlmaccess-agent-invite-approval` is reserved and never signed, so a verifier refuses every signature in it. The `Who signs` column is a summary, and the file in the last column owns every rule of the namespace, including which keys a verifier trusts. The corpus signs its sshsig family in the namespace `tlmaccess-test`, which no Tilism Access object uses.

| Namespace | What is signed | Who signs | Described in |
|---|---|---|---|
| `tlmaccess-grants` | a grants document | the admin keys, to the admin threshold | `bundle.md` |
| `tlmaccess-grants-delegated` | a grants document made by a delegate | the delegate's keys, to the delegate's quorum | `bundle.md` |
| `tlmaccess-revoke-owner` | an owner revocation record | the admin keys | `revocation.md` |
| `tlmaccess-revoke-narrowing` | a narrowing revocation record | the narrowing key | `revocation.md` |
| `tlmaccess-revoke-agent` | an agent revocation record | 1 of the owner's read keys | `revocation.md` |
| `tlmaccess-revoke-delegated` | a delegate revocation record | 1 of the delegate's keys | `revocation.md` |
| `tlmaccess-sync` | a sync proof | a sync key | `syncproof.md` |
| `tlmaccess-host-report` | an applied-state report | the host key that the owner enrolled | `hostreport.md` |
| `tlmaccess-host-logins` | a login report | the host key that the owner enrolled | `hostreport.md` |
| `tlmaccess-host-claims` | a claim report | the host key that the owner enrolled | `hostreport.md` |
| `tlmaccess-host-key` | a host key document | 1 of the admin keys of the owner's applied policy | `hostreport.md` |
| `tlmaccess-agent-request` | an agent's request for a certificate | the agent's key, from the agent object of the verifier's policy | `agentdoc.md` |
| `tlmaccess-cert-ask` | an agent's ask to the CA for the approved certificate | the agent's key, from the agent object of the verifier's policy | `agentdoc.md` |
| `tlmaccess-agent-invite` | the owner's invite for 1 new agent key | 1 of the admin keys of the owner's applied policy | `agentdoc.md` |
| `tlmaccess-agent-join` | a new agent's join of an open invite | 2 signatures over the same bytes, by the invite key that the stored invite names and by the `agent_key` that the join names | `agentdoc.md` |
| `tlmaccess-join-request` | a new owner device's join request, from v0.2 | the `key` that the request names, which is the new device's | `pairing.md` |
| `tlmaccess-device-invite` | the owner's invite for 1 new owner device, from v0.2 | 1 of the read keys of the owner's applied policy | `pairing.md` |
| `tlmaccess-device-join` | a new owner device's join of an open device invite, from v0.2 | 2 signatures over the same bytes, by the invite key that the stored invite names and by the `key` that the join names, which is the new device's admin key | `pairing.md` |
| `tlmaccess-policy` | a policy document | the admin keys of the policy it follows | `policydoc.md` |
| `tlmaccess-keylist` | a key list | 1 of the admin keys of the policy that the list names | `policydoc.md` |
| `tlmaccess-key-handle` | a key handle document | 1 of the admin keys of the owner's policy head | `policydoc.md` |
| `tlmaccess-read` | a read token | a key that the verifier's policy trusts, as `readauth.md` describes | `readauth.md` |
| `tlmaccess-call` | a call token | a key that the verifier's policy trusts, as `readauth.md` describes | `readauth.md` |
| `tlmaccess-console` | a console sign-in token, from v0.2 | 1 admin key of the tenant's policy head | `signin.md` |
| `tlmaccess-signin-method` | a sign-in method change document, from v0.2 | 1 admin key of the tenant's policy head, or of its anchor before it has a head | `signin.md` |
| `tlmaccess-signup` | the sign-up claims, from v0.2 | every admin key of the anchor that the sign-up sends | `signin.md` |
| `tlmaccess-closure` | an account closure document, from v0.2.1 | the threshold of the head's closing keys (`signin.md`, "What a closure needs"), as a list of 1 to 16, and never a recovery key, an admin key of kind `software` or a read key | `signin.md` |
| `tlmaccess-key-check` | a key check, which no other component reads | the owner's own new or existing admin key, on the owner's device | this file |
| `tlmaccess-audit-head` | a head of a tenant's activity log | the tenant's audit-head key, which the coordinator holds | `auditlog.md` |
| `tlmaccess-ca-binding` | the hosted CA's binding of a new routine CA key to an owner's run, newer than v0.2.1 | 2 signatures over the same bytes, the first by the `routine_ca` that the binding names and the second by the vendor relay key that the reader's release pins | `hostedca.md` |
| `tlmaccess-release` | a release's `SHA256SUMS` | the release key pinned in the binary that checks it, an `ecdsa-sha2-nistp384` key | the release process, outside this specification |
| `tlmaccess-agent-invite-approval` | reserved, never signed: the publish that adds an agent's key is its invite's approval | none, and a verifier refuses every signature in it | `agentdoc.md` |

The text `tlmaccess-invite-seal-v1`, the HPKE `info` of the seal, is no namespace (`agentdoc.md`). Nor are `tlmaccess-sas-code-v1`, `tlmaccess-sas-commit-v1`, `tlmaccess-sas-confirm-v1`, `tlmaccess-sas-swap-v1` and `tlmaccess-device-anchor-v1`, the labels of the pairing code, the commitment, the confirmation code, the role swap's proof and a device token's anchor check (`pairing.md`), and nor are `tlmaccess-host-join-v1` and `tlmaccess-account-check-v1`, the labels of a server's join and of its account check (`hostjoin.md`). A namespace or other label MUST NOT take any of them. (no vector: it limits the names that this specification gives)

A verifier of a signed document MUST pick the type of the document from the namespace the signature was verified in, and never from anything the document says. (no vector: the case in the bundle family named grants-refuse-unknown-namespace covers it, and this file's corpus is the sshsig family) A namespace that the document parser has no document type for is refused as `UnknownNamespace`, which is a refusal of the document layer and not of SSHSIG.

The 3 namespaces of a host's reports are of documents that the host signs with the key that the table names, and not with a key of a grants document, so the grants document parser reads none of them. The coordinator picks the namespace from the call that carries the report (`Report`, `PostLogins` or `PostClaims`), and a verifier of a report MUST NOT take the namespace from anything that the report says. (no vector: the corpus holds no report; pkg/hostreport's tests cover the 3 calls) `hostreport.md` gives the rest, and the host key document of `tlmaccess-host-key` too.

The 2 namespaces `tlmaccess-agent-request` and `tlmaccess-cert-ask` are of a request, which goes to the coordinator and, from its storage, to the owner's tool and the delegates, and of an ask, which goes to the CA. A verifier MUST refuse a request that is presented as an ask and an ask that is presented as a request, with the namespace check above, so that a request that nobody has approved is never answered with a certificate. (no vector: the corpus holds no agent document; pkg/agentdoc's tests cover the cross row) The verifier takes the agent's key from the agent object of the policy that it has verified and never from the document, as `agentdoc.md` says.

A verifier of a join MUST take the invite key from the invite that it stored and never from the join, and MUST refuse a join that has not both signatures, by 2 distinct keys, in `tlmaccess-agent-join` (agentdoc.md, "The rules of the join"), or in `tlmaccess-device-join` for a device join (pairing.md, "The device join object"). (no vector: the corpus holds no agent document; pkg/agentdoc's tests cover the rows)

A key check is a check that the owner's tool runs on its own device, when it makes an admin key and when the owner asks it to check one, to learn that the key signs and that a FIDO key sets the user-presence flag. Its message is the 20 bytes `tlmaccess-key-check\n` followed by 32 random bytes that the tool chooses for each check, and the tool verifies the signature at once, under the key it asked, and discards it. No component other than the tool that made the check reads a signature in this namespace, and a verifier of any other role MUST refuse it, as the namespace rule above already does. (no vector: the check is local and the corpus has no key-check case) The random bytes keep a key check from being the same message twice, so a signer that shows the message it signs, such as the Mac app's, can name it and never show 2 checks as 1.

A signature does not name its own namespace for the verifier's benefit. The caller names the namespace it expects, from the role it is checking, and the verifier compares.

### Reading a blob before verifying it

A caller that learns the role only from the signature, such as a coordinator that receives an upload, MAY read the namespace of the blob before it verifies the signature. (no vector: the answer is a function of the armor alone and the corpus holds verdicts of whole verifications; pkg/sshsig's `Namespace` is the reference) The reading parses the armor and the blob as step 2 of [Verifying 1 signature](#verifying-1-signature) does, so it refuses with `Armor` or `Format` where that step does, and it refuses a namespace outside the namespace grammar with `Namespace`. It checks no key and no signature, so the answer is a claim by whoever made the bytes. A caller MUST use it only to choose the role, the keys that may sign and an early refusal, and MUST then verify the signature in the namespace it chose, which refuses a blob for any other. (no vector: the answer is a function of the armor alone and the corpus holds verdicts of whole verifications; pkg/sshsig's refusal table and `TestNamespaceAgreesWithVerify` cover it)

A caller that matches signatures by their signer, such as a coordinator that joins the signatures it holds with the ones that arrive, MAY read the key of the blob before it verifies the signature. (no vector: the answer is a function of the armor alone and the corpus holds verdicts of whole verifications; pkg/sshsig's `Signer` is the reference) The reading parses the armor and the blob as the reading of the namespace does, so it refuses with `Armor` or `Format` where that does, and it refuses a key that does not parse with `Format`. It checks no signature and nothing about the key, such as its type or its size, so the answer is a claim by whoever made the bytes. A caller MUST use it only to pick the keys and to match signatures, comparing wire encodings, and MUST then verify each signature under the keys it picked, which refuses a blob by any other key. (no vector: the answer is a function of the armor alone and the corpus holds verdicts of whole verifications; pkg/sshsig's `TestSigner` covers it)

## Verifying 1 signature

A verifier checks 1 armored signature against a message, the namespace the caller expects and a set of trusted keys. The checks run in this order, and the first failure decides the reason.

1. The namespace the caller asked for is in the namespace grammar of [Namespaces](#namespaces). Otherwise the reason is `Namespace`. This is the first check, in the verification of 1 signature and of a list alike.
2. The armor is well formed by [The armor](#the-armor), or the reason is `Armor`, and the blob passes the refusals of [The signature blob](#the-signature-blob) above its subsection [The signature field](#the-signature-field), or the reason is `Format`.
3. The namespace in the blob equals the namespace asked for. Otherwise the reason is `Namespace`.
4. The key in the blob is 1 of the trusted keys. Otherwise the reason is `UntrustedKey`. The comparison is of the wire encodings, byte for byte, and the key in the blob is never trusted for being in the blob.
5. The message is hashed with the hash algorithm in the blob. An algorithm that [Keys, signature formats and hash algorithms](#keys-signature-formats-and-hash-algorithms) does not allow gives the reason `HashAlgorithm`.
6. The signature field is read and checked in this order.
   1. The key type is in the key table and the format fits it. Otherwise the reason is `SignatureAlgorithm`.
   2. The bytes after the signature bytes are exactly what the key type has there by [The signature field](#the-signature-field). Otherwise the reason is `Format`.
   3. A FIDO signature has the user-presence flag by [FIDO keys](#fido-keys). Otherwise the reason is `UserPresence`.
   4. An ECDSA signature is 2 canonical mpints by [ECDSA signatures](#ecdsa-signatures). Otherwise the reason is `Format`.
7. The signature verifies over the signed data. Otherwise the reason is `BadSignature`.

A verifier MUST run the checks in this order, so that a hostile signature by a key nobody trusts costs a parse and a comparison and never a hash of the message. [vector: sshsig/refusal-untrusted-key-hash-sha384]

A verifier MUST refuse a signature whose message differs from the message that was signed, with the reason `BadSignature`. [vector: sshsig/refusal-message-changed]

A verifier MUST accept a signature that passes every check, whichever of the versions of `ssh-keygen` in the corpus table below made it. [vector: sshsig/refusal-control-unmodified] [vector: sshsig/ed25519-sha512-OpenSSH_8.2p1]

The message has no size limit in this format. The caller caps the message by the cap of the object it carries.

## Verifying a list of signatures

An object that needs a quorum carries a list of signatures. The caller gives the list, the namespace, the trusted keys and the least number of distinct trusted signers it needs, which is a number from 1 up. The list is checked as a whole.

A list MUST hold from 1 to 16 signatures, so that a quorum is at most 15, and the reason for a list that is empty or longer is `SignatureCount`. (no vector: a list is not a case file; pkg/sshsig's refusal table covers the empty list and 17 signatures)

A verifier MUST check the list in the order of these steps, and the first failure refuses the whole list with its reason. (no vector: a list is not a case file; pkg/sshsig's refusal table covers it)

1. The namespace asked for is in the namespace grammar. Otherwise the reason is `Namespace`.
2. The number of signers the caller needs is at least 1. Otherwise the reason is `Quorum`.
3. The number of signatures is within the limit above. Otherwise the reason is `SignatureCount`.
4. The signatures are taken in the order of the list. For each one, its armor and blob are read, and its signer is compared with the signers before it. The first signature that is malformed, or whose signer repeats an earlier one, refuses the whole list, with the reason of that signature, which is `Armor` or `Format` for a malformed one and `DuplicateSigner` for a repeat. A repeat counts whether or not the key is trusted. No message is hashed until the whole list has been read.

An empty list with a need of 0 therefore gives `Quorum`, and an empty list with a need of 1 gives `SignatureCount`. A list of 2 signatures by 1 signer followed by a malformed one gives `DuplicateSigner`, and a malformed one followed by 2 by 1 signer gives its own reason.

2 keys are the same signer when they are the same secret. A software Ed25519 key and a FIDO Ed25519 key that carry the same point are 1 signer, and so are a software ECDSA key and a FIDO ECDSA P-256 key that carry the same curve and point, whatever the application string of the FIDO key says. Whoever holds the secret of one can sign as the other, because the flags of a FIDO signature are only signed data. Every other key is its own signer, named by its whole wire encoding. A verifier MUST count a key and its FIDO twin as 1 signer toward a quorum. (no vector: a list is not a case file; pkg/sshsig's refusal table covers both twins)

A verifier MUST ignore a signature by a key that is not trusted, without hashing the message, without counting it and without checking its namespace, so that a stray signature cannot sink a list whose quorum is met. (no vector: a list is not a case file; pkg/sshsig's refusal table covers it)

A verifier MUST check every signature by a trusted key against the namespace asked for and against the message, and MUST refuse the whole list when 1 of them fails, with the reason of that failure. (no vector: a list is not a case file; pkg/sshsig's refusal table covers it)

A verifier MUST refuse the list when fewer distinct trusted signers than the caller needs made a good signature, with the reason `Quorum`. (no vector: a list is not a case file; pkg/sshsig's refusal table covers it) When the list also held a signature by an untrusted key, the refusal also carries `UntrustedKey`, so that a caller that may learn the key later, such as one that expects a later document to introduce a signer, can defer the list and not refuse it.

A verifier that returns what it verified returns the exact message, the namespace and every distinct trusted key that signed, in the order of the signatures in the list. A caller that needs a quorum compares the number of keys with its need.

## Merging a stored list with arriving signatures

A store that holds the signatures of a document and receives more over the same document merges them. The merge takes the namespace, the keys that may sign, the message, the held list and the arriving list, and it works in these steps, in this order.

1. It checks the namespace before anything else, and the reason for one outside the namespace grammar is `Namespace`.
2. It keeps only the signatures by a key of the given keys, compared by the exact wire encoding of the key, as a verifier compares trusted keys. A merge MUST NOT compare by signer, because the signature of a key's FIDO twin, which no reader trusts, would then take the place of the key's own and lose its vote. (no vector: a merge is not a case file; pkg/sshsig's merge table covers it) A signature that does not parse is dropped here, since it names no key.
3. It keeps 1 signature for each key, a held one before an arriving one, so that step 4 counts keys and not signatures. As a consequence a held signature takes the place of its key's arrivals.
4. When more than 16 signatures are left, it refuses, with the reason `SignatureCount`.
5. It drops every signature that is left and does not verify in the namespace under the key it carries, a held one included.

The result is the held signatures in their order and then the arriving ones, and it passes the checks of a list above for any keys that include the given ones. A signature that fails to verify is dropped by the merge and is not an error. A merge costs the parse of every signature given and then the checks of step 5, up to 16 checks and 2 hashes of the message, so the caller caps the message and the request. (no vector: a merge is not a case file; pkg/sshsig's `Merge`, `Prune` and their table are the reference)

## The second check

Apart from the iPhone app, which the next paragraph covers, a component MUST make its second check with `ssh-keygen -Y verify`, as [The check by ssh-keygen](#the-check-by-ssh-keygen) describes. (no vector: it describes the environment and not an input; pkg/sshsig's tests cover it) Apart from the iPhone app, a component without a usable `ssh-keygen` fails at start with `OpenSSHMissing` or `OpenSSHUnsupported`, and MUST NOT fall back to an in-process check. (no vector: it describes the environment and not an input; pkg/sshsig's tests cover it)

The 1 exception for the types that OpenSSH verifies is the iPhone app, which cannot run a process. Its first check is the Go reference implementation, and its second is the app's own check in Swift over CryptoKit and Security.framework, which shares no code with the Go one, and each passes the `testvectors/sshsig` corpus. The order is the same at every site: in the Go client that the app links in-process, in its helper and in its `follow`, the Go check is first and the Swift check second. No other pair is a second check. At start the iPhone app runs the probe of [The check by ssh-keygen](#the-check-by-ssh-keygen) through the Swift check, and it fails with `OpenSSHUnsupported` when either answer of the probe is wrong.

Each check of a signature gives 1 of 3 verdicts. `Good` is an acceptance. `Refused` is a check that ran to its end and failed, which includes a key other than the one expected, a bad signature, another namespace and a signature or a key that the check cannot parse. `NoVerdict` is a check that did not run to its end, such as a crash, a resource failure, a timeout or a callback that never answered. The first check gives only `Good` or `Refused`. The Swift check, as the iPhone's second check, gives `Good` for an acceptance, `Refused` for a refusal that is a reason of [Refusals](#refusals), and `NoVerdict` for anything else, a panic or a callback that never answered included.

The verdicts combine per signature. A component MUST accept a signature only when both checks give `Good`. (no vector: the verdict of a second implementation; pkg/sshsig's refusal table covers it with a stand-in `ssh-keygen`, and the iPhone's pair is held to the corpus) The reason of a signature that is not accepted is found in this order.

1. When the first check refuses, the reason is its own.
2. When the first gives `Good` and the second gives `Refused`, the reason is `OpenSSHRefused`.
3. When the first gives `Good` and the second gives `NoVerdict`, the reason is `CannotVerify`, and the component MUST NOT treat the signature as a bad one. (no vector: the verdict of a second implementation; pkg/sshsig's refusal table covers it with a stand-in `ssh-keygen`)

A `NoVerdict` is never `Good`. A list of signatures is judged by check. When the first check refuses any signature, the list takes the reason of the first one it refuses in list order, and otherwise the verdict of the first signature in list order whose second check is not `Good`, because the first check runs over the whole list before any second check. The reasons keep their names from `ssh-keygen` for the iPhone's second check.

## The check by ssh-keygen

OpenSSH is the verifier of record, so the second check runs `ssh-keygen -Y verify`. For each signature that passed the checks above, it writes a file named `allowed_signers` holding 1 line, and a file holding the armored signature, into a directory that it has just made. The line has this form, with the namespace and the key line of the signing key.

```
tilism namespaces="<namespace>" <key type> <base64 key>
```

It then runs `ssh-keygen -Y verify -f <allowed_signers> -I tilism -n <namespace> -s <signature file>` with the message on standard input and an empty environment apart from `LC_ALL=C`. An exit status of 0 is `Good`. An exit status of 255 with the text `Could not verify signature.` on standard output is `Refused`. Anything else, such as a program that cannot be started, a timeout of 10 seconds or any other exit status, is `NoVerdict`.

The reference component checks at start that the program exists, with the reason `OpenSSHMissing` when it does not, and that the program accepts a known FIDO signature with the user-presence flag and refuses the same signature over a changed message, with the reason `OpenSSHUnsupported` when it does not. A missing or too old program then fails at start and not on the first signature. The floor is OpenSSH 8.2. A component MAY make this check or another that has the same effect. (no vector: it describes the environment and not an input; pkg/sshsig's tests cover it)

## What Tilism Access refuses that OpenSSH accepts

The corpus records, for each case, what `ssh-keygen -Y verify` answered on each pinned version. The table lists every case where Tilism Access refuses and at least 1 version accepts, with the versions that accept it. Every other refusal case in the corpus is refused by all 10 versions as well.

| Case | What differs | Reason | OpenSSH versions that accept |
|---|---|---|---|
| `refusal-armor-text-after-footer` | text after the footer | `Armor` | all 10 |
| `refusal-armor-blank-line-after-footer` | an extra blank line after the footer | `Armor` | all 10 |
| `refusal-armor-blank-line-inside-body` | an empty line between base64 lines | `Armor` | all 10 |
| `refusal-armor-carriage-return-inside-line` | a carriage return inside a base64 line | `Armor` | all 10 |
| `refusal-armor-crlf-line-ends` | carriage return and line feed line ends | `Armor` | 9.6p1, 9.9p1, 10.0p2, 10.2p1, 10.3p1, 10.6p2 |
| `refusal-blob-reserved-tag-unsigned` | a reserved field that the signature does not cover | `Format` | all 10 |
| `refusal-blob-version-0` | blob version 0 | `Format` | all 10 |
| `refusal-ecdsa-redundant-leading-zeros` | an ECDSA integer with a redundant leading zero | `Format` | all 10 |
| `refusal-ed25519-s-plus-group-order` | an Ed25519 scalar above the group order | `BadSignature` | all but 10.3p1 and 10.6p2 |
| `refusal-sk-ecdsa-no-user-presence` | a FIDO signature with no user-presence flag | `UserPresence` | all 10 |
| `refusal-sk-ecdsa-user-verification-without-presence` | a FIDO signature with user verification and no presence | `UserPresence` | all 10 |
| `refusal-sk-ecdsa-webauthn-format` | a WebAuthn-format signature on a FIDO ECDSA key | `SignatureAlgorithm` | all but 8.2p1 |

A verifier that follows OpenSSH on any row of this table fails the corpus. Each row is named in a sentence above that ends with its vector.

## The corpus and the OpenSSH versions it pins

The `sshsig` family signs the same short message with each fixed key, in each hash algorithm that the version of `ssh-keygen` can ask for, and records the verdict of `ssh-keygen -Y verify` on each of the 10 versions below. A case id is `<key>-<hash>-<version>`, such as `ed25519-sha512-OpenSSH_9.6p1`. The ids that start with `refusal-` are inputs that are built by hand, each with the reason a verifier gives for it, and the control case `refusal-control-unmodified` is the unmodified signature that the refusal cases are made from. The cases `sk-ed25519-sha512-authored` and `sk-ecdsa-sha512-authored` are FIDO signatures that were made in software, because `ssh-keygen` needs a device for them.

| OpenSSH version | Takes `-O hashalg` |
|---|---|
| `OpenSSH_8.2p1` | no |
| `OpenSSH_8.4p1` | no |
| `OpenSSH_8.9p1` | yes |
| `OpenSSH_9.2p1` | yes |
| `OpenSSH_9.6p1` | yes |
| `OpenSSH_9.9p1` | yes |
| `OpenSSH_10.0p2` | yes |
| `OpenSSH_10.2p1` | yes |
| `OpenSSH_10.3p1` | yes |
| `OpenSSH_10.6p2` | yes |

The 2 versions that do not take `-O hashalg` ignore the request for `sha256` without an error and sign with `sha512`, so the corpus has no `sha256` case for them.

A verifier MUST accept every case of the corpus whose verdict is `accept` and refuse every case whose verdict is `refuse` with the reason the case names. [vector: sshsig/refusal-control-unmodified]

## Key lines

A trusted key is given to a verifier as an `authorized_keys` line. A component that reads such lines MUST refuse a line that is not exactly 1 public key of one of the types in the key table, so that options, text after the key other than a comment, an embedded line break, a certificate and an unlisted key type are all refused, as is a comment with a control character, with the reason `KeyLine`. (no vector: a key line is not an SSHSIG input; pkg/sshsig's tests cover it) The key lines inside documents are held to a stricter grammar, which `bundle.md` gives.

## Refusals

Each row gives the reason code that a corpus case carries, which is the name of the refusal without any prefix, and says when a verifier gives it.

| Reason | When |
|---|---|
| `Armor` | the text is not a well-formed SSH SIGNATURE block: a missing or altered header or footer, text outside the block, a blank line, a carriage return, a character outside base64, non-canonical padding, or input over 16,384 bytes |
| `Format` | the decoded blob or its signature field is not a canonical SSHSIG version 1: a wrong magic or version, a truncated field, a byte after the last field, a non-empty reserved field, a FIDO signature without its flags and counter, ECDSA integers that are not in minimal form, or an RSA key whose modulus is over 16,384 bits |
| `Namespace` | the namespace is empty, cannot be written into an `allowed_signers` file, or is not the one the caller asked for |
| `HashAlgorithm` | the message hash algorithm is neither `sha256` nor `sha512` |
| `SignatureAlgorithm` | the key type is not accepted, such as DSA or a certificate, or the signature format does not fit the key type, such as an RSA signature made with SHA-1 or a WebAuthn-format FIDO signature |
| `UntrustedKey` | the key that made the signature is not among the trusted keys |
| `BadSignature` | the signature does not verify over the message |
| `UserPresence` | a FIDO signature has no user-presence flag |
| `KeyLine` | a trusted key line is not exactly 1 public key of an accepted type |
| `SignatureCount` | a list of signatures is empty or holds more than 16, or a merge leaves more than 16 signers |
| `DuplicateSigner` | 2 signatures in a list carry the same signer |
| `Quorum` | fewer distinct trusted signers than the caller needs made a good signature, or the caller needed none |
| `OpenSSHRefused` | the checks in this file accepted the signature and the second check refused it ("The second check") |
| `CannotVerify` | the checks in this file accepted the signature and the second check did not run to a verdict, and so says nothing about it |
| `OpenSSHMissing` | there is no `ssh-keygen` at the path the component was given |
| `OpenSSHUnsupported` | the `ssh-keygen` at the path fails the start-up probe, because it cannot verify what this file accepts or accepts what this file refuses |

The reasons `Armor`, `Format`, `Namespace`, `HashAlgorithm`, `SignatureAlgorithm`, `UntrustedKey`, `BadSignature` and `UserPresence` are the codes that cases of the corpus carry. The other 8 are given by checks that a single case file cannot hold, such as a list, a key line or the program that runs `ssh-keygen`.

## Evolving the format

A verifier refuses every blob version other than 1, so a new SSHSIG version is a new format that verifiers learn before any signer writes it, and never a new reading of version 1. A namespace keeps 1 meaning. A change to a signed document that its readers would read differently is a new namespace, or a new field that readers accept before any writer sends it, as the file that owns the document says. A new namespace gets its row in the table above in the same change that specifies its document.

## Security considerations

This file assumes that anyone can hand a verifier signature bytes: a hostile signer, a hostile coordinator that relays what others signed, and an attacker on the network. It defends the verdict, which is whether a trusted key signed this message in this namespace.

- The armor, the blob and the ECDSA and Ed25519 signature bytes each have 1 accepted spelling, and the corpus records every input on which Tilism Access and OpenSSH differ that a case file can hold. So 2 verifiers that pass the corpus give the same verdict, and a signature that 1 component accepts is not refused by another for its encoding.
- The namespace is part of the signed data, and the verifier picks the document type from the namespace it verified in. So a signature made for 1 role, such as a read token, never counts as another, such as a grants document.
- The order of the checks makes a signature by a key nobody trusts cost a parse and a comparison and never a hash or an `ssh-keygen` run.
- The second check means that a bug in 1 verifier alone does not accept a forgery, and a check that gives no verdict is never taken as `Good`.
- In a list, a key and its FIDO twin count once, a repeated signer refuses the list, and a signature by an untrusted key is ignored, so 1 secret cannot count twice toward a quorum and a stray signature cannot sink a list whose quorum is met.

These remain open. A statement has more than 1 valid signature, the ECDSA twin (r, n minus s) among them, so no program can name a statement by its signature bytes. The verifier does not read the FIDO counter, so it does not detect a cloned FIDO key. User presence is not user verification, so a FIDO signature shows that someone touched the key and not who. This layer sets no minimum key size, and the documents that hold keys limit them.
