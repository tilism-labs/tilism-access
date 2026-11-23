# The exec signer protocol

An admin key of kind `exec` is held by a helper command, and `tilism`, the owner's tool, never sees its private half. `tilism` runs the helper to read the public key and to sign. A Secure Enclave helper on a Mac is 1 implementation, and a TPM, a smartcard, a phone bridge or a remote signing box can be others. This file specifies what passes between `tilism` and a helper, precisely enough to write either side from the text alone. It also gives the profiles of the 2 certificates that the owner's key signs with no agent involved, the host certificate and the owner's login certificate, beside the checks that a helper makes of them.

The requirement words and the references to the corpus are used as `README.md` says. The corpus has no family for this protocol, because its rules are about a process, its standard streams, its clock and the state it keeps between calls, which a signed message cannot hold. The tests of `internal/signer` run the reference helper `internal/signer/signertest` against these rules, and a second implementation needs its own tests for them. No helper ships in v0.1, because the Mac app's helper is v0.2, so v0.1 builds `tilism`'s side of this protocol. The reference helper reads the framing of every batch and keeps the approved publish, which for `sign-host-certs` means decoding each bundle to cut its `host_cert` (access#845), and it makes none of the checks of what the documents say, keeps no nonce of `sign-host-certs` and checks no certificate. For `sign-record` it checks the framing and each named record's hash, which bind the request and say nothing of what the records say. access#561 brings its answers in line with this file.

The documents that a helper signs are specified in `policydoc.md`, `bundle.md`, `hostreport.md` and `readauth.md`, and the SSHSIG they are signed as in `sshsig.md`.

## Notation

A chunk is a 4-byte big-endian length followed by that many bytes. The stdin of a batch is a sequence of chunks that runs to the end of input.

A preimage is the signed data of an SSHSIG, which `sshsig.md` defines under "What a signature commits to": the magic `SSHSIG`, the namespace, the reserved field, the hash algorithm and the hash of the message. A pair is 2 chunks, a preimage and then the message that it commits to.

The bytes to sign of a certificate are its OpenSSH wire form without its last field, the signature, so they run from the certificate type through the signature key. They are the only bytes a helper signs that are not a preimage.

A signature line is the base64, in the standard alphabet, of the ASN.1 DER `ECDSA-Sig-Value` (r, s) over the SHA-256 of the bytes signed, on 1 line. The helper hashes, and `tilism` sends the data and never a digest.

The helper's key is the key that `tilism` pinned from the helper's answer to `pub`. A helper's baseline is the policy that it signed last or that `follow` verified last, whichever came later, which it stores. When the baseline is a policy that it signed, the helper also stores the baseline before it, for step 4 of "`follow`". A helper's base for a server is a grants document of that server that `follow` verified, which it holds until step 5 of "`follow`" drops it.

An entry is a signed document as 2 chunks: the document's bytes exactly as they were signed, and then 1 chunk that holds its signatures as a sequence of chunks, each 1 armored SSHSIG (`sshsig.md`). The namespace of its signatures says what the document is, as `bundle.md` says of every signed object under "Signed objects and namespaces". For example, an entry whose document is the 15 ASCII bytes `policy document` and whose 1 signature is the 17 ASCII bytes `armored signature`, which are placeholders and no real document or signature, is these 44 bytes in hexadecimal: `0000000f`, `706f6c69637920646f63756d656e74`, `00000015`, `00000011` and `61726d6f726564207369676e6174757265`.

## Calling the helper

The owner configures the helper as a command prefix, which `tilism` splits on white space and runs with no shell. The prefix holds the helper and its fixed options, or reaches another machine, as `ssh host my-signer --key K` does. Each call runs `PREFIX SUBCOMMAND [--presence]`, followed by the subcommand's own arguments.

The key is an ECDSA P-256 key and of no other type, and `tilism` turns it into an `ecdsa-sha2-nistp256` SSH key. `tilism` pins the key of the helper's answer to `pub` when the owner sets the signer up, and a configuration that has no pin takes the first answer it gets and saves it. Each time it loads the signer, `tilism` runs `pub` again and MUST refuse to load when the answer is another key, so that a swapped helper or a changed prefix cannot become a different admin key without notice. The same key MUST answer `pub` and `sign` for a given prefix and `--presence` setting, because a different key would be a different admin key. (no vector: a check of a helper process at load, which `internal/signer`'s tests cover)

## The subcommands

| Call | stdin | stdout | Meaning |
|---|---|---|---|
| `PREFIX pub [--presence]` | empty | base64 (standard alphabet) of the 65-byte uncompressed X9.63 P-256 public key, optionally followed by 1 space and the storage, on 1 line | The key's public half, and how the key is held. |
| `PREFIX sign [--presence]` | the bytes to sign | 1 signature line | Sign the bytes to sign of a certificate. |
| `PREFIX sign [--presence] --message-stdin` | the framed preimage and message | 1 signature line | Sign an SSHSIG preimage, after checking it against its message. |
| `PREFIX sign-first-publish [--presence]` | chunks | 1 signature line per document | Optional. The first publish under 1 approval. |
| `PREFIX forget-first-publish [--presence] <hash>` | empty | `forgot` | Optional. Clear a baseline of version 1 that the coordinator refused. |
| `PREFIX follow [--presence]` | entries | 1 line, `policy <version> <hash>` or `policy none` | Optional. Move the baseline across versions that another device published, and hold the bases of the next publish's bundles. |
| `PREFIX sign-host-certs [--presence]` | chunks | `digest <hex>`, then 1 signature line per certificate | Optional. Host certificates and the publish that follows under 1 approval. |
| `PREFIX sign-publish [--presence]` | chunks | 1 signature line per document | Optional. A publish after the first under 1 approval. |
| `PREFIX sign-record [--presence]` | chunks | 1 signature line | Optional. An owner revocation record, with the records that its clears and retires name. |

### `pub` and the storage

The helper MAY create the key on first use. (no vector: the creation of a key is the helper's choice, which no signed message shows)

The storage that a helper declares after the key is `software`, `sk` or `se`, which are the storage values of an admin key's `kind` in `policydoc.md`. It is how the key is held, so that `tilism` can record it for the owner without asking: `se` is a Secure Enclave key, `sk` is a FIDO key behind the helper, and `software` is a key in a file. A helper that declares none is taken as `software`, the weakest claim, so that a helper written before the declaration still loads and never passes for hardware. Any other word, `recovery` and `device` included, MUST make the signer refuse to load, because those 2 are the owner's choice and not a way of holding a key. (no vector: a check of a helper process at load, which `internal/signer`'s tests cover)

The declaration is read on every `pub`, and the pin covers the key alone. It is the helper's own report and nothing verifies it, so a helper that wraps a key file can still say `se`. A check, a gate or a decision MUST NOT rely on the `kind` that it becomes. (no vector: a rule for every consumer of the recorded kind, which no signed message shows)

### `sign`

A plain `sign` carries only the bytes to sign of a certificate. A helper MUST refuse a plain `sign` whose stdin starts with the 6 bytes `SSHSIG`, and `tilism` MUST NOT send one, so that no SSHSIG is ever signed without its message check. (no vector: a check of a helper process, which `internal/signer`'s tests cover)

### `sign --message-stdin`

Everything that `tilism` signs for the owner as an SSHSIG goes through `PREFIX sign [--presence] --message-stdin`, the read and call tokens of `readauth.md` included. Stdin is the length of the preimage as 4 bytes big-endian, the preimage, and then the message to the end of input. The message travels on stdin and never in a file, because framing on stdin works through an `ssh host helper` prefix, where a file or a file descriptor would not. (no vector: the framing of a process's input, which `internal/signer`'s tests cover)

The helper MUST check that the hash algorithm of the preimage is `sha512` and that the SHA-512 of the message equals the hash in the preimage, and MUST refuse otherwise, with a non-zero exit and the reason on stderr. It signs the preimage only, and it MAY show the message to the user. (no vector: a check of a helper process, which `signertest` and `internal/signer`'s tests cover)

## The batches

The batch subcommands are optional, and each lets 1 approval cover several signatures. `pub` and `sign` alone make a complete helper. The stdin of a batch is chunks that consume all of it, and its answer is 1 line for each signature, in the order of the documents. A helper without a batch answers `unknown command` to it ("Answers").

A helper MUST answer a batch with stderr starting `bad <batch> framing`, where `<batch>` is the subcommand called, and before any prompt, when a chunk length is cut short or runs past the end of stdin, and when the request carries a kind of chunk that the helper does not take. In `sign-first-publish` and `sign-publish` the chunks after the first 4 are pairs, with an odd last chunk being the login certificate, and a pair whose preimage namespace is neither `tlmaccess-grants` nor `tlmaccess-host-key` gets the same answer. In every batch, a pair whose preimage does not name `sha512` and hold the SHA-512 of its message as sent gets the same answer, because the helper signs the preimage and shows and records the message. (no vector: the framing of a process's input, which `internal/signer`'s tests cover)

A helper MUST accept a `sign-first-publish` or `sign-publish` request of at least 4,268,265 bytes, which is the pair of the largest legal policy document and key list. That is 4 length prefixes of 4 bytes, a `tlmaccess-policy` preimage of 108 bytes, a policy of 4,194,304 bytes (`policydoc.md`, "Limits of the decoder"), a `tlmaccess-keylist` preimage of 109 bytes and a key list of 73,728 bytes (`policydoc.md`, "The key list object"). A preimage under `sha512` is 6 bytes of magic, 4 bytes of length and the namespace, 4 bytes of empty reserved field, 10 bytes for `sha512` and 68 for the hash. A helper MUST also accept 16,777,216 bytes of chunks after the pair, the bundles, host-key pairs and login certificate together, which is the same floor that `sign-host-certs` and its follow-on have. A helper MAY answer `bad <batch> framing` to a larger request, before any prompt, which drops kinds of chunk as "Answers" says. In v0.1 `tilism` stops such a publish and names the limit, and since the framing answer comes first, the owner has approved nothing. (no vector: a limit of a helper process, which no signed message shows)

## `sign-first-publish`

A helper that can show the owner 1 approval for the first publish implements `PREFIX sign-first-publish [--presence]`. Stdin is 4 chunks, the `tlmaccess-policy` preimage, its message, the `tlmaccess-keylist` preimage and its message. It signs a first publish and is no general way to sign several documents. (no vector: the framing of a process's input, which `internal/signer`'s tests cover)

An account's first publish MAY carry what exists once its servers are enrolled, in the framing of `sign-publish`. After the 4 chunks come 1 `tlmaccess-grants` pair for each server, compiled from this policy (the policy's tenant, a server of the policy, and the policy's fields as "The bundle tie" lists them), then 1 `tlmaccess-host-key` pair for each server, which is the owner's enrolment of the server's host key in a host key document of `hostreport.md`, and then optionally the bytes to sign of the login certificate as the last chunk. (no vector: the framing of a process's input, which `internal/signer`'s tests cover)

The helper answers in these steps, and MUST NOT prompt before step 3. (no vector: a check against the helper's stored baseline, which no signed message holds)

1. It checks the framing ("The batches"). A helper that takes only the 4 chunks answers `bad sign-first-publish framing` to a request that carries more.
2. It decodes every document and refuses, with stderr starting `refusing to sign the first publish`, unless the policy is version 1 with nothing before it, the helper has no baseline yet, the key list names exactly the policy's admin and read keys, and each other document passes what `sign-publish` checks of its kind under "Bundles", "Host-key pairs" and "The login certificate" against this policy. A bundle that carries a `host_cert` is held to the certificate record of `sign-host-certs`, although `tilism` sends `sign-first-publish` no such bundle.
3. It shows 1 approval that names every key by its label, and the servers when the request carries more than the pair, as in "... Registers the host key of 3 servers: ...". On yes it signs every document of the request under that approval and no other, and answers 1 signature line for each in the order of the chunks, the policy's and the key list's first.

The `PublishPolicy` call token of a first publish is no document of this request, because the hash of the request that it covers includes the pair's signatures. `tilism` signs it afterwards with the device read key, with no prompt, so the helper is never asked for it and a first publish is 1 approval (`proto.md`, "Who may call OwnerService").

## `forget-first-publish`

A helper that keeps a baseline implements `PREFIX forget-first-publish [--presence] <hash>`, in which `--presence` comes before the hash, as "Calling the helper" orders every call. It is the only way back after the coordinator refuses a first publish whose documents the owner has to change, because the helper never signs a second version 1. The helper answers in these steps. (no vector: a check against the helper's stored baseline, which no signed message holds)

1. It refuses before any prompt, with its reason on stderr, unless its baseline is version 1 and `<hash>` is that policy's hash, as `policydoc.md` defines it under "Signing and verification". So it never forgets a version 2 or later, which keeps the baseline a guard against signing a fork.
2. It shows its own approval, "Forget the first policy you signed (version 1, HASH)? The coordinator refused it, and you will sign a new one", and refuses on no.
3. On yes it clears the baseline and prints `forgot`.

`forget-first-publish` MUST be called only after the coordinator refused the pair, and never while a stored head is held. A helper without the subcommand answers `unknown command`, and the owner's way back is then a new device key. A coordinator that stored the first version 1 refuses any other version 1 by its chain rule, so a forgotten baseline cannot fork a published account. (no vector: an order of calls between `tilism`, the helper and the coordinator, which no signed message shows)

## `follow`

`follow` is v0.2 (access#703) on both sides. No v0.1 helper implements it and v0.1's `tilism` never calls it, so a helper that keeps a baseline signs only the version after its baseline, as "The checks" say.

A helper that keeps a baseline implements `PREFIX follow [--presence]`, which moves the baseline forward across the policies that another device of the owner published, and holds the documents that the bundles of the next publish follow. A helper MUST NOT sign or prompt in `follow`, and `--presence` only names the key whose baseline it is. A helper without it answers `unknown command`, and then signs only the version after its baseline, as "The checks" say. A signer that fetches these documents itself, such as an app with its own network, MUST hold what it fetched to the same steps, because a verified document is trusted the same whoever carried it. (no vector: a check against the helper's stored baseline, which no signed message holds)

Stdin is a sequence of entries ("Notation"), and it may be empty. The policy entries come first, oldest first, and then the grants entries, by server, with each server's oldest first. A request holds at most 64 policy entries, as `policydoc.md` caps 1 walk of the chain under "Following the chain", and at most 1,024 grants entries. A signature in an entry is at most 16,384 bytes, and an entry has 1 to 16 of them, which is what a reader that follows the chain fetches. A helper MUST accept a request of 16,777,216 bytes, which holds 3 entries of the largest policy with 16 signatures each, and MAY answer `bad follow framing` to a larger one. `tilism` sends no larger request, and sends the rest in another call. (no vector: the framing of a process's input, which `internal/signer`'s tests are to cover)

The answer is 1 line: `policy`, then the version and the hash of the baseline after the call, or `policy none` when the helper holds no baseline. The version is decimal, with no sign and no leading zero, and the hash is written as `policydoc.md` writes a `previous`, so an answer reads `policy 7 sha256:` followed by 64 lower-case hexadecimal digits. (no vector: an answer of a helper process, which `internal/signer`'s tests are to cover)

The helper answers in these steps. A step that refuses exits with a non-zero status and stderr starting `refusing to follow`, and what an earlier step stored stays stored. (no vector: a check against the helper's stored baseline, which no signed message holds)

1. It checks the framing. It answers `bad follow framing` when a chunk length is cut short or runs past the end of stdin, when the last entry has no chunk of signatures, when a chunk of signatures does not hold 1 to 16 signatures of 1 to 16,384 bytes each, when the signatures of an entry name more than 1 namespace or a namespace other than `tlmaccess-policy`, `tlmaccess-grants` and `tlmaccess-grants-delegated`, when a policy entry comes after a grants entry, when the first grants entry is a `tlmaccess-grants-delegated` one, and when the request holds more entries of a kind than its cap.
2. With no baseline, it answers `policy none` to a request with no entries and refuses any other, because it holds no keys to verify the first entry with.
3. It follows the policy chain from its baseline through the policy entries by `policydoc.md`, "Following the chain", steps 3 and 4, with the entries in their order as what each fetch returns. The helper holds its baseline's bytes, so an entry at the baseline's version is optional. One with the baseline's hash is skipped, and one with another hash is a fork and refuses, except as step 4 allows. An entry below the baseline's version is skipped. The helper reads an entry's `version` before it verifies the entry, and that unverified version decides only whether the entry is skipped or refused, and never makes the entry trusted. Each later entry is verified with the admin keys of the policy held before it and checked against that policy as step 3 of "Following the chain" checks a fetched version, so an entry that is not the version after it refuses as a missing version. The helper stores each entry that passes as its baseline before it reads the next, and MUST NOT move its baseline to a version that it has not verified this way, or to a lower version. A refusal names the version that it expected or refused, as in `refusing to follow: policy version 6 is missing`. Moving the baseline acts on the signatures it crosses, so `follow` holds each to both checks of `sshsig.md`, its own rules and "The second check". A refusal by the second check is that entry's failed signature check, with the reason `OpenSSHRefused`. A second check that gives no verdict stops `follow` at that entry with `CannotVerify`, as the same stop with another reason, and is never reported as a bad signature.
4. When the baseline is a policy at version 2 or later that this helper signed, and no entry of a `follow` has matched it since, an entry at the baseline's version with another hash is verified and checked as the version after the baseline before it ("Notation"). An entry that passes replaces the baseline, because the coordinator took another device's version at that place and this helper's own will never be published. The next approval of `sign-publish` or `sign-host-certs` then says that this helper's version, which it names with its number and hash, was not published and that another device's version took its place. A baseline at version 1 is cleared by `forget-first-publish` instead, and this step does not apply to it.
5. When step 3 or step 4 moved the baseline, the helper drops every base that it holds, because a base counts only under the baseline that it was verified with, and a later version can remove the keys that signed it.
6. A helper that keeps bases reads the grants entries in runs, and a helper that keeps none skips them. It groups the entries by the namespace of their signatures, which the armor gives before any verification, because `bundle.md` forbids decoding an object to choose its keys ("Signed objects and namespaces"). Each `tlmaccess-grants` entry starts a run, and each `tlmaccess-grants-delegated` entry belongs to the run before it. A run's first entry passes when it is an owner document of the baseline's tenant that at least the baseline's `admin_threshold` of the baseline's admin keys signed. It is not held to its server's chain, because the helper follows the owner's policy chain and not each server's. Each later entry of a run is held to the one before it as `bundle.md`, "Version, chain and hash", holds a walk over documents applied in the past. The last entry of a run that passes becomes its server's base. A run that fails gives no base, and the request goes on, because a bundle with no base is shown in full ("Bundles").
7. For each version that step 3 or step 4 stored, it keeps what that version changed against the one before it, as its approval says a change, until the owner says yes to an approval of `sign-publish` or `sign-host-certs` that showed it ("The checks"). It MAY keep this for only the newest 64 such versions, and its approval then names the older ones by number.
8. It answers the line above.

`tilism` calls `follow` in these steps, after it has followed the chain to the head on which it builds the policy to sign, and before it sends `sign-host-certs` or `sign-publish`. (no vector: a flow of `tilism` across helper calls, which `internal/signer`'s tests are to cover)

1. It calls `follow` with no entries. On `unknown command` or `policy none` it goes on to the batch, which holds the pair to whatever baseline the helper has.
2. When the answer names a version at or below the head's, `tilism` compares its hash with the chain's document at that version. When they match, it sends the versions after it up to the head, oldest first, in as many calls as the caps need, until an answer names the head. When they differ, it sends the versions from that version up to the head, so that the helper's step 4 can replace its own version, and it stops on a refusal. When the answer names a version above the head's, it stops and signs nothing, because another run moved the helper further than this device has followed, and the owner runs the command again.
3. It then sends the base of each bundle that the publish carries and that is not its server's first document. The base is the delegated document that the bundle replaces when one has the bundle's `version` and `previous`, and otherwise the document that the bundle's `previous` names (`bundle.md`, "Version, chain and hash"). When the base is delegated, the owner document below its run and the documents of the run between them come first, oldest first, so that the base ends its run (the helper's step 6). A run that does not fit 1 call is not sent, and its bundle is shown in full. Bases go in the call that brings the baseline to the head or in a call after it, and `tilism` MUST NOT send them in an earlier call, because the helper's step 5 drops them.
4. On `bad follow framing` or a refusal, it stops, signs nothing, and shows the helper's reason.

## `sign-host-certs`

A publish that reissues host certificates needs each server's host certificate before it can compile the server's bundle, so those certificates are signed first, together, with `PREFIX sign-host-certs [--presence]`, and the same approval covers the `sign-publish` that follows, because the request carries that publish's documents, its bundles with no `host_cert`. `tilism` never sends it for a first publish, because the request records a `sign-publish` and a first publish's bundles carry no host certificate.

Stdin is chunks. The first is the request line. After it come the 4 chunks of the `sign-publish` that will follow (the `tlmaccess-policy` preimage, its message, the `tlmaccess-keylist` preimage and its message), then n chunks, each the canonical bytes of 1 bundle of that publish with its `host_cert` left out, in the order of that publish's bundle pairs, then k `tlmaccess-host-key` pairs, and then 1 chunk for the bytes to sign of each certificate, of which there is at least 1. A bundle is carried whether or not its server gets a certificate, because the follow-on is signed only as the approval showed it. A bundle whose server gets a certificate in the request carries neither `host_cert` nor `host_cert_keep`. The request line has this form, with single spaces and no trailing newline.

```
tlmaccess-host-certs 3 <nonce> <expiry> <n> <k>
```

A helper MUST accept a `sign-host-certs` request, and a follow-on `sign-publish`, whose chunks after the pair total at most 16,777,216 bytes, besides the pair's 4,268,265 ("The batches"). `tilism` MUST NOT send `sign-host-certs` for a publish over that, and signs each certificate as its bundle is compiled, as it does for a helper without the subcommand, which costs the owner more than 1 approval. (no vector: the framing of a process's input, which `internal/signer`'s tests cover)

The version is 3, and it is the only version, because version 2 recorded no bundles and so let a follow-on carry logins that its approval never showed. The nonce is 32 bytes written as 64 lower-case hexadecimal digits, the expiry is in Unix seconds, n is the number of bundles and k the number of host-key pairs. The expiry, n and k are decimal, with no sign and no leading zero. The version token is kept so that a later version can be added ("Evolving the protocol"). (no vector: the framing of a process's input, which `internal/signer`'s tests cover)

The helper answers in these steps, and MUST NOT prompt before step 6. Steps 3 to 5 refuse with the helper's reason on stderr, which `tilism` reads as a failure ("Answers"). (no vector: checks against the helper's clock and its stored nonces, which no signed message holds)

1. A request line whose first token is `tlmaccess-host-certs` and whose second token is a decimal version that the helper does not implement answers `unknown command`, with exit status 2.
2. Any other request line that breaks the form above, a chunk length that is cut short or runs past the end of stdin, an n or a k above the policy's server count, and chunks that leave no certificate answer `bad sign-host-certs framing`.
3. It refuses when it has already approved a request with the same nonce, which it keeps until the request expires, when the request has expired, and when it is good for more than 2 minutes.
4. It refuses when the pair, a bundle or a host-key pair fails what `sign-publish` checks of it under "The checks", step 4, with a bundle judged as it is, with no `host_cert`, when a bundle holds a `host_cert`, and when a bundle whose server gets a certificate holds `host_cert_keep`.
5. It refuses when a certificate chunk is not a certificate of the host certificate profile under "The owner's certificates", whose checks are its type, its signature key, its certified key, its principals, its key ID, its validity, its critical options and its extensions. It refuses when 2 certificates have the same key ID, because a server has 1 certificate, and when a certificate's key ID is not the `server` of a bundle of the request. It refuses when the request has more certificates than it will show.
6. It spends the nonce, so that a nonce is approved at most once, even under concurrent calls. It shows 1 approval, which says what `sign-publish`'s would say of the pair, the bundles ("Bundles") and the host keys, and names every certificate. The headline may count the servers instead of naming them, and the details name every server with every name its certificate carries. It refuses on no.
7. On yes, before it signs a certificate, it records the approved publish, which is the SHA-256 of the 4 + n + 2k chunks as they were framed on stdin, lengths included, and the time of the approval by its own clock. It MUST keep the record in its own state and never in a file that `tilism` writes, and it holds 1 record at a time, so a new one replaces the old. It also records the certificates that it signs, by the SHA-256 of their bytes to sign, for 15 minutes.
8. It answers the digest line and then 1 signature line for each certificate, in the order of the chunks. Nothing of the publish is signed here.

The digest line is `digest ` and 64 lower-case hexadecimal digits. They are the SHA-256 of the concatenation of each certificate's raw 32-byte SHA-256 over its bytes to sign, sorted bytewise, so the digest binds the set of certificates and not their order. `tilism` recomputes the digest and MUST refuse an answer that gives another. The request is all or nothing, so 1 bad certificate refuses all of it. (no vector: an answer of a helper process, which `internal/signer`'s tests cover)

For example, take a request with n = 2, k = 0 and 2 certificates whose bytes to sign are the 20 ASCII bytes `host certificate one` and `host certificate two`, which are placeholders and no real certificate. The request line, the 2 SHA-256s and the digest line are these, and the second certificate's hash sorts first.

```
tlmaccess-host-certs 3 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1798761600 2 0
SHA-256("host certificate one") = d579818e849bbcc12e688809dcdb40aea912dbf2df27a3576dd97b4c6664b415
SHA-256("host certificate two") = 32d9c6cf14d756aa2f8181898a892be61cf407edc66dae0475f3b1f723599e4b
digest 211bc5ffeb01decbc923c08a574b351e057539d94d28953500155f16ac42784c
```

A `sign-publish` or `sign-first-publish` that follows MUST refuse any bundle whose host certificate is not one that this record holds, by the hash of the bytes to sign recomputed from the certificate itself, whose signature does not verify under the helper's own key, or whose key ID is not the bundle's `server`. It spends the record when it answers that request, whatever the answer. A new `sign-host-certs` replaces it. This is the certificate record that the other sections cite. (no vector: a check against state that the helper keeps between calls)

The request carries the policy, so the helper holds each certificate's key ID and principals to it, as the host certificate profile says. The helper holds no pins, so it cannot say that the key is the server's. `tilism` MUST sign only the exact certificates that it built and checked against the policy's names and against the key that this device pinned for the server, with a pin that vouches for that key. A helper without the subcommand answers `unknown command`, and `tilism` then signs each certificate as its bundle is compiled. (no vector: a rule of `tilism`'s own builder, which `internal/client/hosts`'s tests cover)

## `sign-record`

A helper that shows the owner what an owner revocation record ends implements `PREFIX sign-record [--presence]`, because a clear or a retire names other records only by ID, and the helper has no path to fetch them. `tilism` MUST use it for every owner record that holds a clear or a retire, and MAY use it for any other owner record. (no vector: a choice of `tilism`, which `internal/signer`'s tests cover)

Stdin is chunks. The first is the `tlmaccess-revoke-owner` preimage and the second is its message, which is the record. Then come the named records, 1 chunk each of a record's canonical bytes. They are each record that the message names, once, in the order of first naming, which is the `record` of each `clear` reference in order and then each ID of `retire` in order. `tilism` fetches them from the coordinator, and the helper trusts none of them beyond their hash. `tilism` MUST NOT send more than 256 named records or more than 16,777,216 bytes of them, and it splits a record that names more into several records. A helper MUST accept that much. (no vector: the framing of a process's input, which `internal/signer`'s tests cover)

The helper checks the request in these steps, before any prompt, and signs nothing when one fails.

1. The chunks read as the framing above, and the preimage's namespace is `tlmaccess-revoke-owner`. Otherwise `bad sign-record framing`.
2. The preimage names `sha512` and holds the SHA-512 of the message, as `sign --message-stdin` checks. Otherwise `bad sign-record framing`.
3. The message is an owner record that `revocation.md` reads, and the named-record chunks are exactly the records that the message names, in the order above, each the one whose SHA-256 is its ID (`revocation.md`, "The record ID"), and each reference's `index` is within its record's `add`. Otherwise `refusing to sign this record`.
4. It shows 1 approval that describes the record as `revocation.md`, "Describing a record", says, and on yes it answers 1 signature line, as `sign --message-stdin` does.

A helper MUST make these checks in this order, so that it never shows an approval for a clear or a retire whose target it can't show. (no vector: a check of a helper process, which `signertest` and `internal/signer`'s tests cover)

A helper that answers `unknown command` gets the record by `sign --message-stdin`, as the answers table says, and then `tilism` is the describer: it MUST show the description of "Describing a record" itself, from the same named records held by the same hash check, before it asks for that signature. (no vector: a choice of `tilism`, which `internal/signer`'s tests cover)

## `sign-publish`

`PREFIX sign-publish [--presence]` signs the documents of every publish after the first under 1 approval. Stdin is the 4 chunks of `sign-first-publish`, then 1 `tlmaccess-grants` pair for each bundle, then 1 `tlmaccess-host-key` pair for each server whose host key the publish registers, and then optionally the bytes to sign of the owner's login certificate as the last chunk. So stdin is 4 + 2N + 2M chunks, or 1 more with the certificate, and the answer is 1 signature line for each document in the order of the chunks: the policy's, the key list's, the bundles', the host key documents' and the certificate's. The helper tells a bundle pair from a host-key pair by the namespace of its preimage. (no vector: the framing of a process's input, which `signertest` and `internal/signer`'s tests cover)

### The checks

The helper answers in these steps, and MUST NOT prompt or sign before the step that allows it. (no vector: a check against the helper's stored baseline and the state it keeps between calls, which no signed message holds)

1. It spends any approved publish that it holds, whatever the request carries, so that a record covers at most 1 request, even under concurrent calls. The certificate record of `sign-host-certs` is not spent here.
2. It checks the framing ("The batches"), and answers `bad sign-publish framing` to a request that it cannot read or that carries a kind of chunk that it does not take.
3. When step 1 spent a record that is at most 120 seconds old by the helper's clock, it compares the request with that record. It frames the request's policy, key list and `tlmaccess-host-key` pairs in the order they came, with its bundles in their place, each as its message with `host_cert` left out and the rest encoded again in canonical form (`canonical-form.md`). It signs the request with no prompt only when that framing hashes to the record, the bundle of each server that the certificate record holds a certificate for carries that certificate, where the certificate record is the one of the `sign-host-certs` that made the approved record, since a new `sign-host-certs` replaces both, every check of step 4 passes, and the request carries no login certificate. So each bundle is the one that the approval showed, with only the `host_cert` that the certificate record holds added, and the preimage of each pair is bound to its message ("The batches"). A helper MAY cut the `host_cert` member from the bundle's canonical bytes instead of encoding the bundle again, because canonical form gives 1 spelling and the result is the same. Any mismatch, and any check of step 4 that fails, refuses with stderr starting `refusing a publish that is not the one approved`, so the owner never gets a second prompt for a publish they approved. An older record counts as none.
4. With no fresh record, it decodes every document and refuses, with stderr starting `refusing to sign this publish as a pair`, unless the pair passes the check below, each bundle passes "Bundles", each host-key pair passes "Host-key pairs", the login certificate passes "The login certificate", and every bundle that carries a `host_cert` passes the certificate record of `sign-host-certs`. It then shows 1 approval and, on yes, signs every document of the request under it and no other.

The pair passes when the policy is the next version after the baseline and names the baseline as `previous`, the helper's own signature alone meets all 3 counts of check 5 of `policydoc.md`'s "Following the head", with the baseline as the head, which is that `need` is 1, that the change is against the recovery keys only when the helper's key is a recovery key of the baseline, and that a change of the admin keys or the threshold leaves a threshold of 1 with the helper's key among them, and the key list names exactly the policy's admin and read keys for that version. A policy at another version is refused, and the reason names the baseline's version, so that the owner sees which versions the helper has not followed ("`follow`"). The 1 approval first names each version that step 7 of "`follow`" keeps, as published by another device, with what that version changed. It then says what the policy changes against the baseline, and whether the keys that it confirms are unchanged or which were added and removed. When it signs the pair, the helper stores the policy as its baseline and keeps the baseline before it, for step 4 of "`follow`". (no vector: a check against the helper's stored baseline, which no signed message holds)

A refusal is reported with the helper's reason and is no fallback, because the helper's own checks of the documents don't run on a single signature. When the request carried bundles, host-key pairs or the certificate, `tilism` asks again for the pair alone, which costs the owner nothing when the pair is refused too. When the pair passes it is signed, and the other documents are refused and never signed one at a time. The pair's signatures are kept, because the helper's baseline is now that version and the pair cannot be signed again. `tilism` publishes the pair, and the refused bundles and certificate go with the next publish, which the owner approves anew. Until a publish carries them, `tilism` MUST report each host whose bundle was refused as behind the published policy, in that command's output and in `tilism status`, and say that a removal there has not reached the host. The owner uses a revocation for anything urgent. (no vector: a flow of `tilism` across 2 helper calls, which `internal/signer`'s tests cover)

### Bundles

A bundle passes when it is a widening bundle of the policy's tenant for a server in that policy, it is for a server that no other bundle is for, and there are no more bundles than the policy has servers. Its tie to the policy of the request ("The bundle tie") is checked by `tilism` before the helper runs and by the helper itself. The 1 approval names the servers, as in "... for 3 servers: db1, ops1, web1". The rate limit counts approvals, so a publish to any number of servers is 1. (no vector: a check of a helper process, which `internal/signer`'s tests cover)

A bundle's base is the base that the helper holds for its server (step 6 of "`follow`") when that base is a delegated document with the bundle's `version` and `previous`, which the bundle replaces on a host, and otherwise when the bundle's `previous` is the base's hash (`bundle.md`, "Version, chain and hash"). A host that has applied a document applies a bundle only over one of those 2, so the base is what such a host goes from. A helper that shows what a bundle changes MUST show it against its base, and MUST show a bundle that has no base in full, as it would show its server's first document. It MUST NOT show a bundle against an older document of its server, because that description can say that nothing differs while the bundle restores access that a document in between removed. The approval says which bundles it shows in full, and it names a change of a bundle's recovery keys as policydoc.md's "Recovery keys" says. When `sign-publish` moves the baseline, the helper drops its bases as step 5 of "`follow`" says, and MAY then hold each bundle that it signed as the base of its server. (no vector: a check against the bases that a helper keeps, which no signed message holds)

### Host-key pairs

A host-key pair passes when its host key document names a server of the policy and the policy's tenant and no other pair names the same server, and no bundle pair comes after a host-key pair. `tilism` MUST make the same check of the documents before the helper runs. The 1 approval names the servers whose host key it registers, as in "... Registers the host key of db1". (no vector: a check of a helper process, which `internal/signer`'s tests cover for `tilism`, while `signertest` checks only the order of the pairs)

### The login certificate

The login certificate passes when it fits the login certificate profile under "The owner's certificates" for the policy being signed. A publish that gives the owner access signs it together with the policy, so that the new access works without a separate `tilism login`. That is v0.2 (access#727): v0.1's `tilism` sends no login certificate in a publish, so the owner runs `tilism login` after it, and a helper still takes the chunk as this section says. The approval's line adds "and sign your login to s1, s2 for 12 hours". (no vector: a check of a helper process against its clock, which no signed message holds)

### A publish that `sign-host-certs` approved

A helper MAY keep no approved publish, and it then shows `sign-publish`'s approval every time, which conforms and costs the owner a second approval. `tilism` MUST build the follow-on's bundles as the request's bundles with only `host_cert` added. `tilism` MUST build the follow-on from the bytes that it sent in the request, and MUST send it straight after it checked the certificates, with no prompt and no network call between the 2. (no vector: an order of calls between `tilism` and the helper, which `internal/signer`'s tests cover)

### An agent's key

The publish that adds an agent's key is its invite's approval (`agentdoc.md`), so `sign-publish` carries no invite-approval pair, and `tlmaccess-agent-invite-approval` is reserved and never signed (`sshsig.md`). An owner device MUST sign that publish only after the owner typed the agent's pairing code and it matched, and the 1 approval names the agent, as in "Adds build-agent, key SHA256:..., to ROLE on HOSTS". `tilism` makes that check on the owner's device, by `agentdoc.md`'s "Approving a join", before it sends the `sign-publish` that adds the key. In v0.1 that is the device that holds the invite secret. From v0.2 (access#893) it is any device of the invite's seal, which opens its own reveal nonce from the seal to its seal key (`agentdoc.md`, "The seal") and signs nothing new for it. A `sign-publish` request carries no invite, join, seal or nonce, so this protocol gives a helper no way to compute the code and no duty to check it. An app that is also an owner device checks it on the device's side, as `tilism` does. The helper's part is the approval that names the agent and its key. (no vector: needs the owner's device)

## The bundle tie

A grants document names no policy hash or version, so its tie to the policy is its tenant, its server and the fields that the compile copies from the policy. `tilism` MUST check that tie before the helper runs. A helper that implements `sign-publish` or `sign-first-publish` MUST also check it, against the policy of the same request, when it decodes the documents, because a `tilism` that an attacker controls can skip its own check. It refuses a bundle unless its tenant is the policy's, its server is a server of the policy, and these 11 fields are the policy's in the same request: `admin_keys`, `admin_threshold`, `recovery_keys`, `read_keys`, `routine_ca`, `routine_ca_operator`, `narrowing_key`, `sync_keys`, `routine_sync_hours`, `break_glass` and `expires`. The 5 fields that are lists, `admin_keys`, `recovery_keys`, `read_keys`, `sync_keys` and `break_glass`, MUST be compared as sets, with `admin_keys` and `read_keys` against the keys of the policy's entries and `recovery_keys` against the keys of the policy's admin keys of kind `recovery`, each by wire form, because the compile and the policy order a list their own ways. An absent `recovery_keys` is the empty set, so a bundle that leaves out the policy's recovery keys is refused and a `tilism` that an attacker controls can't drop the backup from a server that the owner approves by name. The other 6 fields MUST be compared exactly. The compile and the signer hold a bundle to the same list. (no vector: a check of a bundle against a policy, which `internal/signer`'s tests cover)

The tie also covers what the compile copies from the policy and the owner's approval does not show, because the approval names only the servers. Its `root_account` MUST be the server's `root_account`. Its `break_glass_account` MUST be the server's owner account (policydoc.md, "What a delegate may sign") when the policy has `break_glass` keys and the server has an owner account, and it MUST be absent otherwise.

Each delegation of the bundle MUST be a delegation of the policy with the same ID, at least 1 of whose `hosts` covers the bundle's server, as policydoc.md's "Which servers a target covers" says. Its `keys`, `kinds` and `accounts` MUST equal that delegation's as sets, its `quorum` and `expires` MUST equal that delegation's exactly, and its `hosts` MUST be the bundle's server alone. A bounded line whose `ca` names a delegation MUST have a `command` in that delegation's `commands` when that list is not empty, because the bundle carries no `commands` of its own and the host holds a delegate to them through these lines.

Each role of the bundle MUST be a role of the policy with the same name, in the version that the server uses, which is the server's own version where its host object has one and the global role otherwise (policydoc.md, "What a delegate may sign"). Its `account` MUST equal that version's exactly, and its `groups`, its `sudo` and each list of its `sudo_as` MUST equal that version's as sets, with the same run-as users. Each role of the bundle MUST also be one that the bundle reaches: its `account` names an account of the bundle's `accounts`, or is in the `accounts` of a delegation of the bundle, because the compile copies a role only for a routine grant or a delegation that names its account, and a role that nothing reaches would make a host create an account, with its groups and sudo, that no change the owner sees explains. Each agent of the bundle MUST be an agent of the policy with the same name, and its `keys` MUST hold 1 key line, equal to that agent's `key`.

A bundle MAY hold fewer delegations, roles and agents than the policy, because the compile copies only those that reach the server, and the check MUST NOT refuse it for that. The bundle's `accounts` are not tied beyond the bounded-line rule above, because a helper that describes them does so against the bundle's base, or in full ("Bundles"), and a follow-on of `sign-host-certs` is signed with no prompt only as its approval showed it ("The checks", step 3). Without these checks, a `tilism` that an attacker controls could add a `cert` delegation with its own keys and a bounded line under it, and the owner would approve it as a server name. (no vector: a check of a bundle against a policy, which `internal/signer`'s tests and decode/'s tests are to cover)

## The owner's certificates

The owner's key signs 2 certificates with no agent involved, each as its bytes to sign with `sign` or in a batch. The agents' certificates are in `proto.md`, under "The delegate's certificate" and "The routine certificate".

### The host certificate

A host certificate lets clients that trust the owner's admin keys trust a server's host key (`bundle.md`, "Host certificates"). A helper MUST sign no host certificate in `sign-host-certs` that breaks a row of this table marked as the helper's check. What a row says `tilism` builds is what `tilism` puts in the certificate. The policy that a row names is the one in the request. (no vector: the corpus holds no certificate; `internal/client/hosts`'s tests hold each field that `tilism` builds)

| Field | Value |
|---|---|
| type | A host certificate, not a user certificate. The helper's check. |
| signature key | The helper's pinned key, which is the certificate's CA. The helper's check. |
| key | The server's host key, which MUST NOT be the helper's key. The helper's check. `tilism` builds it from the key that this device pinned for the server, and only for a pin that vouches for the key. |
| key ID | The name of a server of the policy, which is its key in the policy's `hosts`. The helper's check. |
| principals | The server's name, then the server's `names`, then its `addrs`, in the policy's order with any value that the policy repeats repeated, for the server that the key ID names. The helper's check. |
| serial | Not checked by the helper. `tilism` builds it as 0, because nothing revokes a host certificate. |
| `valid_after` | No more than 5 minutes before the helper's clock and no more than 2 minutes after it, the same window that the login certificate has. The helper's check. `tilism` sets it 60 seconds before its own clock. |
| `valid_before` | At most 94,608,000 seconds (3 times 365 days) after `valid_after`. The helper's check. `tilism` builds it as the policy's `expires`, or `valid_after` plus 94,608,000 when that is earlier. |
| critical options | None. The helper's check. |
| extensions | None. The helper's check. |

### The owner's login certificate

The owner's login certificate lets the owner log in to the servers that the owner's grants cover. The owner's device holds the owner's login key sealed at rest or only in memory, never in a plain file, and the key is never the helper's. A helper MUST sign no login certificate in `sign-publish` or `sign-first-publish` that breaks a row of this table. What a row says `tilism` builds is what `tilism` puts in the certificate, within what the helper checks. (no vector: the corpus holds no certificate, and the check needs the helper's clock)

A policy that gives the owner more than 256 login principals gives the owner no login certificate. OpenSSH refuses a certificate with more principals than that, and a certificate with only some of them would break the principals row. `tilism` tells the owner the count and asks for no signature. (no vector: a decision of `tilism` before it signs, which `internal/client/login`'s tests cover)

| Field | Value |
|---|---|
| type | A user certificate. |
| signature key | The helper's own key, which is the certificate's CA. |
| key | A plain `ssh-ed25519` key that is not the helper's. |
| key ID | `owner-login`, which no agent may take as its name (`policydoc.md`, rule 11 of "Rules a document satisfies on its own"). |
| principals | Exactly the owner's login principals of the policy being signed (`policydoc.md`, "The owner's login principals"). The certificate lists each principal once, and their order is not significant. The helper compares them as a set, and refuses a certificate that lists a principal twice. |
| serial | Not checked by the helper. `tilism` builds it as 8 random bytes that are not all 0, so that the audit log's `cert.issued` rows tell 2 login certificates apart. |
| `valid_after` | No more than 5 minutes before the helper's clock and no more than 2 minutes after it. `tilism` sets it 60 seconds before its own clock. |
| `valid_before` | At most 12 hours after `valid_after`, and no later than the policy's `expires`. `tilism` refuses a later one before the helper runs. `tilism` builds it as `valid_after` plus the lifetime that the owner asked for, at most 12 hours, or the policy's `expires` when that is earlier, so that no login outlives the policy that gave it. |
| critical options | None. |
| extensions | `permit-pty` and no other. |

## Answers

A helper that fails exits with a non-zero status and puts its reason on stderr, and `tilism` reads the start of stderr for the answers in this table. `tilism` MUST fall back to a simpler path only on `unknown command` or on `bad <batch> framing`, where `<batch>` is the subcommand that it called, and only as this section says. It never falls back on a refusal, and it does not fall back on `bad sign-host-certs framing` or `bad sign-record framing`. (no vector: an answer of a helper process, which `internal/signer`'s tests cover)

From v0.2 (access#561), on `bad sign-first-publish framing` or `bad sign-publish framing` to a request that carried more than the pair, `tilism` MUST ask again without the last kind of chunk that the request carried, and v0.1's `tilism` stops the publish instead. The kinds, from the end, are the login certificate, then the host-key pairs, then the bundles. It repeats this until the helper takes the request or only the pair is left, and the same answer to the pair alone stops the publish. A framing answer comes before any prompt, so this keeps 1 approval for whatever the helper does take. Each dropped document is then signed on its own, except the login certificate, which is signed when it is first needed. Asking again for the pair alone after `refusing to sign this publish as a pair` is no fallback, because it signs none of the declined documents. (no vector: a flow of `tilism` across helper calls, which no signed message shows)

| Answer | Given by | What `tilism` does |
|---|---|---|
| `unknown command` | any subcommand that the helper does not implement, or a `sign-host-certs` request of a version that it does not implement, with exit status 2 | signs each document on its own, and after `follow` goes on to the batch |
| `bad sign-first-publish framing` | `sign-first-publish` that cannot read the request or takes fewer kinds of chunk than it was sent | asks again without the last kind of chunk, as above |
| `bad sign-publish framing` | `sign-publish` that cannot read the request or takes fewer kinds of chunk than it was sent | asks again without the last kind of chunk, as above |
| `bad sign-host-certs framing` | `sign-host-certs` with a malformed request line or chunks, an n or a k above the policy's server count, or chunks that leave no certificate | stops the publish, and signs no certificate on its own |
| `refusing to sign the first publish` | `sign-first-publish` that refuses a document of the request, before any prompt | stops, and signs none of the documents on its own |
| `refusing to sign this publish as a pair` | `sign-publish` that refuses a document of the request with no fresh approved publish, before any prompt | asks again for the pair alone when the request carried more, and otherwise stops |
| `refusing a publish that is not the one approved` | `sign-publish` that a fresh approved publish does not cover | stops, and asks for nothing more, so the owner approves the next publish anew |
| `bad follow framing` | `follow` that cannot read the request, or a request over its caps | stops, and signs nothing |
| `bad sign-record framing` | `sign-record` that cannot read the request, or whose preimage is of another namespace or does not hash its message | stops, and signs nothing |
| `refusing to sign this record` | `sign-record` whose message is no owner record, or whose named records are missing, extra, out of order or do not hash to their IDs, or whose reference points past a record's `add` | stops, signs nothing, and shows the reason |
| `refusing to follow` | `follow` that refuses an entry, or that has no baseline to follow from | stops, signs nothing, and shows the reason, which names the version |
| any other failure | any subcommand | stops, and signs nothing on its own |

## Rules

- `--presence` is appended when the key is configured with presence. The helper MUST then require a fresh user approval, such as a biometric, a button or a PIN, for every `sign`, and MAY refuse if it cannot. Without it the helper decides, and a key without presence MAY sign silently. A `sign-publish` that an approved publish covers is approved by the fresh approval that recorded it. (no vector: a property of the helper's user interface)
- Exit status 0 is success. Any other status is a failure, and `tilism` ignores stdout. Stderr is shown to the user, so the helper puts the reason there, and nothing secret. `tilism` MUST read at most 64 KiB of stdout and show at most 4 KiB of stderr, with control characters escaped, because the helper's output is not trusted. (no vector: limits on a process's streams, which `internal/signer`'s tests cover)
- Stdout carries only the answer's lines. Prompts for the user go to the helper's own user interface, to stderr or to `/dev/tty`, and MUST NOT go to stdout. (no vector: a property of a helper process)
- A helper MUST write every answer line as its value followed by a single LF, with no CR and no other white space than the single spaces of the line's own form, which are the space before the storage in `pub`'s answer, the space after `digest`, and the spaces between the tokens of `follow`'s answer. From v0.2 (access#561), `tilism` MUST refuse a line before the last that breaks this, and v0.1's `tilism` takes leading white space and a CR at the end of the `digest` line, because the base64 decoder skips a CR and a signature line would then have a second spelling, and it MAY ignore white space after the last line's value. (no vector: the form of a process's output, which `internal/signer`'s tests cover)
- A helper may take a long time while it waits for approval, so `tilism` sets no timeout of its own. A signer is loaded for 1 command with that command's context. When the context ends, because a caller's deadline passes or the command is cancelled, `tilism` MUST kill the helper and stop waiting for its output after 2 seconds, so that a grandchild that keeps stdout open, as an `ssh host helper` prefix can leave, cannot hang it. The helper stays in `tilism`'s process group, so that it can prompt on `/dev/tty` and Ctrl-C reaches it and its children directly. (no vector: a property of process handling, which `internal/signer`'s tests cover)
- `tilism` MUST verify every signature under the pinned key before it uses it. (no vector: an order of operations in `tilism`, which `internal/signer`'s tests cover through `sshsig.Assemble` for an SSHSIG)
- A helper MUST answer a subcommand that it does not implement with exit status 2 and stderr starting `unknown command`. `tilism` takes any non-zero exit whose stderr starts with that prefix as that answer, whatever the status. (no vector: an answer of a helper process, which `signertest` and `internal/signer`'s tests cover)
- Subcommands beyond these, such as a helper's own `delete`, belong to the helper, and `tilism` MUST NOT call them. (no vector: a property of `tilism`'s calls)

## Conformance

A helper conforms when `tilism` gets these results from it. `signertest` passes every case, and the exec signer's tests run each case against a `signertest` variant that misbehaves in that 1 way.

| Helper behaviour | Result in `tilism` |
|---|---|
| answers `pub` and `sign` correctly | the signature verifies under the pinned key |
| exits non-zero | an error that shows the escaped stderr |
| writes garbage to stdout, or more than 64 KiB | an error, and nothing is signed |
| ends an answer line before the last with a CR and an LF | an error, and nothing is signed |
| signs with a key other than the pinned one | refused, because the signature does not verify under the pinned key |
| answers `pub` with a key other than the pinned one | the signer refuses to load |
| answers `pub` with a storage other than `software`, `sk` or `se` | the signer refuses to load |
| hangs | waits until the context ends, then kills the helper and returns within 2 seconds |
| is sent a plain `sign` whose stdin starts with `SSHSIG` | the helper refuses, and `tilism` never sends one |
| is sent `--message-stdin` with a message that does not match the preimage | the helper refuses |
| is sent `sign-record` with a named record that is missing or does not hash to its ID | the helper refuses before any prompt, and nothing is signed |
| answers `follow` with `unknown command` | the batch runs, and the helper holds the pair to its own baseline |
| is sent `follow` entries with a version missing between its baseline and the last entry | the helper refuses and names the version, and nothing is signed, from v0.2 (access#703) |

## Evolving the protocol

`pub` and `sign` are the protocol's invariants, and every helper implements them. A batch is optional, and a helper that lacks one answers `unknown command`, so a new batch reaches only helpers that implement it, and `tilism` keeps working with every older helper by signing 1 document at a time.

A batch gains a kind of chunk only before the login certificate, which stays the last chunk, or as a new subcommand. An older helper answers `bad <batch> framing` to a request that carries the new kind, and the new kind takes its place in the order of kinds that "Answers" drops from the end. A change to a batch's framing or checks that an older helper would read differently is a new subcommand, or a new version of `sign-host-certs`'s request line, which an older helper answers with `unknown command`. It is never a new reading of the old one.

A new storage word is added to the storage values of an admin key's `kind` in `policydoc.md` first, so that readers know it before any helper declares it, since a reader that does not know a word refuses to load the signer. Until then a helper declares the nearest existing word, or `software`.

## Security considerations

The helper is the last place that sees what the owner's key signs, so it decodes what it signs and refuses what it cannot describe, and `tilism` is untrusted from its side: a compromised `tilism` can ask for anything, and the helper's checks, its stored baseline and its 1 approval per request are what bound it. A compromised helper can sign anything with the key, and `tilism`'s pin of the public key and its verification of every signature bound that to the key it pinned, never to what the helper claims about how the key is held. Neither side defends against a key that was stolen from outside both. A batch makes several signatures under 1 approval, so every document of a batch is checked before the prompt and the approval names each one. The approved-publish record lets a later `sign-publish` sign with no prompt, so it holds 1 publish, binds the exact bytes of the pair and the host-key pairs and each bundle's bytes with `host_cert` left out, and lapses after 120 seconds.

The helper's clock is not `tilism`'s. A remote helper judges the expiry of a `sign-host-certs` request, the age of the approved-publish record and of the certificate record, and the validity windows of both certificates by its own clock. A skew between the 2 machines refuses requests that `tilism` built as valid, and a helper with a wrong clock keeps its records for longer or shorter in real time than this file says.

`follow` moves the baseline only to a version that it verified under the keys of the version before it, starting from keys that the helper already trusted. A coordinator or a `tilism` that an attacker controls can withhold a version, which leaves the helper unable to sign until the version is served, and cannot make it trust a key that the owner's chain did not give it, or describe a policy against a version older than its baseline. A helper that cannot verify a signature of a crossed version, for any key type that `policydoc.md` allows, refuses the crossing at that version rather than count only the signatures that it can verify. A base decides only what a bundle is described against. A base is bound by hash to the bundle, so the only choice that `tilism` or a coordinator has is how far up a delegated run it sends. That can hide only changes that 1 delegation made within its scope, and a base that is missing or fails makes the helper show the bundle in full.

2 ties stay open. The helper holds a host certificate's names to the policy of the request but holds no pins, so it cannot tie the certified key to its server. That tie rests on `tilism`, which signs only the certificates that it built from the host keys that it pinned ("`sign-host-certs`"). A helper is also sent no invite, join, seal or reveal nonce, so it cannot check the pairing code, and a `tilism` that an attacker controls can ask it to add any agent key under any name. That tie rests on `tilism`, which publishes an agent's key only after the code matched ("An agent's key").
