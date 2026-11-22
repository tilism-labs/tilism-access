# Sign-in documents

An owner's device signs a sign-in method change document to add or remove a way to sign in to the console, or to turn the provider methods off or on, and the coordinator is the only verifier that acts on one. It is signed with SSHSIG as `sshsig.md` defines it, in its own namespace. A sign-in itself grants nothing: no session can sign, approve, grant, add a device or a server, or recover.

The format is v0.2, so that no device holds an older form when the sign-in flows arrive. A coordinator serves it from v0.3, with the sign-in providers, the passkeys, the console and its sessions, which this file does not specify, and until then no coordinator accepts a method change. The requirement words and the annotations are used as `README.md` says, and the corpus holds no case of this format, so every requirement ends with a reason that no vector exists.

## Terms

The console is the coordinator's web page, on a name of its own. A console session is a session of 1 browser in the console, which the coordinator makes after a sign-in and records with the method that made it. A sign-in method is a provider identity or a passkey. A provider identity is the pair of a provider, which is `apple`, `github` or `google`, and the provider's stable subject for the person, which is the `sub` of Apple and Google and the numeric user ID of GitHub. A passkey is a WebAuthn credential that the coordinator registered, named by its credential ID and its public key. The provider methods are the 3 providers together.

The run of an add is the provider sign-in or the passkey registration that the owner's device starts to add a method, and in which the coordinator verifies the method and its attributes.

The audience of a document is the audience of `readauth.md`: the tenant, the URL of the coordination service on the `api` name and its pin, in the 1 spelling that `readauth.md` gives. A device writes it from its account, and the coordinator compares it with the audience that it writes itself, byte for byte.

## The sign-in method change document

Adding or removing a sign-in method needs 1 signature by an admin key of the owner, made on an owner device, and so does turning the provider methods off or on. A session alone can't do any of these, so a person who stole 1 sign-in method can't add a method of their own and keep access after the owner secures the first, and can't remove the owner's methods to keep the console to themselves. An add starts on the owner's device, which runs the add in its own sheet and signs the method that the coordinator verified there. A removal may start in the console, and it still needs the signature. The procedure that carries the document to the coordinator is v0.3's, and it gives the coordinator the document, 1 signature and the tenant of the call.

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

An email comes only from what the provider verified. For Google it is the ID token's `email` when its `email_verified` is true, for Apple the ID token's `email`, and GitHub gives none. A name, a label that the requester typed and Apple's unsigned `user` form field never appear in the document.

### The run of an add

The device chooses `change` before it starts the run, and starts the run by a call that names `change`, authenticated by an admin key or a read key of the tenant's owner devices, as `readauth.md` authenticates a call. The coordinator records the verified method and attributes under the tenant and `change`, with the omission rule applied, and step 6 of "Checking the document" compares the document with that record. A run that a session started is never such a record. A coordinator MUST make a record only from a run that such a call started. (no vector: the coordinator's store, and the call that starts the run is specified with F-8 of the sign-in plan, the coordinator schema and the closed sign-in proto) A coordinator MUST refuse a call that starts a run under a change ID that already has a run or a record, MUST drop a record 10 minutes after its run ends, and MUST hold at most 16 runs and records of a tenant at once, refusing a start call past them. (no vector: the coordinator's store, which the corpus does not hold) The device writes the method and its attributes as the coordinator reported them for the run, with the omission rule applied, and step 6 refuses any other.

### Signing the document

1 admin key of the owner signs the document in the namespace `tlmaccess-signin-method`, whatever the tenant's admin threshold is. A signer MUST NOT sign in `tlmaccess-signin-method` with a read key. (no vector: a property of the signer, which no corpus case holds) A device MUST show the provider, the subject or the credential ID and every attribute before it signs, MUST say that the provider verified the attributes, and MUST show what the coordinator said started the change as the coordinator's word. (no vector: a property of the signer's display, which no corpus case holds)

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

A coordinator MUST run these steps in this order, MUST apply a change only when every step passes, and MUST make step 6, step 7 and the apply 1 atomic step, so that 2 concurrent adds of 1 method can't both find that no tenant holds it. (no vector: the coordinator implements this, and the corpus holds no method change) A coordinator MUST NOT remove a method on a session's word alone, including a removal that a session started in the console. (no vector: the coordinator's sessions, which the corpus does not hold, and the rule is that adding and removing each need 1 owner device's signature)

A run of an add is no sign-in, so it runs while the provider methods are off. An `add` of a provider identity applies while the provider methods are off. The identity is stored, and it can't sign in until an `enable-providers` applies. This is the safer of the 2 readings, because the off switch then holds for every provider identity whatever order the owner signed the changes in, and turning the providers back on is itself a signed change. Refusing the add instead would make the coordinator's answer to a signed change depend on a state that the device may not know, and would gain nothing, since a stored identity that can't sign in opens no way in.

When it applies a removal, the coordinator MUST end every console session that the removed method made, and when it applies `disable-providers`, every session that a provider identity made, and it MUST refuse a sign-in by a removed method or, while the provider methods are off, by any provider identity. (no vector: the coordinator's sessions, which the corpus does not hold) A coordinator MUST keep each applied document with its signature, so that an owner's device can list the signed changes and find a method that no signature added. (no vector: the coordinator's store) The call that lists them is v0.3's.

### Examples

The values are those of the worked example of `readauth.md`. An add of a Google identity is 326 bytes, and its SHA-256 is `4b92d785b966ccd4f145aab3c2594c19bf4ec40104a2eafcee556191f6be7ba7`.

```
{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","change":"5f2b8c1d9e7a4036b1c2d3e4f5a69788","email":"owner@example.com","exp":1800000300,"iat":1800000000,"op":"add","provider":"google","subject":"110169484474386276334"}
```

A removal of a passkey whose credential ID is the 16 bytes 0x00 to 0x0F is 391 bytes, and its SHA-256 is `d2fea19f5d0f834dda11719ce38bd7e381a320a60edbfd31c308ccd1414c952b`. Its public key is the 77-byte COSE_Key of a P-256 key whose x is 32 bytes of 0x11 and whose y is 32 bytes of 0x22, which is `a5010203262001215820` followed by those 32 bytes, `225820` and those 32 bytes, in hexadecimal.

```
{"aud":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab","change":"c0ffee00c0ffee00c0ffee00c0ffee00","credential":"AAECAwQFBgcICQoLDA0ODw","exp":1800000300,"iat":1800000000,"key_hash":"sha256:dbe9294bd0f0c2a9d0fec4885af43d4726b4447ade7d23d9e42849542af5a881","op":"remove","provider":"passkey"}
```

## Evolving the format

The format is verified by the coordinator alone, and a reader refuses an unknown field. So a new field of a method change ships to the coordinator before any device writes it, and so does a new value of `op` or `provider`, such as a tenant's own identity provider. A device's decoder that shows a document before it is signed takes the new field or value in the same release as the coordinator. A change that a reader would read differently is a new namespace.

## Refusals

| Reason | When a verifier gives it |
|---|---|
| `Malformed` | A document is not in its 1 spelling: over its size, not canonical JSON of the right fields, a field outside its grammar, a set of fields that the method change rules don't allow, or a lifetime outside 1 to 300 seconds. |
| `Audience` | `aud` is not the audience that the coordinator writes for the tenant of the call and 1 of its coordination services. |
| `Expired` | The coordinator's time, in whole seconds, is equal to or later than `exp`. |
| `NotYetValid` | `iat` is more than 30 seconds later than the coordinator's time. |
| `Method` | A method change does not apply: an add that differs from the coordinator's record of the run for its change ID, that has no such record, or of a method that a tenant already holds, or a removal of a method that the tenant does not hold or with other attributes than the tenant holds it with. |
| `Spent` | The change ID of a method change is already spent. |

The verification of the signature also gives the refusals of `sshsig.md`, among them `UntrustedKey` for a key that is no admin key of the tenant.

## Security considerations

This file assumes an attacker who holds 1 of the owner's sign-in methods, an attacker who can make the owner's browser open a link, malware on the owner's machine that can use the read key, which signs with no prompt, and an attacker on the network. It does not defend against a hostile coordinator, which can make any session and add any method, nor against malware that the owner touches an admin key for.

- Only admin keys sign a method change, and a signer refuses the namespace for a read key. So malware with the read key adds and removes no method, and every change costs the owner a touch on the device.
- An add matches the coordinator's record of a run that a call authenticated by an owner device's key started under the same change ID. So a person who holds only a session can't start a run whose result the owner's device will be asked to sign, and an add signed for 1 run can't apply another run's method.
- A removal needs the signature too. So a person who holds a session can't remove the owner's methods and keep the console with their own.
- The document names the tenant in `aud`, a one-use change ID and a lifetime of at most 300 seconds. So an old signed add can't come back after the owner removed the method, and a change for 1 tenant can't be used on another that shares the key.
- The document holds only the stable subject and attributes the provider verified, and the coordinator compares them with its own record after the same omission rule. So a person who started an add with their own account can't show the owner the owner's own address on the prompt.
- Ending a removed method's sessions means that removing a stolen method ends the thief's console access at once.
- Spending a change ID only after every other check passed keeps a junk signature from burning the owner's.

This remains open. The coordinator alone keeps the list of methods, so a device learns of a method that no signature added only by listing the signed changes, which is v0.3.
