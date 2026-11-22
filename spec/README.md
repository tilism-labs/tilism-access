# spec

This directory specifies the signed documents that tilism access hosts apply, precisely enough to write a second, independent reader of them from the text alone. The Go packages in this repository are the reference implementation. A reader written in another language is checked against this text and against the corpus in `testvectors/`.

The specification covers the grants document that a server applies, the revocation records that take access away, the sync proof that says nothing is newer, the policy document that an owner signs for a tenant, the canonical JSON they are all written in, and the SSHSIG signatures that sign them. It also covers the read and call tokens that authenticate a call, the document that an owner's device signs to change how the owner signs in to the console, and the protobuf messages that hosts and the coordinator exchange. The payloads of the host's applied-state, login and claims reports are specified too, and so are the request and the ask that an agent signs, the protocol by which the owner's tool asks a helper command to sign with an admin key, and the push by which the owner's device hands signed objects to a host directly. Last, it gives what a host that holds its own delegation checks before it signs an agent's certificate.

## Files

| File | What it specifies |
|---|---|
| `canonical-form.md` | The exact bytes a reader accepts for any document, the limits on size and shape, and the refusals of the decoder. |
| `sshsig.md` | The SSHSIG signature as tilism verifies it, the namespaces in use, and the inputs tilism refuses that OpenSSH accepts. |
| `bundle.md` | The grants document: its signers, fields, rules, chain, delegation, host certificates and what a host verifies. |
| `revocation.md` | The revocation records, what each role may revoke, how a host applies them and the digest that covers them. |
| `syncproof.md` | The sync proof: its document, its signer and the checks that a host makes on it. |
| `hostreport.md` | The 3 signed reports of a host: the applied-state report, the login report and the claim report, their namespaces and the rules that the coordinator applies to them. |
| `agentdoc.md` | The 2 documents that an agent signs: the request that it asks the owner to approve, and the ask that it sends the CA, with the clock window that readers apply. It also gives the invite, the join, the seal and the join token by which a new agent joins. |
| `pairing.md` | The pairing code that the owner types to approve a new key: its commitment, the order in which each flow commits and reveals, the confirmation code, how a typed code is read, and the join request of a new owner device that signs in. |
| `policydoc.md` | The policy document, its chain and quorum, and the lookups every reader of it shares. |
| `readauth.md` | The read token and the call token: their header, document, checks, namespaces and replay rules. |
| `signin.md` | The sign-in method change document that an owner's device signs, and the checks the coordinator makes of it. |
| `auditlog.md` | The rows of a tenant's activity log, their hash chain, and the cleartext members that a reader can check. |
| `proto.md` | The open protobuf schema, its size caps and validation, and what the Connect wire layer enforces. |
| `push.md` | The owner's push of grants documents and revocation records to a host over ssh, the envelope of each line, what the host does with it, and its answer. |
| `signer.md` | The exec signer protocol between the owner's tool and a helper that holds an admin key, and the profiles of the host certificate and the owner's login certificate that the owner's key signs. |
| `hostdelegate.md` | The host delegate: where its key lives, the policy it follows, what it checks before it signs an agent's certificate, and when it signs nothing. |
| `recoverykey.md` | The software recovery key file that the owner keeps offline: its encrypted OpenSSH private key, its public file, and what the owner's tool hands the app that writes it. |

Read `canonical-form.md` first, because every other file refers to it.

## Conventions

The words MUST, MUST NOT and MAY in capitals have the meaning that RFC 2119 gives them. A statement that says a reader MUST do something describes behaviour that the corpus and the reference implementation hold every implementation to, and a statement with MAY marks behaviour that implementations are free to choose. No file uses any other RFC 2119 keyword.

This text holds only what a host, a client, an app or another reader can observe: the formats and their checks, what a host accepts, what a coordinator's reads serve, which upload it stores or refuses and with which code, and the ordering a device relies on. How a coordinator or a host achieves that, such as its lock order, transactions, storage and deletion timing, belongs in that component's design document, which cites the rule here and does not restate it. A requirement is written only where RFC 2119 section 6 allows one, because it is needed for 2 implementations to work together or to limit harm, and never to impose a method. Where every implementation has to compute the same answer, as with the head rule of `proto.md`, the computation is the contract and stays here. A behaviour that a client or a host can observe stays even when it is a judgement call, because a rule this text leaves vague is defined by whatever the deployed code does (RFC 9413 section 4.1).

Every sentence that holds one of those words ends with a reference to the corpus case that exercises it, written `[vector: <family>/<case id>]`. The family is the directory under `testvectors/` (`sshsig`, `bundle`, `policydoc`, `recoverykey`, `signer` or `strings`), and the case id is the `id` of an entry in that family's `manifest.json`. A sentence for which no case exists ends with `(no vector: <reason>)` and the reason. The usual reason is that the check needs state that a single signed message cannot hold, such as the applied document, a clock or a store. The package tests of the reference implementation cover those checks, and a second implementation needs its own tests for them. A Go test in this directory checks that every `[vector: …]` reference resolves to a case of the embedded corpus.

A case of the `bundle` and `policydoc` families is a document in canonical form, a key that is trusted to sign it, and a detached signature. The verdict a case holds is what a reader decides about the signed bytes: `accept`, or `refuse` with a `reason`. The `reason` is the name of a refusal without its `Err` prefix, such as `NotCanonical`, `Key` or `Chain`. Each file has a table of the refusals its documents can give, and the rows of those tables use the same codes. A case of the `sshsig` family holds a signature, a message and a key, and also records what `ssh-keygen -Y verify` answered on each pinned version of OpenSSH. `testvectors/README.md` describes the layout of the corpus.

The tables that list fields have 1 row for each key of the object. A field that is required is always present. A field that is optional is left out when it is empty, which `canonical-form.md` explains, and its row says what absence means. A limit written "at most N" is a limit on the number of elements or entries, and a limit written as a grammar names the grammar that is defined in the same file. Every number is a decimal integer unless a row says it is a decimal string.

A describer, which shows the owner a document before a key signs it, shows an optional field that a document leaves out by what its table's "absent means" says, such as "any address" for an agent's `from`, and MUST NOT show it as `none`, as an empty value, or in any other words that read as nobody or nothing, because the owner would approve a wider document than they read. (no vector: what a describer shows, which no corpus case holds)

## Terms

A tenant is 1 owner's deployment. Its tenant ID is the coordinator's ID for it, a lower-case UUID in the 8-4-4-4-12 form that readauth.md's audience spells, and it is the tenant's 1 identity in every format. Every document and token that names a tenant names that ID, and every comparison of 2 tenants compares those bytes. A tenant ID is exactly 36 bytes, which are lower-case hexadecimal digits with a hyphen at the byte offsets 8, 13, 18 and 23 counted from 0, and no byte of the version or the variant is checked. Every format holds `tenant` to that grammar, so a reader and a token's audience accept the same spellings, and a reader MUST refuse any other value, an upper-case UUID and a host name such as `a1.example.test` included, with the refusal its format gives for a name, which is `Name`. [vector: bundle/grants-refuse-bad-tenant] [vector: policydoc/policy-refuse-bad-tenant] The name that a coordinator gives a tenant when it creates it is a label for people and appears in no document. A server, or host, is a machine that applies grants documents. The owner is the person or team that holds the admin keys and signs the policy document and the owner's grants documents. A delegate holds keys that the owner has allowed to sign within a scope. A coordinator is the service that relays documents between the owner and the servers. It holds the narrowing key and the sync key, and no admin key. A quorum is a set of distinct keys of a given size, all of which signed the same object.

The routine CA is a certificate authority that issues short-lived certificates for the everyday logins of the owner's agents. A routine principal is a principal that such a certificate may name. The vendor is whoever runs the hosted part of the product, and it holds the private half of the routine CA unless the owner runs the CA, which a grants document says with the operator `customer`. The narrowing key is the key with which the coordinator signs narrowing revocation records. An envelope grant is a grant of the policy document under which the routine CA issues bounded root certificates on demand, and `policydoc.md` defines it.

## Contributing to the specification

A change to the format changes the Go encoder, the corpus, the Rust decoder and this text in 1 change. Two tests in this directory hold the text to the code. One fails when an exported field of a document type, or an exported refusal of `pkg/bundle`, `pkg/policydoc` or `pkg/sshsig`, is not described here. The other fails when a vector reference points at a case that does not exist. A new field or refusal therefore fails the tests until it is specified.
