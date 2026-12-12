# The wire schema

This file specifies the protobuf schema that a Tilism Access host and the owner's command line speak to the coordinator, and the rules of the wire that carry it. It is written so that a second implementation, in another language, of a host client, of an owner client or of a coordinator can be built from the text alone. The Go packages that implement this schema are the reference implementation. The `.proto` files are published with those packages, and anyone can build a client for them.

The schema has 7 files. `tilism/access/common/v1/common.proto` and `tilism/access/common/v1/options.proto` define the package `tilism.access.common.v1`, which holds the signed envelope messages and the 2 method options that set message size caps. `tilism/access/hostsync/v1/hostsync.proto` defines the package `tilism.access.hostsync.v1`, which holds the service `HostSyncService` that a host's sync daemon calls. `tilism/access/owner/v1/owner.proto` defines the package `tilism.access.owner.v1`, which holds the service `OwnerService` that the owner's command line and app call, and it has its own part of this file, from "The OwnerService schema". `tilism/access/agent/v1/agent.proto` and `tilism/access/approver/v1/approver.proto` define the services `AgentService` and `ApproverService`, which an agent's client and `tlmaccess-approver` call, and each has its own part from "The AgentService schema" and "The ApproverService schema". `tilism/access/ca/v1/ca.proto` defines the service `CAService`, which the routine CA calls, in "The CAService schema". All 7 files use `syntax = "proto3"`. A field marked `optional` has explicit presence, which means that an absent field and a field that is present with the empty value are 2 different messages.

The messages are an envelope and nothing more. A signed object travels in a `bytes` field, and the receiver checks the signature over the bytes of that field exactly as it received them. The grants document, the revocation record and the SSHSIG signature are specified in `bundle.md`, `revocation.md`, `sshsig.md` and `canonical-form.md`, and this file does not restate them. A receiver MUST verify a signature over the decoded bytes of the field as received, and MUST NOT parse a signed object and encode it again before it verifies the signature. (no vector: the corpus holds no proto message and no decoder reads these messages, so the rule is held only by pkg/proto's design, in which nothing re-encodes a signed object)

This file leaves out 3 things. It does not give the formats inside the signed payloads of host reports, login reports and claims reports, which `hostreport.md` specifies. The document inside a sync proof is in `syncproof.md`. It does not say how a service authenticates a host, beyond what the schema says. The host authenticates with mutual TLS, so no request names the host, and the coordinator takes the host from the key that the client certificate binds to it. It does not say how the coordinator stores or orders what it holds, beyond the rules of the answers to `Fetch` below.

## Conventions

The words in capitals that RFC 2119 defines have the meaning that `README.md` gives them. The corpus in `testvectors/` has no proto family, and no decoder reads these messages, so no statement in this file has a vector. Every paragraph or list item that holds one of those words ends with `(no vector: ` and a reason, which is usually that the Go packages' own tests cover the rule.

Sizes are in bytes. A size written with a comma, such as 1,048,576, is a decimal integer. A hash, a record ID and a cursor are written as `sha256:` followed by 64 lower-case hexadecimal digits, which is the spelling of the signed documents, so a reader compares them as written. The fields `previous`, `after` and `after_record` of `FetchRequest` use it. A `nonce` is not a hash, and it is written as the 64 digits alone.

## The wire

### Procedures and paths

Every procedure is unary, so a call is 1 request message and 1 response message, with no streaming. The protocol is Connect over HTTP, and the only codec is JSON. A call is an HTTP POST to a path made of a slash, the package-qualified service name, a slash and the method name. The service name is `tilism.access.hostsync.v1.HostSyncService`, so the paths are these.

| Path | Method |
|---|---|
| `/tilism.access.hostsync.v1.HostSyncService/Report` | `Report` |
| `/tilism.access.hostsync.v1.HostSyncService/PostLogins` | `PostLogins` |
| `/tilism.access.hostsync.v1.HostSyncService/PostClaims` | `PostClaims` |
| `/tilism.access.hostsync.v1.HostSyncService/PostRecords` | `PostRecords` |
| `/tilism.access.hostsync.v1.HostSyncService/Fetch` | `Fetch` |
| `/tilism.access.hostsync.v1.HostSyncService/GetPolicy` | `GetPolicy` |
| `/tilism.access.hostsync.v1.HostSyncService/ListPending` | `ListPending` |
| `/tilism.access.hostsync.v1.HostSyncService/Approve` | `Approve` |

A client sends the headers `Content-Type: application/json` and `Connect-Protocol-Version: 1`, with the JSON encoding of the request message as the body. It sends no `Content-Encoding` header and sends `Accept-Encoding: identity`. A call that succeeds is answered with HTTP status 200, the content type `application/json` and the JSON encoding of the response message as the body. A call that fails is answered with a Connect error, which is a JSON object with a string `code` and a string `message`. The code is 1 of the lower-case names in the refusals section below. The message is text for a person, and no implementation depends on its wording.

### What a handler enforces

A handler, which is the coordinator's side of a call, applies these rules to every procedure. The order in which a request that breaks several rules is checked is not part of the contract, and the refusals are in the refusals section.

- A handler MUST serve only the POST method, and MUST refuse any other method, including GET and HEAD, with HTTP status 405 and the header `Allow: POST`. (no vector: pkg/proto/wire's refusal tests send a GET to every procedure)
- A handler MUST serve only the Connect protocol with the content type `application/json`, compared as the exact string. It MUST refuse every other content type with HTTP status 415. This covers binary protobuf, gRPC, gRPC-Web, and the type `application/json` with a parameter such as `charset=utf-8`. (no vector: pkg/proto/wire's refusal tests send binary protobuf and gRPC to every procedure, and the codec's registration leaves no binary codec)
- A handler MUST refuse a request that lacks the header `Connect-Protocol-Version` with the value `1`, with the code `invalid_argument`. The header is also the guard against a cross-site request from a browser, because a browser can send a custom header cross-site only after a preflight. (no vector: pkg/proto/wire's refusal tests send a request without the header to every procedure)
- A handler MUST NOT accept a compressed request, and MUST refuse a `Content-Encoding` other than `identity` with the code `unimplemented`. It MUST NOT compress a response. (no vector: pkg/proto/wire's refusal tests send a gzip body to every procedure)
- A handler MUST refuse a request body that is larger than the request cap of its procedure, with the code `resource_exhausted`, and it MUST NOT send a response that is larger than the response cap of its procedure. A procedure that takes a call token reads the body to check the token, so a body over the cap under a call token is refused by the token's body check, with `unauthenticated` (readauth.md). The caps are in the next section. (no vector: pkg/proto/wire's refusal tests send an oversize body to every procedure, and HandlerOptions sets the response cap from the same method option)
- A handler MUST decode the body with the strict JSON rules below, and MUST refuse a body that breaks them with the code `invalid_argument`. (no vector: pkg/proto/wire's refusal and codec tests cover each refusal of the decoder)
- A handler MUST run the request checks of the validation section on the decoded request before it acts on it, and MUST refuse a request that fails a check with the code `invalid_argument`. (no vector: pkg/proto/wire's tests send an invalid Fetch request through the handler, and pkg/proto/hostsync/v1's tests cover each check)
- The wire layer MUST NOT decide anything about security from a header, a timeout or any other metadata of the request beyond the guards above. The authentication of a call comes from the token headers and the tenant header that `readauth.md` specifies, which the service checks above the wire layer, and from the verified content of the signed objects. (no vector: this is a design rule of pkg/proto/wire, which reads no header but the 2 above)

A request for a path of the right form that names no procedure of the service is answered with the code `unimplemented` and HTTP status 501, and a request for any other path is answered with HTTP status 404. The refusals for the method, for the content type and for a path that is not of the form of a procedure path come before the Connect protocol is parsed. They have no Connect code, and their body is plain text.

### What a client enforces

A client, which is the host's side of a call, applies these rules to every procedure.

- A client MUST send only what the first section describes, which is POST, JSON, the header `Connect-Protocol-Version: 1` and no compression. (no vector: the corpus holds no message, and ClientOptions in pkg/proto/wire sets exactly these)
- A client MUST refuse to send a request that is larger than the request cap of its procedure, with the code `resource_exhausted`, and MUST refuse a response that is larger than the response cap of its procedure, with the same code. (no vector: pkg/proto/wire's client tests serve an oversize response, and ClientOptions sets the send cap from the same method option)
- A client MUST decode a response with the strict JSON rules below, so that a response with an unknown field is refused. The reference client reports this as the code `invalid_argument`. (no vector: pkg/proto/wire's client tests serve a response with an unknown field)
- A client MUST run the response checks of the validation section on every decoded response, and MUST refuse a response that fails a check with the code `internal`. The message cap alone allows more than any 1 answer may hold, so this check is what holds an answer to its own limits. (no vector: pkg/proto/wire's client tests serve an answer past its limits)
- A client MUST refuse a response whose content type is not `application/json`. The reference client reports this as the code `unknown`. (no vector: the reference client's transport refuses it, and no corpus message can hold a content type)

The reference client does not run the request checks on what it sends, and the handler does. A client that sets a timeout MUST set one above the hold of 25 seconds that `Fetch` may ask for, and a client of `Fetch` does well to use 30 seconds. (no vector: the check is a time and no corpus message can hold one)

## The JSON encoding

A message is written as its proto3 JSON mapping, and the codec is the Go protobuf JSON codec with its defaults. The rules below are what that codec does, and a second implementation has to do the same for every message of this file, because a message that 1 side writes and the other side reads differently would split what a host and the coordinator hold.

A message is a JSON object, and a message with no fields is `{}`. A request or a response is exactly 1 such object, with no byte after it, and an empty body is refused. A writer MUST write each field under its JSON name, which is the lower camel case of the proto name, so that `after_record` is written `afterRecord`. A reader accepts both the JSON name and the proto name of a field, and refuses a field that is given twice, including 1 field that is given once under each name. Names are case-sensitive. (no vector: pkg/proto/wire's codec tests cover the duplicate and the 2-names cases)

A reader MUST refuse a field that the message does not have, and it MUST do so for a request and for a response. The JSON codec that ships with the Go Connect library drops unknown fields, and an implementation MUST NOT do that, so that a message that carries data the schema does not name is refused and not silently reduced. (no vector: pkg/proto/wire's refusal tests send an unknown field to every procedure, and its client tests serve one in a response)

A `bytes` field is a JSON string of base64 in the standard alphabet with padding. A writer MUST write that form. The reference reader also accepts the URL-safe alphabet, an unpadded string, and carriage return and line feed characters inside the string, and it refuses a string that is not base64, so a reader MAY accept those 3 spellings. The decoded bytes are what a signature covers, so the spelling does not change what is signed. (no vector: the codec of pkg/proto/wire decodes a bytes field, and the corpus holds no proto message)

An enum is written as the name of its value. The reference reader also accepts the number of a value, and keeps a number that names no value, and it refuses a name that names no value. The validation section is what refuses an unknown number. A writer MUST write the name. (no vector: pkg/proto/hostsync/v1's tests cover a verdict that is not a known value)

A field that has no presence and holds its empty value, which is an empty string, empty bytes, `false`, an empty list or an unset message, is left out by the reference writer, and a reader MUST treat it as absent. A field with presence is written when it is set, even with the empty value, so that `"previous":""` is a message that differs from one without `previous`. A writer MUST NOT write `null`. The reference reader reads `null` for a field as absent, and it refuses `null` as the whole body and as an element of a list. (no vector: pkg/proto/hostsync/v1's tests cover a present and empty `previous`, and the corpus holds no proto message)

At most 1 member of a `oneof` is written, and a reader MUST refuse an object that names 2 members of the same `oneof`. (no vector: pkg/proto/wire's codec tests cover the duplicate field, and the codec of the reference refuses a second member of a `oneof`)

A string is valid UTF-8, and a reader MUST refuse bytes that are not. White space between tokens carries no meaning. The reference writer adds it at random, so a reader MUST accept any JSON white space, and a size cap counts it. The JSON text of a message has no canonical form, because every signature covers the decoded bytes of a field and none covers the JSON text. (no vector: the codec of the reference does the work, and the corpus holds no proto message)

## Size caps

A cap counts the bytes of the JSON encoding of a message as written, where each `bytes` field is base64, so the cap is a cap on the HTTP body. A message that is exactly as large as its cap passes, and 1 byte more is refused.

Each procedure has a request cap and a response cap. They are set by the method options `max_request_bytes` and `max_response_bytes`, which the section on the method options gives, and a procedure without an option for a cap has the default cap of 1,048,576 bytes (1 MiB). The documents set no size for what such a procedure carries, so a request or a response of that kind has the default. A cap of 0 is refused. A handler or a client MUST refuse a procedure whose cap is 0, and MUST NOT serve it, because the Connect library of the reference reads a cap of 0 as no limit, and a message of any size would then be read into memory. (no vector: pkg/proto/wire's construction tests refuse a request cap of 0 and a response cap of 0)

The caps on a message are not the limits on what it carries. A wire cap is chosen so that the largest object that the signed-document rules allow fits in its message, which is the base64 size of the object plus room for 16 signatures and the envelope. The limits of what a message carries are below, and the validation section enforces them.

| Limit | Value |
|---|---|
| Object of a grants document in an `Entry` | 4 MiB (4,194,304 bytes) |
| Object of a revocation record in an `Entry` | 64 KiB (65,536 bytes) |
| Signatures in 1 `Entry` | 16 |
| Armored signature, in `Entry.sigs` and `Signed.sig` | 1 to 4,096 bytes |
| Records in 1 `PostRecords` call | 1 to 16 |
| Encoded length of the records of 1 `Fetch` answer | at most 524,288 (512 KiB) |
| Payload of a `Signed` in a host report | 1 to 20,480 bytes, the largest applied-state report of `hostreport.md` |
| Payload of a `Signed` in a login report | 1 to 458,752 bytes, the largest login report |
| Payload of a `Signed` in a claims report | 1 to 327,680 bytes, the largest claim report |
| Payload of a `Signed` in a host key document | 1 to 2,048 bytes, the cap of the host key document of `hostreport.md` |
| Base64 length of `Proof.proof` and `Proof.sig` together | at most 2,028 |

The encoded length of an `Entry` is an upper bound on the length of its JSON encoding, and the coordinator and the client both count by it. It is 64 plus the base64 length of the object, plus for each signature the base64 length of the signature and 3. The base64 length of n bytes is the integer part of (n + 2) / 3, times 4. The 64 allows for the field names, the quotes, the separators and the white space that the reference writer adds. The sum for the records of 1 answer is the sum over its entries. The 2,028 for a proof is the base64 length of the 1,024 bytes that syncproof.md allows for the document, which is 1,368, plus the base64 length of 493, the bytes of the longest armored SSHSIG that a P-384 sync key makes, which is 660. The caps of every procedure of `HostSyncService` are in the table of the service below.

A coordinator MUST stop a `Fetch` answer of records before the entry that would take the encoded length of the answer past 524,288, and a record at its own limit is at most 196,608 (192 KiB) encoded, so an answer always holds a record. (no vector: the corpus holds no proto message and the check depends on the coordinator's stored records, and pkg/proto/hostsync/v1's tests cover the client's refusal of a larger answer)

## Compatibility after release

Until the first public release every message, procedure and rule in this file may change in any way, because nothing
is released and nobody runs an old build. Just before the first public release every version number restarts at 1: proto
packages, field numbers left by removals, document `v` values and schema versions. From the first public release the rules below hold, and `buf breaking`
runs against the last release's tag instead of the PR's base.

The packages of this file are `v1`. A breaking change is any of these, made to a `v1` package after release:

- removing or renaming a service, a procedure, a message, a field or an enum value, or changing its path;
- changing a field's number, type, JSON name, cardinality or presence, or what its value means;
- a request rule that refuses a request a released handler accepted, or a size cap lowered below a released one;
- a response rule that lets a handler send what a released client refuses, which includes a new value of an enum that
  a response carries, unless that enum's text says how a client treats a value it doesn't know;
- a new refusal code for a case that a released client acts on.

Adding a procedure, a message, an optional request field that a handler treats as absent when it is left out, or a
response field is not breaking. A breaking change goes into a new package, `v2`, beside `v1`. A coordinator serves `v1`
and `v2` side by side, and serves `v1` for at least 12 months after the first release that ships `v2`, and until no
supported release of the CLI, the host service or the apps calls it. A field or procedure that is going away is marked
`deprecated` in its `.proto` file and in its row here for that whole time.

From the first public release, a client MUST NOT refuse a response for a field the message does not have, and MUST
ignore that field, so that a coordinator can add a response field without breaking released clients. A handler MUST
still refuse a request field that the message does not have, so that a newer client never has a request reduced
without knowing it, and a client that needs a newer handler learns it from that refusal. Every other rule of "The JSON
encoding" stays. (no vector: this rule starts at the first release, and until then the client refuses an unknown
response field as "What a client enforces" says)

Signed documents don't change with this. The bytes inside a `Signed` message, and every document of `bundle.md`,
`policydoc.md`, `revocation.md`, `agentdoc.md`, `hostreport.md` and the other formats, keep closed field sets: a reader
MUST refuse an unknown field there, and a new field in a signed format is a new value of its `v`, because a signature
must cover exactly what every reader reads. (no vector: a rule of how the schema changes over time, which no single
message can show)

## The schema

### The `HostSyncService` service

`HostSyncService` is what the host's sync daemon calls. Every call is unary and the host sends JSON. In the table, the request cap and the response cap are in bytes, and the default of 1,048,576 applies where the method has no option for it. The meaning column describes the method, and the rules of `Fetch` follow the table. `GetPolicy`, `ListPending` and `Approve` are v0.2 ("The host's delegation"), and take `AccessRequest`, `UploadVerdict` and `Refusal` from `OwnerService`.

| Method | Request | Response | Request cap | Response cap | Meaning |
|---|---|---|---|---|---|
| `Report` | `ReportRequest` | `ReportResponse` | 1,048,576 (default) | 1,048,576 (default) | Posts the host's applied-state report. The report is signed with the host key in the namespace `tlmaccess-host-report`, and `hostreport.md` gives its format. The rules of `Report` below say when the coordinator answers `failed_precondition`. |
| `PostLogins` | `PostLoginsRequest` | `PostLoginsResponse` | 1,048,576 (default) | 1,048,576 (default) | Posts 1 login report from the host's outbox, signed with the host key in the namespace `tlmaccess-host-logins`. |
| `PostClaims` | `PostClaimsRequest` | `PostClaimsResponse` | 1,048,576 (default) | 1,048,576 (default) | Posts 1 claims report, signed with the host key in the namespace `tlmaccess-host-claims`. |
| `PostRecords` | `PostRecordsRequest` | `PostRecordsResponse` | 3,407,872 (3.25 MiB) | 1,048,576 (default) | Uploads revocation records that the host received by push, so that the coordinator's digest of the host's records includes them. The response has 1 verdict for each uploaded record. |
| `Fetch` | `FetchRequest` | `FetchResponse` | 1,048,576 (default) | 5,767,168 (5.5 MiB) | A long poll that answers with the first of the rules below that applies, and with `failed_precondition` when none does. With `hold` set it waits up to 25 seconds for something to change. |
| `GetPolicy` | `HostSyncServiceGetPolicyRequest` | `HostSyncServiceGetPolicyResponse` | 1,048,576 (default) | 5,767,168 (5.5 MiB) | Returns the stored policy document of a version and the version of the head, for the host's delegation. |
| `ListPending` | `HostSyncServiceListPendingRequest` | `HostSyncServiceListPendingResponse` | 1,048,576 (default) | 2,097,152 (2 MiB) | Pages through the pending requests that the host's delegation sees. |
| `Approve` | `HostSyncServiceApproveRequest` | `HostSyncServiceApproveResponse` | 1,048,576 (default) | 1,048,576 (default) | Stores a certificate that the host's delegation signed for a pending request. |

The request cap of `PostRecords` is 16 record entries of 192 KiB each, plus the envelope, so any 16 legal records fit. The response cap of `Fetch` is 5.5 MiB because the largest answer is a grants entry, which is a 4 MiB object as base64 plus 16 signatures. The response cap of `GetPolicy` is that of `AgentService.GetPolicy`, a policy entry, and `head` adds at most 26 bytes, which the 87,224 bytes that the largest entry leaves under the cap hold. The response cap of `ListPending` is that of `ApproverService.ListPending`. A report is a host-signed document, and the same host key signs the report of `Report`, `PostLogins` and `PostClaims`, each in its own namespace (`hostreport.md`, which also says what a coordinator checks of a report before it accepts it). A report of a host whose stored host key document does not count is refused by any of the 3 calls, because the key of such a document verifies nothing, and from v0.2 (access#1259) it is refused with `unauthenticated` by the rule of `hostreport.md`, "The rules of the host key document", which keeps the host's binding for `Fetch` alone. A coordinator MUST answer `out_of_range` to a report whose `ts` is outside the window of rule 2 of those checks, and `invalid_argument` to one that fails its signature or its parse. A host's sync retries a report refused with `out_of_range`, because a host whose clock ran ahead has a report that comes into the window later, and one refused with `unauthenticated`, because a host that the owner enrols again has its reports accepted, and drops a report refused with `invalid_argument` or `failed_precondition`, which no retry can change. (no vector: the coordinator implements the codes and sync the retry) The default cap holds the largest report of each of the 3 calls as base64 with the largest signature.

`Report` records the named grants document as the one the host has applied. A coordinator MUST answer `failed_precondition` to a `Report` whose payload names a grants document outside the stored documents of the host. (no vector: the check depends on the coordinator's stored documents and on the payload format, which `hostreport.md` gives) Accepting a report sets no held mark of `revocation.md`, "The agent and delegated rooms". A report whose digest and count equal the coordinator's stored digest for the host makes that digest stale when a record among the IDs kept with that digest lacks the host's held mark, and only the next computation of the digest, which stores it and marks the records that the host holds in 1 transaction, sets the marks, as that section says. (no vector: needs coordinator state)

A coordinator MUST refuse a record that a host posts with `PostRecords` only when the host itself would not keep it: a record for another tenant or server (admission rule 1 of `revocation.md`), a record that no key of its named role signed (the digest set of `revocation.md`), or a record past the host's own safety net room or host total (`revocation.md`, "What is stored"). It MUST store every other record that the host posted, including a record that the host keeps after it refused the record for `Quorum`, `Cap` or an entry that the role may not revoke, so that both digests cover it. `PostRecordsRequest` names no grants document, so the applied hash of a host, for its posts, is the hash in the last applied-state report that the coordinator accepted from it. A coordinator MUST verify a record that a host posts under the grants document of that hash, and MUST fail the call with `failed_precondition` when it has accepted no report from the host that names a document, or when that document is not a version that it stores for the server. (no vector: the checks need the records held and the stored documents, and `pkg/bundle`'s tests of `CheckSafetyNet` and `Tally.CheckSafetyNet` hold the totals)

From v0.2 (access#1259), a `PostRecords` call from a host whose stored host key document does not count is refused with `unauthenticated` and stores none of its records, by the rule of `hostreport.md`, "The rules of the host key document", which gives the reason. The host's sync holds a record refused with `unauthenticated` and retries it with backoff, so the real host posts the record once the owner has enrolled it again.

The host posts the records that it received by push (`push.md`). A host's sync MUST NOT post such a record until the coordinator has accepted an applied-state report that names the document the host has applied, and it holds the record, trying again with backoff, until then. A record judged under the document before the push can be refused for good, such as one signed by a key that only the pushed document adds, and the host's digest of its records and the coordinator's would then never meet again, so that no sync proof verifies on the host. A report that names a document the host took by push is refused with `failed_precondition` and dropped, as above, while the coordinator does not store that document, and a later report names it again once the owner's publish stores it, so the hold ends. A host's sync SHOULD retry a `PostRecords` that fails with `failed_precondition`, with backoff, and MUST NOT drop the record, for the same reason. (no vector: the coordinator implements the code and sync the hold and the retry)

A host that calls `Fetch` goes through a round. Each call of a round after the first sets `after` to the hash of the last grants document that the host handed to apply in the round. The first call of a round has no `after`, except that a host's sync MUST keep `after` into the next round when the round stopped at the host's per-run caps, on the count of documents or on their bytes, and the host's `previous` is still the one that the round sent. Such a round's first call sets `after` to the hash of the last grants document that the stopped round handed to apply, so a document fetched past the byte cap and not handed is fetched again. After any other end of a round, which is rule 4's nothing, a proof, `failed_precondition` or any other error, the next round's first call has no `after`. The host keeps `after_record` across rounds: every call sets it to the ID of the last record that the host fetched, in this round or an earlier one, so that a round that stopped at the host's per-run caps resumes above that record, and the host wraps it to the lowest ID, by sending no `after_record`, only after a round that reached the end of the records without getting any. A host whose applied document cannot move, such as a host that was rolled back, one that retries a document refused before its swap, or one that waits on a probe or a confirm, would otherwise start every round at `previous`, and once it is further behind the head than its caps let 1 round fetch, it would never reach rule 3 and would never get a revocation record. With a kept `after` it gets each record within 1 walk of the documents between `previous` and the head. Rule 2 runs only without `after`, which is why `failed_precondition` drops it. A kept `after` that the coordinator does not hold, such as after a change of coordinator, gets nothing from rule 1, so the call answers by rule 3, 5 or 6, as any `after` off the head's path does.

The coordinator keeps the grants documents of a host as a tree, because a host accepts 2 forks. A candidate document is no node of that tree (see "Candidate documents"), so no rule below serves one, and the owner document of rule 2 is a document of the chain. `Fetch` answers with the first of these rules that applies. A coordinator MUST follow the rules in this order, and before rule 1 it MUST answer `invalid_argument` to a request whose `audience` is present and is not an audience that it writes for the caller's tenant and 1 of its coordination services, so that a held call never waits on an audience that it would refuse. (no vector: the coordinator implements this, and the rules depend on its stored documents and records, which no corpus message can hold. internal/host/syncd's `TestARoundStopsAtApplysPerRunCaps` holds the host to the `after_record` that it keeps, and `TestARoundThatStopsAtTheCapsResumesAfterItsLastDocumentOnlyWhileTheAppliedDocumentStands` holds it to the `after` that it keeps after a round stopped on either cap.)

1. The child of the document that `after` names, or of the document that `previous` names when `after` is absent, on the path to the head of the host's documents, and only when that document is an ancestor of the head. The answer is that child, as `grants`. A host on a fork off the path to the head gets no answer from this rule. When the host has no `previous` at all, which happens only when the host's first apply at enrolment failed, the answer is the current head.
2. When `after` is absent, and an owner document replaced the host's applied document, which a delegate had signed, at the same parent and the same version, the answer is that owner document, as `grants`. The replacement is served once. `bundle.md` describes it.
3. When the host's records have an ID above `after_record`, the answer is those records in ascending order of ID, as `records`, up to the length limit of 524,288 encoded bytes. The host's records are the digest set of the coordinator for the host (`revocation.md`, "The records digest"), which a retired record leaves as soon as its retire acts under the grants document that the host last reported, and the held marks of `revocation.md`, "The agent and delegated rooms", change what a room counts and never this set. This rule is skipped while the digest and the count of records in the host's last report equal the coordinator's, and never while a record that could be for the host does not load (rule 5).
4. When `after` is the head, the answer is nothing, so no member of the answer is set, because the host applies the round and reports again.
5. When `previous` is the head, the answer is a sync proof for the `nonce`, as `proof`, whose records digest is the coordinator's for the host. With `hold` false it comes at once. With `hold` true the call waits for a change and then answers as a new call would, or answers with the proof after 25 seconds. A held call also ends sooner, as the paragraph after this list says. While a record that could be for the host does not load (`revocation.md`, "The records digest"), the answer is nothing, as in rule 4, and no proof, and a held call waits as above and, where it would answer with the proof, answers nothing. A round that ends so without getting records wraps the host's `after_record` (the paragraph before this list), so the rounds after it serve every record again, a record stored since included. No proof passes, so the host stops counting as synced once its window ends (`syncproof.md`, "When a host counts as synced"), which fails closed. An error here would leave the host's `after_record` where it is, so a new record whose ID sorts below it would never be served. (no vector: needs the coordinator's store) A coordinator MUST write the proof's `aud` as the `audience` of the request, so that it signs only an audience that it builds itself (the paragraph before this list). A pin rollout serves 2 coordination services at 1 URL, and the host's pin is in no part of the request but this field. (no vector: the check compares the field with the audiences that the coordinator writes for the caller's tenant, which no corpus message can hold)
6. Otherwise the call fails with `failed_precondition`, which tells the host that its applied document is off the coordinator's chain.

From v0.2 (access#1259), the `Fetch` of a host whose stored host key document has stopped counting is answered by these rules, under the binding of the fetcher key that the coordinator keeps for the host, and every other call of the service from that host is `unauthenticated`, by the rule of `hostreport.md`, "The rules of the host key document". So the grants documents of a recovery, which the recovery key signs and which drop a lost key, reach a host whose only counting document the lost key signed.

A coordinator MUST NOT hold a call for longer than 25 seconds. (no vector: the check is a time and no corpus message can hold one)

A coordinator MUST end the hold of a held call at once when the tenant's policy head moves, which `PublishPolicy` does, or when `CreateRequest` stores a request that the caller host's delegation sees, by the rule of `ListPending` ("The host's delegation"). Both wakes serve the host's delegation and are v0.2 (access-coordinator#154). A coordinator MUST NOT end the hold of the call of a host whose stored host key document does not count when such a request arrives, because that host's `ListPending` is refused (access#1259) and the wake would tell the holder of its kept binding when a request arrives. The call then answers as a new call with the same request would, by the rules above, except that rule 5 answers with a proof made at that moment and does not hold again. So a grants document or records that changed during the hold come first, and no proof covers less than what the coordinator holds when it answers. A host that holds a delegation then calls `GetPolicy` and `ListPending` again, so it sees a new head or a new request without waiting out the hold. (no vector: the coordinator implements the wake, and no corpus message can hold one)

The digest of the records of a host is in `revocation.md`. The sync proof is a document that the coordinator's sync key signs, and `sshsig.md` names its namespace, `tlmaccess-sync`. The format of the document is in `syncproof.md`, and `Proof.proof` carries its bytes, which a receiver verifies as received.

### The host's delegation

This section is v0.2 (access#652, access-coordinator#154). A v0.1 coordinator serves none of its 3 procedures and answers each `unimplemented`.

`GetPolicy`, `ListPending` and `Approve` serve the host's delegation, which is the delegation of the tenant's policy head whose `host` is the host that mutual TLS authenticated. `policydoc.md` (the delegation object and rule 13) allows at most 1. A coordinator MUST find it in the head on every call and never from the request, and MUST answer `not_found` to any of the 3 when the head has none, after the request checks of the validation section and before it reads the version or any request of the tenant. `GetPolicy` and `ListPending` have the option `idempotency_level = NO_SIDE_EFFECTS`, which here says only that they change nothing, because a host takes no token. (no vector: the coordinator implements this, and the corpus holds no stored head)

Each of the 3 from a host whose stored host key document does not count is `unauthenticated`, by the rule of `hostreport.md`, "The rules of the host key document" (access#1259), so that the impostor of a thief that may hold the kept binding reads no pending request. A coordinator MUST give that answer before it looks for the host's delegation, so that it does not tell such a caller whether the head has one. The host's sync backs off a refused `GetPolicy` and never fails its round for it, so the host goes on fetching. (no vector: needs coordinator state)

`GetPolicy` answers in these steps, and the first step that ends the call gives the answer.

1. The head has the host's delegation. Otherwise `not_found`.
2. `version` is a version of the tenant's chain that the coordinator stores, at or below the head. A candidate is no version of the chain ("Candidate documents"). Otherwise `not_found`.
3. When `if_not` is set and is the hash of the document of `version`, the answer holds `head` and no document.
4. Otherwise the answer holds the document of `version`, exactly as the owner signed it, and `head`.

`head` is the version of the tenant's policy head in every answer, so a host whose held version equals it fetches no document. `if_not` names the document of `version`, unlike `AgentService.GetPolicy`'s, which names the head's, so a host compares the version it holds without fetching it. A coordinator judges neither the head's `expires` nor the delegation's for `GetPolicy`, and answers under an expired head as under any other, because the host judges both when it verifies the document, and the renewal that ends an expired head is the next version. A host MUST NOT sign under the delegation after `GetPolicy` answers `not_found`, for any of the 3 reasons, until a later `GetPolicy` answers with a `head`. A request with no `if_not` is never answered with no document, and a client that sent no `if_not` MUST refuse an answer that holds none. (no vector: the coordinator implements the steps, the host's duty needs a stored chain, and the last rule needs the request that goes with the response)

`ListPending` and `Approve` have the rules of `ApproverService.ListPending` and `ApproverService.Approve` ("Who may call ApproverService" and "The `ApproverService` service"), with the host's delegation in place of the delegation of a token. Where those rules refuse a delegate's token because the head or the delegation has expired, a coordinator MUST answer `not_found`, because mutual TLS authenticated the host and only its delegation is missing. So a request that the host's delegation does not see is absent from `ListPending` and `not_found` from `Approve`, every other refusal of `Approve` is a response with a `Refusal`, and the first approval of a request wins, whether it is the owner's, a delegate's or a host's. (no vector: the coordinator implements this, and pkg/policydoc's and pkg/approval's tests hold the checks)

### The method options

The file `options.proto` extends `google.protobuf.MethodOptions` with 2 options. Each is an `optional uint32`, so a method that does not set it is different from a method that sets it to 0, and the second is refused. The default of a cap that is not set is 1,048,576 bytes. A cap counts the bytes of the JSON encoding of a message, where each `bytes` field is base64. In `hostsync.proto` the options are set as `option (tilism.access.common.v1.max_request_bytes) = 3407872;` on `PostRecords`, `option (tilism.access.common.v1.max_response_bytes) = 5767168;` on `Fetch` and `GetPolicy`, and `option (tilism.access.common.v1.max_response_bytes) = 2097152;` on `ListPending`, and no other method of `HostSyncService` sets either. `OwnerService` sets them on 16 methods, which its table of methods lists, and `AgentService`, `ApproverService` and `CAService` set them on the methods that their own tables list.

| Extension | Number | Type | Presence | Meaning |
|---|---|---|---|---|
| `max_request_bytes` | 51001 | `uint32` | optional, on a method | The largest request that the handler reads and the client sends. It is 3,407,872 on `PostRecords` of `HostSyncService`, and `OwnerService` sets it on 11 methods. |
| `max_response_bytes` | 51002 | `uint32` | optional, on a method | The largest response that the client reads and the handler sends. It is 5,767,168 on `Fetch` and `GetPolicy` and 2,097,152 on `ListPending` of `HostSyncService`, and `OwnerService` sets it on 5 methods. |

### The `Entry` message

An `Entry` is a signed object exactly as a host holds it in its spool, which is the object and its signatures, and it is also the form of the hosted CA's binding. The signatures cover the exact bytes of `object`, so protobuf is the envelope and nothing on the receiving side re-encodes the object. An `Entry` never carries a hash, a version or a previous link, because a receiver derives those from the verified object. The checks of the validation section do not look inside the object or the signatures.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `object` | `object` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty object is refused. | The canonical JSON document, a grants document, a revocation record or a hosted CA's binding, exactly as signed. At most 4,194,304 bytes for a grants document, and 65,536 for a record and for a binding. |
| `sigs` | `sigs` | `repeated bytes` | 2 | Repeated. Absent is an empty list, which is legal. | The armored SSHSIG signatures over `object`, at most 16, each 1 to 4,096 bytes. |

### The `Signed` message

A `Signed` is 1 signed payload and its detached signature. It carries a host report, a login report, a claims report or a host key document, whose own fields are defined by `hostreport.md` and not by this file.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `payload` | `payload` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty payload is refused. | The exact bytes that were signed. A request that holds a `Signed` limits it to the cap of its report in the table of limits above. |
| `sig` | `sig` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty signature is refused. | The armored SSHSIG signature over `payload`, 1 to 4,096 bytes. |

### The `ReportRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `report` | `report` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The host report, signed with the host key. |

### The `ReportResponse` message

`ReportResponse` has no fields, so it is written `{}`, and it always passes the response check.

### The `PostLoginsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `report` | `report` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | 1 login report, signed with the host key. |

### The `PostLoginsResponse` message

`PostLoginsResponse` has no fields, so it is written `{}`, and it always passes the response check.

### The `PostClaimsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `report` | `report` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | 1 claims report, signed with the host key. |

### The `PostClaimsResponse` message

`PostClaimsResponse` has no fields, so it is written `{}`, and it always passes the response check.

### The `PostRecordsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `entries` | `entries` | `repeated Entry` | 1 | Repeated. Absent is an empty list, which is refused. | The revocation records as the host holds them, 1 to 16 per call. The object of each is at most 65,536 bytes. |

### The `RecordVerdict` enum

`RecordVerdict` is the coordinator's decision on 1 uploaded record. It is a proto3 enum, so its first value is 0, and that value is a placeholder that no response uses.

| Value | Number | Meaning |
|---|---|---|
| `RECORD_VERDICT_UNSPECIFIED` | 0 | The unset value. A response that holds it is refused. |
| `RECORD_VERDICT_STORED` | 1 | The record is new and now counts in the host's digest. |
| `RECORD_VERDICT_DUPLICATE` | 2 | The coordinator already held the record. |
| `RECORD_VERDICT_REFUSED` | 3 | The coordinator refused the record for a reason of the rules of `PostRecords` above, such as a record that failed verification or failed to parse, for which it keeps nothing. |

### The `PostRecordsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdicts` | `verdicts` | `repeated RecordVerdict` | 1 | Repeated. Absent is an empty list, which is refused. | 1 verdict for each uploaded record, in the order of the request, so there are 1 to 16. |

A coordinator MUST send exactly 1 verdict for each record of the request, in the order of the request. A client MUST compare the number of verdicts with the number of records it sent, because the response check cannot know it. (no vector: the check needs the request that goes with the response, and pkg/proto/hostsync/v1's tests cover only the check that stands alone)

### The `FetchRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `previous` | `previous` | `optional string` | 1 | Explicit presence. Absent means the host has applied no grants document. Present and empty is refused. | The hash of the grants document that the host has applied, from the host's report, as `sha256:` and 64 lower-case hexadecimal digits. |
| `after` | `after` | `optional string` | 2 | Explicit presence. Absent means a round that starts at `previous`. Present and empty is refused. | The hash, in the same spelling, of the last grants document that the host handed to apply, in this round or in the round before it when the round rule of `Fetch` lets the host keep it. |
| `after_record` | `afterRecord` | `optional string` | 3 | Explicit presence. Absent means the lowest record ID. Present and empty is refused. | The ID of the last record that the host fetched, in this round or an earlier one as the round rule of `Fetch` says, in the same spelling, which is the record ID of `revocation.md` as written. |
| `nonce` | `nonce` | `string` | 4 | No presence. Absent and empty are the same, and an empty nonce is refused. | 1 of the host's last 2 report nonces, as 64 lower-case hexadecimal digits. The sync proof is for this nonce. |
| `hold` | `hold` | `bool` | 5 | No presence. Absent and `false` are the same, because a held call is a hint. | Asks the coordinator to wait for news, for up to 25 seconds, instead of answering with the proof at once. |
| `audience` | `audience` | `optional string` | 6 | Explicit presence. Absent is refused, and so is present and empty, because every host names the audience of its proof. | The audience that the host writes for its tenant and its coordination service (`readauth.md`, "The audience"), at most 224 bytes. The sync proof is for this audience. |

### The `Proof` message

A `Proof` is the sync proof and its signature. The format of the signed document is in `syncproof.md`.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `proof` | `proof` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty proof is refused. | The exact canonical bytes that the sync key signed. |
| `sig` | `sig` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty signature is refused. | The armored SSHSIG signature over `proof`, in the namespace `tlmaccess-sync`. |

### The `Records` message

`Records` is a batch of revocation records in ascending order of ID.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `entries` | `entries` | `repeated Entry` | 1 | Repeated. Absent is an empty list, which is refused. | At least 1 record. Their encoded lengths, each counted with the rule of the size caps section, total at most 524,288. The coordinator stops before the record that would pass that, and 1 entry is at most 196,608 encoded, so a record at the limit of 65,536 bytes is always served. |

### The `FetchResponse` message

`FetchResponse` holds at most 1 answer. The answer is unset, which is written `{}`, when there is nothing to fetch.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `grants` | `grants` | `Entry` | 1 | Member of the `answer` oneof. When set and empty, the object is empty and the answer is refused. | The next grants document, as an `Entry` whose object is at most 4,194,304 bytes. |
| `records` | `records` | `Records` | 2 | Member of the `answer` oneof. When set and empty, it has no entries and the answer is refused. | A batch of revocation records. |
| `proof` | `proof` | `Proof` | 3 | Member of the `answer` oneof. When set and empty, it has no proof and the answer is refused. | The sync proof and its signature. |

### The `HostSyncServiceGetPolicyRequest` message

The names of the 6 messages of `GetPolicy`, `ListPending` and `Approve` have the service in them because `AgentService` and `ApproverService` already have those short names, and this file describes each message under a heading of its short name.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `version` | `version` | `uint64` | 1 | No presence. Absent and 0 are the same, and a version of 0 is refused. | The version to return, from 1 to 2^53-1. It is required. |
| `if_not` | `ifNot` | `optional string` | 2 | Explicit presence. Absent means no condition. Present and empty is refused. | The hash of a policy document, as `sha256:` and 64 lower-case hexadecimal digits. When the document of `version` has it, the answer holds no document. |

### The `HostSyncServiceGetPolicyResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `policy` | `policy` | `Entry` | 1 | Message field with presence. Unset is legal, because the response alone cannot say whether the request had `if_not`. | The stored document of `version`, unset only when the request had `if_not` and that document has that hash. The object is at most 4,194,304 bytes. |
| `head` | `head` | `uint64` | 2 | No presence. Absent and 0 are the same, and a head of 0 is refused. | The version of the tenant's policy head, from 1 to 2^53-1. |

### The `HostSyncServiceListPendingRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `after` | `after` | `optional string` | 1 | Explicit presence. Absent means the first page. Present and empty is refused. | The `next` of the previous page, in the form of `ListRecordsRequest.after`. |
| `limit` | `limit` | `uint32` | 2 | No presence. Absent and 0 are the same, and a limit of 0 is refused. | The most requests in the page, from 1 to 100. |

### The `HostSyncServiceListPendingResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `requests` | `requests` | `repeated AccessRequest` | 1 | Repeated. Absent is an empty list, which is legal at the end of the list. | The pending requests of the page, at most 100. |
| `next` | `next` | `optional string` | 2 | Explicit presence. Absent means the end of the list. Present and empty is refused. | The cursor for the next page. |

### The `HostSyncServiceApproveRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `id` | `id` | `string` | 1 | No presence. Absent and empty are the same, and an empty `id` is refused. | The `id` of a pending request, 32 lower-case hexadecimal characters. |
| `cert` | `cert` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty certificate is refused. | The certificate as its signer made it, signed by the key of the host's delegation, 1 to 4,096 bytes. |

### The `HostSyncServiceApproveResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the certificate was refused. |

## Validation

The messages have checks that a receiver runs after it decodes them. A handler runs the request checks and a client runs the response checks. The first column names the message, and the second column says what the check refuses. A message that is not named has no check of its own, because the check of the message that holds it covers it. The entry check, the signed check and the hash check are shared by several messages, and the table gives them first. The limits are the exact ones, and a check refuses a message that is over a limit by even 1 byte. The order in which a check looks at the parts of a message is not part of the contract.

| Check | What it refuses |
|---|---|
| Entry check, given a limit on the object | An absent entry. An entry with an empty object. An object longer than the limit, which is 65,536 for a record and 4,194,304 for a grants document. More than 16 signatures. A signature that is empty or longer than 4,096 bytes. It does not require a signature and does not look inside the object or the signatures. |
| Signed check, given a limit on the payload | An absent `Signed`, which is read as an empty payload. An empty payload, or a payload longer than the limit. A signature that is empty or longer than 4,096 bytes. |
| Hash check | A string that is not `sha256:` followed by exactly 64 characters, each a digit or a lower-case letter from `a` to `f`. An upper-case letter from `A` to `F`, a bare string of 64 digits and any other prefix are refused. |
| Nonce check | A string that is not exactly 64 characters, each a digit or a lower-case letter from `a` to `f`. |
| ReportRequest, PostLoginsRequest and PostClaimsRequest | A `report` that fails the signed check with a limit of 20,480 (ReportRequest), 458,752 (PostLoginsRequest) or 327,680 (PostClaimsRequest). |
| PostRecordsRequest | No entries. More than 16 entries. An entry that fails the entry check with a limit of 65,536. |
| FetchRequest | A `previous`, `after` or `after_record` that is present and fails the hash check, which includes a present and empty one. A `nonce` that fails the nonce check. An `audience` that is absent, present and empty, or longer than 224 bytes. |
| ReportResponse, PostLoginsResponse and PostClaimsResponse | Nothing. These always pass. |
| PostRecordsResponse | No verdicts. More than 16 verdicts. A verdict that is `RECORD_VERDICT_UNSPECIFIED`, or a number that names no value. |
| FetchResponse with no answer | Nothing. This passes. |
| FetchResponse with `grants` | An entry that fails the entry check with a limit of 4,194,304. |
| FetchResponse with `records` | No entries. An entry that fails the entry check with a limit of 65,536. A total encoded length of the entries above 524,288. |
| FetchResponse with `proof` | An empty `proof` or an empty `sig`. A sum of the base64 lengths of `proof` and `sig` above 2,028. |
| HostSyncServiceGetPolicyRequest | A `version` of 0 or above 2^53-1. An `if_not` that is present and fails the hash check. A request that sets both passes. |
| HostSyncServiceGetPolicyResponse | A `policy` that is set and fails the entry check with a limit of 4,194,304. A `head` of 0 or above 2^53-1. An unset `policy` passes. |
| HostSyncServiceListPendingRequest | The checks of ListPendingRequest. |
| HostSyncServiceListPendingResponse | The checks of ListPendingResponse. |
| HostSyncServiceApproveRequest | The checks of ApproveRequest. |
| HostSyncServiceApproveResponse | The checks of ApproveResponse. |

A receiver MUST refuse every message that the table says its check refuses, and it MUST NOT refuse a message that the table says passes. A handler gives `invalid_argument` and a client gives `internal`. A server does not run the response checks on what it sends, so a coordinator MUST send only responses that pass them, because a client refuses any other. (no vector: the corpus holds no proto message, and pkg/proto/hostsync/v1's tests have 1 row for each refusal in this table, and 1 row for each row that takes its checks from ApproverService)

## Refusals

The Connect codes that the reference handler and client give are below. A code is the lower-case name that is written in the `code` of the error body. The HTTP status is the one the reference handler writes. The message of an error is text for a person.

| Code | Given by | HTTP status | When |
|---|---|---|---|
| `invalid_argument` | handler | 400 | The header `Connect-Protocol-Version` is absent or is not `1`. The body does not decode, which covers an empty body, an unknown field, a field given twice, a field of the wrong type, bytes that are not base64, invalid UTF-8, a name that names no enum value, 2 members of a `oneof` and data after the message. A request fails a check of the validation section. |
| `resource_exhausted` | handler | 429 | The request body is larger than the request cap of the procedure, or a response would be larger than the response cap. A body over the cap under a call token is `unauthenticated` instead ("What a handler enforces"). |
| `unimplemented` | handler | 501 | The request has a `Content-Encoding` other than `identity`. The path names no procedure of the service. The service has no implementation of the method. |
| `internal` | handler | 500 | A request type has no check of its own, which cannot happen with this schema because a test walks every message. |
| `out_of_range` | handler | 400 | A report's `ts` is outside the window of rule 2 of what a coordinator checks of a report (`hostreport.md`), which a host retries. |
| `unauthenticated` | handler | 401 | A call of `HostSyncService` other than `Report`, which is the call that binds a key, from a client key that is bound to no host. Any call of `HostSyncService` for a host that the stored policy head does not list (`hostreport.md`, rule 8 of "What the coordinator checks"). From v0.2 (access#1259), any call but `Fetch` from a host whose stored host key document does not count (`hostreport.md`, "The rules of the host key document"). A host retries a report or a record refused with it. |
| `aborted` | handler | 409 | A `RegisterNotifications` or `UnregisterNotifications` of `OwnerService` has a `ts` below its key's mark, because a later call of the same key overtook it ("Notifications", step 6). |
| `failed_precondition` | handler | 400 | `Report` names a grants document outside the stored documents of the host. `PostRecords` comes from a host with no accepted report that names a document, or whose applied hash is outside them. `Fetch` has no rule that applies. |
| `not_found` | handler | 404 | `GetPolicy`, `ListPending` or `Approve` from a host that no delegation of the policy head names in `host`. `GetPolicy` for a `version` that is not stored or is above the head. `ListPending` or `Approve` while the head or the host's delegation has expired. `Approve` for an `id` that is unknown or that the host's delegation does not see. |
| `resource_exhausted` | client | none | The request is larger than the request cap, or the response is larger than the response cap. |
| `invalid_argument` | client | none | A response does not decode, which covers an unknown field. |
| `internal` | client | none | A response fails a check of the validation section, or does not have the content type `application/json`, or the procedure has no usable caps. |

An error that the handler sends reaches the caller of a client with its own code, so a `failed_precondition` from `Fetch` is a `failed_precondition` in the host. The refusals that come before the Connect protocol is parsed have no Connect code and a plain-text body.

| HTTP status | When |
|---|---|
| 405 | The method is not POST. The response has the header `Allow: POST`. |
| 415 | The content type is not exactly `application/json`. |
| 404 | The path is not of the form of a procedure path. |

## Examples

The examples below have been decoded with the reference codec and run through the checks of the validation section. The bytes of every signed object are short stand-ins, because the wire layer does not look inside them, so none of them is a valid grants document or record. They show only the encoding and the checks. A signature is armored SSHSIG text in a real call, and it is a few characters here.

A `Fetch` call from a host that has applied no document is the following request, with 64 hexadecimal digits for the nonce and the audience of its coordination service (`readauth.md`, "The audience"). It is the smallest request that passes the check, because a request without an `audience` is refused.

```
POST /tilism.access.hostsync.v1.HostSyncService/Fetch
Content-Type: application/json
Connect-Protocol-Version: 1

{"nonce":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","audience":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab"}
```

A host that has applied a document, is in the middle of a round and asks the coordinator to wait writes every field. `afterRecord` is the JSON name of `after_record`.

```
{"previous":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","after":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","afterRecord":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","nonce":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","hold":true,"audience":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab"}
```

A `previous` that is present and empty is refused with `invalid_argument`, and the reference check reports `previous is not sha256: and 64 lowercase hex characters`. The same message without `previous` passes.

```
{"previous":"","nonce":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","audience":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab"}
```

A `nonce` that is not a hash gives the error body below, with HTTP status 400.

```
{"code":"invalid_argument","message":"nonce is not 64 lowercase hex characters"}
```

A host that holds version 7 asks `GetPolicy`, which is v0.2 ("The host's delegation"), with its hash, and the answer for a current host holds only the head. For a host behind the head the answer holds no document, and for a host on a fork it holds the document of version 7. The request is first and the 3 answers follow. A `uint64` is a JSON string, as the codec writes it.

```
{"version":"7","ifNot":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
{"head":"7"}
{"head":"8"}
{"policy":{"object":"e30=","sigs":["c2lnMQ=="]},"head":"8"}
```

The 4 answers of `Fetch` are written as follows. The first is the answer with nothing to fetch, and the other 3 are a grants entry, a batch of records and a proof.

```
{}
{"grants":{"object":"e30=","sigs":["c2lnMQ=="]}}
{"records":{"entries":[{"object":"e30=","sigs":["c2lnMQ=="]}]}}
{"proof":{"proof":"e30=","sig":"c2ln"}}
```

A `grants` answer with an empty entry is refused by the client with `internal`, because the entry has no object.

```
{"grants":{}}
```

A `Report` request holds the signed report in the field `report`. A `PostRecords` call that uploads 1 record has a request with 1 entry and a response with 1 verdict.

```
{"report":{"payload":"cGF5bG9hZA==","sig":"c2ln"}}
{"entries":[{"object":"e30=","sigs":["c2lnMQ==","c2lnMg=="]}]}
{"verdicts":["RECORD_VERDICT_STORED"]}
```

## The OwnerService schema

`tilism/access/owner/v1/owner.proto` defines the package `tilism.access.owner.v1`, which holds the service `OwnerService` that the owner's command line and app call. It is a fourth file of the schema, and it uses the same wire, the same JSON encoding, the same caps rules and the same `Entry` and `Signed` messages as the sections above. This part gives what differs. The service has 59 procedures so far, and the other procedures of the plan are added to it later.

### Procedures and paths

Every procedure is unary. The service name is `tilism.access.owner.v1.OwnerService`, so the paths are these.

| Path | Method |
|---|---|
| `/tilism.access.owner.v1.OwnerService/PublishPolicy` | `PublishPolicy` |
| `/tilism.access.owner.v1.OwnerService/GetPolicy` | `GetPolicy` |
| `/tilism.access.owner.v1.OwnerService/PublishGrants` | `PublishGrants` |
| `/tilism.access.owner.v1.OwnerService/GetGrants` | `GetGrants` |
| `/tilism.access.owner.v1.OwnerService/PostRecords` | `PostRecords` |
| `/tilism.access.owner.v1.OwnerService/ListRecords` | `ListRecords` |
| `/tilism.access.owner.v1.OwnerService/ListHosts` | `ListHosts` |
| `/tilism.access.owner.v1.OwnerService/GetCoordinatorKeys` | `GetCoordinatorKeys` |
| `/tilism.access.owner.v1.OwnerService/ListActivity` | `ListActivity` |
| `/tilism.access.owner.v1.OwnerService/Narrow` | `Narrow` |
| `/tilism.access.owner.v1.OwnerService/GetHostReport` | `GetHostReport` |
| `/tilism.access.owner.v1.OwnerService/PutHostKey` | `PutHostKey` |
| `/tilism.access.owner.v1.OwnerService/GetHostKey` | `GetHostKey` |
| `/tilism.access.owner.v1.OwnerService/ListRequests` | `ListRequests` |
| `/tilism.access.owner.v1.OwnerService/GetRequest` | `GetRequest` |
| `/tilism.access.owner.v1.OwnerService/ApproveRequest` | `ApproveRequest` |
| `/tilism.access.owner.v1.OwnerService/DenyRequest` | `DenyRequest` |
| `/tilism.access.owner.v1.OwnerService/CreateInvite` | `CreateInvite` |
| `/tilism.access.owner.v1.OwnerService/GetInvite` | `GetInvite` |
| `/tilism.access.owner.v1.OwnerService/ListInvites` | `ListInvites` |
| `/tilism.access.owner.v1.OwnerService/WaitInvite` | `WaitInvite` |
| `/tilism.access.owner.v1.OwnerService/CancelInvite` | `CancelInvite` |
| `/tilism.access.owner.v1.OwnerService/ListKeyLists` | `ListKeyLists` |
| `/tilism.access.owner.v1.OwnerService/ListLoginReports` | `ListLoginReports` |
| `/tilism.access.owner.v1.OwnerService/PutKeyHandle` | `PutKeyHandle` |
| `/tilism.access.owner.v1.OwnerService/GetKeyHandle` | `GetKeyHandle` |
| `/tilism.access.owner.v1.OwnerService/ListChanges` | `ListChanges` |
| `/tilism.access.owner.v1.OwnerService/ListCandidateGrants` | `ListCandidateGrants` |
| `/tilism.access.owner.v1.OwnerService/RevealInvite` | `RevealInvite` |
| `/tilism.access.owner.v1.OwnerService/CreateJoinRequest` | `CreateJoinRequest` |
| `/tilism.access.owner.v1.OwnerService/ListJoinRequests` | `ListJoinRequests` |
| `/tilism.access.owner.v1.OwnerService/GetJoinRequest` | `GetJoinRequest` |
| `/tilism.access.owner.v1.OwnerService/AnswerJoinRequest` | `AnswerJoinRequest` |
| `/tilism.access.owner.v1.OwnerService/RevealJoinRequest` | `RevealJoinRequest` |
| `/tilism.access.owner.v1.OwnerService/CancelJoinRequest` | `CancelJoinRequest` |
| `/tilism.access.owner.v1.OwnerService/GetSignUp` | `GetSignUp` |
| `/tilism.access.owner.v1.OwnerService/SignUp` | `SignUp` |
| `/tilism.access.owner.v1.OwnerService/RegisterNotifications` | `RegisterNotifications` |
| `/tilism.access.owner.v1.OwnerService/UnregisterNotifications` | `UnregisterNotifications` |
| `/tilism.access.owner.v1.OwnerService/ListAuditRows` | `ListAuditRows` |
| `/tilism.access.owner.v1.OwnerService/RegisterHostJoin` | `RegisterHostJoin` |
| `/tilism.access.owner.v1.OwnerService/GetHostJoinAnswer` | `GetHostJoinAnswer` |
| `/tilism.access.owner.v1.OwnerService/ConfirmHostJoin` | `ConfirmHostJoin` |
| `/tilism.access.owner.v1.OwnerService/ClaimHostJoin` | `ClaimHostJoin` |
| `/tilism.access.owner.v1.OwnerService/AnswerHostJoin` | `AnswerHostJoin` |
| `/tilism.access.owner.v1.OwnerService/WaitHostJoin` | `WaitHostJoin` |
| `/tilism.access.owner.v1.OwnerService/CancelHostJoin` | `CancelHostJoin` |
| `/tilism.access.owner.v1.OwnerService/ProveJoinRequest` | `ProveJoinRequest` |
| `/tilism.access.owner.v1.OwnerService/RedeemJoinCode` | `RedeemJoinCode` |
| `/tilism.access.owner.v1.OwnerService/BlockJoinIdentity` | `BlockJoinIdentity` |
| `/tilism.access.owner.v1.OwnerService/ListJoinBlocks` | `ListJoinBlocks` |
| `/tilism.access.owner.v1.OwnerService/LiftJoinBlock` | `LiftJoinBlock` |
| `/tilism.access.owner.v1.OwnerService/StartMethodAdd` | `StartMethodAdd` |
| `/tilism.access.owner.v1.OwnerService/FinishMethodAdd` | `FinishMethodAdd` |
| `/tilism.access.owner.v1.OwnerService/ApplyMethodChange` | `ApplyMethodChange` |
| `/tilism.access.owner.v1.OwnerService/ListMethodChanges` | `ListMethodChanges` |
| `/tilism.access.owner.v1.OwnerService/ListSignInMethods` | `ListSignInMethods` |
| `/tilism.access.owner.v1.OwnerService/PostClosure` | `PostClosure` |
| `/tilism.access.owner.v1.OwnerService/GetClosure` | `GetClosure` |
| `/tilism.access.owner.v1.OwnerService/BindHostedCA` | `BindHostedCA` |

### Who may call OwnerService

A procedure with the method option `idempotency_level = NO_SIDE_EFFECTS` takes a read token, and every other procedure takes a call token, as `readauth.md` says, except `GetKeyHandle`, `GetSignUp`, `SignUp`, `RegisterHostJoin`, `GetHostJoinAnswer`, `ConfirmHostJoin` and `RedeemJoinCode`, which take none, and the repeat of an applied closure, which `PostClosure` takes with none ("Closing an account"). The key set is the same for every procedure of this service that takes a token, `Narrow` included, except `RegisterNotifications` and `UnregisterNotifications`, whose key set the paragraph after the join request procedures gives, and `LiftJoinBlock` and `PostClosure`, which take an admin key only, as the paragraph on those 2 below gives. A coordinator MUST accept a token for a procedure of `OwnerService` when it is signed by an admin key or a read key of the tenant's stored policy head, and it MUST do so whether or not that head has expired, so that an expired policy cannot lock the owner out of the `PublishPolicy` that renews it. Before the tenant has a stored head, a coordinator MUST accept only a token signed by an admin key or a read key of the tenant's anchor. The anchor's read keys, at most 4, are the read keys of the devices the owner creates the tenant from, which the operator enters beside its admin keys when the tenant is made (`policydoc.md`, "A tenant's first document"), or which `SignUp` carries on a managed coordinator ("Sign-up"), so the owner's first `PublishPolicy` takes its call token from that read key with no second approval, and the key is known before the body is read, as `readauth.md` requires. A read key of the anchor can do before a head only what a read key of a head can do after one, and with no head there is no request, invite or record for it to act on. Once a head is stored, the anchor's read keys sign nothing, and the head's keys decide. A delegate key and an agent key are not in the set. (no vector: the coordinator holds the keys and `readauth.md` leaves the key policy to the verifier)

From v0.2 (access#1581), a coordinator MUST answer a token for a procedure of `OwnerService` that takes a token, and that its procedure's key set refuses, with `permission_denied` that names `Removed`, when its key is not in that set now but was in it under the tenant's anchor or under a policy head that the tenant's chain stored, and the token passes every step of `readauth.md`'s "Checking a token" under that key, its signature included. A candidate document that never became the head counts for nothing here. The answer runs nothing and spends no spend ID, so a removed device's retries don't grow the spent set. A coordinator MUST answer every other refused token `unauthenticated`. (no vector: the coordinator holds the keys and `readauth.md` leaves the key policy to the verifier) So the answer reaches only the holder of a key that the tenant once trusted for that procedure, after its token has verified, and it says only that the current head doesn't hold that key in that set, which is so also of a key that moved to another role. A key that a later head lists again is answered as any key of that head. `OwnerService` sends `permission_denied` for nothing else. A device MUST take `Removed` only from a Connect error body whose own `code` string is `permission_denied`, and never from a code that its client fills in from the HTTP status, which a client does for a body that is not JSON or that has no `code`, because a proxy or a gateway in front of the coordinator can answer a status 403. It MUST NOT erase a key, a handle or any other state on this answer, which it can't check, because it can't read the head. (no vector: needs the device) A coordinator that says `Removed` falsely, or a proxy that holds the coordinator's certificate and writes such a body, then gets no more than one that refuses every call. A token that names the fingerprint of a once-trusted key costs the coordinator 1 signature check, while a fingerprint that the tenant never held is refused before any, so the time of the answer can tell a caller who holds the tenant's ID which fingerprints the tenant once trusted, as it already can of the keys of the current head.

From v0.2 (access-coordinator#114), `GetKeyHandle` takes no token, although it is marked `NO_SIDE_EFFECTS` and `readauth.md` gives such a procedure a read token. A device that recovers may hold no key that the head trusts, and it still has to fetch the handle of its backup key. A coordinator MUST serve it without a token, and a token sent on it, in either header, is ignored, and so is the `Tlmaccess-Tenant` header, because the tenant is the one in the request's body (`readauth.md` says the same). It MUST rate-limit it per source with the limiter that it applies to its other calls that carry no token, before it reads the body, and answer `resource_exhausted` to a source over its rate. A coordinator MUST NOT refuse `GetKeyHandle` only because it has no room left to track the caller's source. It MUST then limit the call by the tenant that the request names, after it has read the request under its cap and validated it, so that a flood that names other tenants cannot keep a device from fetching its handle. While it limits a call this way, it answers a request that names a stored handle with that handle, and every other request, whatever tenant it names, with `resource_exhausted`, so that the answer never shows whether a tenant exists. Its request cap is 256 bytes, which anyone may send, where the default is 1 MiB. What it returns is a key handle document, which holds nothing that gives a signature: the authenticator wraps the key under its own device secret, the passphrase encrypts the file, and the key is already public in the policy. The caller checks the document as rule 10 of "The key handle document" in `policydoc.md` says, which for a device that holds no head means that it uses the handle only to sign a read token for `GetPolicy` and then verifies the document under the head that the token fetched, so what the coordinator returns decides nothing. (no vector: the coordinator implements the rate limit, and the rest is a statement for readers)

The token only says who is calling. The signatures on a document or a record, verified over the bytes received, are what decide whether it is stored, and nothing in a request beside an `Entry` decides the tenant, the server, the version or the `previous` of what it carries. A coordinator MUST read those from the verified document. (no vector: the check needs the coordinator's stored documents)

A read key may sign the token of every procedure of this service but `LiftJoinBlock` and `PostClosure`, because what makes an act count is its document, which is the certificate of `ApproveRequest` (an admin key signed it), the agent invite of `CreateInvite` (an admin key) and the publish that a device invite leads to (pairing.md, "The device invite"), and the policy and the key list of `PublishPolicy` (admin keys). For `ApproveRequest` that means that a stolen read key can only deliver a certificate that an admin key signed already, and that the certificate checks of "The `AccessRequest` message" bind to the request, so the owner's client sends that upload under a call token of the read key, and the owner touches an admin key once, for the certificate. The acts that carry no document are `DenyRequest`, `CancelInvite`, `CancelJoinRequest` and `BlockJoinIdentity`, which can only move something toward no, which a read key already does when it revokes an agent with no touch, and `RevealInvite` and `AnswerJoinRequest`, which give a nonce that approves nothing by itself, because the pairing code still has to match on an owner device (pairing.md). `StartMethodAdd` and `FinishMethodAdd` run and read an add that adds nothing until an admin key signs the method change that `ApplyMethodChange` carries (signin.md, "The run of an add"). `ClaimHostJoin`, `AnswerHostJoin` and `CancelHostJoin` relay or end a host join, which approves nothing by itself, because a server takes an answer only under its code's secret and admin keys sign the publish that adds the server (hostjoin.md). `BindHostedCA` makes a key that signs nothing until a head that the admin keys signed names it (hostedca.md, "The pending slot"), and a coordinator can make the same bind job without any key. A state, a row, `joined_from` and a `note` that the coordinator relays are its word and not the signer's, and a client takes every decision from the signed document that it fetches. (no vector: the coordinator implements this)

A coordinator that serves the join request procedures takes 2 more kinds of authentication, for the new device that sends a join request (pairing.md, "Device sign-in"), whose key no head holds yet. `CreateJoinRequest` takes the sign-in handle that `RedeemJoinCode` returns ("Join requests"), in the header `Tlmaccess-Handle`, whose value is the handle in the challenge grammar of `signin.md`, "The console claims object", and no token, and a coordinator that does not serve the device sign-in of pairing.md answers it `unimplemented`. A coordinator MUST accept a handle only for `CreateJoinRequest`, only until a call spends it ("Join requests"), within its 60 seconds and for the tenant that the handle names, MUST find the handle before it reads the body, and MUST refuse a call that carries a handle and a token, in either header, with `unauthenticated`. (no vector: the coordinator holds the handles, and the corpus holds no proto message) A coordinator MUST accept the `key` of a stored join request of the tenant as the caller of `GetJoinRequest`, `RevealJoinRequest` and `ProveJoinRequest` for any stored request whose key it is, each until that request's `ts` is more than 600 seconds behind its clock, and for no other procedure, authenticated as `readauth.md` authenticates every call. (no vector: the coordinator holds the keys and `readauth.md` leaves the key policy to the verifier) The coordinator finds that key among its stored join requests before it reads the body, as `readauth.md` requires. `ListJoinRequests`, `AnswerJoinRequest` and `CancelJoinRequest` take the keys of the first paragraph, and so does `GetJoinRequest` for any request of the tenant.

A coordinator MUST accept a call of `RegisterNotifications` or `UnregisterNotifications` only from a read key of the tenant's stored policy head, compared by the exact encoding of the key, whether or not that head has expired, authenticated as `readauth.md` authenticates every call. (no vector: the coordinator holds the keys and `readauth.md` leaves the key policy to the verifier) An admin key, a read key of the anchor and every other key are outside this set, so a call that one of them signed is `unauthenticated`, except a read key that an earlier head held in this set, which the rule on `Removed` above answers, and a tenant with no stored head has no key that may make the call. A registration belongs to the key that made it and ends when the key leaves the head (notify.md, "Registrations"), and an owner device holds 1 read key, so each device registers its own token, and an admin key, which may be a FIDO key or a recovery key that no phone holds, never stands for a device.

A coordinator MUST accept a call of `LiftJoinBlock` only from an admin key of the tenant's stored policy head, and a call of `PostClosure` only from an admin key of the stored head, or of the tenant's anchor before it has a head, whether or not that head has expired, authenticated as `readauth.md` authenticates every call, except the repeat of an applied closure, which takes no token ("Closing an account"). (no vector: the coordinator holds the keys and `readauth.md` leaves the key policy to the verifier) A closure that an admin key of the anchor posts is refused at step 5 of signin.md's "Checking a closure" with `Head`, and never as `unauthenticated`. A read key is outside both sets, so a call that one signed is `unauthenticated`, except one that the rule on `Removed` above answers. A lift lets an identity sign in again, and a closure deletes the tenant, so neither moves only toward no, and a read key signs with no prompt.

From v0.2 (access#395), the server's 3 procedures of a host join, `RegisterHostJoin`, `GetHostJoinAnswer` and `ConfirmHostJoin`, take no token, because a server that joins holds no key that a tenant trusts. `GetHostJoinAnswer` is marked `NO_SIDE_EFFECTS`, as `GetKeyHandle` is, and the other 2 have no marking, because they store. A coordinator MUST serve the 3 without a token, and a token sent on one of them, in either header, is ignored, and so is the `Tlmaccess-Tenant` header, because no tenant owns a record that a server registers. It MUST rate-limit them per source with the limiter that it applies to its other calls that carry no token, before it reads the body, and answer `resource_exhausted` to a source over its rate. A coordinator MUST NOT refuse them only because it has no room left to track the caller's source, and the budgets of a source on live records ("Host joins", the limits), which count stored records and not calls, then bound `RegisterHostJoin`. A `GetHostJoinAnswer` or `ConfirmHostJoin` whose poll secret no record holds is bounded by the per-source limiter as far as it tracks sources, and past them only by the cost of its 1 indexed read, which answers `not_found` and stores nothing ("Host joins"). It needs no bucket, as `SignUp` has for its code, because the key of that lookup is the hash of a 256-bit secret. (no vector: the coordinator implements the rate limit) `GetHostJoinAnswer` and `ConfirmHostJoin` are authenticated by the poll secret in their body, as "Host joins" says, and the request cap of each of the 3 is small, because anyone may call them. The device's 4 procedures take the keys of the first paragraph: `ClaimHostJoin` from any tenant, and `AnswerHostJoin`, `WaitHostJoin` and `CancelHostJoin` only from the tenant that claimed the record ("Host joins").

A `uint64` field is written as a JSON string of decimal digits, and the reference reader also accepts a JSON number that holds an integer. A writer MUST write the string. A `uint64` that holds a time in Unix seconds or a version is at most 2^53-1, the largest integer that a signed document holds. (no vector: the codec of pkg/proto/wire is protojson, and pkg/proto/owner/v1's tests cover the limits)

### The `OwnerService` service

The caps are in bytes, and the default of 1,048,576 applies where the method has no option for it. A coordinator MUST answer every upload with a verdict, as the `UploadVerdict` enum says, and a refused upload is a successful call whose verdict is `UPLOAD_VERDICT_REFUSED`. The Connect errors are a request that fails a check of the validation section, a token that fails `readauth.md`, a missing object, a document or record that was sent to a procedure that does not take its namespace, and a `Narrow` whose `ts` is outside the window, and the codes are in the refusals part below. (no vector: the coordinator's behaviour, which no corpus message can hold)

| Method | Request | Response | Token | Request cap | Response cap | Meaning |
|---|---|---|---|---|---|---|
| `PublishPolicy` | `PublishPolicyRequest` | `PublishPolicyResponse` | call | 5,953,008 | 1,048,576 (default) | Uploads the next policy document, signed in the namespace `tlmaccess-policy`, and the key list that goes with it. |
| `GetPolicy` | `GetPolicyRequest` | `GetPolicyResponse` | read | 1,048,576 (default) | 5,767,168 (5.5 MiB) | Returns the stored policy document of a version, of a hash, or the head. A hash may name a live candidate. |
| `PublishGrants` | `PublishGrantsRequest` | `PublishGrantsResponse` | call | 5,767,168 (5.5 MiB) | 1,048,576 (default) | Uploads a grants document in the owner namespace of `bundle.md`. |
| `GetGrants` | `GetGrantsRequest` | `GetGrantsResponse` | read | 1,048,576 (default) | 5,767,168 (5.5 MiB) | Returns a stored grants document of a server, the head when no hash is named. A hash may name a live candidate. |
| `PostRecords` | `OwnerServicePostRecordsRequest` | `OwnerServicePostRecordsResponse` | call | 3,407,872 (3.25 MiB) | 1,048,576 (default) | Uploads owner and agent revocation records, with 1 result for each. |
| `ListRecords` | `ListRecordsRequest` | `ListRecordsResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Pages through the stored records in ascending ID order. |
| `ListHosts` | `ListHostsRequest` | `ListHostsResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Pages through the tenant's hosts. |
| `GetCoordinatorKeys` | `GetCoordinatorKeysRequest` | `GetCoordinatorKeysResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns the coordinator's public keys. |
| `ListActivity` | `ListActivityRequest` | `ListActivityResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Pages through the activity log, newest first. |
| `Narrow` | `NarrowRequest` | `NarrowResponse` | call | 1,048,576 (default) | 3,407,872 (3.25 MiB) | Has the coordinator sign narrowing records for a scope. |
| `GetHostReport` | `GetHostReportRequest` | `GetHostReportResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns the last applied-state report that the coordinator accepted from a host, as the host signed it. |
| `PutHostKey` | `PutHostKeyRequest` | `PutHostKeyResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Uploads the host key document, signed in the namespace `tlmaccess-host-key`. |
| `GetHostKey` | `GetHostKeyRequest` | `GetHostKeyResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns the host key document that the coordinator holds for a host. |
| `ListRequests` | `OwnerServiceListRequestsRequest` | `OwnerServiceListRequestsResponse` | read | 1,048,576 (default) | 2,097,152 (2 MiB) | Pages through the tenant's requests that are in 1 state, the pending ones when none is named. |
| `GetRequest` | `OwnerServiceGetRequestRequest` | `OwnerServiceGetRequestResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns 1 request of the tenant. |
| `ApproveRequest` | `ApproveRequestRequest` | `ApproveRequestResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Stores the owner's certificate for a pending request. |
| `DenyRequest` | `DenyRequestRequest` | `DenyRequestResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Denies a pending request, with an optional note. |
| `CreateInvite` | `CreateInviteRequest` | `CreateInviteResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Stores an agent invite that an admin key signed, in the namespace `tlmaccess-agent-invite`, or a device invite that a read key signed, in `tlmaccess-device-invite` (pairing.md). |
| `GetInvite` | `OwnerServiceGetInviteRequest` | `OwnerServiceGetInviteResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns an invite as the owner signed it, with the join of the agent or the new device that used it. |
| `ListInvites` | `ListInvitesRequest` | `ListInvitesResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Pages through the tenant's invites, as advisory rows. |
| `WaitInvite` | `WaitInviteRequest` | `WaitInviteResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns an invite, held for up to 25 seconds as `Fetch` is. |
| `CancelInvite` | `CancelInviteRequest` | `CancelInviteResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Ends an open or joined invite. |
| `ListKeyLists` | `ListKeyListsRequest` | `ListKeyListsResponse` | read | 1,048,576 (default) | 1,703,936 (1.625 MiB) | Returns the latest key list of each admin key of the stored head. |
| `ListLoginReports` | `ListLoginReportsRequest` | `ListLoginReportsResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Pages through the login reports or the claim reports of 1 host, as the host signed them. |
| `PutKeyHandle` | `PutKeyHandleRequest` | `PutKeyHandleResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Uploads the key handle document, signed in the namespace `tlmaccess-key-handle`. v0.2 (access-coordinator#114). |
| `GetKeyHandle` | `GetKeyHandleRequest` | `GetKeyHandleResponse` | none | 256 | 1,048,576 (default) | Returns the key handle document that the coordinator holds for a key of a tenant, found by its fingerprint. The request cap holds the largest legal request, a tenant UUID of 36 characters and a fingerprint of 50, and is small because anyone may call it. v0.2 (access-coordinator#114). |
| `ListChanges` | `ListChangesRequest` | `ListChangesResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns the live candidate policies of the tenant, as advisory rows. |
| `ListCandidateGrants` | `ListCandidateGrantsRequest` | `ListCandidateGrantsResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Pages through the live candidate grants documents of the tenant, or of 1 server, as advisory rows. |
| `RevealInvite` | `RevealInviteRequest` | `RevealInviteResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Stores 1 owner device's reveal nonce for a joined invite. v0.2 (access#893). |
| `CreateJoinRequest` | `CreateJoinRequestRequest` | `CreateJoinRequestResponse` | sign-in handle, in `Tlmaccess-Handle` | 1,048,576 (default) | 1,048,576 (default) | Stores a new device's join request, signed in the namespace `tlmaccess-join-request`. v0.2 (access#895). |
| `ListJoinRequests` | `ListJoinRequestsRequest` | `ListJoinRequestsResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns the tenant's live join requests. v0.2 (access#895). |
| `GetJoinRequest` | `GetJoinRequestRequest` | `GetJoinRequestResponse` | read, or the request's key | 1,048,576 (default) | 1,048,576 (default) | Returns 1 join request, with its answer and its reveal. v0.2 (access#895). |
| `AnswerJoinRequest` | `AnswerJoinRequestRequest` | `AnswerJoinRequestResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Stores an owner device's answer nonce for an open join request. v0.2 (access#895). |
| `RevealJoinRequest` | `RevealJoinRequestRequest` | `RevealJoinRequestResponse` | call, by the request's key | 1,048,576 (default) | 1,048,576 (default) | Stores the new device's reveal nonce for an answered join request. v0.2 (access#895). |
| `CancelJoinRequest` | `CancelJoinRequestRequest` | `CancelJoinRequestResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Ends a live join request. v0.2 (access#895). |
| `GetSignUp` | `GetSignUpRequest` | `GetSignUpResponse` | none | 256 | 1,048,576 (default) | Says how the coordinator makes accounts, by a sign-in or through its operator ("Sign-up"). The request is empty, and its cap is small because anyone may call it. |
| `SignUp` | `SignUpRequest` | `SignUpResponse` | none | 139,264 (136 KiB) | 1,048,576 (default) | Makes a managed tenant that already holds its anchor, from a one-use sign-up code, its PKCE verifier and the signature of each admin key of the anchor over the sign-up claims in the namespace `tlmaccess-signup`. The request cap holds the largest legal request, which is 135,020 bytes in the JSON encoding: 24 key lines of 1,024 bytes whose comments are backslashes, which JSON writes in 1,969 bytes each with their quotes, 16 signatures of 4,096 bytes, which it writes in 5,466 each as base64, the code in 45, the verifier in 130, the threshold in 2, and 131 bytes of names and separators. The 4,244 bytes above it hold the space that the reference writer may add after each of the 49 colons and commas, and the cap is small because anyone may call it. v0.2 (access#899), served from v0.2.1. |
| `RegisterNotifications` | `RegisterNotificationsRequest` | `RegisterNotificationsResponse` | call, by a read key of the head | 1,048,576 (default) | 1,048,576 (default) | Stores the APNs token of the calling owner device, so that the coordinator sends it a notification for each new request (notify.md). v0.2 (access#957). |
| `UnregisterNotifications` | `UnregisterNotificationsRequest` | `UnregisterNotificationsResponse` | call, by a read key of the head | 1,048,576 (default) | 1,048,576 (default) | Ends the registration of the calling key. v0.2 (access#957). |
| `ListAuditRows` | `ListAuditRowsRequest` | `ListAuditRowsResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Pages through the rows of the tenant's activity log by `seq`, with a signed head, for the device check of `auditlog.md`. v0.2 (access#555). |
| `RegisterHostJoin` | `RegisterHostJoinRequest` | `RegisterHostJoinResponse` | none | 12,288 (12 KiB) | 1,048,576 (default) | Stores message 1 of a host join and assigns its handle (hostjoin.md). The request cap holds the largest legal request, which is 11,085 bytes in the JSON encoding: an offer of 8,192 bytes, which JSON writes in 10,926 bytes as base64 with its quotes, `sid` in 26, Ya and the poll secret's hash in 46 each, and 41 bytes of names and separators. The 1,203 bytes above it hold the space that the reference writer may add after each of its 7 colons and commas, and the cap is small because anyone may call it. v0.2 (access#395). |
| `GetHostJoinAnswer` | `GetHostJoinAnswerRequest` | `GetHostJoinAnswerResponse` | none | 256 | 1,048,576 (default) | Returns to the server the state of its host join record and message 2, held for up to 25 seconds as `Fetch` is while the record is live. The request cap holds the largest legal request, which is 100 bytes in the JSON encoding: the poll secret in 46 with its quotes, a `state_was` of 25 characters in 27, and 27 bytes of names and separators, with room for a space after each of its 3 colons and commas. v0.2 (access#395). |
| `ConfirmHostJoin` | `ConfirmHostJoinRequest` | `ConfirmHostJoinResponse` | none | 256 | 1,048,576 (default) | Stores message 3 of a host join, which is Ta or a refusal. The request cap holds the largest legal request, which is 157 bytes in the JSON encoding: the poll secret in 46 with its quotes, Ta in 90, and 21 bytes of names and separators, with room for a space after each of its 3 colons and commas. v0.2 (access#395). |
| `ClaimHostJoin` | `ClaimHostJoinRequest` | `ClaimHostJoinResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Claims a waiting host join record for the caller's tenant and returns message 1. v0.2 (access#395). |
| `AnswerHostJoin` | `AnswerHostJoinRequest` | `AnswerHostJoinResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Stores message 2 of a host join, from the tenant that claimed the record. v0.2 (access#395). |
| `WaitHostJoin` | `WaitHostJoinRequest` | `WaitHostJoinResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns to the claiming tenant the state of a host join record and message 3, held for up to 25 seconds as `Fetch` is. v0.2 (access#395). |
| `CancelHostJoin` | `CancelHostJoinRequest` | `CancelHostJoinResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Ends a host join that the caller's tenant claimed. v0.2 (access#395). |
| `ProveJoinRequest` | `ProveJoinRequestRequest` | `ProveJoinRequestResponse` | call, by the request's key | 1,048,576 (default) | 1,048,576 (default) | Stores the new device's proof of the role swap for a revealed join request (pairing.md, "The proof of the role swap"). v0.2.1. |
| `RedeemJoinCode` | `RedeemJoinCodeRequest` | `RedeemJoinCodeResponse` | none | 256 | 1,048,576 (default) | Spends a join code of a sign-in under its PKCE verifier for a sign-in handle and the stored head that the new device joins. The request cap holds the largest legal request, which is 200 bytes in the JSON encoding: the code in 45 with its quotes, a verifier of 128 characters in 130, and 25 bytes of names and separators, with room for a space after each of its 3 colons and commas, and it is small because anyone may call it. v0.2.1. |
| `BlockJoinIdentity` | `BlockJoinIdentityRequest` | `BlockJoinIdentityResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Blocks the sign-in identity that a join request or a sign-in names from the tenant, ends its sessions and deletes its join codes, handles and join requests. v0.2.1. |
| `ListJoinBlocks` | `ListJoinBlocksRequest` | `ListJoinBlocksResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns the tenant's blocks, newest first. v0.2.1. |
| `LiftJoinBlock` | `LiftJoinBlockRequest` | `LiftJoinBlockResponse` | call, by an admin key of the head | 1,048,576 (default) | 1,048,576 (default) | Deletes a block, so that its identity can sign in again. v0.2.1. |
| `StartMethodAdd` | `StartMethodAddRequest` | `StartMethodAddResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Starts the run of an add of a sign-in method under a change ID and a PKCE challenge (signin.md, "The run of an add"). v0.2.1. |
| `FinishMethodAdd` | `FinishMethodAddRequest` | `FinishMethodAddResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Redeems the code that ends the run of an add under its verifier, and returns the method that the coordinator verified. v0.2.1. |
| `ApplyMethodChange` | `ApplyMethodChangeRequest` | `ApplyMethodChangeResponse` | call | 12,288 (12 KiB) | 1,048,576 (default) | Applies a sign-in method change document, signed in the namespace `tlmaccess-signin-method`. The request cap holds the largest legal request, which is 8,230 bytes in the JSON encoding: a document of 2,048 bytes, which JSON writes in 2,734 bytes as base64 with its quotes, a signature of 4,096 in 5,466, and 30 bytes of names and separators, with room for a space after each of its 4 colons and commas. v0.2.1. |
| `ListMethodChanges` | `ListMethodChangesRequest` | `ListMethodChangesResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns the applied method changes of the tenant, newest first, at most 100. v0.2.1. |
| `ListSignInMethods` | `ListSignInMethodsRequest` | `ListSignInMethodsResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns the tenant's sign-in methods with the attributes that a removal of each names, and the tenant's creation time. v0.2.1. |
| `PostClosure` | `PostClosureRequest` | `PostClosureResponse` | call, by an admin key, or none for a repeat | 98,304 (96 KiB) | 1,048,576 (default) | Uploads a closure, signed in the namespace `tlmaccess-closure` (signin.md, "The account closure document"), which closes the account once its signatures meet the need. The request cap holds the largest legal request, which is 90,238 bytes in the JSON encoding: a document of 2,048 bytes in 2,734 bytes as base64 with its quotes, 16 signatures of 4,096 bytes in 5,466 each and their 15 commas, and 33 bytes of names and separators, with room for a space after each of its 19 colons and commas, and it is small because a repeat takes no token. v0.2.1. |
| `GetClosure` | `GetClosureRequest` | `GetClosureResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns the live candidate closure of the tenant, exactly as it was uploaded and merged. v0.2.1. |
| `BindHostedCA` | `BindHostedCARequest` | `BindHostedCAResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Asks the hosted CA for a new key for the caller's tenant under the anchor and the nonce that the request carries, and returns its binding (hostedca.md) or its refusal, held for up to 25 seconds as `AgentService.RequestCert` is. The default caps hold the largest request, 16 key lines of 1,024 bytes in 1,969 bytes each of JSON, and the largest answer, a binding of 65,536 bytes in 87,384 bytes of base64 and 2 signatures of 4,096 bytes in 5,464 each. Newer than v0.2.1 (access#676). |

The cap of 5,767,168 is the base64 size of a 4 MiB object plus 16 signatures and the envelope, which is the cap of a grants entry above. A policy document has the same size limit as a grants document, so a policy entry fits it. The request cap of `PublishPolicy` adds the key list entry beside the policy, which is at most 64 + 98,304 + 16 x 5,467 = 185,840 bytes encoded (a 73,728-byte object, and 16 signatures of 4,096 bytes), so it is 5,767,168 + 185,840 = 5,953,008. The cap of 3,407,872 is that of 16 record entries above, and `Narrow` answers with at most 16 records. A page of `ListRecords` and of `ListActivity` is held to 524,288 bytes, so it fits the default. The check of a `NarrowRequest` alone admits about 8 MB of entries, which is 1,000 lines of 8 KiB each, so it is the default cap of 1 MiB on the request and the limit of 16 records, which the coordinator enforces, that bound a call. The 3 host procedures have the default, which holds the largest report and the largest host key document as base64 with the largest signature. `ListLoginReports` has the default too, and holds a page to 786,432 by the length of a report, which is 128 plus the base64 length of the payload and of the signature of each report, so the cursor and the envelope fit beside a full page. The largest report counts 617,264, so a page always holds a report. `ListAuditRows` has the default as well, and holds a page to 786,432 by the encoded length of an `Entry` that holds the row and no signature, which is 64 plus the base64 length of the row (the size caps section). The largest row of `auditlog.md`, 131,072 bytes, counts 174,828, so a page always holds a row, and the head, whose payload, signature and key line are at most 256, 4,096 and 1,024 bytes, fits beside a full page. The cap of 2,097,152 holds a page of 100 requests at their largest, as for `AgentService.ListRequests`, because an owner change at its largest, whose largest field is a key line, is smaller than an agent's request with its certificate. The cap of 1,703,936 holds 16 key lists of 1 signature each, which is 16 x (64 + 98,304 + 5,467) = 1,661,360 encoded, and `ListKeyListsResponse` refuses a list with any other number of signatures so that the sum holds. The invite procedures have the default, which holds the largest invite, the largest join and the largest seal, and so do the join request procedures, which hold 16 of the largest join request. `ListChanges` and `ListCandidateGrants` have the default, which holds 16 changes and a page of 100 grants with a cursor, each at its largest. The host join procedures have the default wherever their row gives no cap, which holds their largest message, a `GetHostJoinAnswerResponse` of 109,424 bytes in the JSON encoding, which carries an answer of 81,920 bytes as 109,230 bytes of base64 with its quotes. (no vector: the corpus holds no proto message, and the tests of `pkg/proto/wire` build the largest message that the validation accepts for each of the 16 caps that are not the default and for each procedure that has the default, where a message is worth the check, and check that its JSON encoding fits, and the test of the cap of `SignUp` comes with its code (access#899), and those of the host join procedures with theirs (access#395))

An upload is identified by its object bytes, and an object that the coordinator does not hold is `UPLOAD_VERDICT_STORED`. A grants document or a policy document that arrives with object bytes that the coordinator holds is merged with the held copy as `sshsig.md`, "Merging a stored list with arriving signatures", says. The coordinator gives the merge the keys that may sign a document of that namespace: for a grants document, the keys that `bundle.md` lets sign it, and for a policy document the admin keys of the head together with the admin keys of the document itself, once a signature by a key of the head has admitted it, by the admission rule of `policydoc.md`, "The chain and the quorum". The keys that admit a document stay the head's keys alone, so that no document is admitted by its own keys. A tenant's first document has no head, so its keys are the anchor's keys, together with the document's own admin keys for a policy document. The coordinator merges each upload on its own and never a batch of several, because the merge keeps the first signature for each key before it verifies anything, so an invalid signature in one upload of a batch could displace a valid one in another. Which signatures the merge keeps is the rule of `sshsig.md`, with the held ones before the arrived ones. The held signatures go first because each of them verified when it was stored, so a junk duplicate that arrives cannot displace a valid held signature, and a valid arrival is never dropped for an invalid held one. When more than 16 keys are left, the merge refuses with the reason `SignatureCount` of `sshsig.md`, and the upload is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_LIMIT`. The limit counts the signatures before they are verified. A policy document is signed by the admin keys of the head and of the document itself, each set at most 16 by `policydoc.md`, and a grants document by the admin keys of the applied grants document, at most 16 by `bundle.md`, or for a delegated one by the keys of 1 delegation, at most 16 by `bundle.md`. Only a policy document, whose keys are 2 documents' admin keys, can have more than 16 left. A first grants document is signed by the anchor's keys, and a first policy document by the anchor's keys together with its own admin keys, at most 16. A coordinator MUST hold an anchor to the rule of `policydoc.md`, "A tenant's first document", on the keys of an anchor when it makes one, which caps the anchor's keys at 16, so a first grants document has at most 16 left, and the limit is what bounds the list of a first policy document, which can have 32. Otherwise the merge drops any signature that does not verify, as `sshsig.md` says, and the answer is `UPLOAD_VERDICT_DUPLICATE` when the merge adds no signer and `UPLOAD_VERDICT_STORED` when it adds one. The quorum of a document is counted by the check of the package that owns it, so a host and the coordinator count the same way. A coordinator MUST NOT compare signature bytes for this, because a malleated signature would then look new. For a record whose bytes the coordinator holds, the answer is `UPLOAD_VERDICT_STORED` only when the upload becomes the kept copy under rules 1 to 3 of `revocation.md`, "Copies of 1 record", and it is `UPLOAD_VERDICT_DUPLICATE` otherwise. A refused upload is `UPLOAD_VERDICT_REFUSED` with the refusal that `bundle.md`, `revocation.md`, `policydoc.md` or `hostreport.md` gives for it. The schema does not call the merge, and the coordinator implements it. (no vector: the coordinator implements this, and the corpus holds no stored copy; the reference calls `sshsig.Merge`, with `bundle.NamespaceKeys` and `policydoc.NamespaceKeys` for the keys and `policydoc.CheckAnchor` for the anchor)

`PostRecords` takes a record in the owner namespace and in the agent namespace only. A delegated record arrives through `ApproverService.PostRecords` ("The ApproverService schema"), and a narrowing record only through `Narrow`, so a record has 1 upload path. The delegated approver and its `PostRecords` are v0.3 (access-coordinator#45), so in v0.2 no delegated record arrives through `OwnerService` or `ApproverService`, and the delegated share of `revocation.md`'s "The agent and delegated rooms" counts none. A coordinator MUST read the namespace from the armor of every signature of each entry before it verifies anything or stores any record, and when the signatures of an entry name more than 1 namespace, or an entry is in a namespace that `PostRecords` does not take, it MUST fail the call with the Connect code `invalid_argument`, because the request was sent to the wrong procedure and a Connect error has no result for each record. A record that fails verification or parsing is a refusal of that record, and it holds back no other record of the call. (no vector: the coordinator implements this, and the corpus holds no stored copy) A coordinator MAY read the `scope` of a record before it verifies, only to pick the head that verifies it, and MUST verify the record under the keys of its role in that head and refuse it when the verified `scope` is not the scope it read, as rule 1 of what the coordinator checks in `hostreport.md` does for a host. The head is the stored grants head of the server that `scope` names, or the stored policy head for `tenant`. A grants head of 1 host never admits a tenant record, because a host whose grants head lags and still holds a removed admin or agent key would then let that key's record in for every server, while the policy head is the owner's current statement of every role's keys, and each host still judges the record under its own grants head, as the admission rules of `revocation.md` say. A coordinator MUST fail a call with `failed_precondition` when a record names a tenant or server that has no stored head, which is the code of a hash outside the stored documents. (no vector: the coordinator implements this, and the corpus holds no stored copy)

A coordinator MUST also hold an agent record to the steps of `revocation.md`, "The agent and delegated rooms", and so refuse it as `UPLOAD_VERDICT_REFUSED` with `REFUSAL_QUORUM` when it fails that section's step 1, which only a record of server scope can reach, since a record of tenant scope with no signer of its role in the policy head is `REFUSAL_UNTRUSTED_KEY` at its verification, and with `REFUSAL_CAP` when it fails its step 2 or 3. The verification above under a server's stored grants head still applies to a record of server scope, and the policy head narrows, for this upload only, what that verification admits, so that a key that a lagging server's head still lists can't bank records for it. (no vector: the coordinator implements this, and the corpus holds no stored copy)

A coordinator MUST also refuse an owner record of server scope that arrives at `OwnerService.PostRecords` as `UPLOAD_VERDICT_REFUSED` with `REFUSAL_QUORUM` when no admin key of the policy head signed it, so that an admin key that a policy change dropped, and that a lagging server's head still lists, stores no record after the publish (`revocation.md`, "The review after a drop"). The verification under the server's stored grants head still applies, and a record that a host posts (`HostSyncService.PostRecords`) keeps the rules of a host's post alone. (no vector: the coordinator implements this, and the corpus holds no stored copy)

A coordinator MUST hold the same bucket for each server, for the new owner grants heads that no recovery key of the head they follow signed, with the size, the refill, the exceptions and the answer of the policy head's bucket above (bundle.md, "Version, chain and hash"). (no vector: the coordinator implements this)

`PublishGrants` takes a grants document in the owner namespace `tlmaccess-grants` only, and a coordinator MUST fail the call with `invalid_argument` for a document in any other, after reading the namespace from the armor as for `PostRecords`. A delegated grants document arrives through `ApproverService.Cosign`, which is v0.3 (access-coordinator#45), so in v0.2 no delegated grants document reaches the coordinator. A coordinator holds a server only once its host key document is stored (`PutHostKey`), so that a host's key comes only from an owner-signed document, and it MUST refuse a grants document for a server for which it has stored none as `UPLOAD_VERDICT_REFUSED` with `REFUSAL_SCOPE`. A stored document that has stopped counting (`hostreport.md`, "The rules of the host key document") still holds the server, so the coordinator stores the owner's grants documents for that host and `Fetch` serves them under the binding that it keeps. A grants document takes nothing from the host key document, and the grants documents of a recovery are the ones that reach a host whose only counting document a lost key signed (access#1259). `GetHostKey` reads "none" as none that counts, because its caller trusts the `key` that it returns, and a document that does not count vouches for no key. A publish therefore uploads the policy first, then the host key document of each server that it enrols, and then the grants documents. (no vector: the coordinator implements this, and the corpus holds no stored copy) A coordinator MUST refuse, as `UPLOAD_VERDICT_REFUSED` with `REFUSAL_LIMIT`, a grants document that would become its server's head when its bytes and those of every other server's head of the tenant come to more than 16,777,216 (16 MiB). Every admin call of the apps' helper carries each head as a base, in base64, beside at most 39.6 MB of stdin and policies, and the helper refuses a request over 64 MiB, so an account past this cap would have every admin call refused, and the refusal comes at the publish that would grow it. (no vector: a sum over the coordinator's state)

A coordinator MUST refuse a grants document whose `previous` names a document that it does not store for that server as a document of the chain, which a candidate is not, with `UPLOAD_VERDICT_REFUSED` and `REFUSAL_CHAIN`, and store nothing, so that the first document of a server, which has no `previous`, is the only root of its chain. (no vector: the coordinator implements this, and the corpus holds no stored copy)

An owner grants document that is stored as a document of the chain becomes the head of its server's documents when it follows the head, when it replaces the head at the same parent and version (bundle.md), or when it chains on an ancestor under the recovery rule. A document chains on an ancestor under the recovery rule when its `previous` names a document on the path from the server's first document to the head, and all of these conditions hold.

1. Its `version` is above the head's.
2. It also meets the head's owner quorum, which is the owner-document counts of bundle.md's chain rule with the head as the applied document (at least `admin_threshold` distinct admin keys of the head, and a recovery key of the head when the document is against the head's recovery keys).
3. The coordinator's last accepted applied-state report for the server names that ancestor with `rolled_back` set.
4. Either the ancestor's child on the path to the head was stored before the coordinator received the first report of that `rolled_back` run (consecutive reports that name the same document with `rolled_back` set), or the `rejected` of the coordinator's last accepted report names that child or a document after it on the path, since 1 revert can undo more than 1 document and the host then names the newest.

Both times of condition 4 are the coordinator's own receipt and storing times, never a report's `ts`.

So the head moves this way once for each revert, and again only after the host has refused or reverted the document it moved to, which its report says in `rejected` (hostreport.md). A retry or a second device that chains on the same ancestor before the host has judged that document finds the ancestor's child newer than the run and not rejected. The ancestor may be a delegated document, and the new document chains on it as on any other. A coordinator MUST refuse an upload of an owner grants document whose bytes it does not hold, that neither follows nor replaces the head, and whose `previous` names a document on that path, when any of conditions 1 to 4 fails, and store nothing. The answer is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_CHAIN` when any condition other than condition 2, the head's quorum, fails, and with `REFUSAL_QUORUM` when condition 2 is the only one that fails, so that the owner's tool can tell signing with more current admin keys from fetching the head and the host's report again. So no upload strands the host on a document off the path, and the owner's tool never gets `UPLOAD_VERDICT_STORED` for new bytes that are never served. The last case is how the owner reaches a host whose dead-man revert landed an earlier document of the chain (`bundle.md`, "The confirm window"): the host's applied document is then that ancestor, and only a document that follows it can apply there. Condition 2 counts the head's quorum as well as the ancestor's, which the host checks, so that admin keys and recovery keys that the owner removed after the ancestor cannot move the head. A recovery key that the owner replaced after the ancestor still meets the ancestor's count, so without the head's count 2 a thief who holds it and 1 device key could move the head to a document that drops its replacement. The head's quorum is checked once, when the coordinator stores the document. A later upload of the same bytes is merged under the keys that `bundle.md` lets sign a grants document, which may drop those signatures, and no reader checks the head's quorum on a stored document again. The owner's tool chains on the ancestor only when a `GetHostReport` whose report verifies under the host's report key and is within the 10-minute window of hostreport.md names the ancestor, has `rolled_back` set, which the host writes until a document applies and so tells a reverted host from a lagging one, and names in `rejected` the ancestor's child on the path to the head or a document after it on the path, which is the second alternative of condition 4. A host names there the document that it reverted or refused (hostreport.md), so this holds after a revert, and again after the host refuses or reverts the document that the head moved to, even when later publishes have moved the head past it, so a narrowing that the refused document carried still reaches the host. Otherwise the tool publishes on the head as usual. Once the head has moved to a document that chains on the ancestor, the report's `rejected` names a document off the path until the host judges the new one, and rule 1 of `Fetch` serves the host that document and then each one after it. The document is compiled from the owner's current policy, as every publish is, and its `version` is the head's plus 1, so the head's version only grows. A host takes it because it follows the applied document and is at most 1,000 versions above it (bundle.md, "Version, chain and hash"). When the head is further above the ancestor than that, or the owner's current admin keys can't meet the ancestor's threshold, no document can reach the host, and the owner removes the host, reinstalls Tilism Access on it, and enrols it again (hostreport.md, rule 8). The same holds for a host that reverts at boot before it ever reported the change it reverts, because its report then names the ancestor without `rolled_back` and both checks fail closed. A delegated document never moves the head this way, and a delegated document that names a document off that path is stored and never served, as rule 1 of `Fetch` says. A coordinator MUST refuse an upload of an owner grants document whose bytes it does not hold and whose `previous` names a document of the chain off that path, such as one that a recovery moved off it, with `UPLOAD_VERDICT_REFUSED` and `REFUSAL_CHAIN`, and store nothing, because rule 1 would never serve it and the narrowing it carries would reach no host. The owner's tool then fetches the head and publishes on it. (no vector: the coordinator implements this, and the corpus holds no stored copy)

A coordinator MUST check a tenant's first grants document against the admin keys, the threshold, the break-glass keys and the recovery keys of the policy head, and MUST refuse it with `UPLOAD_VERDICT_REFUSED` and `REFUSAL_STALE` when its `expires` is at or before the coordinator's clock. (no vector: the coordinator implements this, and the corpus holds no stored copy) A host checks it against its own enrolment anchor, which carries the same admin keys, threshold, break-glass keys and recovery keys as they stood when the host enrolled (bundle.md, "The enrolment anchor"), and refuses it with `Stale` when its `expires` is at or before the host's time mark (bundle.md, "Version, chain and hash", step 5 of the first-document checks). So a host that enrolled before a change of any of those keys can refuse a first document that the coordinator stored. The host then reports the refusal or defers, and the owner publishes the document again, because the host is the verifier and the check of the coordinator is a filter.

`GetGrants` with no hash answers with the head of the server's documents. With `if_not` set and the head's hash equal to it, the answer holds no document, so a caller that is current pays nothing for the document. A request with no `if_not` for a document that is not stored MUST be answered with `not_found`, and never with an answer that holds no document. A client that sent no `if_not` MUST refuse an answer that holds none. (no vector: the first rule is the coordinator's, and the second needs the request that goes with the response)

`ListRecords`, `ListHosts`, `ListActivity`, `ListRequests`, `ListInvites`, `ListLoginReports` and `ListCandidateGrants` share 1 paging rule, and `ListAuditRows` is the 1 list that does not: it pages by `seq`, because a device resumes from a `seq` that it holds across runs and can check, which an opaque cursor is not. A request has an optional opaque `after`, which is the `next` of the previous page, and the first page has none. A cursor of this service is text that only the coordinator reads, and it is not a hash. A response has `next` when it may have a page after it, and none at the end. A page may be empty at the end of the list. `ListHosts`, `ListActivity` and `ListLoginReports` take a `limit` from 1 to 1,000, and `ListRequests`, `ListInvites` and `ListCandidateGrants` from 1 to 100. `ListRecords` and `ListActivity` stop a page before the entry that would take it past 524,288, counted as the size caps section says for a record and as "The `ActivityEvent` message" says for an event, and 1 entry is at most 196,608 and 1 event at most 4,096, so a page always holds the next entry. `ListLoginReports` stops a page before the report that would take it past 786,432, counted by the length of a report, as the paragraph on the caps above gives it. (no vector: the cursor and the stored rows are the coordinator's, and pkg/proto/owner/v1's tests cover the client's refusal of a larger page)

`GetPolicy` with a `hash` answers the policy document of that hash, which is a document of the chain or a live candidate as the subsection "Candidate documents" defines it, and a request that sets both `version` and `hash` is `invalid_argument`, because a hash names 1 document. `OwnerService.GetGrants` with a `hash` serves a document of the chain of that server, a delegated document that `ApproverService.ListPendingGrants` would list for it, or a live candidate of it. A hash that is not stored, and a candidate that is not live, are `not_found`, with the sentence on `not_found` in the refusals section below. Which reads never serve a candidate is in the subsection "Candidate documents". (no vector: the coordinator implements this, and pkg/proto/owner/v1's tests hold the request check)

`ListChanges` answers every live candidate policy of the tenant, newest first by `stored_at` with the hash breaking a tie, with no paging, so that an answer holds at most 16 changes, which is 1 candidate policy for each admin key as the subsection "Candidate documents" caps them. `signers` is the coordinator's count of the signatures that it holds on the candidate, by keys of the head and of the candidate alike, so it is advisory and no measure of the head's quorum, so that a device that lists changes does not fetch up to 16 policy documents of 4 MiB to print it. `ListCandidateGrants` answers the live candidate grants documents of the tenant, or of `server` when the request sets it, by server and then by hash, under the paging rule above, and `GetGrants` with a row's `hash` gives the bytes. A row's `fingerprint` is the key that the candidate is charged to. Every column of both lists is advisory, and so is which rows are listed, and a device verifies every document that it fetches before it signs or uploads it. A co-signer learns which servers a change touches by compiling the change itself, and finds each server's candidate through `ListCandidateGrants` with `server` set. A candidate that is not live is in neither list. (no vector: the coordinator implements this, and pkg/proto/owner/v1's tests hold the response check)

**An agent's revocation on a server.** When a server's head and its applied grants document differ, a coordinator that judges whether an agent is revoked MUST judge it under both documents and treat the agent as revoked when either says so, with the match of `revocation.md`, "What the active entries take away", under each. (no vector: the coordinator implements this; pkg/bundle's tests hold the match, including that an ID entry under a delegation's CA takes no agent)

`ListHosts` gives the name of each host, when it was enrolled, its state, and the hash of the grants document that its last report named. Every column is advisory, and a client takes any decision from the signed report. `GetCoordinatorKeys` returns key lines. The CLI adds them to the policy that it signs, and they reach a host only through that policy. A coordinator MUST NOT create or rotate a key in answering it. The `audit_head_keys` hold the current key and each earlier one, because an export of the log needs the old public keys. (no vector: the coordinator implements this)

An activity event names what changed, such as record IDs, a count of entries, a document's hash and its version, and never copies an edit, which the signed records already hold. A coordinator MUST NOT write a `DUPLICATE` upload or a refusal into the log. (no vector: the coordinator implements this)

`Narrow` has the coordinator sign records for the narrowing key of the policy head. The coordinator MUST store a narrowing record only while its signer is the `narrowing_key` of the policy head, so that a call in flight while a publish rotates the key stores nothing that the old key signed, and the coordinator MUST refuse the call with `REFUSAL_QUORUM` when the signer is no longer that key, for a tenant scope as well as a server scope. The `ca` of the request is the CA that every entry names, and the coordinator MUST refuse the call with `REFUSAL_SCOPE` when `ca` is not the `routine_ca` of every stored head in the scope, when the scope holds no stored head, and for a serial entry until it records the issuance of certificates, because `revocation.md` refuses a narrowing serial entry that has no `not_after`. Once it records issuance, an entry naming a serial with no issuance record is refused with `REFUSAL_SCOPE`, and the owner revokes it with an owner record, because nothing then shows that the routine CA issued that certificate. It MUST refuse a `ts` more than 300 seconds before its clock or more than 30 seconds after it with the Connect code `failed_precondition`, and an entry list that needs more than 16 records with `REFUSAL_CAP`. It packs the entries in request order into records of at most 1,000 entries and 64 KiB, so the same request gives the same records with the same IDs, and a repeat of a request answers with the records that it already signed and does not sign them twice. A call signs every record or none. When a read key signed the call token, the coordinator MUST refuse the call with `REFUSAL_SCOPE` unless every entry is an ID entry whose `id` is the name of an agent of every stored head in the scope, which is what a read key's own record may add under the routine CA (`revocation.md`, "What each role may revoke", the `agent` row), as a host refuses a read key's record that adds anything else. A read key signs with no touch, so it narrows only what it could revoke on its own. (no vector: the coordinator implements this, and the packing function of pkg/bundle is the reference)

`GetHostReport` returns the last applied-state report that the coordinator accepted from the host, with the payload and the signature exactly as the host sent them, and the time at which the coordinator received it. A client MUST verify the report under the host key that the owner enrolled, as `hostreport.md` says, and MUST NOT take anything from `received_at` but a hint, because it is the coordinator's word. A coordinator MUST answer `not_found` for a host that has no accepted report. (no vector: the coordinator implements this, and the format of the report is in `hostreport.md`)

`PutHostKey` carries the host key document of `hostreport.md`, which the owner signs in the namespace `tlmaccess-host-key`. The host is the one that the verified document names, because `PutHostKeyRequest` carries no host, as `PublishGrants` takes its server from the verified document. A key document asks for 1 signature, and there is no merge of signatures. A coordinator decides a `PutHostKey` by these steps. Step 1 comes first, because a verifier MUST NOT read the document before its signature has verified (`hostreport.md`, rule 2 of "The rules of the host key document"). Steps 4 to 8 run only on a document that passed steps 1 to 3. (no vector: the coordinator implements this, and the corpus holds no stored copy)

1. A coordinator MUST verify the document under the admin keys of the applied policy, by rules 1 to 3 of `hostreport.md`, "The rules of the host key document". A signature that fails there is `UPLOAD_VERDICT_REFUSED` with the reason that rule 2 gives. A check that gave no verdict, `CannotVerify` of `sshsig.md`, is no refusal, so the coordinator MUST fail the call and store nothing. (no vector: the coordinator implements this, and the corpus holds no stored copy)
2. The tenant of a key document MUST be the tenant of the call, or the upload is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_SCOPE`, as `bundle.md` refuses a tenant or server that is not the anchor's. (no vector: the coordinator implements this, and the corpus holds no stored copy)
3. A document whose host is a name that the stored policy head does not list is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_SCOPE` too, whether or not rule 8 retired a document of that host, by the rule on a name that the head does not list in `hostreport.md`, "The rules of the host key document".
4. The coordinator then decides what to do with the document by the rules of `hostreport.md`, "The rules of the host key document", on `ts`, given the `ts` of the document that it holds for the host as the floor, and that document itself only while it still verifies under those keys. The same document as the one held is `UPLOAD_VERDICT_DUPLICATE`, and the coordinator keeps the held one and changes nothing.
5. A document whose `ts` is not greater than the floor, which includes a resend of a held document that no longer verifies, is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_NOT_NEWER`.
6. A document whose `ts` is more than 10 minutes past the coordinator's clock is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_INVALID`.
7. A document whose `key` is not the key of the held document, for a host that the stored policy head lists, is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_NOT_NEWER`, whether or not that document still verifies, except for a host that rule 8 of `hostreport.md`'s "What the coordinator checks" retired, until a new document enrols it again, by the rule on a changed `key` in `hostreport.md`, "The rules of the host key document".
8. A document that passes every step replaces the held one and is `UPLOAD_VERDICT_STORED`.

`GetHostKey` returns the document that the coordinator holds for the host, as the owner signed it, and a coordinator MUST answer `not_found` when it holds none that counts, while `PublishGrants` refuses only a server for which it has stored none, as its paragraph says. For a host that the head no longer lists, it returns the retired document while that document counts and answers `not_found` once it does not, and for a host that a later head lists again it answers `not_found` until a `PutHostKey` stores a current document (`hostreport.md`, rule 8 of "What the coordinator checks"). The owner's tool checks what it gets back as `hostreport.md` says. (no vector: the coordinator implements this, and the reference calls `hostreport.VerifyKeyDoc` for step 1 and `hostreport.CheckReplaces` for steps 4 to 6, which holds no rule of step 7)

`PutKeyHandle` and `GetKeyHandle` are v0.2 (access-coordinator#114), and a v0.1 coordinator answers both `unimplemented`. `PutKeyHandle` carries the key handle document of `policydoc.md`, which 1 admin key of the tenant's stored policy head signs in the namespace `tlmaccess-key-handle`, whatever `admin_threshold` is. A tenant with no stored head is `failed_precondition`. A coordinator MUST verify the document under the admin keys of the stored head, by rule 1 of `policydoc.md`, "The rules of the key handle document". A signature that fails there is `UPLOAD_VERDICT_REFUSED` with the reason that `sshsig.md` gives, which is 1 of `Armor`, `Format`, `Namespace`, `HashAlgorithm`, `SignatureAlgorithm`, `UntrustedKey`, `BadSignature`, `UserPresence` and `OpenSSHRefused` and a key that is not an admin key is `UntrustedKey` and not `Quorum`. A check that gave no verdict, `CannotVerify`, fails the call and stores nothing. A document that is signed correctly and does not read is refused with the reason of the decoder, which is `NotCanonical`, `DuplicateKey`, `UnknownField`, `MissingField`, `FieldType` or `Limit`, or of the format, which is `Name`, `Key` or `Invalid`. Rule 7 of that section, given the head, then gives `REFUSAL_SCOPE` for a document that is for another tenant, or for a key that is no admin key of the head under the document's label. The coordinator files the document under its tenant and the label of the verified document, because `PutKeyHandleRequest` carries no label, and it decides by rule 8 of that section, given the `ts` of the document that it holds for that tenant and label as the floor, and that document itself only while it counts. The same document as the one held is `UPLOAD_VERDICT_DUPLICATE`, and the coordinator changes nothing. A `ts` that is not above the floor is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_NOT_NEWER`, which includes a resend of a held document that no longer counts, and a `ts` more than 10 minutes past the coordinator's clock is `REFUSAL_INVALID`. A document that passes every check replaces the held one and is `UPLOAD_VERDICT_STORED`. The largest request is 16,384 bytes of base64 for a document of 12,288 bytes and 5,464 for a signature of 4,096, which is 21,848 bytes before the envelope, so the default cap holds it. (no vector: the coordinator implements this, and the functions of pkg/policydoc, `policydoc.VerifyHandleDoc`, `policydoc.CheckHandleFor` and `policydoc.CheckHandleReplaces`, are the reference)

`GetKeyHandle` takes the tenant and the fingerprint of the key that the handle is for, and it never lists. A coordinator MUST find the document by the tenant and by the fingerprint of the document's `key`, in the spelling of `GetKeyHandleRequest`, and it MUST answer only a document that counts under rule 9 of "The key handle document" in `policydoc.md`, judged against the tenant's head as it is when the call arrives. A tenant that has no head, a key it holds no handle for and a handle that no longer counts are 1 answer, `not_found`, so that a caller learns nothing of which tenants and keys exist. The coordinator returns the document exactly as the owner signed it. The caller runs the checks of rule 10 before it uses it, which begin with the fingerprint that it asked for, and the coordinator's word decides nothing. (no vector: the coordinator implements this, and the checks of the caller are in `policydoc.md`)

A coordinator MUST hold, for each tenant, a bucket of at most 10 tokens, which starts full, for the new policy heads that no recovery key of the head they follow signed (policydoc.md, "Recovery keys"). Storing such a head takes 1 token. With no token left it answers `resource_exhausted` and stores nothing, and 1 token comes back for each 60 seconds of its own clock, up to 10. A head that a recovery key signed is never limited and takes no token. So 10 such heads in a row are stored, which covers the publishes of ordinary work such as adding hosts or approving requests one after another, and an 11th within 60 seconds of the 1st is refused, while a 2nd head within 60 seconds is stored. It decides a `UPLOAD_VERDICT_DUPLICATE` and a merge into a held candidate first, so a retry of bytes it holds is never limited, and a candidate that completes counts as the new head it becomes. A tenant's first document follows no head and is not limited. A client that gets `resource_exhausted` for a publish within the size cap retries after 60 seconds. A thief who holds 1 owner device then empties the bucket at most once and is held to 1 head a minute after it, so the owner has 60 seconds after each of the thief's heads to land a document that a recovery key signed, which names that head as `previous`. (no vector: the coordinator implements this)

`PublishPolicy` takes the key list of the policy with it, and the 2 are 1 approval. A coordinator MUST build the list from the policy that it is storing, as `policydoc.md`, "The rules of the key list", says a list is the list of a policy, and MUST refuse the upload when the object of the sent `keylist` is not equal to those bytes. It MUST refuse a list in which no signature verifies, under the admin keys of the new policy, and for each key that signed it MUST apply the replacement rule of that section, so that the list with the highest version of each key is the one kept. When the list is refused nothing is stored, the policy included, and the answer is `UPLOAD_VERDICT_REFUSED` with the list's refusal and `keylist_refused` true, because the policy and the list can both fail with `REFUSAL_UNTRUSTED_KEY` or `REFUSAL_BAD_SIGNATURE`. A refusal of the policy has `keylist_refused` false. A policy of the chain that is a `UPLOAD_VERDICT_DUPLICATE` and whose list adds a signer is `UPLOAD_VERDICT_STORED`, and, as `readauth.md` allows for a call that does no harm when it runs twice (in "A call token"), spends nothing. A device that recovers trusts the owner's keys only through the list, which is why every publish carries one. (no vector: the coordinator implements this, and the functions of pkg/policydoc, `policydoc.EncodeKeyList`, `policydoc.NewKeyList`, `policydoc.VerifyKeyList` and `policydoc.CheckKeyListReplaces`, are the reference)

From v0.2, every anchor that a coordinator stores for a new tenant holds 1 to 4 recovery keys, each an admin key of the anchor or a key that the first document adds, whether `SignUp` made it ("Sign-up") or the operator's `tlmaccess-coordinator tenant create` did. For `tenant create`, the operator enters the owner's recovery key lines beside the admin keys and the read keys, and the coordinator refuses them as the `SignUpRequest` row of "OwnerService validation" refuses `recovery_keys`, so a self-hosted tenant starts with a backup as a managed one does. (no vector: the coordinator implements this) A coordinator MUST refuse a tenant's first policy document unless every recovery key of the tenant's stored anchor is, compared by encoding, an admin key of kind `recovery` in the document, and it answers `UPLOAD_VERDICT_REFUSED` with `REFUSAL_INVALID` and stores nothing, the key list included. It makes this check once a signature by a key of the anchor has admitted the document and the document reads, and before the rules of a first document (`policydoc.md`, "A tenant's first document"), so a document that fails it is never a candidate, because no further signature could mend it. The rule is the coordinator's admission rule alone, so the rules of an anchor and of a first document in `policydoc.md` and every host read the anchor as before. It is what makes a device's designation of its recovery keys hold (`signin.md`, "The anchor of a sign-up"), because a tenant whose first document designates no recovery key can never designate one (`policydoc.md`, "Recovery keys"). (no vector: the coordinator implements this, and the corpus holds no stored copy)

`ListRequests` and `GetRequest` show every request of the tenant, of both kinds of `ListedRequest` and whichever agent made it, so an unknown `id` is the only `not_found`. `ListRequests` pages under the rule of `ListRecords` with a `limit` from 1 to 100, newest first as `AgentService.ListRequests` does, with an owner change placed by its `ts` and an agent's request by the `ts` of its document, and gives the pending requests of both kinds when it names no `state`. `ApproveRequest` stores a certificate only when the certificate checks of "The `AccessRequest` message" accept it, given the policy head, the stored request document, the certificate and the clock, and a coordinator MUST use those checks and MUST NOT implement its checks itself. The answer is `UPLOAD_VERDICT_STORED` for a certificate that is now the request's approval, and `UPLOAD_VERDICT_DUPLICATE` for the same certificate bytes at any age, found before any refusal, which changes and spends nothing. Otherwise it is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_WINDOW` for an expired request, `REFUSAL_STALE` for a request that is no longer pending, `REFUSAL_UNTRUSTED_KEY` for a certificate that no admin key signed, `REFUSAL_SCOPE` for the `Scope` refusal of those checks (a lifetime over 86,400 seconds, or a time of issue at or after the head's `expires`, because the owner's certificate ends no later than the head does), and `REFUSAL_INVALID` for any other failed certificate check. `DenyRequest` moves a pending request to denied, so that the first of an approval, a denial and a delegate's approval wins, and the loser is `REFUSAL_STALE`. An approval or a denial that takes writes its activity kind naming the key that signed the call token ("The `ActivityKind` enum"), as `CancelInvite` does, so that the log names the device that acted. A denial of a request that is already denied is `UPLOAD_VERDICT_DUPLICATE` whatever its `note`, and it changes nothing, so the first denial's note stays, because a denial is not signed and its note is advisory. A denial of an expired request is `REFUSAL_WINDOW` and stores nothing. A denial is not signed. The agent decides nothing from the coordinator's word, a forged denial costs the agent only a wait that withholding would cost anyway, and the real no is the absence of a certificate. The `note` reaches the agent as `denied_note`, which is the coordinator's word, and an agent MUST show it as quoted text. (no vector: the coordinator implements this, and the checks are `approval.CheckOwnerCert` in `pkg/approval`, with `policydoc.ErrScope` for the scope refusal)

An invite is of 1 of 2 kinds, an agent invite (`agentdoc.md`) or a device invite (`pairing.md`, "The device invite"), and every invite procedure of this service and of `AgentService` serves both. The kind is the namespace that the coordinator verified the invite's signature in, `tlmaccess-agent-invite` or `tlmaccess-device-invite`, and never anything that a request or the document says, as `sshsig.md` picks a document's type. The join of an invite is in the namespace of its kind, `tlmaccess-agent-join` or `tlmaccess-device-join`, which the coordinator takes from the stored invite and never from the join. Both kinds share the tenant's 16 invite rows and the `invite_id`s that it keeps, and a row's `agent` is the name that the invite gives, which is a device invite's `label`. (no vector: the coordinator implements this)

`CreateInvite` verifies the signature under the admin keys of the stored head, or under its read keys for a device invite, and every rule of the invite in `agentdoc.md`, or of the device invite in `pairing.md`, so that the refusals are `REFUSAL_UNTRUSTED_KEY` or `REFUSAL_NAMESPACE` for the signature, `REFUSAL_NAME`, `REFUSAL_INVALID` and `REFUSAL_KEY` for the fields, `REFUSAL_SCOPE` for another tenant, and `REFUSAL_WINDOW` for a `ts` outside the clock window. Bytes held for the `invite_id` are `UPLOAD_VERDICT_DUPLICATE` with the invite's current state, which the coordinator looks up first, and other bytes for a held `invite_id` are `REFUSAL_INVALID`. The tenant may hold 16 invite rows in any state, and the 17th is `REFUSAL_CAP`. A device invite's row stops counting toward the 16 once the stored head no longer holds the read key that signed it, and it is still held for its `invite_id`, so removing a stolen read key frees the invites that it made. A row is held until the later of its `expires` and 330 seconds after its `ts`, which is the keep rule of `agentdoc.md`'s invite rules, so a cancelled or approved invite keeps its place until then. The cap bounds what a stolen admin key can mint, and what a stolen read key can mint as device invites, and counting every held row also bounds the storage that a loop of creates and cancels could fill. The cost is that an owner who cancels 16 invites within an hour waits for the oldest to age out. An invite writes `ACTIVITY_KIND_INVITE_CREATED`. (no vector: the coordinator implements this)

A `CreateInviteRequest` with a `seal` stores the seal as 1 field of the invite's row, which `StoredInvite.seal` returns to every read of `OwnerService`. `AgentService` never returns it, because the agent is no recipient. The coordinator MUST refuse, before it stores anything, a seal that the rules of `agentdoc.md`, "The rules of the seal", refuse, with the refusal that it names (`REFUSAL_LIMIT`, `REFUSAL_NOT_CANONICAL`, `REFUSAL_NAME`, `REFUSAL_INVALID` or `REFUSAL_KEY`, or the decoder's others), and a seal whose `tenant` or `invite_id` is not the invite's, with `REFUSAL_SCOPE`. It never judges the recipients, because every opener holds them to its own verified head. The invite and its seal are 1 upload: a retry of the same invite bytes with the same seal bytes is `UPLOAD_VERDICT_DUPLICATE`, and with other seal bytes, an absent seal included, it is `REFUSAL_INVALID`, because each seal draws fresh randomness and a device that retries resends the bytes of its first call. (no vector: the coordinator implements this, and `agentdoc.DecodeSeal` in pkg/agentdoc is the reference)

Every invite procedure that takes a lock takes them in 1 order: (1) the tenant's advisory lock, which only `CreateInvite` takes, because it counts; (2) the tenant's policy head row `FOR SHARE`; (3) the invite's row `FOR UPDATE`. `JoinInvite` of `AgentService` takes step 2 before its invite row as well. `PublishPolicy` takes the head row `FOR UPDATE` and never touches an invite row. The order is fixed because Postgres queues a new `FOR SHARE` behind a waiting `FOR UPDATE`, so a procedure that held an invite row before it asked for the head share could close a cycle with a publish. (no vector: the coordinator implements this)

`INVITE_STATE_APPROVED` is derived when an invite is read, and is never stored. An invite is read in this order: stored `INVITE_STATE_CANCELLED` first, then `INVITE_STATE_APPROVED` when it is joined and the head holds its join key as the key of the agent that the invite names, or for a device invite holds the join's `key` as an admin key with the invite's `label`, then `INVITE_STATE_EXPIRED` when its `expires` has passed, then the stored `INVITE_STATE_JOINED` or `INVITE_STATE_OPEN`. So the publish that adds the key is the approval and needs no document of its own, and an approval after `expires` still counts, because expiry only stops a join. A procedure that decides from the state reads the head under its step 2 lock of the order above, and never from a cached head. Only `INVITE_STATE_CANCELLED` is final, because an invite whose agent leaves the head reads `INVITE_STATE_EXPIRED` or `INVITE_STATE_JOINED` again. A publish is never refused because of an invite's state, because the policy is the owner's authority and a flag that the coordinator holds is not a veto over it. A device that publishes after a cancel took reads `GetInvite` afterwards, and when the state is cancelled it tells the owner that the key is in the policy from an invite that was cancelled. (no vector: the coordinator implements this)

`GetInvite` returns the invite exactly as the owner signed it, the join exactly as the agent or the new device signed it and the reveals that `RevealInvite` stored, so that the owner's device verifies the invite under the admin keys of its own verified policy and then the join, as `agentdoc.md` requires, and takes nothing from the state, which is the coordinator's word. `joined_from` is the address that the join came from at the coordinator's socket, so behind a proxy it is the proxy's address unless the client's is passed on, and it is deleted with the invite. `ListInvites` gives advisory rows to choose from, newest first by the `ts` of the invite document with the `invite_id` breaking a tie, so that a cursor stays stable, and the device fetches the documents of the 1 that it acts on. `WaitInvite` is the long-poll of `GetInvite` with the shape of `WaitRequest` of `AgentService`: it answers at once when the state differs from `state_was` or `state_was` is absent, and otherwise a coordinator MUST hold the call for up to 25 seconds and answer as soon as the state changes or a reveal is stored, or with the invite as it is when the hold ends. The invite's notify fires on a stored reveal as it does on a change of state, so that an owner device that waits learns of another device's reveal at once. Expiry and approval are derived and fire no event of their own, so a hold also ends at the invite's `expires` and when the tenant's policy changes. `WaitInvite` and `WaitRequest` share 1 notify, which carries a kind, an invite or a request, and an id, so that a held call wakes for the id it waits on. An `invite_id` that is unknown is `not_found` for each of the 3. (no vector: the coordinator implements this)

`CancelInvite` moves an invite that is `INVITE_STATE_OPEN` or `INVITE_STATE_JOINED` to `INVITE_STATE_CANCELLED` in 1 conditional step under the invite's row lock, and answers with the state after the call. It runs in 1 transaction that takes its locks in the order above, and it reads the head under the share lock of step 2, so a publish that began first has committed when the cancel reads, and a publish that begins after the cancel waits for it. When the head holds the key, it answers `INVITE_STATE_APPROVED` and changes nothing, so that the cancelling device sees that its cancel did not take. A cancel of an invite that is cancelled answers `INVITE_STATE_CANCELLED` and changes nothing. It spends nothing of its call token, because the token covers the body and a repeat of a cancel changes nothing. A read key may sign it, so that a mistyped pairing code costs no touch, because a cancel can only end something, and only the owner's devices hold read keys. The `reason` is advisory, because the coordinator cannot check a pairing code. A cancel that takes writes `ACTIVITY_KIND_INVITE_CANCELLED` with the reason and the fingerprint of the key that signed the token. (no vector: the coordinator implements this)

`RevealInvite` is v0.2 (access#893). It carries the reveal of 1 owner device for an invite, which is the device's `device` and its 32-byte reveal nonce, and the agent checks it against the invite's `commits` (agentdoc.md, "The agent's wait"). A coordinator MUST store a reveal only while the invite reads `INVITE_STATE_JOINED`, and MUST answer it in any other state with `UPLOAD_VERDICT_REFUSED` and `REFUSAL_STALE`. (no vector: the coordinator implements this) It MUST refuse a `device` that the stored invite's `commits` does not name with `REFUSAL_SCOPE`, and a nonce whose commitment is not that device's `commit` with `REFUSAL_INVALID`, and store nothing for either. (no vector: the coordinator implements this) The commitment is pairing.md's, with the flow of the invite's kind, `agent-invite` or `device-invite`, the invite's `tenant` and `invite_id` and an empty `extra`. So the coordinator stores at most 1 reveal for each device, a repeat of the stored bytes is `UPLOAD_VERDICT_DUPLICATE`, and no other bytes can meet the commitment. A stored reveal is deleted with its invite. `StoredInvite.reveals` and `AgentService.GetInvite` return the reveals in the order in which the coordinator stored them, oldest first. A stored reveal wakes a held `WaitInvite`. An agent has no wait call, so while it waits for a reveal it MUST NOT call `AgentService.GetInvite` more than once every 2 seconds. (no vector: needs the agent's clock) The call's authentication and the limit of 1 reveal per device bind only a caller that holds no owner key, and no step of pairing.md's argument rests on them. A read key may authenticate the call. The call takes its locks in the order of the invite procedures above. (no vector: the coordinator implements this)

`ListKeyLists` gives, for each admin key of the stored head, the key list with the highest version that the key signed, among the lists of policies of the chain, as an `Entry` that holds that key's 1 signature in the namespace `tlmaccess-keylist`. A device that recovers has no head, so it signs the token with a backup admin key that the coordinator's head trusts, and then follows the rules of `policydoc.md` for a reader that holds no head. (no vector: the coordinator implements this)

`ListLoginReports` gives the login reports of 1 host with `REPORT_KIND_LOGINS`, and its claim reports with `REPORT_KIND_CLAIMS`, each exactly as the host signed it and with the time at which the coordinator received it. A list of 1 kind never holds a report of the other, and a client MUST NOT count a claim as a login (`hostreport.md`, rule 7 of what the coordinator checks). The coordinator stores a report only after it has verified it under the host's key as enrolled when the report arrives, so a late report signed before a `PutHostKey` replacement is refused (`hostreport.md`, rules 2 and 6 of "What the coordinator checks"), keeps the bytes as the host sent them, stores a resend of the same bytes once, and keeps each report for at least the retention of its tenant's activity log, which is set for each tenant from 30 to 3,650 days and is 400 days by default. Whatever that retention, a coordinator MUST keep each host's newest login report, and MUST NOT drop a login report whose `ts` is less than 30 days and 2 hours before its clock, because an owner's device lists a login report that it lacks as withheld until the report is 30 days old by its `ts` (`auditlog.md`, step 3 of "Coverage"), except that a closure deletes every report of the tenant with the tenant (signin.md, "What a closure deletes"). (no vector: the coordinator implements this) A login report is known by its host and its `seq`, and a login in it by its `LoginID` (`hostreport.md`, "One login, one LoginID"), so this schema names no identity of its own. A client MUST verify every report under the host key document that it holds for the host, and parse it from the verified bytes. A report that does not verify, such as one signed before a key replacement, is shown as unverifiable and counts as a gap in coverage, never as clean. A client MUST take nothing from `received_at` but the order of the list, because the coordinator can withhold a report but cannot forge one. A coordinator MUST answer `not_found` for a host that the tenant has not enrolled, so that a mistyped name is never an empty list that reads as a host with no logins. (no vector: the coordinator implements this, and the client's checks are in `hostreport.md`)

The list is ordered by `received_at` and then by the coordinator's own number for a report, oldest first, and a coordinator MUST NOT reorder it across pages. A report that is stored after a page was read MUST sort after the cursor of that page, so a client that reads to the end of the list sees every report that was stored before its last call. A coordinator holds this by never giving a report a `received_at` below that of the latest report it stored for the host, even when its clock steps back. The order is by receipt and not by `ts`. A host's outbox posts its reports in order, so a report whose `ts` lies inside a window can be received after reports whose `ts` lies past it. A client that wants the reports of a window MUST NOT stop at the first report whose `ts` is past the end of the window. A stored login or claim report has a `received_at` at most 7 days and 10 minutes past its `ts`, because the coordinator refuses one whose `ts` is older than that (`hostreport.md`, rule 2 of what the coordinator checks, and #217), so the client stops at the first report whose `received_at` is more than 7 days and 10 minutes past the end of the window, and it may stop earlier only when the `prev_nonempty` chain of the login reports that it holds, or whose links it kept after judging them (`auditlog.md`, "The device's state"), shows that none is missing (`hostreport.md`, the login report object). `since` keeps the reports whose own `ts` is at least its value, and the coordinator reads that `ts` from the report that it verified. (no vector: the coordinator implements the order and the filter, and the stop rule is the client's)

`ListAuditRows` is v0.2 (access#555). It serves the rows of the tenant's activity log and a signed head (`auditlog.md`), which an owner's device checks as `auditlog.md`, "What an owner's device checks", says. A request names where the page starts by `from_seq` or by `since_ts`, and not both. With `from_seq`, the page starts at the row of that `seq`, or at the oldest row held when `from_seq` is 0 or below it. With `since_ts`, it starts at the first row whose `ts` is at least `since_ts`, in the row's microseconds. A coordinator MUST answer each row as its canonical bytes exactly as `auditlog.md` gives them, in ascending `seq` with no row left out between the first and the last, at most `limit` of them, never past the `seq` of the answer's head, and MUST stop a page before the row that would take it past 786,432, counted as the caps paragraph above says. `first_seq` is the `seq` of the oldest row that it holds. `head` is the head ("The signed head" of `auditlog.md`) of the newest row that committed before the request arrived, with the audit-head key that signed it. A coordinator MUST sign 1 head for each newest row and serve that head until a newer row commits, so that a reader can't make it sign once for each call. A tenant with no row yet is `not_found`, because a head needs a row. A coordinator that can't sign the head, as when the tenant has no audit-head key that it can use, answers `unavailable` and MUST NOT answer rows without a head, so that a device ends the run as one that can't reach the coordinator (`auditlog.md`, "A run"). (no vector: the coordinator implements this, and the device's checks are in `auditlog.md`)

A coordinator MUST keep a tenant's newest row, and MUST NOT drop a row unless the row after it has a `ts` more than 30 days and 1 hour before its clock, whatever retention the tenant sets, except that a closure deletes every row of the tenant with the tenant (signin.md, "What a closure deletes"). Retention drops rows from the oldest end only (`auditlog.md`, "The row"), so a device that finds a gap knows that the rows it lacks are at least that old (`auditlog.md`, step 3 of "The chain check"). (no vector: the coordinator implements this)

A reader refuses an unknown field, so a new field of `ListAuditRowsRequest`, `AuditHead` or `ListAuditRowsResponse` ships to every coordinator and every device before any writer sends it. A change to the head's payload is a new namespace (`auditlog.md`, "Evolving the format").

### Join requests

Join requests are v0.2 (access#895). A new owner device that signed in asks the owner's devices to approve its key with a join request, and the run is the flow `device-signin` of pairing.md. The coordinator stores and relays every message of a run and never approves one. A run is the new device's `CreateJoinRequest`, 1 owner device's `AnswerJoinRequest`, the new device's `RevealJoinRequest`, and then the owner device's publish that adds the device, or a `CancelJoinRequest`. Each side reads the other's value with `GetJoinRequest`, and an owner device finds the open requests with `ListJoinRequests`. The sign-in that leads to `CreateJoinRequest`, its redeem, the push to the owner's devices (notify.md), the approval screens, the product's cap on join requests and the blocks are v0.2.1.

Until v0.2.1 the join request procedures answer `unimplemented`, because `CreateJoinRequest` has no caller until the sign-in exists and so no join request is ever stored. A coordinator builds the join request store in v0.2.1, with the sign-in that calls `CreateJoinRequest`, and need not build it in v0.2. The rules below are those of a coordinator that serves the procedures.

`RedeemJoinCode` turns the join code that a device's sign-in ends in into the handle that `CreateJoinRequest` takes ("Who may call OwnerService"). The code and its verifier are those of `signin.md`, "The sign-up code", by its grammars, except that a join code is made for a join and names the tenant that its identity holds. `RedeemJoinCode` has no `idempotency_level` marking, because it spends a code. A coordinator MUST serve it without a token, and a token sent on it, in either header, is ignored, and so is the `Tlmaccess-Tenant` header, because the code names the tenant. (no vector: the coordinator implements this) It MUST rate-limit it per source with the limiter that it applies to its other calls that carry no token, before it reads the body, and answer `resource_exhausted` to a source over its rate, and when it has no room left to track the caller's source it MUST limit the call by the code that the request names, with the bucket of each live code, as "Sign-up" limits `SignUp`. (no vector: the coordinator implements the rate limit) It MUST spend a code only when the code is a join code that it made at most 60 seconds ago and has not spent, and the `S256` challenge of `code_verifier` equals, byte for byte, the challenge that the code is bound to, as step 3 of "Sign-up" checks it, and MUST answer any other request `unauthenticated` and spend nothing. (no vector: the coordinator implements this) A tenant with no head answers `failed_precondition`, because a device can join only a head, and spends nothing. Otherwise the coordinator spends the code and answers a handle that it draws from 32 random bytes, in the challenge grammar, which is live for 60 seconds and authenticates `CreateJoinRequest` for the code's tenant and identity until a call spends it ("Who may call OwnerService"), with the tenant, the version and the Hash of the stored head, the labels of its admin keys in the head's order and the tenant's creation time. Each of them is the coordinator's word, which the new device shows (pairing.md, "Device sign-in") and which the join's code later binds on both sides, because the code covers each side's own verified head.

A join request belongs to the sign-in identity whose handle made it. A coordinator MUST store with each request the identity that the handle names, and answer it in `identity` on every read of the request, as its own word. (no vector: the coordinator implements this) An approver shows it labelled as the coordinator's word, so that an owner who started a join can tell their own request from one that copied a device's label, and no check rests on it.

`CreateJoinRequest` stores a join request. A coordinator MUST verify it by pairing.md's "Verifying a join request", expecting the tenant of the call, and MUST answer a request that fails with `UPLOAD_VERDICT_REFUSED` and the refusal that the step names: the reason of `sshsig.md` for the signature, the decoder's or the format's for the bytes, and `REFUSAL_SCOPE` for another tenant. (no vector: the coordinator implements this, and the format is pairing.md's) It MUST refuse a request whose `ts` is outside the clock window of `agentdoc.md` with `REFUSAL_WINDOW`. (no vector: needs a clock) It MUST keep each `request_id` for the tenant until the request's `ts` is more than 630 seconds behind its clock, which is the 600 seconds of a run and the 30 of skew, MUST answer the same bytes with `UPLOAD_VERDICT_DUPLICATE` and the request's state, and MUST refuse other bytes with a kept `request_id` with `REFUSAL_INVALID`. (no vector: the coordinator implements this) It looks a held `request_id` up after the signature and scope checks and before the window, as `CreateRequest` does, so a retry after a lost answer is a duplicate. It MUST refuse a request that would give the tenant a 17th live join request with `REFUSAL_CAP`, and count in the step that stores it. (no vector: the coordinator implements this) The cap of 16 is the bound of the format, which `ListJoinRequests` returns in 1 page. A coordinator MUST also refuse a request whose sign-in identity already has a live join request of the tenant with the Connect code `already_exists`, and count in the step that stores it, so that each identity holds at most 1, inside the bound of 16, and anyone who holds 1 of the tenant's identities can't fill the slots and lock the owner's own join out. (no vector: the coordinator implements this) It looks a held `request_id` up before this count, so a retry of a stored request is a duplicate. A coordinator MUST spend the handle of a `CreateJoinRequest` that stores a join request in the same atomic step that stores it. It MUST count against the handle each other call under it that it answers with `UPLOAD_VERDICT_REFUSED`, `UPLOAD_VERDICT_DUPLICATE` or `already_exists`, and spend the handle on the 3rd, as "Sign-up" spends a code on the 3rd request whose signatures fail. (no vector: the coordinator implements this) Until then the handle stays live, so a device whose first call is refused, as for a clock outside the window, can fix it and send again under the same sign-in. A new device whose answer was lost MUST read its request with `GetJoinRequest` under the request's key ("Who may call OwnerService"), which needs no second handle. That read answers `unauthenticated` when the coordinator stored no request with that key, and the device then MUST send the same bytes again under the same handle while the handle is live, and otherwise sign in again for a fresh handle. A new device whose `CreateJoinRequest` answers `unauthenticated` holds a handle that is spent or past its 60 seconds, and MUST sign in again for a fresh one. (no vector: the device's behaviour, which no corpus case holds) That differs from the lost answer of a sign-up (signin.md, "The answer of a sign-up"), which needs a fresh sign-in, because a stored join request's key already reads it. `CreateJoinRequest` has no refusal for a blocked identity, because a blocked identity never gets a handle: the sign-in refuses it before any code is made, and the block deletes every join code and handle that the identity holds. A live join request is one in `JOIN_REQUEST_STATE_OPEN`, `JOIN_REQUEST_STATE_ANSWERED` or `JOIN_REQUEST_STATE_REVEALED`.

`AnswerJoinRequest` stores an owner device's 32-byte answer nonce E. A coordinator MUST store it only while the request reads `JOIN_REQUEST_STATE_OPEN`, MUST answer the stored bytes again with `UPLOAD_VERDICT_DUPLICATE`, and MUST answer other bytes, or a request in any other state, with `UPLOAD_VERDICT_REFUSED` and `REFUSAL_STALE`, and store nothing. (no vector: the coordinator implements this) So the first answer stands, and a second owner device that answers learns from the refusal that another device holds the run, and does not end it.

`RevealJoinRequest` stores the new device's 32-byte reveal nonce N. A coordinator MUST store it only while the request reads `JOIN_REQUEST_STATE_ANSWERED`, MUST answer the stored bytes again with `UPLOAD_VERDICT_DUPLICATE`, and MUST answer a request in any other state with `UPLOAD_VERDICT_REFUSED` and `REFUSAL_STALE`. (no vector: the coordinator implements this) It MUST refuse an N whose commitment is not the request's `commit` with `REFUSAL_INVALID`, and store nothing. (no vector: the coordinator implements this) The commitment is pairing.md's, with the flow `device-signin` and the request's `tenant`, `request_id`, `key` and `head`. The check spares an honest coordinator a reveal that no approver would take, and every approver makes it again.

`GetJoinRequest` returns the request exactly as the new key signed it, with the answer and the reveal as they were posted, and the state. An owner key reads any join request of the tenant, and a join request's key reads only the requests whose key it is, so an unknown `request_id`, and the `request_id` of a request with another key for a join request's key, are `not_found`. `ListJoinRequests` returns every live join request of the tenant, newest first by the request's `ts` with the `request_id` breaking a tie, at most 16, with no paging. Every field but the signed request is the coordinator's word, and each side checks what it reads by pairing.md. (no vector: the coordinator implements this)

`CancelJoinRequest` moves a live join request to `JOIN_REQUEST_STATE_CANCELLED`, and answers with the state after the call. A cancel of a cancelled request answers `JOIN_REQUEST_STATE_CANCELLED`, and a cancel of an approved or expired one answers its state, and each changes nothing. The `reason` is advisory, as `CancelInvite`'s is. (no vector: the coordinator implements this)

`JOIN_REQUEST_STATE_APPROVED` and `JOIN_REQUEST_STATE_EXPIRED` are derived when a request is read, and never stored. A request is read in this order: stored `JOIN_REQUEST_STATE_CANCELLED` first, then `JOIN_REQUEST_STATE_APPROVED` when the policy head holds the request's `key`, then `JOIN_REQUEST_STATE_EXPIRED` when the request's `ts` is more than 600 seconds behind the coordinator's clock, then the stored `JOIN_REQUEST_STATE_REVEALED`, `JOIN_REQUEST_STATE_ANSWERED` or `JOIN_REQUEST_STATE_OPEN`. A procedure that decides from the state reads the head under the share lock of the tenant's policy head row, as the invite procedures do. (no vector: the coordinator implements this)

`ProveJoinRequest` stores the new device's proof of the role swap, and `AgentService.ProveInvite` stores it for a device invite. Their storage, their answers and how an approver judges a proof are pairing.md's, "The proof of the role swap", and the approver reads a stored proof in `StoredJoinRequest.proof` or `StoredInvite.proof`.

"I didn't do this" on an owner device is `BlockJoinIdentity`, which takes a join request's `request_id` or a method's ID, as an `ACTIVITY_KIND_SESSION_STARTED` row or `ListSignInMethods` names it, so that an identity whose request has aged out, or that made no request, can be blocked. It moves only toward no, as `CancelJoinRequest` does, so a read key may sign its token. A coordinator MUST, in 1 atomic step, block the identity that the request or the method names from signing in to the tenant at all, by provider, passkey or join, end every console session that the identity made, delete its live join codes, handles and join requests, and write `ACTIVITY_KIND_IDENTITY_BLOCKED`, so that a join code made a moment before the block can't be redeemed after it. (no vector: the coordinator implements this) A block of an identity that is already blocked changes nothing and answers the block, and an unknown request or method is `not_found`. A coordinator MUST refuse a sign-in by a blocked identity as the sign-in's own outcome of no account, which tells the person nothing that a wrong identity would not, so a blocked identity never gets a join code or a handle. (no vector: the coordinator's sign-in, which the corpus does not hold) A block outlives its request and the method's sessions.

`ListJoinBlocks` returns the tenant's blocks, newest first, at most 64, with no paging, each with an ID that the coordinator draws at random and that names nothing else. `LiftJoinBlock` takes that ID, deletes the block and writes `ACTIVITY_KIND_IDENTITY_UNBLOCKED`, under a token of an admin key of the stored head only ("Who may call OwnerService"), because a lift lets an identity sign in again. A coordinator MUST hold at most 64 blocks of a tenant and refuse a block past them with `resource_exhausted`. (no vector: the coordinator implements this) A lift of an unknown ID is `not_found`. Every field of a block but its ID is the coordinator's word.

### Host joins

Host joins are v0.2 (access#395), and a v0.1 coordinator answers each of their 7 procedures `unimplemented`. A server that root starts with `tlmaccess-apply join` joins an owner's account by the 3 messages of hostjoin.md ("Terms"), and the coordinator relays them through 1 record for each code. A run is the server's `RegisterHostJoin`, which stores message 1 and assigns the code's handle, 1 owner device's `ClaimHostJoin`, which returns message 1, the device's `AnswerHostJoin`, which stores message 2, the server's `GetHostJoinAnswer`, which returns it, the server's `ConfirmHostJoin`, which stores message 3, and the device's `WaitHostJoin`, which returns it. The device's `CancelHostJoin` ends a join that it answered, and the server learns of the end from `GetHostJoinAnswer`. The coordinator checks no value of the PAKE and decides nothing of a join, and the steps of each side are hostjoin.md's.

Besides its handle, which the paragraph on the handle below gives, a record holds `sid`, Ya, the offer, the SHA-256 of the server's poll secret, the source of its registration and its times, and once it is claimed the claiming tenant, the source and the time of that claim, and the number of times that each tenant has claimed it, then Yb, the answer and Tb, with the SHA-256 of `lv_cat(Yb, answer, Tb)` (hostjoin.md, "Encoding"), then Ta or the server's refusal. A coordinator MUST drop the offer and Ya when `AnswerHostJoin` stores the answer, and Yb, the answer and Tb when `ConfirmHostJoin` stores the outcome, which shows that the server read them. It MUST keep the SHA-256 of the 3 values with the record and its tombstone, so that an `AnswerHostJoin` that a device retries after the confirm or the refusal is a duplicate. (no vector: needs the coordinator's store) Ta stays until the record ends because a read that deleted it would be a side effect that a read token does not cover, and a reply lost on its way would lose Ta for good. Ta is a tag that only a holder of ISK can check, so keeping it reveals nothing. `sid` stays as long as the record, because the device's calls after the claim name the record by it. From the offer the coordinator reads `report_pub` alone, and before the offer goes it keeps the SHA-256 of that key's `wire()` encoding (hostjoin.md, "Encoding"), by which it knows the server's first report. A coordinator MUST make the claim 1 atomic step, so that 2 tenants can't both claim 1 record, and MUST store no sync key in a record. (no vector: needs 2 concurrent claims against the coordinator's store)

A record is stored `HOST_JOIN_STATE_WAITING` by its registration, `HOST_JOIN_STATE_CLAIMED` by a claim, `HOST_JOIN_STATE_ANSWERED` by an answer, `HOST_JOIN_STATE_CONFIRMED` or `HOST_JOIN_STATE_REFUSED` by the server's confirm, and `HOST_JOIN_STATE_CANCELLED` by a cancel. `HOST_JOIN_STATE_EXPIRED` and the lapse of a claim are derived when a record is read, and never stored, so that no job has to run for them. A record is read in this order: a stored `HOST_JOIN_STATE_REFUSED` or `HOST_JOIN_STATE_CANCELLED` first, then `HOST_JOIN_STATE_EXPIRED` when a record that is not confirmed was registered more than 900 seconds before the coordinator's clock, or a confirmed one was confirmed more than 604,800 seconds (7 days) before it, then `HOST_JOIN_STATE_WAITING`, with no claiming tenant, when a record stored `HOST_JOIN_STATE_CLAIMED` was claimed more than 300 seconds before the clock, then the stored state. The 900 seconds are the life of the code (hostjoin.md, "The code"), and the 7 days that of a pending join (hostjoin.md, "After Ta"). A claim that lapses that way is safe to give up, because the claimant saw only public values, and the lapse bounds how long a stranger's claim keeps the owner out. A record ends when it reads `HOST_JOIN_STATE_REFUSED`, `HOST_JOIN_STATE_CANCELLED` or `HOST_JOIN_STATE_EXPIRED`, and a confirmed record also ends at the first applied-state report that the coordinator accepts for the claiming tenant under a report key whose `wire()` encoding has the SHA-256 that the record keeps. The report counts only for the claiming tenant, because servers cloned from 1 image share a report key. When a record ends, a coordinator MUST drop its values and keep a tombstone of its handle, its state and its end time, with the SHA-256 of its poll secret, its `sid`, its claiming tenant and the SHA-256 of its answer when it has one, by which the calls below find it. (no vector: needs the coordinator's store) A record is live while it reads `HOST_JOIN_STATE_WAITING`, `HOST_JOIN_STATE_CLAIMED` or `HOST_JOIN_STATE_ANSWERED`. A coordinator MUST read every record by this order in every procedure below. (no vector: the coordinator implements this, and the corpus holds no proto message)

The handle is a string of exactly 4 characters of pairing.md's alphabet in upper case, as the server prints it (hostjoin.md, "The code"), and the device sends the handle that its reader produced (hostjoin.md, "Reading the code"). A record holds its handle while it is live, and releases it when it is confirmed or ends, which for an expired record is the time at which it expired. A coordinator MUST draw each handle at random from the free ones, and a handle is free when no record holds it and no record released it in the last 3,600 seconds. For those 3,600 seconds the record that released the handle, or its tombstone once it has ended, keeps the handle out of the free ones and is what a claim on it reads (`ClaimHostJoin`, steps 2 and 3): `HOST_JOIN_CLAIM_USED` for a confirmed record that has not ended, which another tenant's device shows as used, and `not_found` for one that has ended. From 3,600 seconds after the release, a coordinator MUST answer the handle as unknown, and a confirmed record that has not ended is then reached only by its `sid` and its poll secret. From 3,600 seconds after a record ends, and at once for a record that a report ended, it MUST answer the record's poll secret and `sid` as unknown. Each of these is derived when the handle or the record is read, so no job has to run on time. (no vector: needs the coordinator's store and clock)

`RegisterHostJoin` stores a new record and answers its handle and `expires`, which is the coordinator's clock at the registration plus 900 seconds. A coordinator MUST decide it by these steps, in this order, where the first that answers ends the call. (no vector: the coordinator implements this, and the corpus holds no proto message)

1. Input: the records that hold a handle. A request whose `poll_secret_hash`, `sid`, Ya and offer are those of a record that holds its handle is a retry after a lost answer, and answers that record's handle and `expires`, and stores and counts nothing. This step comes first, so that a retry is never refused for the budget that its own record fills.
2. Input: the call's source, the /48 of an IPv6 source, and their buckets of registrations and their caps on live records (the limits below). A source or a /48 with an empty bucket or at its cap is `resource_exhausted`.
3. Input: the offer. An offer from which no `report_pub` reads as hostjoin.md's "The offer" gives it is `invalid_argument`.
4. Input: the records and the tombstones that a call can still find. A request whose `sid` or `poll_secret_hash` one of them holds is `invalid_argument`, so that each names at most 1 record in the calls below.
5. Input: the free handles and the limits on records and bytes below. In 1 atomic step with the count of records and bytes, the record is stored in `HOST_JOIN_STATE_WAITING` with a free handle, with the call's source and the coordinator's clock as the source and the time of its registration, and the call answers the handle and `expires`. With no handle free, or past the limit on records or on bytes, it stores nothing and answers `resource_exhausted`.

The server's sync MUST retry a `RegisterHostJoin` that fails with `unavailable` or `resource_exhausted`, with a backoff that grows exponentially from 2 seconds up to 60 seconds, for at most 900 seconds for each code. After that the join ends with nothing kept, as a join ends in hostjoin.md's "The code". (no vector: needs the server's clock)

The server's sync MUST draw the 32-byte poll secret from a cryptographically secure random number generator for each code, independently of `sid`, of the code and of every earlier poll secret, and MUST send only its SHA-256 in `RegisterHostJoin`. (no vector: a property of the server's random source) `sid` reaches every claimant, so a poll secret that came from it would let any claimant send `ConfirmHostJoin` with `refused`.

`GetHostJoinAnswer` and `ConfirmHostJoin` name a record by the poll secret alone. A coordinator finds the record by the SHA-256 of the request's `poll_secret`, and MUST answer `not_found` when no record holds that hash. (no vector: the coordinator implements this) The key of the lookup is the hash of a 256-bit secret, so the lookup leaks nothing.

`AnswerHostJoin`, `WaitHostJoin` and `CancelHostJoin` name a record by the `sid` that the claim returned. A coordinator finds the record by the pair of the `sid` and the claiming tenant in 1 lookup, and MUST answer `not_found` when no record holds that pair, so that a tenant learns nothing of another tenant's records. (no vector: the coordinator implements this) The tenant that claimed a record is always its current claiming tenant, and a lapse clears it, so a tenant whose claim lapsed finds no record by its `sid`. A device calls `WaitHostJoin` only after its answer was stored, and an answered record never lapses, so a device that waits never meets a lapse. `ClaimHostJoin` is the only procedure of the 7 that takes a handle.

`GetHostJoinAnswer` is the server's long poll, with the shape of `WaitInvite`: it answers at once when the record is not live, its state differs from `state_was` or `state_was` is absent, and otherwise a coordinator MUST hold the call for up to 25 seconds and answer as soon as the state changes, or with the record as it is when the hold ends, so a call on a confirmed record answers at once. Expiry and the lapse are derived and fire no event of their own, so a hold also ends at the record's expiry and at the lapse of its claim. The answer holds the state, and Yb, the answer and Tb exactly when the state is `HOST_JOIN_STATE_ANSWERED`. A server that holds a pending join keeps calling it after its confirm, so that it learns of a cancel (hostjoin.md, "After Ta") or of the record's expiry, and once it has read `HOST_JOIN_STATE_CONFIRMED` it MUST NOT call it more than once every 60 seconds, and MUST call it at least once every 600 seconds while it holds the pending join, so that it reads a cancel within the 3,600 seconds in which the record's poll secret still answers. (no vector: needs the server's clock) A `not_found` before the server has taken an answer ends the code (hostjoin.md, "The code"). A `not_found` after its confirm means that the record has ended, and the server MUST then stop calling `GetHostJoinAnswer` for it and keeps its pending join to its own clock (hostjoin.md, "After Ta"). (no vector: needs the server's state)

A coordinator MUST hold at most 1 call of `GetHostJoinAnswer` and at most 1 of `WaitHostJoin` for each record, each in its own slot, so that the server's poll and the device's poll never end each other. A call for a record on which a call of the same procedure is held ends the held one, which answers as it would at the end of its hold, and then holds in its place. A coordinator MUST hold at most as many calls of `GetHostJoinAnswer` from a source, and from an IPv6 /48, as that source and that /48 may hold live records, and answer `resource_exhausted` to a call past that, so that a long poll that takes no token can park no more connections than registering allows. (no vector: the coordinator implements this) These caps bind `GetHostJoinAnswer` alone. Since a call is held only on a live record, they count only calls on live records, and a server that waits after its confirm takes none of them. The holds of `WaitHostJoin` are bounded by the 10 claims of each tenant (the limits below).

`ConfirmHostJoin` stores the server's message 3. A coordinator MUST store it only while the record reads `HOST_JOIN_STATE_ANSWERED`: a `ta` makes the record `HOST_JOIN_STATE_CONFIRMED`, and `refused` makes it `HOST_JOIN_STATE_REFUSED`. In any other state it changes nothing, and in every state it answers the state after the call, so that a repeat after a lost answer reads the outcome that the first call stored. (no vector: the coordinator implements this) The refusal carries no reason, because the server's terminal is the owner's truth (hostjoin.md, "Refusals"), and a reason here would be the coordinator's word.

`ClaimHostJoin` takes the handle, and a coordinator MUST decide it by these steps, in this order, where the first that answers ends the call. (no vector: the coordinator implements this, and the corpus holds no proto message)

1. Input: the caller's tenant, the call's source and their miss buckets (the limits below). An empty bucket is `resource_exhausted`, which the device shows as a wait.
2. Input: the handle. A handle that names no record, and one whose record has ended, is `not_found`, which the device shows as `no-server`.
3. Input: the record as it reads. A record that reads `HOST_JOIN_STATE_CLAIMED` by the caller's tenant answers `HOST_JOIN_CLAIM_CLAIMED` with the same `sid`, Ya, offer and `expires` as the claim, and changes nothing. A record that reads `HOST_JOIN_STATE_CLAIMED` by another tenant answers `HOST_JOIN_CLAIM_IN_USE`, and one that reads `HOST_JOIN_STATE_ANSWERED` or `HOST_JOIN_STATE_CONFIRMED` answers `HOST_JOIN_CLAIM_USED`, whichever tenant answered it, each with nothing else.
4. Input: the number of times that the caller's tenant has claimed the record. A record that the tenant has claimed 2 times answers `HOST_JOIN_CLAIM_CLAIMED_TWICE` with nothing else, which the device shows as a code that this account has tried twice, so that the owner types the server's next code. Only the tenant that claimed the record reaches it, so it tells no stranger anything.
5. Input: the caller's tenant and its claims. A tenant that holds 10 claimed records that have not ended answers `HOST_JOIN_CLAIM_TOO_MANY_JOINS` with nothing else, which the device shows as an account with too many joins waiting.
6. In 1 atomic step with the read of its state, a record that reads `HOST_JOIN_STATE_WAITING` becomes `HOST_JOIN_STATE_CLAIMED` for the caller's tenant, with the call's source and the coordinator's clock as the source and the time of its claim, and with 1 more claim by that tenant, and the call answers `HOST_JOIN_CLAIM_CLAIMED` with `sid`, Ya, the offer and `expires`. When another claim took the record first, the call answers by steps 3 to 5 for the record as it then reads.

In-use, used and too many joins are answers and not failures, so they are values of `HostJoinClaim` and not Connect codes, and another tenant learns no more of a record than them. A repeat by the claiming tenant answers the same values and is harmless twice, so a coordinator MUST NOT spend its call token (`readauth.md`, "A call token"), as for `RegisterNotifications`. (no vector: needs a record of spent identifiers, which a corpus case does not hold)

`AnswerHostJoin` stores the device's message 2, Yb, the answer and Tb, and answers the record's state after the call. A coordinator MUST decide it by these steps, in this order, where the first that answers ends the call. (no vector: the coordinator implements this, and the corpus holds no proto message)

1. Input: the `sid`, the caller's tenant and the SHA-256 that the record keeps of `lv_cat(Yb, answer, Tb)`. A request whose pair names a record, by the lookup above, and whose 3 values have that SHA-256 is a duplicate, which changes nothing and answers the record's state. This step comes first, so that a retry is never refused for a bucket that other callers emptied, as they can behind `tailscale serve`.
2. Input: the caller's tenant, the call's source and their miss buckets (the limits below). An empty bucket is `resource_exhausted`.
3. Input: the `sid` and the caller's tenant. A pair that names no record is `not_found`.
4. Input: the record as it reads. A record that does not read `HOST_JOIN_STATE_CLAIMED` is `failed_precondition`.
5. Input: the limit on bytes below. In 1 atomic step with the read of its state and the count of bytes, a record that reads `HOST_JOIN_STATE_CLAIMED` by the caller's tenant stores Yb, the answer, Tb and their SHA-256 and becomes `HOST_JOIN_STATE_ANSWERED`, and the call answers that state. Past the limit on bytes it stores nothing and answers `resource_exhausted`. When the record changed first, the call answers by steps 1, 3 and 4 for the record as it then reads.

A duplicate changes nothing, so a coordinator MUST NOT spend the call token of `AnswerHostJoin`. (no vector: the coordinator implements this) A device that retries `AnswerHostJoin` MUST send the bytes of its first call again, because only those match the kept SHA-256. (no vector: needs the device's state) An answer of `HOST_JOIN_STATE_ANSWERED`, `HOST_JOIN_STATE_CONFIRMED` or `HOST_JOIN_STATE_REFUSED` tells the device that its answer was stored, and the device then waits for message 3 with `WaitHostJoin`.

`WaitHostJoin` is the device's long poll for message 3, with the hold of `GetHostJoinAnswer` above. The answer holds the state, and Ta exactly when the state is `HOST_JOIN_STATE_CONFIRMED`. Ta is the server's word only once it verifies at the device (hostjoin.md, step 7 of "The owner's device's steps"), and every other value of the answer is the coordinator's.

`CancelHostJoin` moves a record that the caller's tenant claimed, and that reads `HOST_JOIN_STATE_ANSWERED` or `HOST_JOIN_STATE_CONFIRMED`, to `HOST_JOIN_STATE_CANCELLED`, and answers the state after the call. On a record that reads `HOST_JOIN_STATE_CLAIMED` it changes nothing and answers that state, so an owner who abandons a claim lets it lapse, and a stranger who claimed a code can't end it for free. A cancel of a cancelled record answers `HOST_JOIN_STATE_CANCELLED`, and a cancel of a refused or expired one answers its state, and each changes nothing. A repeat of a cancel changes nothing, so a coordinator MUST NOT spend its call token, as for `CancelInvite`. (no vector: the coordinator implements this)

The limits and the budgets. A coordinator MUST hold to each of these, and answer from the procedure that each names as the item says. (no vector: the coordinator implements this)

- At most 65,536 records that hold a handle, and at most 1 GiB (1,073,741,824 bytes) of the values of the records that have not ended, confirmed ones included, counted in the same atomic step as the registration or the answer that would pass it. `RegisterHostJoin` answers `resource_exhausted` past either, and `AnswerHostJoin` past the bytes.
- A source is the address of a call's connection, with an IPv6 address counted by its /64. An IPv4 source is its address, and IPv4 has no wider aggregate, so the limits of a /48 bind IPv6 alone. A source has a bucket of 30 registrations that starts full and gets 1 back every 120 seconds, up to 30, and holds at most 5 live records, and an IPv6 /48 has a bucket of 120 that gets 1 back every 30 seconds, up to 120, and holds at most 20 live records, because 1 home's delegation of a /56 or a /48 holds 256 or 65,536 /64s. A registration that stores a record takes 1 from each bucket, and a retry takes none, so the buckets need nothing kept of a record after it ends, as the miss buckets don't. Behind `tailscale serve` every caller is the source 127.0.0.1, so such a coordinator holds 5 live records in all. `RegisterHostJoin` answers `resource_exhausted` past these, at its step 2.
- A tenant holds at most 10 claimed records that have not ended, confirmed ones that no report has ended included. `ClaimHostJoin` answers `HOST_JOIN_CLAIM_TOO_MANY_JOINS` past it, at its step 5.
- A tenant claims 1 record at most 2 times, so that an owner whose claim lapsed while the sheet was open can claim again, while a stranger holds a code for at most 600 seconds. `ClaimHostJoin` answers a third claim `HOST_JOIN_CLAIM_CLAIMED_TWICE`, at its step 4.
- Each tenant and each source has a bucket of 20 misses, which starts full and gets 1 miss back every 180 seconds, up to 20. A bucket's source is a source as the second item defines it, which is the source of the call that spends a miss and the source of the claim to which a miss goes back.
- Every `ClaimHostJoin` that changes the record, and every call of the device's 4 procedures that answers `not_found`, `HOST_JOIN_CLAIM_IN_USE`, `HOST_JOIN_CLAIM_USED` or `HOST_JOIN_CLAIM_CLAIMED_TWICE`, spends 1 miss from the caller's tenant and 1 from the call's source. A repeat claim by the claiming tenant, which changes nothing, spends nothing, and so does `HOST_JOIN_CLAIM_TOO_MANY_JOINS`.
- When `ConfirmHostJoin` stores a `ta`, the coordinator gives the miss that the record's current claim spent back to that claim's tenant and to that claim's source, up to 20 each.
- An empty bucket of the caller's tenant or of the call's source makes `ClaimHostJoin` answer `resource_exhausted` before anything else, at its step 1, and `AnswerHostJoin` after only its check for a duplicate, at its step 2.

A hit burns the server's code (hostjoin.md, "The code"), so every guess at a code costs its tenant a miss, and only a confirmed answer gives the miss back. A typo that the device's reader catches costs nothing, because the device sends nothing (hostjoin.md, "Reading the code"), and a typo that the reader can't catch, such as 1 wrong character of the alphabet, is a claim like any other. A hostile coordinator ignores every limit, and no step of hostjoin.md rests on them.

### Sign-up

`SignUp` is v0.2 (access#899), and a managed coordinator serves it from v0.2.1, with the sign-in that gives its code. Until then, and always on a self-hosted coordinator, it answers `unimplemented`, and a self-hosted owner keeps the operator's `tlmaccess-coordinator tenant create` and its account token. The call makes a tenant that already holds its anchor, so no tenant ever waits unanchored for a claim. Its answer gives the tenant ID, which with the URL and the pin of the service that the device called is the device's account, so a managed sign-up needs no account token. The code, its verifier, the sign-up claims that the admin keys sign and the anchor are those of `signin.md`, "The sign-up signature".

`GetSignUp` tells a device, before it opens any sign-in, how the coordinator makes accounts, so that an owner of a self-hosted coordinator is never sent into a sign-in that no console of it serves. Its answer is the `offer` of "The `SignUpOffer` enum". A coordinator MUST serve `GetSignUp` and MUST answer `SIGN_UP_OFFER_SIGN_IN` exactly when it serves `SignUp` and `SIGN_UP_OFFER_OPERATOR` otherwise, and MUST NOT answer `unimplemented` or `SIGN_UP_OFFER_UNSPECIFIED`. It takes no token and no `Tlmaccess-Tenant` header, which are ignored when sent, and a coordinator MUST rate-limit it per source as it does `SignUp`. A client MUST refuse an answer that is `SIGN_UP_OFFER_UNSPECIFIED` or a number that names no value, an `unimplemented` answer, and any other failure, and MUST NOT take any of them as either offer, so a coordinator that does not serve `GetSignUp` is one that a client cannot sign up at. (no vector: the coordinator implements this, and the corpus holds no proto message)

`SignUp` has no `idempotency_level` marking, because it spends a code and makes a tenant, and `readauth.md` lets no procedure that changes state carry `NO_SIDE_EFFECTS`. (no vector: a property of the service definition, which no corpus case shows) A coordinator MUST serve `SignUp` without a token, and a token sent on it, in either header, is ignored, and so is the `Tlmaccess-Tenant` header, because the call makes the tenant. (no vector: the coordinator implements this) It MUST rate-limit it per source with the limiter that it applies to its other calls that carry no token, before it reads the body, and answer `resource_exhausted` to a source over its rate. A coordinator MUST NOT refuse `SignUp` only because it has no room left to track the caller's source. It MUST then limit the call by the code that the request names, after it has read the request under its cap and validated it, with 1 bucket for each live sign-up code, which it makes when it makes the code, and none for any other. It answers `resource_exhausted` to a request whose code has no bucket, charges the bucket only for a request whose `code_verifier` has the `S256` challenge that the code is bound to, and answers `resource_exhausted` to such a request when the bucket is empty, so that a flood that names other codes, or this code without its verifier, cannot keep a device from signing up. (no vector: the coordinator implements the rate limit) It then runs these steps, in this order, and the first that fails gives its answer.

1. The request passes the checks of `SignUpRequest` in "OwnerService validation". Otherwise `invalid_argument`.
2. The admin keys and the threshold are an anchor by rule 3 of "A tenant's first document" in `policydoc.md`, and the read keys meet that section's rule for an anchor's read keys. Otherwise `invalid_argument`.
3. The code is a sign-up code that the coordinator made at most 60 seconds ago and has not spent, and the `S256` challenge of `code_verifier` equals, byte for byte, the challenge that the code is bound to. Otherwise `unauthenticated`, and the code stays unspent.
4. The signatures verify by `sshsig.md` as a list, in `tlmaccess-signup`, over the sign-up claims that the coordinator builds from the request and the audience of 1 of its coordination services (`signin.md`, "The sign-up claims object"), with the anchor's admin keys as the trusted keys and their number as the need, both checks included. A coordinator with more than 1 coordination service, as during a pin rollout, builds the claims for each of them and verifies the list over the object for which the first check of the first signature passes, so the second check runs over 1 object. A list whose verdict is `CannotVerify` is `unavailable`, is not counted and leaves the code unspent, as a check with no verdict fails the call of `PutHostKey`. Otherwise a list that fails is `unauthenticated`. The coordinator counts each request that fails this step with `unauthenticated` against its code, once however many audiences it tried, and the 3rd spends the code. Until then the code stays unspent.
5. The coordinator spends the code and answers by the tenant that the code's provider identity holds. A code that another call spent first is `unauthenticated`.
   - (a) When the identity holds a tenant whose stored anchor is the request's anchor, it makes none and answers with that tenant's ID in `tenant`.
   - (b) When the identity holds any other tenant, it makes none and answers with that tenant's creation time in `existing_created_at`.
   - (c) Otherwise it makes the tenant with the anchor, its recovery keys included, which it never changes, with the identity as its first sign-in method and with a name that it derives from nothing that the caller wrote, and answers with the tenant's ID in `tenant`. When the request's source has already made as many tenants as the cap that the operator sets for 1 source, it makes none and stores nothing, the spend included, and the answer is `resource_exhausted`. When the identity's email is bound to another subject by then (`signin.md`, "Who may sign up"), it makes none and stores nothing, the spend included, and the answer is `unauthenticated`, as for a code that another call spent, so the device learns nothing of who holds the address.

The request's anchor is a tenant's stored anchor when the 2 have the same set of admin keys, the same threshold, the same set of read keys and the same set of recovery keys, with each key compared by its encoding. A key's encoding is its wire form and never its comment (`policydoc.md`, "The chain and the quorum"), so a device that sends its keys again with other comments finds its tenant, and a key's FIDO twin is another key. A sign-up that fails spends no code and makes no tenant, and 2 sign-ups with 1 identity make at most 1 tenant.

A coordinator MUST run these steps in this order, MUST make a tenant only by step 5, and MUST hold each source to the operator's cap on the tenants it makes. (no vector: the coordinator implements this, and the corpus holds no proto message) Steps 1 and 2 cost no spend, so a device that sent a bad anchor can send a good one with the same code within its 60 seconds, and step 3 comes before any signature is checked, so a request with no live code never costs an `ssh-keygen` run. A wrong verifier leaves the code unspent and its bucket uncharged, so a person who caught the code on its way to the device, and doesn't share the device's source, can neither use it nor spend it nor keep the device from it. Only a caller that holds the verifier reaches step 4, so the count of 3 is spent by the device's own requests and bounds the requests of 1 code whose signatures fail. Answer (a) needs every key of the tenant's anchor to have signed over a fresh code, so a device whose answer was lost signs in again for a new code, sends the same anchor and gets its tenant, and nobody else learns a tenant's ID from it. Answer (b) is what an owner gets whose identity a thief signed up with first, and the device gives the warning of `signin.md`, "The answer of a sign-up". Answers (a) and (b) spend the code and change nothing else. The cap on the tenants of 1 source stands beside the rule of 1 tenant for each identity, and its number and its period are the operator's. The reason of a refusal goes to the coordinator's log.

A handler refuses an unknown field, so a new field of `SignUpRequest` ships to every managed coordinator before any device sends it. A change to what the admin keys sign is a new namespace (`signin.md`, "Evolving the formats").

### Sign-in method changes

The 5 procedures of a tenant's sign-in methods are v0.2.1. They take the keys of the first paragraph of "Who may call OwnerService", and the document, its run and its checks are `signin.md`'s, "The sign-in method change document". No session reaches `OwnerService`, so these procedures are how an owner device starts an add, applies a change and reads the methods.

`StartMethodAdd` starts the run of an add under the request's `change`, for the method kind of `provider`, bound to the `S256` challenge `code_challenge`, and answers the run's ID `run`, which the device's sign-in sheet carries to the coordinator's sign-in page. A coordinator MUST refuse a `change` that already has a run or a record with `already_exists`, and MUST answer a tenant that holds 16 runs and records, or 64 sign-in methods, with `resource_exhausted`. (no vector: the coordinator implements this) That count alone bounds no tenant, because up to 16 runs of 1 tenant can pass it together. A coordinator MUST hold at most 64 sign-in methods of a tenant, so that `ListSignInMethods` always lists them all, by counting them in the atomic step of steps 6 and 7 and the apply of an `add` (signin.md, "Checking the document"), after step 6 passes and before step 7, and MUST answer `ApplyMethodChange` with `resource_exhausted`, and spend and store nothing, for an `add` that would give the tenant a 65th method. (no vector: the coordinator implements this) `FinishMethodAdd` redeems the code that ends the run under the verifier whose challenge the start named, and answers the method and the attributes that the coordinator verified in the run, with the omission rule applied, as the record that step 6 of "Checking the document" compares the document with. A `run` that the tenant doesn't hold is `not_found`. A code that is not the run's live code, or a verifier whose challenge is not the run's, is `failed_precondition` and spends nothing, and so is a second completion of the run. (no vector: the coordinator implements this)

`ApplyMethodChange` carries the document and its 1 signature, and a coordinator MUST check it by "Checking the document" for the tenant of the call and answer `UPLOAD_VERDICT_STORED` when the change applies, or `UPLOAD_VERDICT_REFUSED` with the refusal that "The `Refusal` enum" maps the step's reason to, and store nothing. A document whose bytes equal those of a change that the tenant applied answers `UPLOAD_VERDICT_DUPLICATE` before the steps, so that a device whose answer was lost learns that its change applied. (no vector: the coordinator implements this, and the corpus holds no method change)

`ListMethodChanges` returns the applied changes of the tenant, each exactly as it was signed and with the time at which the coordinator applied it, newest first by that time, at most 100, with no page token. A tenant with more applied changes gets its newest 100, and a device that reads 100 says that older changes may be missing from the list. `ListSignInMethods` returns every sign-in method of the tenant, at most 64, with no paging, the tenant's creation time and whether the provider methods are on. This paragraph and "The `SignInMethod` message" own what a listed method holds, and a console session's list of methods holds the same (signin.md, "What a session may do"). A coordinator MUST give each method the attributes that a `remove` of it names in "The method change object", the same that step 6(b) of "Checking the document" compares a removal with, so that a device builds a `remove` from the listed method alone, and `ListMethodChanges`' cap of 100 never limits a removal. (no vector: the coordinator implements this) A device is no session, so `this_session` is false on every method that it reads. Every field of both lists but the signed changes is the coordinator's word, which a device shows as such, and the signed changes are what a device checks a method against (signin.md, "Checking the document").

### Notifications

`RegisterNotifications` and `UnregisterNotifications` are v0.2 (access#957). They store and end the registrations of `notify.md`, which owns what a registration is, when it ends, and what the coordinator sends to it, and "Who may call OwnerService" above gives the keys that may call them. Each answers an empty message when it succeeds, and `UnregisterNotifications` succeeds for a key that holds no registration.

A coordinator orders the calls of each read key of a tenant by their `ts`. It holds for the key in that tenant a mark, which is the `ts` of the last call of the key that it applied, beside the key's registration, and when the registration ends, by an `UnregisterNotifications` or by any rule of `notify.md`, it keeps the mark as a tombstone that holds no token. A coordinator MUST handle a call of either procedure by these steps, in this order, so that of 2 concurrent calls of 1 key the one with the later `ts` decides. (no vector: the coordinator implements this, and the corpus holds no proto message)

1. Input: the call's authentication. The call is authenticated as `readauth.md` authenticates every call, by a key of the set of "Who may call OwnerService" for these procedures. Otherwise `unauthenticated`. This comes first because a coordinator authenticates every call before any handler runs, so a call by an admin key is `unauthenticated` on every coordinator.
2. Input: the procedure. A coordinator that sends no notifications, because its operator gave it no APNs key of the app, answers `unimplemented`, so that the app learns that only listing the requests finds them.
3. Input: the request. It passes the check of its message in "OwnerService validation". Otherwise `invalid_argument`.
4. Input: the request's `ts` and the coordinator's clock. The `ts` is at most 300 seconds before the clock and at most 30 seconds after it, which is the window of `Narrow`. Otherwise `out_of_range`, the code that a report's `ts` outside its window gets ("Refusals"), so that a device tells a `ts` outside the window from the refusals of steps 5 and 6.
5. Input, for `RegisterNotifications` alone: the request's `environment`. The coordinator sends notifications in that environment. Otherwise `failed_precondition`, so that a build of the app for the other environment learns at once that this coordinator does not reach it.
6. Input: the request's `ts` and the key's mark. When the key has no mark, or the `ts` is above it, the coordinator applies the call and sets the mark to the `ts`: `RegisterNotifications` stores its token and environment as the key's registration, in place of any that the key holds, and `UnregisterNotifications` ends the key's registration if it holds one. When the `ts` equals the mark the call is a duplicate, and the coordinator changes nothing and answers success. When it is below the mark the call is stale, and the coordinator changes nothing and answers `aborted`, the code of a conflict of order between calls of 1 key, so that a device whose call a later one of the same key overtook learns it. The app tells a stale call by `aborted` alone, since the message of an error is text for a person ("Refusals"), and warns the owner for that code and no other, when it made no later call of its own, that another call of its read key came after its own, which is how a thief who holds the key shows.

Every refusal of steps 1 to 5 stores nothing. A coordinator MUST keep a key's mark while the key holds a registration, and once it holds none at least until the mark is more than 300 seconds behind its clock, because step 4 then refuses every call whose `ts` is at or below the mark. (no vector: needs the coordinator's store and a clock) A device MUST send as `ts` its clock in Unix seconds, or 1 more than the `ts` of its last counted call of either procedure to the tenant when its clock is not above that, so that each call it makes is above its mark. A counted call is any call except one answered `unauthenticated`, `unimplemented`, `invalid_argument`, `out_of_range` or `failed_precondition`, which steps 1 to 5 give and which store nothing, so a call whose answer was lost counts. (no vector: the device's behaviour, which no corpus case holds) So a device that registers and unregisters within 1 second has both calls applied, in its order. A device whose clock ran fast and was then corrected sends 1 more than the `ts` of its last counted call until its clock passes that `ts`, so its own calls hold it out at most until then. When every counted call was answered, each passed step 4, so its `ts` was at most 30 seconds after the coordinator's clock, and the device's next call 1 second or more after its last counted call passes step 4 and stays above its mark, so the device is held out for about 1 second. A call whose answer was lost counts although step 4 may have refused it, so after a lost answer from a clock that ran F seconds fast the device's calls fail step 4 for up to F minus 29 seconds, until 1 more than that `ts` is within 30 seconds of the coordinator's clock. The app sees `out_of_range` for those calls and not `aborted`, so it gives no warning of another call of its key.

Step 6 makes a second run of an applied call a duplicate that changes nothing, so both procedures can run twice with the same message and no harm, and a coordinator MUST NOT spend their call tokens (`readauth.md`, "A call token"), so that a retry after a lost answer gets the same success. (no vector: needs a record of spent identifiers, which a corpus case does not hold) A captured call then repeats only a call that has already been applied, or one that a later call of the key has overtaken.

### Candidate documents

A candidate is an owner policy document or an owner grants document that a coordinator stores beside the chain although fewer admin keys signed it than its quorum needs, so that another device of the owner can fetch it, add its signature and upload it again. This section owns what a candidate is, when it is admitted, what it is charged to, what caps it, when it ends and what never reads it. Every other sentence of this file that reads "a stored document", "the stored chain" or "the documents that the coordinator stores" for a host, a server or a head means a document of the chain, and never a candidate. The word is "candidate" because "the held copy" above already names any stored copy, and `policydoc.md` calls the kept key list of a key "the held list". This subsection adds no procedure, message or field, and the reads of a candidate are the 4 that the paragraph beginning "A candidate is no document of the chain" names. A candidate closure, which its last paragraph gives, follows only the rules of that paragraph. (no vector: the coordinator implements this, and the corpus holds no stored copy)

A coordinator MUST store an upload of `PublishPolicy` or `PublishGrants` as a candidate, instead of refusing it, when all of these hold, and otherwise answers as the rules above say. (no vector: the coordinator implements this, and the functions of `pkg/policydoc` and `pkg/bundle` are the reference, with `policydoc.Check`, `policydoc.CheckFirst`, `policydoc.CheckAnchor`, `bundle.CheckFirst` and `bundle.CheckNext` for the checks of rule 1, `policydoc.NamespaceKeys` for the keys of rule 2 and `policydoc.CheckKeyListReplaces` for rule 5)

1. The check that owns the document refuses it with `Quorum`, which by `policydoc.md` and `bundle.md` means that every other rule of the check passed. The checks are the rules of `policydoc.md`, "The chain and the quorum", against the head, and for a tenant's first document its rules in "A tenant's first document". For a grants document they are, for a server's first one the first-document rules of `bundle.md`, "Version, chain and hash", against the anchor of "The enrolment anchor", and for any other its chain rule against the server's head. The coordinator runs the rules of a tenant's first document only after the rule on the keys of an anchor (rule 3 of that section) holds for the tenant's stored anchor, because that rule refuses an anchor that no quorum can meet with `Quorum` too. The anchor for a server's first grants document is made from the policy head, as the paragraph on the first grants document above says.
2. At least 1 signature verifies under the admitting keys. For a policy document these are the admin keys of the head, and for a tenant's first policy document the keys of the anchor, by the admission rule of `policydoc.md`, "The chain and the quorum", so that the document's own admin keys alone never admit it. For a grants document they are the admin keys of the server's head, or the admin keys of the policy head for a server's first grants document.
3. For a server that has a head, a grants document's `previous` is the hash of the server's head, unless the document is the owner replacement of a delegated head, which `bundle.md` describes. An owner grants document that chains on an ancestor under the recovery rule above is never a candidate, and is refused with `REFUSAL_QUORUM` as that rule says when only the head's quorum fails.
4. The document is an owner document. A delegated grants document is never a candidate, because its quorum is `signingDelegation`'s and is not the last rule of its check, and `Cosign`, which is v0.2, keeps its own rules.
5. For a policy document, the key list that came with it passes the checks of `PublishPolicy` above under the candidate's own admin keys, except that the replacement rule of the key list ("The rules of the key list" in `policydoc.md`) runs only when the policy becomes the head.

A candidate upload is answered `UPLOAD_VERDICT_STORED` when its object is new or its merge adds a signer to the document or to its key list, and `UPLOAD_VERDICT_DUPLICATE` when the merge adds none, with `version` or `hash` set as for any stored upload. No field says that the document is a candidate, so `UPLOAD_VERDICT_STORED` does not say that the document is the head. A device runs the owning check on the merged copy before it sends, and confirms a head only by reading it with `GetPolicy` or `GetGrants`. A later upload of a live candidate's bytes is merged as the paragraph on uploads above says, under that paragraph's key sets, and for a server's first grants document under the admin keys of the policy head, as in rule 2, and the signatures of its key list are merged under the candidate's own admin keys. (no vector: the coordinator implements this, and the device's check is `policydoc.Check` or the grants check of `bundle`)

When a merge makes the owning check pass, the coordinator makes the document the head as a publish of a document with its full quorum does, with the same key list verdicts and readmission, and writes `ACTIVITY_KIND_POLICY_PUBLISHED` or `ACTIVITY_KIND_GRANTS_PUBLISHED`. Every head move ends candidates, by whatever path it happens: a merge that completes a candidate, an upload with its full quorum such as the one that `approve c-…` sends, an owner grants document that moves the head under the recovery rule above, and a delegated grants document that `Cosign` makes the head. A policy head move ends every candidate policy of the tenant other than the new head, and every candidate grants document of the tenant that was stored before that policy was first stored. A candidate grants document that was stored after a competing candidate policy was first stored outlives that policy's head move, and that is intended. It ends at the first of these: the next grants head move of its server, a policy head move of a policy that was first stored after the candidate, or the next candidate of its key for that server that replaces it as the caps below say. A head move of a policy that was first stored before the candidate does not end it. So its slot is bounded, and a co-signer does not sign it, because a co-signer compiles the change itself and verifies every document that it fetches before it signs, as the paragraph on `ListChanges` and `ListCandidateGrants` in "The `OwnerService` service" above says. A grants head move ends every other candidate grants document of that server, so a delegated document that becomes the head ends the server's owner candidates, and a candidate cannot silently undo a delegate's approval when a later merge completes it. (no vector: the coordinator implements this, and the corpus holds no stored copy)

A candidate is live while it is stored, no head move has ended it, it is not a candidate policy whose `expires` has passed, and, run against the current heads, rules 1 and 2 above still hold for it: the check that owns it refuses it only with `Quorum`, and at least 1 of its signatures verifies under the admitting keys. A candidate whose only admitting signers left the admin keys in a head move is therefore not live, because it could not be stored as a new upload either. Only a live candidate holds a slot, is counted, is merged into, is listed or is served, and an upload of the bytes of a candidate that is not live is judged as a new upload. (no vector: the coordinator implements this, and the corpus holds no stored copy)

A policy head move ends the candidate grants documents that were stored before the policy was first stored, so the originating device stores the candidate policy first and its grants documents after, and a co-signer uploads the policy first and the grants documents after. Grants documents that landed first would tie to a policy that a competing head move can end, and the device would then mark those servers stuck and never send them a document again. "Stored before" is the order in which the coordinator stores the documents. A policy can complete while the upload of 1 server's grants document fails, which leaves that server behind the policy. (no vector: the coordinator implements this, and the corpus holds no stored copy)

A candidate is no document of the chain, so a coordinator MUST NOT serve one, or count it, in any of these: rules 1 and 2 of `Fetch`, `Report`, `PostRecords`, `HOST_STATE_FRESH` and `HOST_STATE_OFF_CHAIN`, `GetPolicy` by `version` or for the head in all 5 services, the `head` of `HostSyncService.GetPolicy`, `GetGrants` with no `hash` or with `if_not` in both services, `ApproverService.GetGrants` with a `hash`, and `ListKeyLists`. A `previous` that names a candidate's hash is `REFUSAL_CHAIN`. The only readers of a candidate are the merge above and the reads that `OwnerService` adds for a candidate, which are `OwnerService.GetPolicy` with a `hash`, `OwnerService.GetGrants` with a `hash`, `ListChanges` and `ListCandidateGrants`, and each of them reads a live candidate only. A candidate's key list is applied by the replacement rule of the key list and given by `ListKeyLists` only once its policy is the head, because 1 policy version has 1 key list (`policydoc.md`), and a list that counted at once would make the list of every other candidate at that version `NotNewer`. (no vector: the coordinator implements this, and the corpus holds no stored copy)

A candidate is charged to the first key among the admitting keys whose signature verifies, in the order of the entry's signatures after the merge has dropped those that do not verify, and never to the key of the call token. A merge charges nothing. These caps hold:

| Cap | Scope | Who can fill it |
|---|---|---|
| 1 candidate policy for each admin key | the tenant | that key, with 1 signature |
| 1 candidate grants document for each admin key | the server | that key, with 1 signature |
| 64 live candidate grants documents | the tenant | the admin keys together, 1 for each server and key |
| 16 candidate policies, which the slot of each key gives, because a policy has at most 16 admin keys | the tenant | the admin keys together |

A key's new candidate replaces the older candidate in its slot when the older one carries no other key's signature. Otherwise the upload is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_CAP` and nothing is stored. The coordinator counts the tenant's 64 only when an upload adds a candidate grants document without replacing one, and an upload over it is `REFUSAL_CAP` too. A document that meets its quorum is never a candidate and no cap applies to it, and a cap never blocks a removal, so a removal that a 2-of-N tenant can't fit in 64 candidate grants documents is completed on 1 device, or through `change export` and `change import`, and always lands. (no vector: the coordinator implements this, and the corpus holds no stored copy)

A coordinator MUST write `ACTIVITY_KIND_CANDIDATE_STORED` when a candidate is stored, or when a merge adds a signer to the document or to its key list and leaves it short of its quorum. A completing merge writes only `ACTIVITY_KIND_POLICY_PUBLISHED` or `ACTIVITY_KIND_GRANTS_PUBLISHED`, and an upload that adds a signer to the policy head or to its key list writes `ACTIVITY_KIND_POLICY_PUBLISHED`. The `subject` names the document, as `policy v7` or `grants v4 of web1`. There is no `CancelChange`. A change that 1 device cancels stays open to co-signing on another while its candidates are live, as the rules above say: a candidate policy until the policy head moves or its `expires` passes, and a candidate grants document until its server's grants head moves or a policy head move ends it. A candidate grants document whose server's head never moves again therefore stays until the next policy head move, and the tenant's 64 bound such documents until then. The co-signer still reviews the decoded change and touches before it signs. (no vector: the coordinator implements this, and the corpus holds no activity log)

From v0.2.1 a closure whose signatures verify and fall short of its need (signin.md, "Checking a closure", step 8) is a candidate closure, on the same pattern, and it follows this paragraph and no other rule of "Candidate documents". A coordinator MUST hold at most 1 live candidate closure for a tenant, MUST merge a later upload of the same bytes into it as the paragraph on uploads in "The `OwnerService` service" says, under the trusted keys of step 7, and MUST refuse an upload of a different closure while one is live with the Connect code `already_exists`, until the first's `exp` passes. (no vector: the coordinator implements this) A candidate closure ends at its `exp` and at any head move of the tenant's policy, whatever path makes it, and only `GetClosure` reads it. Its store, and a merge that adds a signer and leaves it short of its need, write `ACTIVITY_KIND_CANDIDATE_STORED` with the `subject` `closure`, so the owner's other devices see it with no new kind.

### Closing an account

`PostClosure` and `GetClosure` are v0.2.1. `PostClosure` uploads a closure (signin.md, "The account closure document") under a call token of an admin key ("Who may call OwnerService"), and a coordinator MUST check it by "Checking a closure", for the tenant of the call. (no vector: the coordinator implements this, and the corpus holds no closure) An upload whose signatures meet the need closes the account by "What a closure deletes" and answers `UPLOAD_VERDICT_STORED` with `deleted` true, an upload that falls short answers `UPLOAD_VERDICT_STORED` when it stores the candidate or its merge adds a signer and `UPLOAD_VERDICT_DUPLICATE` when it adds none, with `deleted` false, and a refused upload answers `UPLOAD_VERDICT_REFUSED` with the refusal that "The `Refusal` enum" maps the step's reason to, `deleted` false, and stores nothing. A merge that meets the need closes the account as an upload with the full need does. `deleted` is true exactly when the tenant is gone, which is the answer that the closing device acts on.

A device whose answer was lost sends the same entry again, and its keys are gone with the tenant, so it can't sign a call token. A coordinator MUST take every `PostClosure` through these steps, in this order, and the first step that answers the call ends it. (no vector: the coordinator implements this, and the corpus holds no closure)

1. **Rate.** It counts the call against its source with the limiter that it applies to its other calls that carry no token, before it reads the body. A source over its rate is `resource_exhausted`. A call whose source it has no room left to track is not refused at this step, and past the sources that it tracks the call is bounded by the 1 indexed read of step 3 and, when that read finds no row, by the token of step 4, as the host join paragraph above bounds its own calls ("Who may call OwnerService").
2. **Read.** It reads the request under its cap and validates it. Otherwise the Connect code of the cap or of the validation.
3. **A repeat.** When a row of its closures ("What a closure deletes") holds the SHA-256 of the closure document and the document's `exp` has not passed, it answers `UPLOAD_VERDICT_DUPLICATE` with `deleted` true, with no token checked. A token sent on such a call, in either header, is ignored, and so is the `Tlmaccess-Tenant` header.
4. **The token.** Any other call takes the call token of an admin key above, and the coordinator checks the closure as the paragraph above says.

A coordinator MUST make step 3 once more for a `PostClosure` that is still unanswered when another call closes the tenant, once that closure has committed, and answer it by step 3 when the hash matches, so that 2 devices that upload 1 closure at once both learn that it applied. (no vector: the coordinator implements this, and the corpus holds no closure) A different closure that also met the need and lost that race matches no row, so it gets what a call for an unknown tenant gets (signin.md, "What a closure deletes"), and its device, which holds no answer that the tenant is gone, erases nothing by itself (signin.md, "What the owner's devices do"). The document is its own authentication at step 3, because its signatures met the need within its 300 seconds, and the answer says only that this closure happened, to a caller that already holds it.

`GetClosure` returns the tenant's live candidate closure exactly as it was uploaded and merged, and none when the tenant holds none, under a read token, as every `NO_SIDE_EFFECTS` procedure takes one. A device MUST verify a fetched closure by "Checking a closure" under its own verified head and show it in full, as "Signing a closure" says, before it adds a signature. (no vector: the device's behaviour, which no corpus case holds)

### Owner changes

Owner changes are v0.2. An owner change is a change to the tenant's policy that a console session asks the owner's devices to make (signin.md, "Checking a token"). It is the second kind of request that `ListRequests` and `GetRequest` give, beside an agent's request ("The `ListedRequest` message"), and it grants nothing: the policy changes only when an owner device builds the change from its own verified head, signs it and publishes it, and the coordinator's word decides nothing. An owner change gives or takes only routine grants (`policydoc.md`, "The grant object").

Only a console session of the tenant that a device-signed console token made (signin.md, "Checking a token") posts an owner change, through the coordinator's own service, so no procedure of `OwnerService` posts one, and every posting has an admin key to give as its `session_key`. A coordinator MUST store only an owner change that passes the `OwnerChange` check of "OwnerService validation", with an `id` that it draws at random and that no other owner change of the tenant holds, its own clock as `ts`, and as `session_key` the fingerprint of the admin key whose token made the posting session. (no vector: the coordinator implements this, and the corpus holds no proto message) It MUST refuse a posting that would give the tenant a 17th owner change that reads `REQUEST_STATE_PENDING`, and count in the step that stores it. (no vector: the coordinator implements this) It MUST also refuse a posting when the tenant has posted 16 owner changes in the last 3,600 seconds, whatever became of them, so that a session that posts and denies in a loop writes at most 32 activity rows an hour. (no vector: the coordinator implements this) It MUST also refuse a posting of an `OWNER_CHANGE_ACTION_ACCESS_GIVE` that an owner's device would refuse under the tenant's stored policy head because it names what the head lacks (the paragraph on building a change below), with an answer that names which name it lacks, so that such a give never waits. It MUST NOT refuse a posting of another action for a name that the head lacks, because a removal or a take of what the head lacks is held at once, and a change of the CA host names no agent, role or host. (no vector: the coordinator implements this, and the corpus holds no proto message) A posting writes `ACTIVITY_KIND_OWNER_CHANGE_POSTED` with the actor `console`, and its `subject` is the change's `id`.

`REQUEST_STATE_EXPIRED` is derived when an owner change is read, and never stored. An owner change is held for good once a policy head of the tenant held it, as the list below defines it, at a time when the change had been posted, had no stored denial and was not expired. That head may have been stored before the change was posted, or have become the head afterwards by any path that moves the tenant's policy head ("Candidate documents"). A coordinator MUST read an owner change that is held for good as `REQUEST_STATE_APPROVED` at every later read, whatever a later head holds. (no vector: the coordinator implements this, and the corpus holds no stored copy) So the coordinator stores the approval in the step that moves the head or stores the change, and decides whether the head holds the change on the policy head that is stored when the step runs, as it does for a denial below. A change with a stored denial is never held for good, because a denial is decided on 1 head and a change that reads approved is not denied (`DenyRequest`, below). An owner change is read in this order.

1. `REQUEST_STATE_APPROVED` when it is held for good, or when the tenant's stored policy head holds the change.
2. `REQUEST_STATE_DENIED` when a denial of it is stored.
3. `REQUEST_STATE_EXPIRED` when its `ts` is more than 15 minutes behind the coordinator's clock, which is the window of an agent's request ("The `RequestState` enum").
4. `REQUEST_STATE_PENDING` otherwise.

A head holds an owner change by the change's `action`, as follows. A routine grant counts by the account of the role that it names, as `policydoc.md`, "What a request for access may get", counts it, and "the role's account" below is the `account` of the head's role `as`. A head that has no role `as` holds no give and every take.

- `OWNER_CHANGE_ACTION_AGENT_REMOVE`: the head has no agent named `agent`.
- `OWNER_CHANGE_ACTION_ACCESS_GIVE`: for each entry of `on`, the head has a routine grant whose `who` is `agent`, whose role has the role's account, and which gives the same access (`policydoc.md`, "Grants that give the same access") as a routine grant of its own role with no `command`, the change's `ttl_s` and that entry as its `on`. A device adds such a grant, so a give that another grant already reaches, such as a grant on `*`, stays pending.
- `OWNER_CHANGE_ACTION_ACCESS_TAKE`: the head has no routine grant, whatever its `command`, whose `who` is `agent`, whose role has the role's account, and whose `on` is an entry of `on` or covers a server that an entry of `on` covers, where both cover by `policydoc.md`, "Which servers a target covers". An entry that covers no server yet, such as a tag that no host carries, therefore keeps its take from reading approved while its grant stays to reach the next server that matches.
- `OWNER_CHANGE_ACTION_CA_SERVER`: the head's `ca_host` has a `name` equal byte for byte to the `name` of the change's `ca_host`, because a host name may hold upper case, and a `relay_key` of the same encoding as its `relay_key`.

A coordinator MUST read an owner change by these steps and this list, and MUST decide a change's state and store a denial of it on the same head, so that a change that the stored head holds is never denied. (no vector: the coordinator implements this, and the corpus holds no stored copy) So a change that the head already holds when it is posted reads approved at once, and a change that a head held while it was waiting stays approved when a later head undoes it. That keeps an honest coordinator from listing it again: a give that the owner then took away with a later change would otherwise be waiting again, and its approval on another device would give the access back. A coordinator that lists it anyway can do no more than one that invents a give, which the owner's devices answer as the paragraph on building a change below says. To ask for the change again, a console session posts a new one. A change that expired before any head held it is not held for good, so it reads approved only while a head holds it, and expired again after, and neither state puts it on a device's list.

`DenyRequest` with the `id` of an owner change denies it, under a call token of an admin key or a read key as for an agent's request ("Who may call OwnerService"), with the answers that the paragraph on `ListRequests` and `GetRequest` in "The `OwnerService` service" gives for an agent's request, so a change that reads approved is `REFUSAL_STALE`. A denial of an owner change carries no `note` ("OwnerService validation"). A denial that takes writes `ACTIVITY_KIND_OWNER_CHANGE_DENIED` in place of `ACTIVITY_KIND_REQUEST_DENIED`, naming the key that signed the call token ("The `ActivityKind` enum"). A console session can't call `DenyRequest`, because no console session holds a key that "Who may call OwnerService" accepts. It denies an owner change, or an agent's request, through the coordinator's own service, and a coordinator MUST give that denial the effect and the answers of `DenyRequest` and write its activity kind with the actor `console` and the session as the second paragraph of "The `ActivityKind` enum" names it: the admin key that made a session that a device-signed token made, which is the key that an owner change's `session_key` names, or the `by console session ` detail of a provider or passkey session. (no vector: the coordinator implements this) Apart from a denial, no call closes an owner change, and no publish names one: `ApproveRequest` takes no owner change's `id`, and a publish approves a change only by making the head hold it. (no vector: the coordinator implements this)

An owner's device MUST build an owner change only from its own verified head and the change's fields, and MUST show in its approval the change that it computed, never text from the request. (no vector: the device's behaviour, which no corpus case holds) It MUST refuse, with nothing signed, a change whose fields don't apply to its head. Among them is an `OWNER_CHANGE_ACTION_ACCESS_GIVE` that names what the head lacks, which is a give whose `agent` names no agent of the head, whose `as` names no role of the head, or whose `on` holds an entry that is neither `*` nor a tag and names no host of the head, checked in that order, and the device says which of the 3 it lacks. (no vector: the device's behaviour, which no corpus case holds) It MUST refuse, with nothing signed, an `OWNER_CHANGE_ACTION_ACCESS_TAKE` that removing the grants that its row in "The `OwnerChangeAction` enum" names would not make its head hold, which is a take where a routine grant of `agent` for the role's account, whose `on` is no entry of the change, covers a server that an entry covers, such as a take of 1 host that a grant on `*` or on a tag reaches, and its refusal names that grant. (no vector: the device's behaviour, which no corpus case holds) It publishes the change as it publishes any change. A device MUST decide from its own verified head, by the list above, whether that head already holds a change, and MUST NOT build or sign a change that its head holds. (no vector: the device's behaviour, which no corpus case holds) A device MUST act only on a change that `ListRequests` or `GetRequest` gives as `REQUEST_STATE_PENDING`, and treats a change in any other state as off its list. (no vector: the device's behaviour, which no corpus case holds) So the coordinator's state can take a change off a device's list and never put one on it, and dropping a change only moves toward no, as a denial does ("Who may call OwnerService", on the acts that carry no document).

A reader refuses an unknown field and so an unknown member of a `oneof` ("The JSON encoding"), and an enum number that names no value (the validation rows), so a new field or action of an owner change ships to every coordinator and every device before any console posts it. A new activity kind ships to every device before any coordinator writes it in the same way, because a device refuses a page of `ListActivity` that holds a kind newer than its release, as a device of v0.1 refuses a page that holds `ACTIVITY_KIND_OWNER_CHANGE_POSTED`. So a coordinator writes none of `ACTIVITY_KIND_SESSION_STARTED`, `ACTIVITY_KIND_SESSION_ENDED`, `ACTIVITY_KIND_IDENTITY_BLOCKED` and `ACTIVITY_KIND_IDENTITY_UNBLOCKED` until the release of every owner device holds them. The answers of `ListRequests` and `GetRequest` hold a `ListedRequest` from v0.2, which a device of v0.1 refuses, so the owner's devices move to v0.2 with the coordinator.

### Hosted CA bindings

`BindHostedCA` is newer than v0.2.1 (access#676, access-coordinator#150). The owner's device calls it in a run of hostedca.md, under a call token of the keys of the first paragraph of "Who may call OwnerService", and the coordinator relays it to the hosted CA as a bind job of the vendor tenant ("The CAService schema"). A coordinator whose configuration names no vendor relay key hosts no CA, and MUST answer `BindHostedCA` with `unimplemented`. (no vector: the coordinator implements this)

A coordinator MUST decide a `BindHostedCA` by these steps, in this order, and the first step that answers the call ends it. (no vector: the coordinator implements this, and the corpus holds no proto message)

1. **The head.** The caller's tenant has a stored policy head. Otherwise `failed_precondition`, because a run publishes over a head (hostedca.md, "Where a binding runs").
2. **A kept job.** When it keeps a bind job of the caller's tenant with the request's `nonce`, the call joins that job, as a retry of `RequestCert` joins its ask job: a job with a result answers at once with that result, and a job with none is held as step 4 says. A kept job whose `admin_keys` or `threshold` differ from the request's, the order of the keys included, answers `failed_precondition`, and the call joins nothing.
3. **The cap.** When the tenant has a bind job with no result and another `nonce`, the call is `failed_precondition`. The coordinator MUST count the tenant's bind jobs with no result in the step that makes a job, so that concurrent calls cannot open 2. Otherwise it makes a bind job of the vendor tenant with the request's `admin_keys`, `threshold` and `nonce`, and with the caller's authenticated tenant, which it MUST take from the caller and never from the request.
4. **The hold.** It holds the call for up to 25 seconds, and answers as soon as the hosted CA posts the job's result, with the `binding` exactly as it was posted, or with the `refusal`. A hold that ends with no result is `unavailable`, and the device retries with the same request, which step 2 joins for as long as the job is kept, 330 seconds from when it was made ("The `CAService` service"). A client that sets a timeout MUST make it more than 25 seconds, as for `Fetch`.

A coordinator MUST NOT check, parse or alter a binding beyond the `PostResultRequest` row of "CAService validation", because the owner's device checks it (hostedca.md, "Checking a binding") and the coordinator's word decides nothing. (no vector: the coordinator implements this) A tenant has at most 1 bind job open, and a job ends when the hosted CA answers it, so the hosted CA makes at most 1 key at a time for each tenant, and each key replaces the tenant's pending key and no other. A tenant is the coordinator's word, so what bounds the pending keys in all is hostedca.md's "The pending slot", rule 4.

### The `UploadVerdict` enum

| Value | Number | Meaning |
|---|---|---|
| `UPLOAD_VERDICT_UNSPECIFIED` | 0 | The unset value. A response that holds it is refused. |
| `UPLOAD_VERDICT_STORED` | 1 | The object is new, or the merge of the arrived signatures into the held copy added a signer, or the upload became the kept copy of a record, or the key list of a policy of the chain that was already held added a signer. For a candidate document the verdict is the one that "Candidate documents" gives. |
| `UPLOAD_VERDICT_DUPLICATE` | 2 | The coordinator held the object bytes, and the merge added no signer, or the record did not become the kept copy, or the host key document is the one held. |
| `UPLOAD_VERDICT_REFUSED` | 3 | The upload failed verification or parsing. The refusal says why, and the coordinator keeps nothing. |

### The `Refusal` enum

A value is the name of a refusal in the refusal tables of `bundle.md`, `revocation.md`, `canonical-form.md`, `policydoc.md`, `hostreport.md`, `sshsig.md`, `readauth.md`, `signin.md` or `agentdoc.md`, without the `Err` prefix and in capitals with underscores, so that `NotCanonical` is `REFUSAL_NOT_CANONICAL`. The rows give the table that the name comes from. `Replaced`, `Unsupported`, `DuplicateID`, `Unloadable`, `HeldRefused` and `IDMismatch` are not values, because only a host or a caller of the Go package can give them, and neither are the reasons `KeyLine`, `SignatureCount`, `DuplicateSigner`, `CannotVerify`, `OpenSSHMissing` and `OpenSSHUnsupported` of `sshsig.md`, which no upload can reach as a refusal of its own. A new upload with 2 signatures by 1 key reaches `DuplicateSigner`, and a coordinator answers it with `REFUSAL_QUORUM`, because the repeated signer counts once. A value is added when a later procedure needs one. The meaning of a value is the meaning in its table, except for 3 values in the answer of `Narrow`, which no table covers. `REFUSAL_SCOPE` there means that the scope holds no stored head, that the `ca` is not the `routine_ca` of every stored head in the scope, or that an entry is a serial with no issuance record. `REFUSAL_CAP` there means that the entries need more than 16 records. `REFUSAL_QUORUM` there means that the signer of a narrowing record is no longer the `narrowing_key` of the policy head. `REFUSAL_CAP` in the answer of `PublishPolicy` or `PublishGrants` means that the upload would store a candidate document beyond a cap of "Candidate documents".

| Value | Number | Meaning |
|---|---|---|
| `REFUSAL_UNSPECIFIED` | 0 | The unset value. A response that holds it is refused. |
| `REFUSAL_NOT_CANONICAL` | 1 | `NotCanonical`, in canonical-form.md. |
| `REFUSAL_DUPLICATE_KEY` | 2 | `DuplicateKey`, in canonical-form.md. |
| `REFUSAL_UNKNOWN_FIELD` | 3 | `UnknownField`, in canonical-form.md. |
| `REFUSAL_MISSING_FIELD` | 4 | `MissingField`, in canonical-form.md. |
| `REFUSAL_FIELD_TYPE` | 5 | `FieldType`, in canonical-form.md. |
| `REFUSAL_LIMIT` | 6 | `Limit`, in canonical-form.md and hostreport.md, and a grants document that would take the tenant's heads past 16 MiB (`PublishGrants`). |
| `REFUSAL_UNKNOWN_NAMESPACE` | 7 | `UnknownNamespace`, in bundle.md. |
| `REFUSAL_NAMESPACE` | 8 | `Namespace`, in policydoc.md and sshsig.md. |
| `REFUSAL_NAME` | 9 | `Name`, in bundle.md, revocation.md, policydoc.md and hostreport.md. |
| `REFUSAL_KEY` | 10 | `Key`, in bundle.md, revocation.md, policydoc.md and hostreport.md. |
| `REFUSAL_INVALID` | 11 | `Invalid`, in bundle.md, revocation.md, policydoc.md, hostreport.md and proto.md ("The delegate's certificate" and "The routine certificate"). |
| `REFUSAL_SCOPE` | 12 | `Scope`, in bundle.md, revocation.md, policydoc.md and hostreport.md, and a grants document for a server with no stored host key document (`PublishGrants`). |
| `REFUSAL_QUORUM` | 13 | `Quorum`, in bundle.md, revocation.md and policydoc.md, and a closure of a head that can't close (`CannotClose`, policydoc.md). |
| `REFUSAL_STALE` | 14 | `Stale`, in bundle.md, and a closure that names a head that is not the stored one, names an anchor, or is for a tenant that has no head (`Head`, signin.md). |
| `REFUSAL_CHAIN` | 15 | `Chain`, in bundle.md and policydoc.md. |
| `REFUSAL_STEP` | 16 | `Step`, in bundle.md. |
| `REFUSAL_EXPIRED` | 17 | `Expired`, in policydoc.md. |
| `REFUSAL_CAP` | 18 | `Cap`, in revocation.md. |
| `REFUSAL_NOT_NEWER` | 19 | `NotNewer`, in hostreport.md. |
| `REFUSAL_ARMOR` | 20 | `Armor`, in sshsig.md. |
| `REFUSAL_FORMAT` | 21 | `Format`, in sshsig.md. |
| `REFUSAL_HASH_ALGORITHM` | 22 | `HashAlgorithm`, in sshsig.md. |
| `REFUSAL_SIGNATURE_ALGORITHM` | 23 | `SignatureAlgorithm`, in sshsig.md. |
| `REFUSAL_UNTRUSTED_KEY` | 24 | `UntrustedKey`, in sshsig.md and proto.md ("The delegate's certificate" and "The routine certificate"). |
| `REFUSAL_BAD_SIGNATURE` | 25 | `BadSignature`, in sshsig.md. |
| `REFUSAL_USER_PRESENCE` | 26 | `UserPresence`, in sshsig.md. |
| `REFUSAL_OPENSSH_REFUSED` | 27 | `OpenSSHRefused`, in sshsig.md. |
| `REFUSAL_WINDOW` | 28 | `Window`, in agentdoc.md. |
| `REFUSAL_RELEASED` | 29 | `Released`, in proto.md ("CAService refusals"). |
| `REFUSAL_REVOKED` | 30 | `Revoked`, in proto.md ("CAService refusals"). |
| `REFUSAL_METHOD` | 31 | `Method`, in signin.md. v0.2.1. |
| `REFUSAL_SPENT` | 32 | `Spent`, in signin.md. v0.2.1. |

`REFUSAL_RELEASED` (29) and `REFUSAL_REVOKED` (30) appear only in `PostResultRequest`. A coordinator MUST NOT send either in any other message, because an older owner client that met one in a `NarrowResponse` or an upload refusal would fail on the name it does not know, and the checks of every response of `OwnerService`, `ApproverService` and `AgentService` refuse both. (no vector: the corpus holds no proto message, and pkg/proto/owner/v1's tests have 1 row for each of the 2 checks)

A coordinator MUST answer a refusal of signin.md's method change or closure, in `ApplyMethodChange` and `PostClosure`, with these values, and with no other. (no vector: the coordinator implements this, and the corpus holds no method change or closure) `Malformed` is the value of the decoder's own refusal (`REFUSAL_NOT_CANONICAL` to `REFUSAL_LIMIT`) when the decoder gives one, and `REFUSAL_INVALID` otherwise. `Audience` is `REFUSAL_SCOPE`, `Expired` is `REFUSAL_EXPIRED`, `NotYetValid` is `REFUSAL_WINDOW`, `Method` is `REFUSAL_METHOD`, `Spent` is `REFUSAL_SPENT`, `Head` is `REFUSAL_STALE` and `CannotClose` is `REFUSAL_QUORUM`. A reason of `sshsig.md` is its own value, `DuplicateSigner` is `REFUSAL_QUORUM` as for any upload, and a check with no verdict fails the call with `unavailable`, as for `SignUp`. Only devices of v0.2.1 call `ApplyMethodChange` and `PostClosure`, so no older reader meets `REFUSAL_METHOD` or `REFUSAL_SPENT`.

### The `HostState` enum

| Value | Number | Meaning |
|---|---|---|
| `HOST_STATE_UNSPECIFIED` | 0 | The unset value. A response that holds it is refused. |
| `HOST_STATE_FRESH` | 1 | The host's last report is recent and names a document of the stored chain. |
| `HOST_STATE_STALE` | 2 | The host's last report is older than the coordinator's freshness window. |
| `HOST_STATE_OFF_CHAIN` | 3 | The host's last report named a document outside the stored chain. |
| `HOST_STATE_NEVER_REPORTED` | 4 | The host is enrolled and has sent no report. |

### The `ActivityKind` enum

Each kind of the activity log has 1 value, named from it by replacing the dot with an underscore, except that the `revoke` of the log is `ACTIVITY_KIND_RECORDS_POSTED` and `ACTIVITY_KIND_NARROWED`, because the two are different acts of different keys. `ACTIVITY_KIND_INVITE_CREATED`, `ACTIVITY_KIND_INVITE_CANCELLED` and `ACTIVITY_KIND_CANDIDATE_STORED` are not in the log's list, which has no kind for a change. An invite's approval is derived when it is read and writes no kind of its own, because the publish that approves it is `ACTIVITY_KIND_POLICY_PUBLISHED`. The kind `grants.published`, which is `ACTIVITY_KIND_GRANTS_PUBLISHED`, is a coordinator addition to the log's list, and it means that a grants document became the head of its server's documents, or that `Cosign` stored a delegated grants document, whether short of its quorum or off the path that the recovery rule above gives. A coordinator MUST write it for every grants document that becomes a head and for every delegated grants document that `Cosign` stores, once for each document. A policy document that becomes the head writes `ACTIVITY_KIND_POLICY_PUBLISHED` in the same way, and so does each upload that adds a signer to the policy head or to its key list, and a candidate document writes `ACTIVITY_KIND_CANDIDATE_STORED` as "Candidate documents" says. (no vector: the coordinator implements this, and the corpus holds no activity log) The kinds `owner_change.posted` and `owner_change.denied` are coordinator additions to the log's list from v0.2, as `grants.published` is, and "Owner changes" says when each is written and how a new kind ships to devices. The kinds `session.started`, `session.ended`, `identity.blocked` and `identity.unblocked` are coordinator additions from v0.2.1 in the same way, and this table is their 1 owner: signin.md, "What a session may do", and "Join requests" say when each is written.

A row below that names a key gives that key in the event's `detail`, which starts with `by ` and the key's fingerprint, the 50 bytes of `readauth.md`'s "The key fingerprint", followed by `, ` and the row's other parts when it has any. A coordinator MUST NOT cut a `detail` to fit the event's length before the end of that fingerprint. The `actor` of such a row is `owner` for a call that an owner's key signed, and `console` for a console session's act. The key of a console session's act is the admin key that made the session when a device-signed token made it (signin.md, "Checking a token"), and a session that a provider sign-in or a passkey made has no key, so the `detail` of its act starts `by console session `, then names the session's method, 1 space and its public ID, and never `by SHA256:` (signin.md, "What a session may do"). (no vector: the coordinator writes the log, which the corpus does not hold)

| Value | Number | Meaning |
|---|---|---|
| `ACTIVITY_KIND_UNSPECIFIED` | 0 | The unset value. A response that holds it is refused. |
| `ACTIVITY_KIND_POLICY_PUBLISHED` | 1 | A policy document became the head, or an upload added a signer to the policy head or to its key list. |
| `ACTIVITY_KIND_GRANTS_PUBLISHED` | 2 | A grants document became the head of its server's documents, an upload added a signer to a grants document that the coordinator already stores, or, from v0.2, `Cosign` stored a delegated grants document. |
| `ACTIVITY_KIND_RECORDS_POSTED` | 3 | Revocation records were stored. |
| `ACTIVITY_KIND_NARROWED` | 4 | The coordinator signed narrowing records. |
| `ACTIVITY_KIND_HOST_ENROLLED` | 5 | A host was enrolled. |
| `ACTIVITY_KIND_LOGIN` | 6 | A host reported a login. v0.2, with login reports (hostreport.md, "The login report"). |
| `ACTIVITY_KIND_REQUEST_CREATED` | 7 | An access request was created. |
| `ACTIVITY_KIND_REQUEST_APPROVED` | 8 | An access request was approved, naming the key that signed the call. |
| `ACTIVITY_KIND_BREAKGLASS_APPROVED` | 9 | A break-glass request was approved, in place of `ACTIVITY_KIND_REQUEST_APPROVED` and naming the same key. A break-glass request has no command, and its account reaches root on its host (policydoc.md, "What a delegate may sign") under the head that the approval was checked under, so its certificate opens a root shell. |
| `ACTIVITY_KIND_REQUEST_DENIED` | 10 | An access request was denied, naming the key that signed the call, or from v0.2 a console session, as the second paragraph says ("Owner changes"). |
| `ACTIVITY_KIND_KEYS_CHANGED` | 11 | The admin keys or the threshold of a policy changed. |
| `ACTIVITY_KIND_INVITE_CREATED` | 12 | An invite was stored. |
| `ACTIVITY_KIND_INVITE_CANCELLED` | 13 | An invite was cancelled, naming the key that signed the call, and then `invite` and the invite's ID, and `reason` and the reason. |
| `ACTIVITY_KIND_CANDIDATE_STORED` | 14 | A candidate was stored, or a merge added a signer to the document or to its key list and left it short of its quorum. A completing merge writes only `ACTIVITY_KIND_POLICY_PUBLISHED` or `ACTIVITY_KIND_GRANTS_PUBLISHED`. The `subject` names the document, as `policy v7` or `grants v4 of web1`. |
| `ACTIVITY_KIND_CERT_ISSUED` | 15 | A routine certificate that the routine CA issued through the coordinator. It is the owner's view of the `cert.issued` row of the audit log (auditlog.md, "cert.issued"), and its `actor` is the agent's name. Its `subject` is `cert` and the certificate's serial in decimal, as `cert 42`, in the form of `policy v3`. Its `clear` holds the members of that row. A coordinator MUST return it only to a `ListActivity` whose `kinds` names `ACTIVITY_KIND_CERT_ISSUED`, and an empty `kinds` does not select it, because a list of every kind shows the owner's own events, which a row for each routine certificate would bury. (no vector: the coordinator implements this) |
| `ACTIVITY_KIND_OWNER_CHANGE_POSTED` | 16 | A console session posted an owner change, with the actor `console` and the change's `id` as the `subject`. v0.2 ("Owner changes"). |
| `ACTIVITY_KIND_OWNER_CHANGE_DENIED` | 17 | An owner change was denied, with the change's `id` as the `subject`, naming the key that signed the call or a console session, as the second paragraph says. v0.2 ("Owner changes"). |
| `ACTIVITY_KIND_SESSION_STARTED` | 18 | A provider or passkey sign-in opened a console session. The `actor` is `console` and the `subject` is the session's public ID. The `detail` is the method, `apple`, `github`, `google` or `passkey`, then 1 space and its display identity, which is the email, `@` and the GitHub login, or the passkey's label, by the grammars of `JoinIdentity` and with the omission rule of signin.md, "The method change object", left out with its space when the rule leaves none, then `, method ` and the method's ID (signin.md, "Terms"). It is at most 302 bytes, for an email of 254. A device-signed sign-in writes none. v0.2.1. |
| `ACTIVITY_KIND_SESSION_ENDED` | 19 | A session that a device-signed token made ended another console session of the tenant. The `actor` is `console` and the `subject` is the ended session's public ID. The `detail` is `by `, the fingerprint of the admin key that made the ending session, `, session ` and the ending session's public ID, which is 63 bytes and that ID. A session's end of itself writes none (signin.md, "What a session may do"). v0.2.1. |
| `ACTIVITY_KIND_IDENTITY_BLOCKED` | 20 | `BlockJoinIdentity` blocked a sign-in identity. The `actor` is `owner` and the `subject` is `method ` and the method's ID. The `detail` is `by `, the fingerprint of the key that signed the call, `, ` and the method and its display identity as row 18 writes them, at most 316 bytes. v0.2.1 ("Join requests"). |
| `ACTIVITY_KIND_IDENTITY_UNBLOCKED` | 21 | `LiftJoinBlock` lifted a block. The `actor` is `owner`, the `subject` is as row 20's, and the `detail` is `by ` and the fingerprint of the admin key that signed the call. v0.2.1 ("Join requests"). |

### The `RequestState` enum

`REQUEST_STATE_EXPIRED` is derived from the `ts` of the request document and the coordinator's clock when the request is read. A request with no approval or denial is expired when its `ts` is more than 15 minutes behind the coordinator's clock, read in whole seconds as agentdoc.md's clock window reads it. An owner change has these states too, read as "Owner changes" says, which gives each its meaning for an owner change.

| Value | Number | Meaning |
|---|---|---|
| `REQUEST_STATE_UNSPECIFIED` | 0 | The unset value. A message that holds it is refused. |
| `REQUEST_STATE_PENDING` | 1 | No approval or denial is stored, and the request is not expired. |
| `REQUEST_STATE_APPROVED` | 2 | A certificate is stored for the request. |
| `REQUEST_STATE_DENIED` | 3 | The owner denied the request. |
| `REQUEST_STATE_EXPIRED` | 4 | The request is older than 15 minutes and has no approval or denial. |

### The `OwnerChangeAction` enum

v0.2. What an owner change does ("Owner changes"). Every owner change carries `id`, `ts`, `state`, `action` and `session_key`, and beside them exactly the fields that its action's row names. There is no action that adds an agent, because adding one needs its join token and a code typed on an owner device (agentdoc.md, pairing.md).

| Value | Number | Meaning |
|---|---|---|
| `OWNER_CHANGE_ACTION_UNSPECIFIED` | 0 | The unset value. A message that holds it is refused. |
| `OWNER_CHANGE_ACTION_AGENT_REMOVE` | 1 | Removes the agent `agent` from the policy. It carries `agent`. |
| `OWNER_CHANGE_ACTION_ACCESS_GIVE` | 2 | Gives the agent `agent` a routine grant with the role `as` on each entry of `on`, with no `command`, and with `ttl_s` when the change carries it. It carries `agent`, `as` and `on`, and may carry `ttl_s`. |
| `OWNER_CHANGE_ACTION_ACCESS_TAKE` | 3 | Takes away each routine grant of the agent `agent`, whatever its `command`, whose role has the account of the role `as` and whose `on` is an entry of `on`. It carries `agent`, `as` and `on`. |
| `OWNER_CHANGE_ACTION_CA_SERVER` | 4 | Names `ca_host` as the policy's `ca_host`, the machine that runs the routine CA. It carries `ca_host`. |

### The `InviteState` enum

| Value | Number | Meaning |
|---|---|---|
| `INVITE_STATE_UNSPECIFIED` | 0 | The unset value. A message that holds it is refused. |
| `INVITE_STATE_OPEN` | 1 | The owner created the invite and no agent has joined. The only state in which a join is stored. |
| `INVITE_STATE_JOINED` | 2 | A join document is stored, and the owner has not published the agent's key. A second join with other bytes and an invite-key signature that verifies over them moves it to `INVITE_STATE_CANCELLED`. |
| `INVITE_STATE_APPROVED` | 3 | The owner's published policy holds the agent's key. This state is not final, because it is read from the head each time, and `GetInvite` of either service answers it. It is derived when the invite is read, as the rules of the invite procedures of `OwnerService` say. |
| `INVITE_STATE_CANCELLED` | 4 | The owner cancelled the invite, or a second use of its join token did. This state is final, and `GetInvite` of either service answers it. |
| `INVITE_STATE_EXPIRED` | 5 | The invite's life ended, and the invite is not approved. This state is not final, because an expired invite whose agent the head comes to hold reads `INVITE_STATE_APPROVED`. The invite key stops working at the expiry time, so no call of `AgentService` answers it, and the invite reads of `OwnerService` do until the coordinator drops the invite. |

### The `JoinRequestState` enum

v0.2 (access#895). The states are read in the order that "Join requests" gives.

| Value | Number | Meaning |
|---|---|---|
| `JOIN_REQUEST_STATE_UNSPECIFIED` | 0 | The unset value. A message that holds it is refused. |
| `JOIN_REQUEST_STATE_OPEN` | 1 | The request is stored and no owner device has answered it. |
| `JOIN_REQUEST_STATE_ANSWERED` | 2 | An owner device's answer is stored, and the new device has not revealed. |
| `JOIN_REQUEST_STATE_REVEALED` | 3 | The new device's reveal is stored. |
| `JOIN_REQUEST_STATE_APPROVED` | 4 | The policy head holds the request's key. It is derived when the request is read, and it is not final, because a head that drops the key reads another state. |
| `JOIN_REQUEST_STATE_CANCELLED` | 5 | An owner device cancelled the request. This state is final. |
| `JOIN_REQUEST_STATE_EXPIRED` | 6 | The run's 600 seconds after the request's `ts` have passed, and the request is not approved. It is derived when the request is read. |

### The `HostJoinState` enum

v0.2 (access#395). The states of a host join record, read in the order that "Host joins" gives. Every state but `HOST_JOIN_STATE_EXPIRED` is stored, and a stored `HOST_JOIN_STATE_CLAIMED` whose claim has lapsed reads `HOST_JOIN_STATE_WAITING`.

| Value | Number | Meaning |
|---|---|---|
| `HOST_JOIN_STATE_UNSPECIFIED` | 0 | The unset value. A message that holds it is refused. |
| `HOST_JOIN_STATE_WAITING` | 1 | The server has registered message 1, and no tenant holds a claim. |
| `HOST_JOIN_STATE_CLAIMED` | 2 | A tenant has claimed the record in the last 300 seconds and has not answered. |
| `HOST_JOIN_STATE_ANSWERED` | 3 | The claiming tenant's message 2 is stored, and the server has not confirmed. |
| `HOST_JOIN_STATE_CONFIRMED` | 4 | The server's Ta is stored. |
| `HOST_JOIN_STATE_REFUSED` | 5 | The server refused the answer. This state is final. |
| `HOST_JOIN_STATE_CANCELLED` | 6 | The claiming tenant cancelled the join. This state is final. |
| `HOST_JOIN_STATE_EXPIRED` | 7 | The record was not confirmed within 900 seconds of its registration, or was confirmed more than 7 days ago. It is derived when the record is read, and it is final. |

### The `HostJoinClaim` enum

v0.2 (access#395). What a `ClaimHostJoin` found, by steps 3 to 6 of "Host joins".

| Value | Number | Meaning |
|---|---|---|
| `HOST_JOIN_CLAIM_UNSPECIFIED` | 0 | The unset value. A message that holds it is refused. |
| `HOST_JOIN_CLAIM_CLAIMED` | 1 | The caller's tenant holds the claim, and the answer carries message 1. |
| `HOST_JOIN_CLAIM_IN_USE` | 2 | Another tenant holds a claim on the record. |
| `HOST_JOIN_CLAIM_USED` | 3 | A tenant has answered the record. |
| `HOST_JOIN_CLAIM_TOO_MANY_JOINS` | 4 | The caller's tenant holds its cap of claimed records that have not ended, so the account has too many joins waiting. |
| `HOST_JOIN_CLAIM_CLAIMED_TWICE` | 5 | The caller's tenant has claimed the record 2 times already, which is the most that 1 tenant may. |

### The `AccessRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request` | `request` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The request document exactly as the agent signed it, in the namespace `tlmaccess-agent-request`. The payload is at most 2,048 bytes. |
| `state` | `state` | `RequestState` | 2 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The coordinator's word on where the request stands. |
| `cert` | `cert` | `bytes` | 3 | Member of the `approval` oneof. Set when the state is `REQUEST_STATE_APPROVED`, and only then. | The certificate as its signer made it, 1 to 4,096 bytes. |
| `denied_note` | `deniedNote` | `string` | 4 | Member of the `approval` oneof. Set only when the state is `REQUEST_STATE_DENIED`. | The reason that the owner gave to `DenyRequest`, 1 to 500 bytes of printable ASCII. A denial is not signed, so this is the coordinator's word, and a reader shows it as quoted text. |

`AccessRequest` has no `id`, because the request document holds it. A reader MUST verify the request document under the agent's key in its own copy of the policy and read the `id` from it. An agent MUST verify a certificate against the signed policy before it writes the certificate anywhere. An admin key or a key of a delegation that covers the request MUST have signed it. When a delegation's key signed it, the checks of "The delegate's certificate" MUST hold. When an admin key signed it, the checks of the owner's certificate MUST hold. Those checks hold the certificate's issue time to the 15 minutes before the agent's clock, so an agent that reads an approved certificate later than that refuses it and asks again, although the certificate has not ended. The owner's check requires an admin key of the policy head, compared by exact encoding, and then runs the same checks on the certificate itself as the delegate's check does. The owner's check also refuses with `Scope` a lifetime over 86,400 seconds and a time of issue at or after the head's `expires`. The scope checks of `policydoc.md` and a delegation's grants line do not apply, because the owner's authority is the policy's own. (no vector: the check needs the policy and the certificate, and the reference checks are `approval.CheckDelegateCert` and `approval.CheckOwnerCert`)

### The `PublishPolicyRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `policy` | `policy` | `Entry` | 1 | Message field with presence. Absent is refused as an entry with no object. | The policy document and its signatures. The object is at most 4,194,304 bytes. |
| `keylist` | `keylist` | `Entry` | 2 | Message field with presence. Absent is refused as an entry with no object. | The key list of the policy and its signatures, in the namespace `tlmaccess-keylist`, which the same admin keys sign. The object is at most 73,728 bytes. |

### The `PublishPolicyResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the upload was refused. |
| `version` | `version` | `optional uint64` | 3 | Explicit presence. Set when the verdict is not `UPLOAD_VERDICT_REFUSED` and only then. | The version of the policy document, from 1 to 2^53-1. |
| `keylist_refused` | `keylistRefused` | `bool` | 4 | No presence. Absent and false are the same, which is a refusal of the policy or no refusal. | True when the refusal is of the key list. It is set only when the verdict is `UPLOAD_VERDICT_REFUSED`. |

### The `GetPolicyRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `version` | `version` | `optional uint64` | 1 | Explicit presence. Absent means the head, or the document of `hash`. Present and 0 is refused. | The version to return, from 1 to 2^53-1. It is not sent with `hash`. |
| `hash` | `hash` | `optional string` | 2 | Explicit presence. Absent means the head, or the version. Present and empty is refused. | The hash of a document of the chain or of a live candidate, as `sha256:` and 64 lower-case hexadecimal digits. It is not sent with `version`. |

### The `GetPolicyResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `policy` | `policy` | `Entry` | 1 | Message field with presence. Absent is refused as an entry with no object. | The stored policy document and its signatures. |

### The `PublishGrantsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `grants` | `grants` | `Entry` | 1 | Message field with presence. Absent is refused as an entry with no object. | The grants document and its signatures. The object is at most 4,194,304 bytes. |

### The `PublishGrantsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the upload was refused. |
| `hash` | `hash` | `optional string` | 3 | Explicit presence. Set when the verdict is not `UPLOAD_VERDICT_REFUSED` and only then. | The hash of the grants document, as `sha256:` and 64 lower-case hexadecimal digits. |

### The `GetGrantsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `server` | `server` | `string` | 1 | No presence. Absent and empty are the same, and an empty server is refused. | The server, as a host name. |
| `hash` | `hash` | `optional string` | 2 | Explicit presence. Absent means the head. Present and empty is refused. | The hash of a stored document or of a live candidate, as `sha256:` and 64 lower-case hexadecimal digits. It is not sent with `if_not`. |
| `if_not` | `ifNot` | `optional string` | 3 | Explicit presence. Absent means no condition. Present and empty is refused. | A hash in the same form. When the head has it, the answer holds no document. |

### The `GetGrantsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `grants` | `grants` | `Entry` | 1 | Message field with presence. Unset is legal, because the response alone cannot say whether the request had `if_not`. | The stored grants document, unset only when the request had `if_not` and the head has that hash. |

### The `OwnerServicePostRecordsRequest` message

The name has the service in it because this file describes each message under a heading of its short name, and `HostSyncService` has a `PostRecordsRequest`.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `entries` | `entries` | `repeated Entry` | 1 | Repeated. Absent is an empty list, which is refused. | Owner and agent revocation records, 1 to 16 per call. The object of each is at most 65,536 bytes. |

### The `RecordResult` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision on this record. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why this record was refused. |

### The `OwnerServicePostRecordsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `results` | `results` | `repeated RecordResult` | 1 | Repeated. Absent is an empty list, which is refused. | 1 result for each uploaded record, in the order of the request, so there are 1 to 16. |

A coordinator MUST send exactly 1 result for each record of the request, and a client MUST compare the number of results with the number of records it sent, as for `PostRecordsResponse` above. (no vector: the check needs the request that goes with the response)

### The `ListRecordsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `after` | `after` | `optional string` | 1 | Explicit presence. Absent means the first page. Present and empty is refused. | The `next` of the previous page, an opaque cursor of 1 to 128 printable ASCII characters. |
| `server` | `server` | `optional string` | 2 | Explicit presence. Absent means every server. Present and empty is refused. | A host name that limits the page to the records of 1 server, which are those of scope `tenant` and of scope `server:` followed by that name. |

### The `ListRecordsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `entries` | `entries` | `repeated Entry` | 1 | Repeated. Absent is an empty list, which is legal at the end of the list. | Records in ascending ID order. Their encoded lengths total at most 524,288. |
| `next` | `next` | `optional string` | 2 | Explicit presence. Absent means the end of the list. Present and empty is refused. | The cursor for the next page, in the same form as `after`. |

### The `Host` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `name` | `name` | `string` | 1 | No presence. Absent and empty are the same, and an empty name is refused. | The host's name, in the host name grammar. |
| `enrolled_at` | `enrolledAt` | `uint64` | 2 | No presence. Absent and 0 are the same, and a time of 0 is refused. | When the host was first enrolled, in Unix seconds, from 1 to 2^53-1. |
| `state` | `state` | `HostState` | 3 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The host's state, which is advisory. |
| `applied` | `applied` | `optional string` | 4 | Explicit presence. Absent means the host never reported. | The hash of the grants document that the host's last report named, as `sha256:` and 64 lower-case hexadecimal digits. |

### The `ListHostsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `after` | `after` | `optional string` | 1 | Explicit presence. Absent means the first page. Present and empty is refused. | The `next` of the previous page, in the form of `ListRecordsRequest.after`. |
| `limit` | `limit` | `uint32` | 2 | No presence. Absent and 0 are the same, and a limit of 0 is refused. | The most hosts in the page, from 1 to 1,000. |

### The `ListHostsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `hosts` | `hosts` | `repeated Host` | 1 | Repeated. Absent is an empty list, which is legal. | The hosts of the page. |
| `next` | `next` | `optional string` | 2 | Explicit presence. Absent means the end of the list. Present and empty is refused. | The cursor for the next page. |

### The `GetCoordinatorKeysRequest` message

`GetCoordinatorKeysRequest` has no fields, so it is written `{}`, and it always passes the request check.

### The `GetCoordinatorKeysResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `sync_keys` | `syncKeys` | `repeated string` | 1 | Repeated. Absent is an empty list. | The current sync keys, at most 4, each an `ecdsa-sha2-nistp384` key line. |
| `next_sync_key` | `nextSyncKey` | `optional string` | 2 | Explicit presence. Absent means there is none. | The sync key that follows the current ones, an `ecdsa-sha2-nistp384` key line. |
| `narrowing_key` | `narrowingKey` | `optional string` | 3 | Explicit presence. Absent means the coordinator has none. | The key line of the narrowing key. |
| `audit_head_keys` | `auditHeadKeys` | `repeated string` | 4 | Repeated. Absent is an empty list. | The current audit-head key and every earlier one, as key lines. |

### The `ActivityEvent` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `at` | `at` | `uint64` | 1 | No presence. Absent and 0 are the same, and a time of 0 is refused. | When the event happened, in Unix seconds, from 1 to 2^53-1. |
| `kind` | `kind` | `ActivityKind` | 2 | No presence. Absent and unspecified are the same, and an unspecified kind is refused. | What the event records. |
| `actor` | `actor` | `string` | 3 | No presence. Absent and empty are the same, and an empty actor is refused. | An agent name, `owner`, `console`, the key ID of a login's certificate, or `delegation/` and a delegation ID for an act of a delegation's key, a host's delegation included. Printable ASCII. |
| `subject` | `subject` | `string` | 4 | No presence. Absent and empty are the same, and an empty subject is refused. | What the event was done to, such as `account@host` or `policy v3`. Printable ASCII. |
| `detail` | `detail` | `optional string` | 5 | Explicit presence. Absent means there is none. Present and empty is refused. | Short text, printable ASCII. A kind that names a key starts it as "The `ActivityKind` enum" says. |
| `clear` | `clear` | `map<string, string>` | 6 | Map. Absent and empty are the same, and an event of a kind that has no cleartext members has none. | The cleartext members of the audit-log row that the event shows (auditlog.md, "The cleartext members of each kind"). It is present only on a kind that the section lists, which is `ACTIVITY_KIND_CERT_ISSUED` alone, and it holds exactly that kind's members, `ca`, `cert`, `cert_fp`, `key_id`, `serial`, `valid_after` and `valid_before`, each within the limits of the table of `cert.issued` there. |

The length of an event is 128 plus twice the length of its `actor`, `subject` and `detail` together, in bytes, and when `clear` is not empty, 16 plus, for each member, 8 and twice the length of its name and value together. It is an upper bound on the JSON encoding of the event, because a quote or a backslash takes 2 bytes. It is at most 4,096. (no vector: pkg/proto/wire's tests check that the count is never below the encoding)

### The `ListActivityRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `after` | `after` | `optional string` | 1 | Explicit presence. Absent means the first page. Present and empty is refused. | The `next` of the previous page, in the form of `ListRecordsRequest.after`. |
| `kinds` | `kinds` | `repeated ActivityKind` | 2 | Repeated. Absent is an empty list, which means every kind except `ACTIVITY_KIND_CERT_ISSUED`, which only a list that names it selects. | The kinds to return, at most 32, each a known value other than unspecified. |
| `limit` | `limit` | `uint32` | 3 | No presence. Absent and 0 are the same, and a limit of 0 is refused. | The most events in the page, from 1 to 1,000. |

### The `ListActivityResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `events` | `events` | `repeated ActivityEvent` | 1 | Repeated. Absent is an empty list, which is legal at the end of the list. | The events of the page, newest first. Their lengths total at most 524,288. |
| `next` | `next` | `optional string` | 2 | Explicit presence. Absent means the end of the list. Present and empty is refused. | The cursor for the next page. |

### The `NarrowLine` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `principal` | `principal` | `string` | 1 | No presence. Absent and empty are the same, and an empty principal is refused. | An `account@host` principal whose account is not reserved. |
| `command` | `command` | `string` | 2 | No presence. Absent and empty are the same, and an empty command is refused. | The forced command, printable ASCII with no double quote and no backslash, at most 8,192 bytes. |

### The `NarrowEntry` message

`NarrowEntry` holds exactly 1 member of the `shape` oneof, which is 1 of the narrowing shapes of `revocation.md`. The `ca` of the shape is in the request. A `not_after` is in no shape, because the coordinator takes it from its own issuance records and never from the request.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `serial` | `serial` | `string` | 1 | Member of the `shape` oneof. | The serial of a certificate, a decimal from 1 to 2^64-1 with no sign and no leading zero. |
| `id` | `id` | `string` | 2 | Member of the `shape` oneof. | A certificate key ID, 1 to 128 printable ASCII characters with no space and no `#` (revocation.md, the `id` row). |
| `principal` | `principal` | `string` | 3 | Member of the `shape` oneof. | A principal to remove from every line of the CA. |
| `line` | `line` | `NarrowLine` | 4 | Member of the `shape` oneof. | A principal and a forced command, to remove every line of the CA that gives the principal that command. |

### The `NarrowRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `scope` | `scope` | `string` | 1 | No presence. Absent and empty are the same, and an empty scope is refused. | `tenant` or `server:` followed by a host name. |
| `ca` | `ca` | `string` | 2 | No presence. Absent and empty are the same, and an empty `ca` is refused. | The key line of the CA that every entry names. |
| `ts` | `ts` | `uint64` | 3 | No presence. Absent and 0 are the same, and a `ts` of 0 is refused. | The time of the call, in Unix seconds, from 1 to 2^53-1. The call token's body hash covers it. |
| `entries` | `entries` | `repeated NarrowEntry` | 4 | Repeated. Absent is an empty list, which is refused. | 1 to 1,000 entries. |

### The `NarrowResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `refusal` | `refusal` | `optional Refusal` | 1 | Explicit presence. Set when the coordinator signed nothing, and then `records` is empty. | Why the call was refused. |
| `records` | `records` | `repeated Entry` | 2 | Repeated. Absent is an empty list, which is refused unless `refusal` is set. | The signed narrowing records, 1 to 16, so that the client can verify them and deliver them by push as well. The object of each is at most 65,536 bytes. |

### The `GetHostReportRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `host` | `host` | `string` | 1 | No presence. Absent and empty are the same, and an empty host is refused. | The host, as a host name. |

### The `GetHostReportResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `report` | `report` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The applied-state report exactly as the host signed it, in the namespace `tlmaccess-host-report`. The payload is at most 20,480 bytes. |
| `received_at` | `receivedAt` | `uint64` | 2 | No presence. Absent and 0 are the same, and a time of 0 is refused. | When the coordinator received the report, in Unix seconds, from 1 to 2^53-1. It is advisory. |

### The `PutHostKeyRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `key_doc` | `keyDoc` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The host key document and the owner's signature over it. The payload is at most 2,048 bytes. |

### The `PutHostKeyResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the document was refused. |

### The `GetHostKeyRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `host` | `host` | `string` | 1 | No presence. Absent and empty are the same, and an empty host is refused. | The host, as a host name. |

### The `GetHostKeyResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `key_doc` | `keyDoc` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The host key document exactly as the owner signed it, in the namespace `tlmaccess-host-key`. The payload is at most 2,048 bytes. |

### The `OwnerServiceListRequestsRequest` message

The name has the service in it for the reason that `AgentServiceGetPolicyRequest` has.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `after` | `after` | `optional string` | 1 | Explicit presence. Absent means the first page. Present and empty is refused. | The `next` of the previous page, in the form of `ListRecordsRequest.after`. |
| `limit` | `limit` | `uint32` | 2 | No presence. Absent and 0 are the same, and a limit of 0 is refused. | The most requests in the page, from 1 to 100. |
| `state` | `state` | `optional RequestState` | 3 | Explicit presence. Absent means the pending requests. Present and unspecified is refused. | The state that the requests of the page are in. |

### The `OwnerServiceListRequestsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `requests` | `requests` | `repeated ListedRequest` | 1 | Repeated. Absent is an empty list, which is legal at the end of the list. | The requests of the page, of both kinds, newest first, at most 100. |
| `next` | `next` | `optional string` | 2 | Explicit presence. Absent means the end of the list. Present and empty is refused. | The cursor for the next page. |

### The `OwnerServiceGetRequestRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `id` | `id` | `string` | 1 | No presence. Absent and empty are the same, and an empty `id` is refused. | The `id` of a request of the tenant: 32 lower-case hexadecimal characters for an agent's request, or the `id` of an owner change. |

### The `OwnerServiceGetRequestResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request` | `request` | `ListedRequest` | 1 | Message field with presence. Absent is refused as a request that holds nothing. | The request. |

### The `ListedRequest` message

v0.2. A request of the tenant of either kind, as `ListRequests` and `GetRequest` give it: an agent's request or an owner change ("Owner changes"). It holds exactly 1 member of the `kind` oneof, and a reader refuses one that holds none, and a member that it does not know as it refuses any unknown field ("The JSON encoding").

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `access` | `access` | `AccessRequest` | 1 | Member of the `kind` oneof. | An agent's request. |
| `owner_change` | `ownerChange` | `OwnerChange` | 2 | Member of the `kind` oneof. | An owner change. |

### The `OwnerChange` message

v0.2. An owner change as the coordinator holds it ("Owner changes"). The fields that each action carries are in "The `OwnerChangeAction` enum", and a field that the change's action does not carry is refused, as is a missing one that it carries.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `id` | `id` | `string` | 1 | No presence. Absent and empty are the same, and an empty `id` is refused. | `o-` followed by 32 lower-case hexadecimal characters, which the coordinator draws. |
| `ts` | `ts` | `uint64` | 2 | No presence. Absent and 0 are the same, and a `ts` of 0 is refused. | When the coordinator stored the posting, in Unix seconds by its clock, from 1 to 2^53-1. |
| `state` | `state` | `RequestState` | 3 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The coordinator's word on where the change stands. |
| `action` | `action` | `OwnerChangeAction` | 4 | No presence. Absent and unspecified are the same, and an unspecified action is refused. | What the change does. |
| `agent` | `agent` | `optional string` | 5 | Explicit presence. Set exactly when the action carries it. | The name of an agent, by `policydoc.md`, "The agent object". |
| `as` | `as` | `optional string` | 6 | Explicit presence. Set exactly when the action carries it. | The role of the routine grant, in the `as` of a grant (`policydoc.md`, "The grant object"). |
| `on` | `on` | `repeated string` | 7 | Repeated. Absent is an empty list, which is refused when the action carries `on`. | 1 to 16 entries, no 2 equal, each spelled as the `on` of a grant (`policydoc.md`, "The grant object"). |
| `ttl_s` | `ttlS` | `optional uint32` | 8 | Explicit presence. Absent means that the grant writes no `ttl_s`. Set only when the action carries it. | The `ttl_s` of the routine grant, within the limits of a routine grant's `ttl_s` (`policydoc.md`, "The grant object"). |
| `ca_host` | `caHost` | `OwnerChangeCaHost` | 9 | Message field with presence. Set exactly when the action carries it. | The CA host that the policy is to name. |
| `session_key` | `sessionKey` | `string` | 10 | No presence. Absent and empty are the same, and an empty `session_key` is refused. | The fingerprint of the admin key whose device-signed console token made the posting session (signin.md, "Checking a token"), in the key fingerprint grammar of `readauth.md`. |

### The `OwnerChangeCaHost` message

v0.2. The CA host object of `policydoc.md` ("The CA host object"), as an owner change of `OWNER_CHANGE_ACTION_CA_SERVER` carries it.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `name` | `name` | `string` | 1 | No presence. Absent and empty are the same, and an empty `name` is refused. | The `name` of the CA host, a host name. |
| `relay_key` | `relayKey` | `string` | 2 | No presence. Absent and empty are the same, and an empty `relay_key` is refused. | The `relay_key` of the CA host, a key line. |

### The `ApproveRequestRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `id` | `id` | `string` | 1 | No presence. Absent and empty are the same, and an empty `id` is refused. | The `id` of a pending request, 32 lower-case hexadecimal characters. |
| `cert` | `cert` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty certificate is refused. | The certificate as its signer made it, 1 to 4,096 bytes, signed by an admin key. |

### The `ApproveRequestResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the certificate was refused. |

### The `DenyRequestRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `id` | `id` | `string` | 1 | No presence. Absent and empty are the same, and an empty `id` is refused. | The `id` of a pending request: 32 lower-case hexadecimal characters for an agent's request, or the `id` of an owner change. |
| `note` | `note` | `optional string` | 2 | Explicit presence. Absent means a denial with no reason. Present and empty is refused, and so is a `note` with the `id` of an owner change. | The reason that the agent is shown, 1 to 500 bytes of printable ASCII. |

### The `DenyRequestResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the denial was refused. |

### The `CreateInviteRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `invite` | `invite` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The invite document exactly as the owner's device signed it, an agent invite by an admin key in `tlmaccess-agent-invite` or a device invite by a read key in `tlmaccess-device-invite`. The payload is at most 4,096 bytes from v0.2, and 2,048 before. |
| `seal` | `seal` | `bytes` | 2 | No presence. Absent and empty are the same, which is an invite with no seal. | Each owner device's reveal nonce sealed to that device, as `agentdoc.md`'s "The seal" describes, at most 8,192 bytes. A retry sends the bytes of the first call. |

### The `CreateInviteResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the invite was refused. |
| `invite_id` | `inviteId` | `optional string` | 3 | Explicit presence. Set when the verdict is not `UPLOAD_VERDICT_REFUSED` and only then. | The invite's id, 32 lower-case hexadecimal characters. |
| `state` | `state` | `optional InviteState` | 4 | Explicit presence. Set exactly when `invite_id` is. | The invite's state, which for `UPLOAD_VERDICT_DUPLICATE` is its current one. |

### The `StoredInvite` message

An invite as the coordinator holds it. A reader verifies `invite` under the admin keys of its own verified policy, and verifies `join` as `agentdoc.md` says, and decides nothing from `state` or `joined_from`.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `invite` | `invite` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The invite document exactly as the owner signed it. The payload is at most 4,096 bytes from v0.2, and 2,048 before. |
| `state` | `state` | `InviteState` | 2 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The coordinator's word on where the invite stands. |
| `join` | `join` | `optional Entry` | 3 | Message field with presence. Absent until an agent or a new device has joined. | The join document and its 2 signatures, as the agent or the new device signed them, in the namespace of the invite's kind. The object is at most 2,048 bytes, and a join with any other number of signatures is refused. It is absent in `INVITE_STATE_OPEN` and present in `INVITE_STATE_JOINED` and `INVITE_STATE_APPROVED`. |
| `joined_from` | `joinedFrom` | `optional string` | 4 | Explicit presence. Present and empty is refused. | The address that the join came from, as the coordinator saw it, 1 to 64 bytes of printable ASCII. It is set only with a `join`. It is the coordinator's word and advisory. |
| `seal` | `seal` | `bytes` | 5 | No presence. Absent and empty are the same, which is an invite stored with no seal. | The seal that `CreateInvite` stored with the invite, exactly as the creating device sent it, at most 8,192 bytes. A reader opens it by `agentdoc.md`'s "Opening a seal", which judges it, and takes nothing from it before that. |
| `reveals` | `reveals` | `repeated InviteReveal` | 6 | Repeated. Absent is an empty list. | The reveals that `RevealInvite` stored, oldest first, at most 16, with no `device` twice. v0.2 (access#893). |
| `proof` | `proof` | `optional bytes` | 7 | Explicit presence. Absent until the new device has proved its role swap, and set only with a reveal. | The proof that `AgentService.ProveInvite` stored for a device invite, exactly 32 bytes (pairing.md, "The proof of the role swap"). v0.2.1. |

### The `OwnerServiceGetInviteRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `invite_id` | `inviteId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `invite_id` is refused. | The invite's id, 32 lower-case hexadecimal characters. |

### The `OwnerServiceGetInviteResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `invite` | `invite` | `StoredInvite` | 1 | Message field with presence. Absent is refused as an invite with no document. | The invite. |

### The `InviteRow` message

Every column is advisory.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `invite_id` | `inviteId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `invite_id` is refused. | The invite's id, 32 lower-case hexadecimal characters. |
| `agent` | `agent` | `string` | 2 | No presence. Absent and empty are the same, and an empty `agent` is refused. | The name that the invite gives the agent, or a device invite's `label`, in the account name grammar. |
| `state` | `state` | `InviteState` | 3 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The invite's state. |
| `expires` | `expires` | `uint64` | 4 | No presence. Absent and 0 are the same, and a time of 0 is refused. | When the invite stops working, in Unix seconds, from 1 to 2^53-1. |

### The `ListInvitesRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `after` | `after` | `optional string` | 1 | Explicit presence. Absent means the first page. Present and empty is refused. | The `next` of the previous page, in the form of `ListRecordsRequest.after`. |
| `limit` | `limit` | `uint32` | 2 | No presence. Absent and 0 are the same, and a limit of 0 is refused. | The most invites in the page, from 1 to 100. |

### The `ListInvitesResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `invites` | `invites` | `repeated InviteRow` | 1 | Repeated. Absent is an empty list, which is legal at the end of the list. | The rows of the page, newest first by the `ts` of the invite document with the `invite_id` breaking a tie, at most 100. |
| `next` | `next` | `optional string` | 2 | Explicit presence. Absent means the end of the list. Present and empty is refused. | The cursor for the next page. |

### The `WaitInviteRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `invite_id` | `inviteId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `invite_id` is refused. | The invite's id, 32 lower-case hexadecimal characters. |
| `state_was` | `stateWas` | `optional InviteState` | 2 | Explicit presence. Absent means the caller holds no state, and the call answers at once. | The state that the caller holds. |

### The `WaitInviteResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `invite` | `invite` | `StoredInvite` | 1 | Message field with presence. Absent is refused as an invite with no document. | The invite. |

### The `CancelReason` enum

The reason is advisory, because the coordinator cannot check a pairing code, and the activity log records it. `CancelInvite` and `CancelJoinRequest` both take it.

| Value | Number | Meaning |
|---|---|---|
| `CANCEL_REASON_UNSPECIFIED` | 0 | The unset value. A message that holds it is refused. |
| `CANCEL_REASON_MISMATCH` | 1 | The owner typed pairing codes that were not the joiner's, 3 well-formed ones from v0.2 (pairing.md), or a reveal did not meet its commitment. |
| `CANCEL_REASON_OWNER` | 2 | The owner chose to cancel. |

### The `CancelInviteRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `invite_id` | `inviteId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `invite_id` is refused. | The invite's id, 32 lower-case hexadecimal characters. |
| `reason` | `reason` | `CancelReason` | 2 | No presence. Absent and unspecified are the same, and an unspecified reason is refused. | Why the owner's device cancels. |

### The `CancelInviteResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `state` | `state` | `InviteState` | 1 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The invite's state after the call. It is `INVITE_STATE_CANCELLED` when the cancel took or the invite was already cancelled, and `INVITE_STATE_APPROVED` or `INVITE_STATE_EXPIRED` when the invite had ended first. A cancel never answers `INVITE_STATE_OPEN` or `INVITE_STATE_JOINED`, and the check of the response refuses both. |

### The `InviteReveal` message

v0.2 (access#893). 1 owner device's reveal for an invite, as `RevealInvite` stored it. It is the coordinator's relay of what the device sent, and the agent checks it against the invite's `commits`.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `device` | `device` | `string` | 1 | No presence. Absent and empty are the same, and an empty `device` is refused. | The `device` of the owner device that revealed, in the account name grammar. |
| `reveal` | `reveal` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty reveal is refused. | The device's reveal nonce, exactly 32 bytes. |

### The `RevealInviteRequest` message

v0.2 (access#893).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `invite_id` | `inviteId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `invite_id` is refused. | The invite's id, 32 lower-case hexadecimal characters. |
| `device` | `device` | `string` | 2 | No presence. Absent and empty are the same, and an empty `device` is refused. | The `device` of the revealing owner device, in the account name grammar. |
| `reveal` | `reveal` | `bytes` | 3 | No presence. Absent and empty are the same, and an empty reveal is refused. | The device's reveal nonce, exactly 32 bytes. |

### The `RevealInviteResponse` message

v0.2 (access#893).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the reveal was refused. |

### The `StoredJoinRequest` message

v0.2 (access#895). A join request as the coordinator holds it. A reader verifies `request` by pairing.md's "Verifying a join request", and checks `answer` and `reveal` by pairing.md's steps, and decides nothing from `state`.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request` | `request` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The join request document exactly as the new key signed it, in the namespace `tlmaccess-join-request`. The payload is at most 2,048 bytes. |
| `state` | `state` | `JoinRequestState` | 2 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The coordinator's word on where the request stands. |
| `answer` | `answer` | `optional bytes` | 3 | Explicit presence. Absent until an owner device has answered. | The answer nonce E that `AnswerJoinRequest` stored, exactly 32 bytes. It is absent in `JOIN_REQUEST_STATE_OPEN` and present in `JOIN_REQUEST_STATE_ANSWERED` and `JOIN_REQUEST_STATE_REVEALED`. |
| `reveal` | `reveal` | `optional bytes` | 4 | Explicit presence. Absent until the new device has revealed, and set only with an `answer`. | The reveal nonce N that `RevealJoinRequest` stored, exactly 32 bytes. It is present in `JOIN_REQUEST_STATE_REVEALED`, and absent in `JOIN_REQUEST_STATE_OPEN` and `JOIN_REQUEST_STATE_ANSWERED`. |
| `proof` | `proof` | `optional bytes` | 5 | Explicit presence. Absent until the new device has proved its role swap. | The proof that `ProveJoinRequest` stored, exactly 32 bytes (pairing.md, "The proof of the role swap"). It is set only with a `reveal`, and it is absent in `JOIN_REQUEST_STATE_OPEN` and `JOIN_REQUEST_STATE_ANSWERED`. v0.2.1. |
| `identity` | `identity` | `JoinIdentity` | 6 | Message field with presence. Absent is refused. | The sign-in identity whose handle made the request, as the coordinator's word ("Join requests"). v0.2.1. |

### The `CreateJoinRequestRequest` message

v0.2 (access#895).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request` | `request` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The join request document and the new key's signature over it, in the namespace `tlmaccess-join-request`. The payload is at most 2,048 bytes. |

### The `CreateJoinRequestResponse` message

v0.2 (access#895).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the request was refused. |
| `state` | `state` | `optional JoinRequestState` | 3 | Explicit presence. Set when the verdict is not `UPLOAD_VERDICT_REFUSED` and only then. | The request's state, which for `UPLOAD_VERDICT_DUPLICATE` is its current one. |

### The `ListJoinRequestsRequest` message

v0.2 (access#895). `ListJoinRequestsRequest` has no fields, so it is written `{}`, and it always passes the request check.

### The `ListJoinRequestsResponse` message

v0.2 (access#895).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `requests` | `requests` | `repeated StoredJoinRequest` | 1 | Repeated. Absent is an empty list. | The tenant's live join requests, newest first by the request's `ts` with the `request_id` breaking a tie, at most 16. |

### The `GetJoinRequestRequest` message

v0.2 (access#895).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request_id` | `requestId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `request_id` is refused. | The request's `request_id`, 32 lower-case hexadecimal characters. |

### The `GetJoinRequestResponse` message

v0.2 (access#895).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request` | `request` | `StoredJoinRequest` | 1 | Message field with presence. Absent is refused as a request with no document. | The join request. |

### The `AnswerJoinRequestRequest` message

v0.2 (access#895).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request_id` | `requestId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `request_id` is refused. | The request's `request_id`, 32 lower-case hexadecimal characters. |
| `answer` | `answer` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty answer is refused. | The owner device's answer nonce E, exactly 32 bytes. |

### The `AnswerJoinRequestResponse` message

v0.2 (access#895).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the answer was refused. |
| `state` | `state` | `optional JoinRequestState` | 3 | Explicit presence. Set when the verdict is not `UPLOAD_VERDICT_REFUSED` and only then. | The request's state after the call. |

### The `RevealJoinRequestRequest` message

v0.2 (access#895).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request_id` | `requestId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `request_id` is refused. | The request's `request_id`, 32 lower-case hexadecimal characters. |
| `reveal` | `reveal` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty reveal is refused. | The new device's reveal nonce N, exactly 32 bytes. |

### The `RevealJoinRequestResponse` message

v0.2 (access#895).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the reveal was refused. |
| `state` | `state` | `optional JoinRequestState` | 3 | Explicit presence. Set when the verdict is not `UPLOAD_VERDICT_REFUSED` and only then. | The request's state after the call. |

### The `CancelJoinRequestRequest` message

v0.2 (access#895).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request_id` | `requestId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `request_id` is refused. | The request's `request_id`, 32 lower-case hexadecimal characters. |
| `reason` | `reason` | `CancelReason` | 2 | No presence. Absent and unspecified are the same, and an unspecified reason is refused. | Why the owner's device cancels. |

### The `CancelJoinRequestResponse` message

v0.2 (access#895).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `state` | `state` | `JoinRequestState` | 1 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The request's state after the call. It is `JOIN_REQUEST_STATE_CANCELLED` when the cancel took or the request was already cancelled, and `JOIN_REQUEST_STATE_APPROVED` or `JOIN_REQUEST_STATE_EXPIRED` when the run had ended first. A cancel never answers a live state, and the check of the response refuses each of them. |

### The `RegisterHostJoinRequest` message

v0.2 (access#395). The server's message 1 (hostjoin.md, "Terms") and the hash of its poll secret.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `sid` | `sid` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty `sid` is refused. | The code's `sid`, exactly 16 bytes (hostjoin.md, "The PAKE profile"). |
| `ya` | `ya` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty Ya is refused. | The server's Ya, exactly 32 bytes. |
| `offer` | `offer` | `bytes` | 3 | No presence. Absent and empty are the same, and an empty offer is refused. | The offer exactly as the server made it, which is ADa, 1 to 8,192 bytes (hostjoin.md, "The offer"). |
| `poll_secret_hash` | `pollSecretHash` | `bytes` | 4 | No presence. Absent and empty are the same, and an empty hash is refused. | The SHA-256 of the 32-byte poll secret that the server drew for this code, exactly 32 bytes. |

### The `RegisterHostJoinResponse` message

v0.2 (access#395).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `handle` | `handle` | `string` | 1 | No presence. Absent and empty are the same, and an empty handle is refused. | The handle that the coordinator assigned, 4 characters of pairing.md's alphabet in upper case, which the server prints as the first group of its code. |
| `expires` | `expires` | `uint64` | 2 | No presence. Absent and 0 are the same, and 0 is refused. | The time in Unix seconds at which the record expires unless it is confirmed, by the coordinator's clock. |

### The `GetHostJoinAnswerRequest` message

v0.2 (access#395).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `poll_secret` | `pollSecret` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty poll secret is refused. | The poll secret whose SHA-256 the server registered, exactly 32 bytes, which names the server's record. |
| `state_was` | `stateWas` | `optional HostJoinState` | 2 | Explicit presence. Absent means the caller holds no state, and the call answers at once. | The state that the caller holds. |

### The `GetHostJoinAnswerResponse` message

v0.2 (access#395).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `state` | `state` | `HostJoinState` | 1 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The coordinator's word on where the record stands. |
| `yb` | `yb` | `optional bytes` | 2 | Explicit presence. Set when the state is `HOST_JOIN_STATE_ANSWERED`, and only then. | The device's Yb, exactly 32 bytes. |
| `answer` | `answer` | `optional bytes` | 3 | Explicit presence. Set when the state is `HOST_JOIN_STATE_ANSWERED`, and only then. | The answer exactly as the device sent it, which is ADb, 1 to 81,920 bytes (hostjoin.md, "The answer"). |
| `tb` | `tb` | `optional bytes` | 4 | Explicit presence. Set when the state is `HOST_JOIN_STATE_ANSWERED`, and only then. | The device's Tb, exactly 64 bytes. |

### The `ConfirmHostJoinRequest` message

v0.2 (access#395). The server's message 3.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `poll_secret` | `pollSecret` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty poll secret is refused. | The poll secret whose SHA-256 the server registered, exactly 32 bytes, which names the server's record. |
| `ta` | `ta` | `bytes` | 2 | Member of the `outcome` oneof. Set when the answer passed every step of hostjoin.md's "The server's steps", and only then. | The server's Ta, exactly 64 bytes. |
| `refused` | `refused` | `bool` | 3 | Member of the `outcome` oneof. Set, and true, when the server refused the answer. | That the server did not take the answer, with no reason (hostjoin.md, "Refusals"). |

### The `ConfirmHostJoinResponse` message

v0.2 (access#395).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `state` | `state` | `HostJoinState` | 1 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The record's state after the call. |

### The `ClaimHostJoinRequest` message

v0.2 (access#395).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `handle` | `handle` | `string` | 1 | No presence. Absent and empty are the same, and an empty handle is refused. | The first 4 characters of the code that the owner typed, as the device's reader produced them. |

### The `ClaimHostJoinResponse` message

v0.2 (access#395).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `claim` | `claim` | `HostJoinClaim` | 1 | No presence. Absent and unspecified are the same, and an unspecified claim is refused. | What the claim found. |
| `sid` | `sid` | `optional bytes` | 2 | Explicit presence. Set when the claim is `HOST_JOIN_CLAIM_CLAIMED`, and only then. | The code's `sid` as the server registered it, exactly 16 bytes. |
| `ya` | `ya` | `optional bytes` | 3 | Explicit presence. Set when the claim is `HOST_JOIN_CLAIM_CLAIMED`, and only then. | The server's Ya as the server registered it, exactly 32 bytes. |
| `offer` | `offer` | `optional bytes` | 4 | Explicit presence. Set when the claim is `HOST_JOIN_CLAIM_CLAIMED`, and only then. | The offer as the server registered it, 1 to 8,192 bytes, which the device treats as unchecked until Ta verifies (hostjoin.md, "The PAKE profile"). |
| `expires` | `expires` | `optional uint64` | 5 | Explicit presence. Set when the claim is `HOST_JOIN_CLAIM_CLAIMED`, and only then. | The record's `expires`, as `RegisterHostJoinResponse` gave it. |

### The `AnswerHostJoinRequest` message

v0.2 (access#395). The device's message 2.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `sid` | `sid` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty `sid` is refused. | The `sid` that the claim returned, exactly 16 bytes, which names the record that the caller's tenant claimed. |
| `yb` | `yb` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty Yb is refused. | The device's Yb, exactly 32 bytes. |
| `answer` | `answer` | `bytes` | 3 | No presence. Absent and empty are the same, and an empty answer is refused. | The answer exactly as the device made it, which is ADb, 1 to 81,920 bytes. |
| `tb` | `tb` | `bytes` | 4 | No presence. Absent and empty are the same, and an empty Tb is refused. | The device's Tb, exactly 64 bytes. |

### The `AnswerHostJoinResponse` message

v0.2 (access#395).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `state` | `state` | `HostJoinState` | 1 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The record's state after the call, which a duplicate gives as it then reads. |

### The `WaitHostJoinRequest` message

v0.2 (access#395).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `sid` | `sid` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty `sid` is refused. | The `sid` that the claim returned, exactly 16 bytes, which names the record that the caller's tenant claimed. |
| `state_was` | `stateWas` | `optional HostJoinState` | 2 | Explicit presence. Absent means the caller holds no state, and the call answers at once. | The state that the caller holds. |

### The `WaitHostJoinResponse` message

v0.2 (access#395).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `state` | `state` | `HostJoinState` | 1 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The coordinator's word on where the record stands. |
| `ta` | `ta` | `optional bytes` | 2 | Explicit presence. Set when the state is `HOST_JOIN_STATE_CONFIRMED`, and only then. | The server's Ta, exactly 64 bytes. |

### The `CancelHostJoinRequest` message

v0.2 (access#395).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `sid` | `sid` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty `sid` is refused. | The `sid` that the claim returned, exactly 16 bytes, which names the record that the caller's tenant claimed. |

### The `CancelHostJoinResponse` message

v0.2 (access#395).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `state` | `state` | `HostJoinState` | 1 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The record's state after the call. It is `HOST_JOIN_STATE_CANCELLED` when the cancel took or the record was already cancelled, `HOST_JOIN_STATE_CLAIMED` when the record had no answer and the cancel changed nothing, and `HOST_JOIN_STATE_REFUSED` or `HOST_JOIN_STATE_EXPIRED` when the join had ended first. A cancel never answers `HOST_JOIN_STATE_WAITING`, `HOST_JOIN_STATE_ANSWERED` or `HOST_JOIN_STATE_CONFIRMED`, and the check of the response refuses each of them. |

### The `ListKeyListsRequest` message

`ListKeyListsRequest` has no fields, so it is written `{}`, and it always passes the request check.

### The `ListKeyListsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `keylists` | `keylists` | `repeated Entry` | 1 | Repeated. Absent is an empty list. | The latest key list that each admin key of the head signed, at most 16. Each object is at most 73,728 bytes, and each entry holds that key's 1 signature, in the namespace `tlmaccess-keylist`. |

### The `ReportKind` enum

Every value is final when it ships, because a handler refuses a number that names no value (the validation section below), so a value that is added later would be refused by every coordinator that was built before it.

| Value | Number | Meaning |
|---|---|---|
| `REPORT_KIND_UNSPECIFIED` | 0 | The unset value. A request that holds it is refused. |
| `REPORT_KIND_LOGINS` | 1 | The login reports, which the host signs in the namespace `tlmaccess-host-logins`. A host sends them only when its log proves a login, and a login in one is a login. |
| `REPORT_KIND_CLAIMS` | 2 | The claim reports, which the host signs in the namespace `tlmaccess-host-claims`. A host whose log any local process can write sends these in place of login reports, so a claim proves no login and no reader counts it as one. |

### The `ListLoginReportsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `host` | `host` | `string` | 1 | No presence. Absent and empty are the same, and an empty host is refused. | The host whose reports are asked for, as a host name. |
| `kind` | `kind` | `ReportKind` | 2 | No presence. Absent and unspecified are the same, and an unspecified kind is refused. | Whether the page holds login reports or claim reports. |
| `since` | `since` | `optional uint64` | 3 | Explicit presence. Absent means every report. Present and 0 is refused. | Keeps the reports whose own `ts` is at least this, in Unix seconds, from 1 to 2^53-1. |
| `after` | `after` | `optional string` | 4 | Explicit presence. Absent means the first page. Present and empty is refused. | The `next` of the previous page, in the form of `ListRecordsRequest.after`. |
| `limit` | `limit` | `uint32` | 5 | No presence. Absent and 0 are the same, and a limit of 0 is refused. | The most reports in the page, from 1 to 1,000. |

### The `StoredReport` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `report` | `report` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The login report or the claim report exactly as the host signed it. The payload is at most 458,752 bytes, the cap of the larger of the 2 kinds, and a reader holds it to the cap of its kind when it parses it. |
| `received_at` | `receivedAt` | `uint64` | 2 | No presence. Absent and 0 are the same, and a time of 0 is refused. | When the coordinator received the report, in Unix seconds, from 1 to 2^53-1. It is advisory, except that the order of the list follows it. |

### The `ListLoginReportsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `reports` | `reports` | `repeated StoredReport` | 1 | Repeated. Absent is an empty list, which is legal. | The reports of the page, oldest received first, at most 1,000. Their lengths, counted as the paragraph on the caps above gives it, total at most 786,432. |
| `next` | `next` | `optional string` | 2 | Explicit presence. Absent means the end of the list. Present and empty is refused. | The cursor for the next page. |

### The `PutKeyHandleRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `handle_doc` | `handleDoc` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The key handle document and the signature of 1 admin key over it. The payload is at most 12,288 bytes. |

### The `PutKeyHandleResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the document was refused. |

### The `GetKeyHandleRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `tenant` | `tenant` | `string` | 1 | No presence. Absent and empty are the same, and an empty tenant is refused. | The coordinator tenant that holds the document, as the UUID of `readauth.md`, which is not the document's own `tenant`. |
| `fingerprint` | `fingerprint` | `string` | 2 | No presence. Absent and empty are the same, and an empty fingerprint is refused. | The SHA256 fingerprint of the admin key that the handle is for, `SHA256:` and the 43 characters of the unpadded standard base64 of 32 bytes, which is the form that `ssh-keygen -l` prints. |

### The `GetKeyHandleResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `handle_doc` | `handleDoc` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The key handle document exactly as the owner signed it, in the namespace `tlmaccess-key-handle`. The payload is at most 12,288 bytes. |

### The `ListChangesRequest` message

`ListChangesRequest` has no fields, so it is written `{}`, and it always passes the request check.

### The `CandidateChange` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `hash` | `hash` | `string` | 1 | No presence. Absent and empty are the same, and an empty hash is refused. | The hash of the candidate policy, as `sha256:` and 64 lower-case hexadecimal digits. |
| `version` | `version` | `uint64` | 2 | No presence. Absent and 0 are the same, and a version of 0 is refused. | The version of the candidate policy, from 1 to 2^53-1. |
| `signers` | `signers` | `uint32` | 3 | No presence. Absent and 0 are the same, and a count of 0 is refused. | The number of signatures that the coordinator holds on the candidate, from 1 to 16. |
| `stored_at` | `storedAt` | `uint64` | 4 | No presence. Absent and 0 are the same, and a time of 0 is refused. | When the coordinator stored the candidate, in Unix seconds, from 1 to 2^53-1. |

### The `ListChangesResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `changes` | `changes` | `repeated CandidateChange` | 1 | Repeated. Absent is an empty list, which is legal when there is no candidate. | The live candidate policies of the tenant, newest first by `stored_at` with the hash breaking a tie, at most 16. |

### The `ListCandidateGrantsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `after` | `after` | `optional string` | 1 | Explicit presence. Absent means the first page. Present and empty is refused. | The `next` of the previous page, in the form of `ListRecordsRequest.after`. |
| `limit` | `limit` | `uint32` | 2 | No presence. Absent and 0 are the same, and a limit of 0 is refused. | The most grants in the page, from 1 to 100. |
| `server` | `server` | `optional string` | 3 | Explicit presence. Absent means every server of the tenant. Present and empty is refused. | The server to list, as a host name. |

### The `CandidateGrant` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `server` | `server` | `string` | 1 | No presence. Absent and empty are the same, and an empty server is refused. | The server that the candidate belongs to, as a host name. |
| `hash` | `hash` | `string` | 2 | No presence. Absent and empty are the same, and an empty hash is refused. | The hash of the candidate grants document, as `sha256:` and 64 lower-case hexadecimal digits. |
| `fingerprint` | `fingerprint` | `string` | 3 | No presence. Absent and empty are the same, and an empty fingerprint is refused. | The SHA256 fingerprint of the admin key that the candidate is charged to, in the spelling of `GetKeyHandleRequest.fingerprint`. |

### The `ListCandidateGrantsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `grants` | `grants` | `repeated CandidateGrant` | 1 | Repeated. Absent is an empty list, which is legal at the end of the list. | The candidates of the page, by server and then by hash, at most 100. |
| `next` | `next` | `optional string` | 2 | Explicit presence. Absent means the end of the list. Present and empty is refused. | The cursor for the next page. |

### The `GetSignUpRequest` message

`GetSignUpRequest` has no fields, so it is written `{}`, and it always passes the request check.

### The `GetSignUpResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `offer` | `offer` | `SignUpOffer` | 1 | No presence. Absent and unspecified are the same, and an unspecified offer is refused. | How the coordinator makes accounts ("Sign-up"). |

### The `SignUpOffer` enum

How a coordinator makes accounts. A reader refuses `SIGN_UP_OFFER_UNSPECIFIED` and a number that names no value.

| Value | Number | Meaning |
|---|---|---|
| `SIGN_UP_OFFER_UNSPECIFIED` | 0 | The unset value. A response that holds it is refused. |
| `SIGN_UP_OFFER_SIGN_IN` | 1 | The coordinator makes an account from a sign-in that its console runs, through `SignUp`. |
| `SIGN_UP_OFFER_OPERATOR` | 2 | The coordinator's operator makes accounts and gives the owner an account token. `SignUp` answers `unimplemented`. |

### The `SignUpRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `code` | `code` | `string` | 1 | No presence. Absent and empty are the same, and an empty code is refused. | The one-use sign-up code that the coordinator's sign-in gave the device, 43 characters (`signin.md`, "The sign-up code"). |
| `code_verifier` | `codeVerifier` | `string` | 2 | No presence. Absent and empty are the same, and an empty verifier is refused. | The PKCE verifier whose `S256` challenge the device sent when it started the sign-in, 43 to 128 characters. |
| `admin_keys` | `adminKeys` | `repeated string` | 3 | Repeated. Absent is an empty list, which is refused. | The admin key lines of the anchor, 1 to 16, each of which signs the sign-up claims (`signin.md`, "The anchor of a sign-up"). |
| `threshold` | `threshold` | `uint32` | 4 | No presence. Absent and 0 are the same, and a threshold of 0 is refused. | The admin threshold of the anchor. |
| `read_keys` | `readKeys` | `repeated string` | 5 | Repeated. Absent is an empty list, which is refused. | The read key lines of the anchor, 1 to 4, which sign the tokens of the owner's calls until the tenant has a head. |
| `recovery_keys` | `recoveryKeys` | `repeated string` | 6 | Repeated. Absent is an empty list, which is refused. | The key lines that the tenant's first document designates with the kind `recovery`, 1 to 4, each 1 of `admin_keys` or a key that the first document adds, which signs nothing here. A phone sends its software recovery key here, and a Mac or the command line its FIDO recovery keys (`signin.md`, "The anchor of a sign-up"). |
| `sigs` | `sigs` | `repeated bytes` | 7 | Repeated. Absent is an empty list, which is refused. | The armored SSHSIG signatures in the namespace `tlmaccess-signup` over the sign-up claims of `signin.md`, "The sign-up claims object", 1 by each admin key, each 1 to 4,096 bytes. |

### The `SignUpResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `tenant` | `tenant` | `string` | 1 | No presence. Absent and empty are the same. | The ID of the tenant that the call made, or of the tenant of the code's provider identity whose stored anchor is the request's anchor ("Sign-up", step 5), as the UUID of `readauth.md`. Empty when the answer is `existing_created_at`. |
| `existing_created_at` | `existingCreatedAt` | `uint64` | 2 | No presence. Absent and 0 are the same. | The time in Unix seconds at which the coordinator made the tenant that the code's provider identity already holds, when that tenant's stored anchor is not the request's anchor. 0 when the answer is `tenant`. |

### The `ApnsEnvironment` enum

v0.2 (access#957). The APNs environment that issued a token, named as the app's `aps-environment` entitlement names it. APNs refuses a token of 1 environment that is sent to the other (notify.md, "Sending a notification").

| Value | Number | Meaning |
|---|---|---|
| `APNS_ENVIRONMENT_UNSPECIFIED` | 0 | The unset value. A request that holds it is refused. |
| `APNS_ENVIRONMENT_DEVELOPMENT` | 1 | The sandbox, for a build of the app that is signed for development. |
| `APNS_ENVIRONMENT_PRODUCTION` | 2 | The environment of a build from the App Store or TestFlight. |

### The `RegisterNotificationsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `apns_token` | `apnsToken` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty token is refused. | The device token that APNs gave the app, as its bytes and not as hexadecimal text, 1 to 256 bytes. Apple fixes no length, and documented 100 bytes only for its retired binary interface. |
| `environment` | `environment` | `ApnsEnvironment` | 2 | No presence. Absent and unspecified are the same, and an unspecified environment is refused. | The APNs environment that issued `apns_token`. |
| `ts` | `ts` | `uint64` | 3 | No presence. Absent and 0 are the same, and a `ts` of 0 is refused. | The device's time of the call, in Unix seconds, from 1 to 2^53-1, which orders the key's calls ("Notifications"). The call token's body hash covers it. |

### The `RegisterNotificationsResponse` message

`RegisterNotificationsResponse` has no fields, so it is written `{}`, and it always passes the response check.

### The `UnregisterNotificationsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `ts` | `ts` | `uint64` | 1 | No presence. Absent and 0 are the same, and a `ts` of 0 is refused. | The device's time of the call, in Unix seconds, from 1 to 2^53-1, which orders the key's calls ("Notifications"). The call token's body hash covers it. |

### The `UnregisterNotificationsResponse` message

`UnregisterNotificationsResponse` has no fields, so it is written `{}`, and it always passes the response check.

### The `ListAuditRowsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `from_seq` | `fromSeq` | `uint64` | 1 | No presence. Absent and 0 are the same, and 0 means from the oldest row held. | The `seq` of the first row of the page, from 0 to 2^53-1. |
| `since_ts` | `sinceTs` | `optional uint64` | 2 | Explicit presence. Absent means that `from_seq` says where the page starts. Present and 0 is refused. | Starts the page at the first row whose `ts` is at least this, in UTC microseconds, from 1 to 2^53-1. A request that sets it sets no `from_seq`. |
| `limit` | `limit` | `uint32` | 3 | No presence. Absent and 0 are the same, and a limit of 0 is refused. | The most rows in the page, from 1 to 1,000. |

### The `AuditHead` message

An `AuditHead` is a signed head of `auditlog.md` and the key line that signed it, which the head names beside its payload, outside the signed bytes ("The signed head" there).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `payload` | `payload` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty payload is refused. | The head's payload exactly as signed, 1 to 256 bytes. The largest head is 168 bytes. |
| `sig` | `sig` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty signature is refused. | The armored SSHSIG over `payload` in the namespace `tlmaccess-audit-head`, 1 to 4,096 bytes. |
| `key` | `key` | `string` | 3 | No presence. Absent and empty are the same, and an empty key is refused. | The key line of the audit-head key that made `sig`, 1 of `GetCoordinatorKeysResponse.audit_head_keys`. |

### The `ListAuditRowsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `head` | `head` | `AuditHead` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The head of the newest row that committed before the request. |
| `first_seq` | `firstSeq` | `uint64` | 2 | No presence. Absent and 0 are the same, and 0 is refused. | The `seq` of the oldest row that the coordinator holds, from 1 to 2^53-1. |
| `rows` | `rows` | `repeated bytes` | 3 | Repeated. Absent is an empty list, which is legal. | The rows of the page, each its canonical bytes, in ascending `seq`, at most 1,000. Each is 1 to 131,072 bytes, and their encoded lengths total at most 786,432. |

### The `ProveJoinRequestRequest` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request_id` | `requestId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `request_id` is refused. | The request's `request_id`, 32 lower-case hexadecimal characters. |
| `proof` | `proof` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty proof is refused. | The new device's proof of the role swap, exactly 32 bytes (pairing.md, "The proof of the role swap"). |

### The `ProveJoinRequestResponse` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision, by pairing.md's "Storage" of a proof. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the proof was refused. |

### The `JoinIdentity` message

v0.2.1. The sign-in identity that made a join request or that a block names, as the coordinator's word. It holds no subject and no credential ID.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `method_id` | `methodId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `method_id` is refused. | The method's ID, 32 lower-case hexadecimal characters (signin.md, "Terms"). |
| `method` | `method` | `string` | 2 | No presence. Absent and empty are the same, and an empty `method` is refused. | `apple`, `github`, `google` or `passkey`. |
| `email` | `email` | `optional string` | 3 | Explicit presence. Present and empty is refused. | The email that the provider verified, in the grammar of signin.md, "The method change object", for `apple` and `google` only, and absent when the omission rule leaves it out. |
| `login` | `login` | `optional string` | 4 | Explicit presence. Present and empty is refused. | The GitHub login, in the grammar of signin.md, for `github` only, and absent when the coordinator read none. |
| `passkey_label` | `passkeyLabel` | `optional string` | 5 | Explicit presence. Present and empty is refused. | The name that the coordinator gave the passkey, 1 to 64 bytes of printable ASCII from 0x20 to 0x7E, for `passkey` only, and always present for it. |

### The `RedeemJoinCodeRequest` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `code` | `code` | `string` | 1 | No presence. Absent and empty are the same, and an empty code is refused. | The one-use join code that the device's sign-in ended in, 43 characters, in the grammar of signin.md, "The sign-up code". |
| `code_verifier` | `codeVerifier` | `string` | 2 | No presence. Absent and empty are the same, and an empty verifier is refused. | The PKCE verifier whose `S256` challenge the device sent when it started the sign-in, 43 to 128 characters. |

### The `RedeemJoinCodeResponse` message

v0.2.1. Every field is the coordinator's word ("Join requests").

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `handle` | `handle` | `string` | 1 | No presence. Absent and empty are the same, and an empty handle is refused. | The sign-in handle for `CreateJoinRequest`, 43 characters in the challenge grammar of signin.md, live for 60 seconds until a stored join request, or the 3rd call under it that is refused or answered as a duplicate, spends it ("Join requests"). |
| `tenant` | `tenant` | `string` | 2 | No presence. Absent and empty are the same, and an empty tenant is refused. | The tenant that the code's identity holds, as the UUID of `readauth.md`. |
| `head_version` | `headVersion` | `uint64` | 3 | No presence. Absent and 0 are the same, and 0 is refused. | The version of the tenant's stored policy head, from 1 to 2^53-1. |
| `head_hash` | `headHash` | `string` | 4 | No presence. Absent and empty are the same, and an empty hash is refused. | The Hash of that head. |
| `admin_labels` | `adminLabels` | `repeated string` | 5 | Repeated. Absent is an empty list, which is refused. | The labels of the head's admin keys in the head's order, 1 to 16, each an account name. |
| `created_at` | `createdAt` | `uint64` | 6 | No presence. Absent and 0 are the same, and 0 is refused. | When the coordinator made the tenant, in Unix seconds, from 1 to 2^53-1. |

### The `BlockJoinIdentityRequest` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request_id` | `requestId` | `string` | 1 | Member of the `oneof` `from`. | The `request_id` of a join request whose identity the block takes, 32 lower-case hexadecimal characters. |
| `method_id` | `methodId` | `string` | 2 | Member of the `oneof` `from`. No member is refused. | The ID of the method that the block takes, as an `ACTIVITY_KIND_SESSION_STARTED` row or `ListSignInMethods` names it, 32 lower-case hexadecimal characters. |

### The `BlockJoinIdentityResponse` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `block` | `block` | `JoinBlock` | 1 | Message field with presence. Absent is refused. | The block, which for an identity that was blocked already is the block that it holds. |

### The `JoinBlock` message

v0.2.1. Every field but `block_id` is the coordinator's word.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `block_id` | `blockId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `block_id` is refused. | The block's ID, which the coordinator draws at random, 32 lower-case hexadecimal characters. |
| `identity` | `identity` | `JoinIdentity` | 2 | Message field with presence. Absent is refused. | The identity that the block holds out. |
| `blocked_at` | `blockedAt` | `uint64` | 3 | No presence. Absent and 0 are the same, and 0 is refused. | When the coordinator stored the block, in Unix seconds, from 1 to 2^53-1. |

### The `ListJoinBlocksRequest` message

v0.2.1. `ListJoinBlocksRequest` has no fields, so it is written `{}`, and it always passes the request check.

### The `ListJoinBlocksResponse` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `blocks` | `blocks` | `repeated JoinBlock` | 1 | Repeated. Absent is an empty list. | The tenant's blocks, newest first, at most 64. |

### The `LiftJoinBlockRequest` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `block_id` | `blockId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `block_id` is refused. | The ID of the block to lift, 32 lower-case hexadecimal characters. |

### The `LiftJoinBlockResponse` message

v0.2.1. `LiftJoinBlockResponse` has no fields, so it is written `{}`, and it always passes the response check.

### The `StartMethodAddRequest` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `change` | `change` | `string` | 1 | No presence. Absent and empty are the same, and an empty `change` is refused. | The change ID that the device chose for the add, 32 lower-case hexadecimal characters (signin.md, "The method change object"). |
| `provider` | `provider` | `string` | 2 | No presence. Absent and empty are the same, and an empty `provider` is refused. | The kind of the method to add, `apple`, `github`, `google` or `passkey`. |
| `code_challenge` | `codeChallenge` | `string` | 3 | No presence. Absent and empty are the same, and an empty challenge is refused. | The `S256` challenge of the device's PKCE verifier, 43 characters in the challenge grammar of signin.md. |

### The `StartMethodAddResponse` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `run` | `run` | `string` | 1 | No presence. Absent and empty are the same, and an empty `run` is refused. | The run's ID, 43 characters in the challenge grammar of signin.md, which the device's sign-in sheet carries. |

### The `FinishMethodAddRequest` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `run` | `run` | `string` | 1 | No presence. Absent and empty are the same, and an empty `run` is refused. | The run's ID that `StartMethodAdd` answered. |
| `code` | `code` | `string` | 2 | No presence. Absent and empty are the same, and an empty code is refused. | The one-use code that the run ended in, 43 characters in the challenge grammar of signin.md. |
| `code_verifier` | `codeVerifier` | `string` | 3 | No presence. Absent and empty are the same, and an empty verifier is refused. | The PKCE verifier whose challenge the start named, 43 to 128 characters, in the grammar of signin.md, "The sign-up code". |

### The `FinishMethodAddResponse` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `record` | `record` | `MethodRecord` | 1 | Message field with presence. Absent is refused. | The method and the attributes that the coordinator verified in the run. |

### The `MethodRecord` message

v0.2.1. A method and its attributes, with the field sets and the grammars of signin.md, "The method change object", and the omission rule applied. It is the coordinator's word, which the device signs into an `add` only after it shows it as such.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `provider` | `provider` | `string` | 1 | No presence. Absent and empty are the same, and an empty `provider` is refused. | `apple`, `github`, `google` or `passkey`. |
| `subject` | `subject` | `optional string` | 2 | Explicit presence. Present and empty is refused. | The provider's stable subject, for a provider identity only. |
| `email` | `email` | `optional string` | 3 | Explicit presence. Present and empty is refused. | The email that the provider verified, for `apple` and `google` only. |
| `login` | `login` | `optional string` | 4 | Explicit presence. Present and empty is refused. | The GitHub login, for `github` only. |
| `credential` | `credential` | `optional string` | 5 | Explicit presence. Present and empty is refused. | The passkey's credential ID, for `passkey` only. |
| `key_hash` | `keyHash` | `optional string` | 6 | Explicit presence. Present and empty is refused. | The SHA-256 of the passkey's public key, for `passkey` only. |

### The `ApplyMethodChangeRequest` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `change` | `change` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The method change document and the 1 signature of an admin key over it, in the namespace `tlmaccess-signin-method`. The payload is at most 2,048 bytes. |

### The `ApplyMethodChangeResponse` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision ("Sign-in method changes"). |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the change was refused. |

### The `ListMethodChangesRequest` message

v0.2.1. `ListMethodChangesRequest` has no fields, so it is written `{}`, and it always passes the request check.

### The `ListMethodChangesResponse` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `changes` | `changes` | `repeated AppliedMethodChange` | 1 | Repeated. Absent is an empty list. | The applied changes of the tenant, newest first, at most 100. |

### The `AppliedMethodChange` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `change` | `change` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The method change document exactly as it was signed and applied, with its signature. The payload is at most 2,048 bytes. |
| `applied_at` | `appliedAt` | `uint64` | 2 | No presence. Absent and 0 are the same, and 0 is refused. | When the coordinator applied it, in Unix seconds, from 1 to 2^53-1, as its word. |

### The `ListSignInMethodsRequest` message

v0.2.1. `ListSignInMethodsRequest` has no fields, so it is written `{}`, and it always passes the request check.

### The `ListSignInMethodsResponse` message

v0.2.1. Every field is the coordinator's word.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `methods` | `methods` | `repeated SignInMethod` | 1 | Repeated. Absent is an empty list. | Every sign-in method of the tenant, at most 64. |
| `providers_on` | `providersOn` | `bool` | 2 | No presence. Absent and false are the same. | Whether the provider methods are on, which `disable-providers` and `enable-providers` set. |
| `account_created_at` | `accountCreatedAt` | `uint64` | 3 | No presence. Absent and 0 are the same, and 0 is refused. | When the coordinator made the tenant, in Unix seconds, from 1 to 2^53-1. |

### The `SignInMethod` message

v0.2.1. 1 sign-in method of a tenant, with its display fields and the attributes that a `remove` of it names in signin.md, "The method change object", by that section's grammars.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `id` | `id` | `string` | 1 | No presence. Absent and empty are the same, and an empty `id` is refused. | The method's ID, 32 lower-case hexadecimal characters (signin.md, "Terms"). |
| `kind` | `kind` | `string` | 2 | No presence. Absent and empty are the same, and an empty `kind` is refused. | `apple`, `github`, `google` or `passkey`. |
| `email` | `email` | `optional string` | 3 | Explicit presence. Present and empty is refused. | The verified email, for `apple` and `google` only, as `JoinIdentity.email`. |
| `login` | `login` | `optional string` | 4 | Explicit presence. Present and empty is refused. | The GitHub login, for `github` only. |
| `passkey_label` | `passkeyLabel` | `optional string` | 5 | Explicit presence. Present and empty is refused. | The passkey's name, as `JoinIdentity.passkey_label`, for `passkey` only, and always present for it. |
| `synced` | `synced` | `optional bool` | 6 | Explicit presence. Set for `passkey` only. | Whether the passkey's authenticator said that it is backed up. |
| `added_at` | `addedAt` | `uint64` | 7 | No presence. Absent and 0 are the same, and 0 is refused. | When the method was added, by an applied add or by the sign-up, in Unix seconds, from 1 to 2^53-1. |
| `added_from` | `addedFrom` | `optional string` | 8 | Explicit presence. Absent for the sign-up's identity. Present and empty is refused. | The label of the admin key that signed the applied add, as an account name. |
| `last_used_at` | `lastUsedAt` | `optional uint64` | 9 | Explicit presence. Absent when the method has not signed in. Present and 0 is refused. | When the method last signed in, in Unix seconds, from 1 to 2^53-1. |
| `this_session` | `thisSession` | `bool` | 10 | No presence. Absent and false are the same. | Whether the method made the asking console session, which is false for every call of `OwnerService`. |
| `subject` | `subject` | `optional string` | 11 | Explicit presence. Set for a provider identity only, and always for it. | The provider's stable subject, which a `remove` of the method names. |
| `credential` | `credential` | `optional string` | 12 | Explicit presence. Set for `passkey` only, and always for it. | The passkey's credential ID, which a `remove` names. |
| `key_hash` | `keyHash` | `optional string` | 13 | Explicit presence. Set for `passkey` only, and always for it. | The SHA-256 of the passkey's public key, which a `remove` names. |

A device refuses a `JoinIdentity.method` or a `SignInMethod.kind` outside its 4 values, by the rows of "OwnerService validation", so a coordinator writes a new value in either only once the release of every owner device reads it, as with a new activity kind ("Owner changes").

### The `PostClosureRequest` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `closure` | `closure` | `Entry` | 1 | Message field with presence. Absent is refused as an entry with no object. | The closure document and 1 to 16 signatures over it in the namespace `tlmaccess-closure` (signin.md, "The account closure document"). The object is at most 2,048 bytes. It is an `Entry` because a `Signed` holds 1 signature. |

### The `PostClosureResponse` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision ("Closing an account"). |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the closure was refused. |
| `deleted` | `deleted` | `bool` | 3 | No presence. Absent and false are the same. | True exactly when the account is closed and the tenant is gone, which the closing device acts on. |

### The `GetClosureRequest` message

v0.2.1. `GetClosureRequest` has no fields, so it is written `{}`, and it always passes the request check.

### The `GetClosureResponse` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `closure` | `closure` | `optional Entry` | 1 | Message field with presence. Absent when the tenant holds no live candidate closure. | The live candidate closure exactly as it was uploaded and merged. |

### The `BindHostedCARequest` message

Newer than v0.2.1 (access#676). The fields are those of `BindJob` but the tenant, which the coordinator takes from the caller.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `admin_keys` | `adminKeys` | `repeated string` | 1 | Repeated. Absent is an empty list, which is refused. | The admin key lines of the run's anchor, which are those of the policy document that will name the hosted CA's key (hostedca.md, "Terms"), 1 to 16. |
| `threshold` | `threshold` | `uint32` | 2 | No presence. Absent and 0 are the same, and a threshold of 0 is refused. | The `admin_threshold` of that document. |
| `nonce` | `nonce` | `bytes` | 3 | No presence. Absent and empty are the same, and a length other than 32 is refused. | The run's nonce, 32 random bytes, which the binding holds and which a retry of the run sends again. |

### The `BindHostedCAResponse` message

Newer than v0.2.1 (access#676).

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `binding` | `binding` | `Entry` | 1 | Member of the `result` oneof. Exactly 1 member is set. | The hosted CA's binding with its 2 signatures, exactly as it posted them, which the device checks by hostedca.md, "Checking a binding". The object is at most 65,536 bytes. |
| `refusal` | `refusal` | `Refusal` | 2 | Member of the `result` oneof. | The hosted CA's refusal of the bind job, which is `REFUSAL_INVALID` (hostedca.md, "The pending slot"). |

### OwnerService validation

The checks below are run as the validation section above says, by a handler on a request and by a client on a response. The entry check, the signed check and the hash check are the ones given there. The check of a verdict, the check of a cursor, the check of a key line, the check of a limit and the check of a handle are shared by several messages, and the table gives them first. A message that is not named has no check of its own.

| Check | What it refuses |
|---|---|
| Verdict check, given a verdict and a refusal | A verdict that is `UPLOAD_VERDICT_UNSPECIFIED` or a number that names no value. A refusal on a verdict that is not `UPLOAD_VERDICT_REFUSED`. A `UPLOAD_VERDICT_REFUSED` with no refusal. A refusal that is `REFUSAL_UNSPECIFIED`, `REFUSAL_RELEASED`, `REFUSAL_REVOKED` or a number that names no value. |
| Cursor check | A cursor that is present and empty, longer than 128 bytes, or not printable ASCII. |
| Key line check | A string that is not 1 key line in the 1 spelling of `revocation.md`. The sync key check also refuses a key that is not `ecdsa-sha2-nistp384`. |
| Limit check | A limit below 1 or above 1,000. |
| Handle check | A handle of a host join that is not exactly 4 characters of pairing.md's alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, which refuses a lower-case letter, a hyphen and the letters `I`, `L`, `O` and `U`. |
| PublishPolicyRequest | A `policy` that fails the entry check with a limit of 4,194,304. A `keylist` that fails the entry check with a limit of 73,728. |
| PublishPolicyResponse | A failed verdict check. A `version` that is set on a refusal or missing on any other verdict. A `version` that is 0 or above 2^53-1. A `keylist_refused` that is true when the verdict is not `UPLOAD_VERDICT_REFUSED`. |
| GetPolicyRequest | A `version` that is present and is 0 or above 2^53-1. A `hash` that is present and fails the hash check. A request that sets both. |
| GetPolicyResponse | A `policy` that fails the entry check with a limit of 4,194,304. |
| PublishGrantsRequest | A `grants` that fails the entry check with a limit of 4,194,304. |
| PublishGrantsResponse | A failed verdict check. A `hash` that is set on a refusal or missing on any other verdict. A `hash` that fails the hash check. |
| GetGrantsRequest | A `server` that is not a host name. A `hash` or `if_not` that is present and fails the hash check. A request that sets both. |
| GetGrantsResponse | A `grants` that is set and fails the entry check with a limit of 4,194,304. An unset `grants` passes. |
| OwnerServicePostRecordsRequest | No entries. More than 16 entries. An entry that fails the entry check with a limit of 65,536. |
| OwnerServicePostRecordsResponse | No results. More than 16 results. A result that fails the verdict check. |
| ListRecordsRequest | A failed cursor check on `after`. A `server` that is present and is not a host name. |
| ListRecordsResponse | An entry that fails the entry check with a limit of 65,536. A total encoded length of the entries above 524,288. A failed cursor check on `next`. No entries passes. |
| ListHostsRequest | A failed cursor check on `after`. A failed limit check. |
| ListHostsResponse | A host whose `name` is not a host name, whose `applied` is present and fails the hash check, whose `enrolled_at` is 0 or above 2^53-1, or whose `state` is unspecified or a number that names no value. A failed cursor check on `next`. |
| GetCoordinatorKeysRequest | Nothing. This always passes. |
| GetCoordinatorKeysResponse | More than 4 `sync_keys`. A `sync_keys` or `next_sync_key` that fails the sync key check. A `narrowing_key` or an `audit_head_keys` element that fails the key line check. |
| ListActivityRequest | A failed cursor check on `after`. More than 32 `kinds`, or a kind that is unspecified or a number that names no value. A failed limit check. |
| ListActivityResponse | An event whose `at` is 0 or above 2^53-1, whose `kind` is unspecified or a number that names no value, whose `actor` or `subject` is empty or not printable ASCII, whose `detail` is present and empty or not printable ASCII, or whose length is above 4,096. An event with a `clear` on a kind other than `ACTIVITY_KIND_CERT_ISSUED`. An `ACTIVITY_KIND_CERT_ISSUED` event with no `clear`, or whose `clear` misses a member, holds a member that auditlog.md does not list for `cert.issued`, or holds a member outside its limits there, which includes a `valid_before` that is not above `valid_after`. A total length of the events above 524,288. A failed cursor check on `next`. No events passes. (no vector: the corpus holds no activity log, and the validation table of pkg/proto/owner/v1 holds each `clear` refusal) |
| NarrowRequest | A `scope` that is neither `tenant` nor `server:` and a host name. A `ca` that fails the key line check. A `ts` of 0 or above 2^53-1. No entries, or more than 1,000. An entry with no shape. A `serial` that is not a decimal from 1 to 2^64-1 with no leading zero. An `id` that is not 1 to 128 printable ASCII characters without a space. A `principal`, or the principal of a `line`, that is not `account@host` with an account of `[a-z_][a-z0-9_+-]{0,40}` that is not reserved. The command of a `line` that is empty, longer than 8,192 bytes, or not printable ASCII without a double quote and a backslash. |
| NarrowResponse | A `refusal` that is present and is unspecified, `REFUSAL_RELEASED`, `REFUSAL_REVOKED` or a number that names no value. A `refusal` with records. Without a refusal, no records, more than 16 records, or a record that fails the entry check with a limit of 65,536. |
| GetHostReportRequest and GetHostKeyRequest | A `host` that is not a host name. |
| GetHostReportResponse | A `report` that fails the signed check with a limit of 20,480. A `received_at` of 0 or above 2^53-1. |
| PutHostKeyRequest and GetHostKeyResponse | A `key_doc` that fails the signed check with a limit of 2,048. |
| PutHostKeyResponse | A failed verdict check. |
| OwnerServiceListRequestsRequest | A failed cursor check on `after`. A `limit` below 1 or above 100. A `state` that is present and is unspecified or a number that names no value. |
| OwnerServiceListRequestsResponse | More than 100 requests. A request that fails the `ListedRequest` check. 2 owner changes with the same `id`. A failed cursor check on `next`. No requests passes. |
| OwnerServiceGetRequestRequest | An `id` that is neither 32 lower-case hexadecimal characters nor `o-` followed by 32 of them. |
| OwnerServiceGetRequestResponse | A `request` that is missing or fails the `ListedRequest` check. |
| ListedRequest | No member of `kind`. An `access` that fails the `AccessRequest` check. An `owner_change` that fails the `OwnerChange` check. |
| OwnerChange | An `id` that is not `o-` followed by 32 lower-case hexadecimal characters. A `ts` of 0 or above 2^53-1. A `state` or an `action` that is unspecified or a number that names no value. A field that the row of its action in "The `OwnerChangeAction` enum" does not name, or a missing field that the row names, other than `ttl_s`, which the row of `OWNER_CHANGE_ACTION_ACCESS_GIVE` lets it leave out. An `agent` that is not the name of an agent by `policydoc.md`, "The agent object". An `as` that is not an account name (`policydoc.md`, "Grammars"). No `on` entry, more than 16, 2 that are equal, or 1 that is not spelled as the `on` of a grant (`policydoc.md`, "The grant object"). A `ttl_s` outside the limits of a routine grant's `ttl_s` (`policydoc.md`, "The grant object"). A `ca_host` that fails the `OwnerChangeCaHost` check. A `session_key` that fails the fingerprint check of `GetKeyHandleRequest`. |
| OwnerChangeCaHost | A `name` that is not a host name (`policydoc.md`, "Grammars"). A `relay_key` that fails the key line check. |
| ApproveRequestRequest | An `id` that is not 32 lower-case hexadecimal characters. A `cert` that is empty or longer than 4,096 bytes. |
| ApproveRequestResponse and DenyRequestResponse | A failed verdict check. |
| DenyRequestRequest | An `id` that is neither 32 lower-case hexadecimal characters nor `o-` followed by 32 of them. A `note` that is present and is empty, longer than 500 bytes or not printable ASCII. A `note` that is present with an `id` that starts `o-`. |
| CreateInviteRequest | An `invite` that fails the signed check with a limit of 4,096. A `seal` longer than 8,192 bytes. |
| CreateInviteResponse | A failed verdict check. An `invite_id` that is set on a refusal or missing on any other verdict, or is not 32 lower-case hexadecimal characters. A `state` that is not set exactly when `invite_id` is, or that is unspecified or a number that names no value. |
| StoredInvite | An `invite` that fails the signed check with a limit of 4,096. A `seal` longer than 8,192 bytes. More than 16 `reveals`, a reveal that fails the `InviteReveal` check, or 2 reveals with 1 `device`. A `state` that is unspecified or a number that names no value. A `join` that is set and fails the entry check with a limit of 2,048 or has any number of signatures but 2. A `join` that is set when the state is `INVITE_STATE_OPEN`, or missing when it is `INVITE_STATE_JOINED` or `INVITE_STATE_APPROVED`. A `joined_from` that is present with no `join`, is empty, is longer than 64 bytes or is not printable ASCII, where the length is checked before the text is scanned. A `proof` that is present and is not exactly 32 bytes, or that is present with no reveal. |
| OwnerServiceGetInviteRequest | An `invite_id` that is not 32 lower-case hexadecimal characters. |
| OwnerServiceGetInviteResponse and WaitInviteResponse | An `invite` that fails the `StoredInvite` check. |
| ListInvitesRequest | A failed cursor check on `after`. A `limit` below 1 or above 100. |
| ListInvitesResponse | More than 100 rows. A row whose `invite_id` is not 32 lower-case hexadecimal characters, whose `agent` is not in the account name grammar, whose `state` is unspecified or a number that names no value, or whose `expires` is 0 or above 2^53-1. A failed cursor check on `next`. No rows passes. |
| WaitInviteRequest | An `invite_id` that is not 32 lower-case hexadecimal characters. A `state_was` that is present and is unspecified or a number that names no value. |
| CancelInviteRequest | An `invite_id` that is not 32 lower-case hexadecimal characters. A `reason` that is unspecified or a number that names no value. |
| CancelInviteResponse | A `state` that is unspecified or a number that names no value. A `state` of `INVITE_STATE_OPEN` or `INVITE_STATE_JOINED`. |
| InviteReveal | A `device` that is not in the account name grammar. A `reveal` that is not exactly 32 bytes. |
| RevealInviteRequest | An `invite_id` that is not 32 lower-case hexadecimal characters. A `device` that is not in the account name grammar. A `reveal` that is not exactly 32 bytes. |
| RevealInviteResponse | A failed verdict check. |
| StoredJoinRequest | A `request` that fails the signed check with a limit of 2,048. A `state` that is unspecified or a number that names no value. An `answer` or a `reveal` that is present and is not exactly 32 bytes. A `reveal` with no `answer`. An `answer` that is present in `JOIN_REQUEST_STATE_OPEN`, or missing in `JOIN_REQUEST_STATE_ANSWERED` or `JOIN_REQUEST_STATE_REVEALED`. A `reveal` that is present in `JOIN_REQUEST_STATE_OPEN` or `JOIN_REQUEST_STATE_ANSWERED`, or missing in `JOIN_REQUEST_STATE_REVEALED`. A `proof` that is present and is not exactly 32 bytes, or that is present with no `reveal` or in `JOIN_REQUEST_STATE_OPEN` or `JOIN_REQUEST_STATE_ANSWERED`. An `identity` that is missing or fails the `JoinIdentity` check. |
| CreateJoinRequestRequest | A `request` that fails the signed check with a limit of 2,048. |
| CreateJoinRequestResponse, AnswerJoinRequestResponse and RevealJoinRequestResponse | A failed verdict check. A `state` that is set on a refusal or missing on any other verdict, or that is unspecified or a number that names no value. |
| ListJoinRequestsRequest | Nothing. This always passes. |
| ListJoinRequestsResponse | More than 16 requests. A request that fails the `StoredJoinRequest` check, or whose state is not `JOIN_REQUEST_STATE_OPEN`, `JOIN_REQUEST_STATE_ANSWERED` or `JOIN_REQUEST_STATE_REVEALED`. No requests passes. |
| GetJoinRequestRequest | A `request_id` that is not 32 lower-case hexadecimal characters. |
| GetJoinRequestResponse | A `request` that fails the `StoredJoinRequest` check. |
| AnswerJoinRequestRequest | A `request_id` that is not 32 lower-case hexadecimal characters. An `answer` that is not exactly 32 bytes. |
| RevealJoinRequestRequest | A `request_id` that is not 32 lower-case hexadecimal characters. A `reveal` that is not exactly 32 bytes. |
| CancelJoinRequestRequest | A `request_id` that is not 32 lower-case hexadecimal characters. A `reason` that is unspecified or a number that names no value. |
| CancelJoinRequestResponse | A `state` that is unspecified or a number that names no value. A `state` of `JOIN_REQUEST_STATE_OPEN`, `JOIN_REQUEST_STATE_ANSWERED` or `JOIN_REQUEST_STATE_REVEALED`. |
| RegisterHostJoinRequest | A `sid` that is not exactly 16 bytes. A `ya` that is not exactly 32 bytes. An `offer` that is empty or longer than 8,192 bytes. A `poll_secret_hash` that is not exactly 32 bytes. |
| RegisterHostJoinResponse | A failed handle check. An `expires` of 0 or above 2^53-1. |
| GetHostJoinAnswerRequest | A `poll_secret` that is not exactly 32 bytes. A `state_was` that is present and is unspecified or a number that names no value. |
| GetHostJoinAnswerResponse | A `state` that is unspecified or a number that names no value. A `yb`, an `answer` or a `tb` that is set when the state is not `HOST_JOIN_STATE_ANSWERED`, or missing when it is. A `yb` that is set and is not exactly 32 bytes, an `answer` that is set and is empty or longer than 81,920 bytes, and a `tb` that is set and is not exactly 64 bytes. |
| ConfirmHostJoinRequest | A `poll_secret` that is not exactly 32 bytes. No `outcome`. A `ta` that is not exactly 64 bytes. A `refused` that is false. |
| ConfirmHostJoinResponse | A `state` that is unspecified or a number that names no value. |
| AnswerHostJoinResponse | A `state` that is unspecified or a number that names no value. A `state` of `HOST_JOIN_STATE_WAITING` or `HOST_JOIN_STATE_CLAIMED`. |
| ClaimHostJoinRequest | A failed handle check. |
| ClaimHostJoinResponse | A `claim` that is unspecified or a number that names no value. A `sid`, `ya`, `offer` or `expires` that is set when the claim is not `HOST_JOIN_CLAIM_CLAIMED`, or missing when it is. A `sid` that is set and is not exactly 16 bytes, a `ya` that is set and is not exactly 32 bytes, an `offer` that is set and is empty or longer than 8,192 bytes, and an `expires` that is set and is 0 or above 2^53-1. |
| AnswerHostJoinRequest | A `sid` that is not exactly 16 bytes. A `yb` that is not exactly 32 bytes. An `answer` that is empty or longer than 81,920 bytes. A `tb` that is not exactly 64 bytes. |
| WaitHostJoinRequest | A `sid` that is not exactly 16 bytes. A `state_was` that is present and is unspecified or a number that names no value. |
| WaitHostJoinResponse | A `state` that is unspecified or a number that names no value. A `state` of `HOST_JOIN_STATE_WAITING`, which a claiming tenant never reads. A `ta` that is set when the state is not `HOST_JOIN_STATE_CONFIRMED`, or missing when it is, or that is set and is not exactly 64 bytes. |
| CancelHostJoinRequest | A `sid` that is not exactly 16 bytes. |
| CancelHostJoinResponse | A `state` that is unspecified or a number that names no value. A `state` of `HOST_JOIN_STATE_WAITING`, `HOST_JOIN_STATE_ANSWERED` or `HOST_JOIN_STATE_CONFIRMED`. |
| ListKeyListsRequest | Nothing. This always passes. |
| ListKeyListsResponse | More than 16 `keylists`. An entry that fails the entry check with a limit of 73,728, or that does not hold exactly 1 signature. No keylists passes. |
| ListLoginReportsRequest | A `host` that is not a host name. A `kind` that is unspecified or a number that names no value. A `since` that is present and is 0 or above 2^53-1. A failed cursor check on `after`. A failed limit check. |
| ListLoginReportsResponse | More than 1,000 `reports`. A report whose `report` fails the signed check with a limit of 458,752, or whose `received_at` is 0 or above 2^53-1. A total length of the reports above 786,432, counted as the paragraph on the caps in "The `OwnerService` service" gives it. A failed cursor check on `next`. No reports passes. |
| PutKeyHandleRequest and GetKeyHandleResponse | A `handle_doc` that fails the signed check with a limit of 12,288. |
| PutKeyHandleResponse | A failed verdict check. |
| GetKeyHandleRequest | A `tenant` that is not a coordinator tenant, the UUID of `readauth.md`. A `fingerprint` that is not `SHA256:` and the unpadded standard base64 of 32 bytes in its one spelling, which is 43 characters whose last one has no bit past the 32 bytes. A string of any other length is refused before it is decoded. |
| ListChangesRequest | Nothing. This always passes. |
| ListChangesResponse | More than 16 `changes`. A change that fails the `CandidateChange` check. No changes passes. |
| CandidateChange | A `hash` that fails the hash check. A `version` or `stored_at` that is 0 or above 2^53-1. A `signers` below 1 or above 16. |
| ListCandidateGrantsRequest | A failed cursor check on `after`. A `limit` below 1 or above 100. A `server` that is present and is not a host name. |
| ListCandidateGrantsResponse | More than 100 `grants`. A grant that fails the `CandidateGrant` check. A failed cursor check on `next`. No grants passes. |
| CandidateGrant | A `server` that is not a host name. A `hash` that fails the hash check. A `fingerprint` that fails the fingerprint check of `GetKeyHandleRequest`. |
| SignUpRequest | A `code` that is not the unpadded base64 of 32 bytes in the URL-safe alphabet in its 1 spelling, which is 43 characters whose last one has no bit past the 32 bytes. A `code_verifier` that is not 43 to 128 characters, each a letter, a digit, `-`, `.`, `_` or `~`. No `admin_keys` or more than 16, or an admin key that fails the key line check. A `threshold` of 0 or above 15. No `read_keys` or more than 4, or a read key that fails the key line check. No `recovery_keys` or more than 4, a recovery key that fails the key line check, or 2 recovery keys with 1 identity, or a recovery key that is not 1 of `admin_keys` by encoding and has the identity of 1 of them, where a key and its FIDO twin are 1 identity (`policydoc.md`, "Key lines"). A number of `sigs` other than the number of `admin_keys`, or a signature that is empty or longer than 4,096 bytes. |
| GetSignUpRequest | Nothing. This always passes. |
| GetSignUpResponse | An `offer` that is unspecified or a number that names no value. |
| SignUpResponse | A response that sets both `tenant` and `existing_created_at`, or neither. A `tenant` that is set and is not a coordinator tenant, the UUID of `readauth.md`. An `existing_created_at` above 2^53-1. |
| RegisterNotificationsRequest | An `apns_token` that is empty or longer than 256 bytes. An `environment` that is unspecified or a number that names no value. A `ts` of 0 or above 2^53-1. |
| UnregisterNotificationsRequest | A `ts` of 0 or above 2^53-1. |
| RegisterNotificationsResponse and UnregisterNotificationsResponse | Nothing. These always pass. |
| ListAuditRowsRequest | A `from_seq` above 2^53-1. A `since_ts` that is present and is 0 or above 2^53-1. A `since_ts` that is present with a `from_seq` above 0. A failed limit check. |
| AuditHead | A `payload` that is empty or longer than 256 bytes. A `sig` that is empty or longer than 4,096 bytes. A `key` that fails the key line check. |
| ListAuditRowsResponse | An absent `head`, or one that fails the `AuditHead` check. A `first_seq` of 0 or above 2^53-1. More than 1,000 `rows`, a row that is empty or longer than 131,072 bytes, or a total encoded length of the rows above 786,432. No rows passes. |
| AccessRequest | A `request` that fails the signed check with a limit of 2,048. A `state` that fails the enum check. A `cert` that is set when the state is not `REQUEST_STATE_APPROVED`, or missing when it is. A `cert` that fails the certificate check. A `denied_note` that is set when the state is not `REQUEST_STATE_DENIED`, or that is empty, longer than 500 bytes or not printable ASCII. |
| ProveJoinRequestRequest | A `request_id` that is not 32 lower-case hexadecimal characters. A `proof` that is not exactly 32 bytes. |
| ProveJoinRequestResponse and ApplyMethodChangeResponse | A failed verdict check. |
| JoinIdentity | A `method_id` that is not 32 lower-case hexadecimal characters. A `method` that is not `apple`, `github`, `google` or `passkey`. An `email` that is present and is outside the email grammar of signin.md, "The method change object", or is present with a `method` other than `apple` or `google`. A `login` that is present and is outside the GitHub login grammar there, or is present with a `method` other than `github`. A `passkey_label` that is present and is longer than 64 bytes or not printable ASCII from 0x20 to 0x7E, that is present with a `method` other than `passkey`, or that is missing with `passkey`. |
| RedeemJoinCodeRequest | A `code` or a `code_verifier` that fails the check of its field in SignUpRequest. |
| RedeemJoinCodeResponse | A `handle` that is not the unpadded base64 of 32 bytes in the URL-safe alphabet in its 1 spelling, the check of a `code` in SignUpRequest. A `tenant` that is not a coordinator tenant, the UUID of `readauth.md`. A `head_version` or `created_at` of 0 or above 2^53-1. A `head_hash` that fails the hash check. No `admin_labels`, more than 16, or a label that is not an account name. |
| BlockJoinIdentityRequest | No member of `from`. A `request_id` or a `method_id` that is not 32 lower-case hexadecimal characters. |
| BlockJoinIdentityResponse | A `block` that is missing or fails the `JoinBlock` check. |
| JoinBlock | A `block_id` that is not 32 lower-case hexadecimal characters. An `identity` that is missing or fails the `JoinIdentity` check. A `blocked_at` of 0 or above 2^53-1. |
| ListJoinBlocksRequest, LiftJoinBlockResponse, ListMethodChangesRequest, ListSignInMethodsRequest and GetClosureRequest | Nothing. These always pass. |
| ListJoinBlocksResponse | More than 64 `blocks`. A block that fails the `JoinBlock` check. 2 blocks with 1 `block_id`. No blocks passes. |
| LiftJoinBlockRequest | A `block_id` that is not 32 lower-case hexadecimal characters. |
| StartMethodAddRequest | A `change` that is not 32 lower-case hexadecimal characters. A `provider` that is not `apple`, `github`, `google` or `passkey`. A `code_challenge` that fails the check of a `code` in SignUpRequest. |
| StartMethodAddResponse | A `run` that fails the check of a `code` in SignUpRequest. |
| FinishMethodAddRequest | A `run` or a `code` that fails the check of a `code` in SignUpRequest. A `code_verifier` that fails its check in SignUpRequest. |
| FinishMethodAddResponse | A `record` that is missing or fails the `MethodRecord` check. |
| MethodRecord | A `provider` that is not `apple`, `github`, `google` or `passkey`. A set of fields other than the one that signin.md, "The method change object", gives a document of that `provider`: `subject` and an optional `email` for `apple` and `google`, `subject` and an optional `login` for `github`, and `credential` and `key_hash` for `passkey`. A field outside its grammar there, a subject of GitHub included, which is the decimal user ID. |
| ApplyMethodChangeRequest | A `change` that fails the signed check with a limit of 2,048. |
| ListMethodChangesResponse | More than 100 `changes`. A change that fails the `AppliedMethodChange` check. No changes passes. |
| AppliedMethodChange | A `change` that fails the signed check with a limit of 2,048. An `applied_at` of 0 or above 2^53-1. |
| ListSignInMethodsResponse | More than 64 `methods`. A method that fails the `SignInMethod` check. 2 methods with 1 `id`. An `account_created_at` of 0 or above 2^53-1. No methods passes. |
| SignInMethod | An `id` that is not 32 lower-case hexadecimal characters. A `kind` that is not `apple`, `github`, `google` or `passkey`. An `email`, a `login` or a `passkey_label` that the `JoinIdentity` check refuses for a `method` of this `kind`. A `synced` that is set when the `kind` is not `passkey`. An `added_at` of 0 or above 2^53-1. An `added_from` that is present and is not an account name. A `last_used_at` that is present and is 0 or above 2^53-1. A `this_session` that is true. A `subject` that is missing for `apple`, `github` or `google`, or is set for `passkey`, a `credential` or a `key_hash` that is missing for `passkey` or set for any other `kind`, and any of them outside its grammar in signin.md, "The method change object". |
| PostClosureRequest | A `closure` that fails the entry check with a limit of 2,048, or that holds no signature. |
| PostClosureResponse | A failed verdict check. A `deleted` that is true when the verdict is `UPLOAD_VERDICT_REFUSED`. |
| GetClosureResponse | A `closure` that is set and fails the entry check with a limit of 2,048, or that holds no signature. An unset `closure` passes. |
| BindHostedCARequest | No `admin_keys` or more than 16, a key that fails the key line check, or 2 that are 1 secret. A `threshold` of 0, above the number of keys or above 15. These are the rules of an anchor in `policydoc.md`, as the bind job row of `PollResponse` gives them. A `nonce` that is not 32 bytes. |
| BindHostedCAResponse | No member of `result`. A `binding` that fails the entry check with a limit of 65,536 or has other than 2 signatures. A `refusal` other than `REFUSAL_INVALID`. |

A receiver MUST refuse every message that the table says its check refuses, and MUST NOT refuse a message that the table says passes. A handler gives `invalid_argument` and a client gives `internal`. (no vector: the corpus holds no proto message, and pkg/proto/owner/v1's tests have 1 row for each refusal in this table)

### OwnerService refusals

The Connect codes are those of the refusals section above, with these additions. A token that "Who may call OwnerService" answers `Removed` is `permission_denied`. Any other request that is not authenticated is `unauthenticated`, as `readauth.md` says, and so is a call token whose spend ID is already spent, so a replay learns nothing, and `GetKeyHandle`, `RegisterHostJoin`, `GetHostJoinAnswer` and `ConfirmHostJoin` are never one, because they take no token. A `GetPolicy` or `GetGrants` for a version or hash that is not stored is `not_found`, and a hash of a candidate that is not live, as the subsection "Candidate documents" defines it, counts as one that is not stored. So is a `GetHostReport` for a host with no accepted report, a `GetHostKey` for a host with no document that counts, a `GetKeyHandle` for a tenant and key with no document that counts, a `ListLoginReports` for a host that the tenant has not enrolled, and a `ListAuditRows` for a tenant whose log has no row. A `ListAuditRows` whose head the coordinator can't sign is `unavailable`. A `GetRequest`, `ApproveRequest` or `DenyRequest` for an `id` that is not stored is `not_found`, and so is a `GetInvite`, `WaitInvite`, `CancelInvite` or `RevealInvite` for an `invite_id` that is not stored, and a `GetJoinRequest`, `AnswerJoinRequest`, `RevealJoinRequest` or `CancelJoinRequest` for a `request_id` that is not stored or that a join request's key may not read. A join request procedure to a coordinator that does not serve the device sign-in of pairing.md is `unimplemented`, as "Join requests" says. A host join procedure to a v0.1 coordinator is `unimplemented`. A `GetHostJoinAnswer` or `ConfirmHostJoin` whose poll secret's SHA-256 no record holds is `not_found`, and so is a `ClaimHostJoin` whose handle names no record or whose record has ended, and an `AnswerHostJoin`, `WaitHostJoin` or `CancelHostJoin` whose `sid` names no record that the caller's tenant claims. A `RegisterHostJoin` with an offer that has no `report_pub`, or with a `sid` or a poll secret hash that a record or a tombstone holds, other than a retry, is `invalid_argument`, and an `AnswerHostJoin` that is no duplicate on a record that its tenant claims and that no longer reads `HOST_JOIN_STATE_CLAIMED` is `failed_precondition`. A host join procedure past a limit or a budget of "Host joins" that names it is `resource_exhausted`, and so is a `RegisterHostJoin` with no handle free, but a `ClaimHostJoin` from a tenant at its cap of claims answers `HOST_JOIN_CLAIM_TOO_MANY_JOINS`, and a third claim of 1 record by 1 tenant answers `HOST_JOIN_CLAIM_CLAIMED_TWICE`. A `Narrow` whose `ts` is outside the window is `failed_precondition`, and so is a `Narrow` whose scope holds a stored head that names no narrowing key, a `PostRecords` for a tenant or server with no stored head and a `PutKeyHandle` for a tenant with none. A `GetKeyHandle` from a source over its rate is `resource_exhausted`, and so is a `GetKeyHandle` that the coordinator limits by the tenant it names, because it has no room to track the source, unless the request names a stored handle. A `RegisterNotifications` or `UnregisterNotifications` that no key of its key set authenticated is `unauthenticated`, and both are `unimplemented`, once authenticated, on a coordinator that sends no notifications. Both are `out_of_range` for a `ts` outside the window of `Narrow`, a `RegisterNotifications` for an APNs environment that the coordinator does not send in is `failed_precondition`, and either call whose `ts` is below its key's mark is `aborted` ("Notifications", steps 1 to 6). A `SignUp` to a coordinator that does not serve sign-up is `unimplemented`, a `SignUp` from a source over its rate, one that the coordinator limits by its code when the code has no bucket or an empty one, and one from a source at its cap on the tenants it makes are `resource_exhausted`, and a `SignUp` gives the other codes that the steps of "Sign-up" name, so a code that is not live, a verifier that does not match its code and a signature that fails are all `unauthenticated`, and a list of signatures whose check gave no verdict is `unavailable`. A record, a grants document, a policy document or a key list whose signatures name a namespace that the procedure does not take, or more than 1 namespace, is `invalid_argument`. Every other refusal of a document, a record or a narrowing is a response with a `Refusal`, and not an error.

From v0.2.1, `RedeemJoinCode` and a repeat of an applied closure take no token, so neither is ever a replay of a spent token. A `RedeemJoinCode` whose code is not live or whose verifier does not match is `unauthenticated` and spends nothing, one for a tenant with no head is `failed_precondition`, and one from a source over its rate is `resource_exhausted`. A `CreateJoinRequest` whose handle is not live, is spent, names another tenant or comes with a token is `unauthenticated`, and one whose identity already has a live join request is `already_exists`. A `ProveJoinRequest` for a `request_id` that is not stored or that its key may not read is `not_found`. A `BlockJoinIdentity` for a request or a method that the tenant doesn't hold is `not_found`, and one past the tenant's 64 blocks is `resource_exhausted`. A `LiftJoinBlock` for a `block_id` that the tenant doesn't hold is `not_found`. A `StartMethodAdd` with a `change` that has a run or a record is `already_exists`, one past the tenant's runs or methods is `resource_exhausted`, and one that names `apple` on a v0.2.1 coordinator is `failed_precondition` (signin.md, before "Terms"). An `ApplyMethodChange` of an `add` that would give the tenant a 65th method is `resource_exhausted`. A `FinishMethodAdd` for a run that the tenant doesn't hold is `not_found`, and one with a code or a verifier that is not the run's, or for a run that already finished, is `failed_precondition`. A `PostClosure` of a different closure while a candidate closure is live is `already_exists`, and one from a source over its rate is `resource_exhausted`. An `ApplyMethodChange` or a `PostClosure` whose signatures gave no verdict is `unavailable`. A `LiftJoinBlock` or a `PostClosure` whose token a read key signed is `unauthenticated`. Every other refusal of a method change or a closure is a response with a `Refusal` ("The `Refusal` enum").

A `BindHostedCA` to a coordinator that hosts no CA is `unimplemented`, and one for a tenant with no stored head is `failed_precondition`, and so is one whose `nonce` names a kept bind job with other `admin_keys` or `threshold`, and one with another `nonce` while the tenant has a bind job with no result. A `BindHostedCA` whose hold ends with no result is `unavailable`. The hosted CA's refusal of a bind job is a response with a `Refusal`, and not an error ("Hosted CA bindings").

### OwnerService examples

An upload that is stored, and one that is refused, are written as follows. `version` is a `uint64`, so it is a JSON string.

```
{"verdict":"UPLOAD_VERDICT_STORED","version":"3"}
{"verdict":"UPLOAD_VERDICT_REFUSED","refusal":"REFUSAL_QUORUM"}
```

A `Narrow` request that removes 1 certificate ID and 1 line, with the CA key line cut short here, and the refusal that it gets when the scope holds no head.

```
{"scope":"server:web1","ca":"ssh-ed25519 AAAA...","ts":"1700000000","entries":[{"id":"deploy-1201"},{"line":{"principal":"deploy@web1","command":"/usr/bin/backup"}}]}
{"refusal":"REFUSAL_SCOPE"}
```

A `ListLoginReports` request for the login reports of a host from a time on, and a page of 1 report with the payload and the signature cut short here. `since` and `receivedAt` are `uint64`, so they are JSON strings, and `kind` is the name of its value.

```
{"host":"web1","kind":"REPORT_KIND_LOGINS","since":"1700000000","limit":1000}
{"reports":[{"report":{"payload":"eyJob3N0Ijoid2ViMSIs...","sig":"LS0tLS1CRUdJTiBTU0hTSUc..."},"receivedAt":"1700000050"}],"next":"c"}
```

A `SignUp` request from a phone that anchors with its own admin key and its software recovery key, with the code and the verifier of the examples of `signin.md`, and the key lines and the signatures cut short here. Then its 2 answers: a tenant, and the creation time of another tenant that the code's identity already holds. `existingCreatedAt` is a `uint64`, so it is a JSON string.

```
{"code":"KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio","codeVerifier":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","adminKeys":["ecdsa-sha2-nistp256 AAAA... owner-phone","ecdsa-sha2-nistp256 AAAA... owner-recovery"],"threshold":1,"readKeys":["ecdsa-sha2-nistp256 AAAA... owner-phone-read"],"recoveryKeys":["ecdsa-sha2-nistp256 AAAA... owner-recovery"],"sigs":["LS0tLS1CRUdJTiBTU0hTSUc...","LS0tLS1CRUdJTiBTU0hTSUc..."]}
{"tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"}
{"existingCreatedAt":"1700000000"}
```

A `RegisterNotifications` request from a phone of the App Store build whose APNs token is the 32 bytes from 0x00 to 0x1f, made at Unix time 1800000000, is the 122 bytes below, with the token as base64. The body hash of its call token (`readauth.md`, "The body hash") is `sha256:f489817cff4aac41d4fc836d14e1262b3ad413a2b0501b58efeeb70e4a02e58c`. The coordinator sends to that token at the path `/3/device/000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`, and the call's answer is `{}`.

```
{"apnsToken":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","environment":"APNS_ENVIRONMENT_PRODUCTION","ts":"1800000000"}
```

## The AgentService schema

`tilism/access/agent/v1/agent.proto` defines the package `tilism.access.agent.v1`, which holds the service `AgentService` that an agent's `tlmaccess` client calls. It uses the same wire, the same JSON encoding, the same caps rules and the same `Entry` and `Signed` messages as the sections above, and it takes `UploadVerdict`, `Refusal`, `RequestState`, `InviteState` and `AccessRequest` from `OwnerService` where it needs them. This part gives what differs. Every document that travels in this service is signed in a namespace of its own, and the formats of the request, ask, join and invite documents are specified in `agentdoc.md`, so this part gives only their envelopes, their caps and the rules of the procedures. (no vector: the corpus holds no proto message)

### Procedures and paths

Every procedure is unary. The service name is `tilism.access.agent.v1.AgentService`, so the paths are these.

| Path | Method |
|---|---|
| `/tilism.access.agent.v1.AgentService/CreateRequest` | `CreateRequest` |
| `/tilism.access.agent.v1.AgentService/GetRequest` | `GetRequest` |
| `/tilism.access.agent.v1.AgentService/WaitRequest` | `WaitRequest` |
| `/tilism.access.agent.v1.AgentService/ListRequests` | `ListRequests` |
| `/tilism.access.agent.v1.AgentService/GetPolicy` | `GetPolicy` |
| `/tilism.access.agent.v1.AgentService/GetHostKey` | `GetHostKey` |
| `/tilism.access.agent.v1.AgentService/RequestCert` | `RequestCert` |
| `/tilism.access.agent.v1.AgentService/JoinInvite` | `JoinInvite` |
| `/tilism.access.agent.v1.AgentService/GetInvite` | `GetInvite` |
| `/tilism.access.agent.v1.AgentService/ProveInvite` | `ProveInvite` |

### Who may call AgentService

A procedure with the method option `idempotency_level = NO_SIDE_EFFECTS` takes a read token, and every other procedure takes a call token, as `readauth.md` says. For every procedure but `JoinInvite`, `GetInvite` and `ProveInvite`, a coordinator MUST accept a token only when it is signed by the key of an agent in the `agents` object of the tenant's stored policy head, compared by the exact encoding of the key, and the caller is that agent. A key appears in 1 place of a policy (`policydoc.md`), so the caller is never ambiguous. A coordinator MUST NOT accept an admin key, a read key or a delegation key for any procedure of this service. A coordinator MUST NOT accept an agent token while the head has expired. A coordinator MUST answer a token that verifies under the key of an agent of that head with `permission_denied` that names `Expired`, before any procedure runs, and MUST answer any other token with `unauthenticated`, so that an agent can tell that the owner's policy lapsed from a key that is wrong, and nothing runs for either. `OwnerService` reads an expired head's keys only so that the owner can publish its renewal, and no procedure of this service publishes a policy, so an expired head admits no agent. (no vector: the coordinator holds the keys and `readauth.md` leaves the key policy to the verifier)

`JoinInvite`, `GetInvite` and `ProveInvite` take a third kind of key, the invite key, in place of an agent key, and no other procedure does. They serve both kinds of invite ("The OwnerService schema", the invite procedures), so a new owner device that holds a device token calls them as an agent calls them, and in the rules of the 2 procedures a new device stands where they say an agent. A coordinator MUST take the invite from the key that signed the token and never from the request. It MUST accept the invite key for `GetInvite` until the invite's expiry time, whatever the invite's state, so that `tlmaccess init` can stop with the reason when the invite is `INVITE_STATE_APPROVED` or `INVITE_STATE_CANCELLED`. It MUST accept the invite key for `JoinInvite` only while the invite is `INVITE_STATE_OPEN` or `INVITE_STATE_JOINED` and before its expiry time, so that a second use of the join token reaches `JoinInvite`'s rule below and cancels the invite, and MUST check the state again, so that 2 concurrent calls cannot both join. It MUST accept the invite key for `ProveInvite` of a device invite until the invite's expiry time, and pairing.md's "Storage" of a proof decides the answer. (no vector: the check needs the coordinator's stored invite)

A procedure that takes an `id` MUST answer `not_found` for an `id` that is another agent's, as it does for an unknown one, so that no procedure of this service reads beyond the caller's own requests. The token only says who is calling. A coordinator MUST read the tenant and the agent of a request from the verified document and never from the envelope, and the state in an answer is its word, so a reader decides nothing from it. (no vector: the coordinator implements this)

### The `AgentService` service

The caps are in bytes, and the default of 1,048,576 applies where the method has no option for it.

| Method | Request | Response | Token | Request cap | Response cap | Meaning |
|---|---|---|---|---|---|---|
| `CreateRequest` | `CreateRequestRequest` | `CreateRequestResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Stores the agent's signed request, in the namespace `tlmaccess-agent-request`. |
| `GetRequest` | `GetRequestRequest` | `GetRequestResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns 1 of the agent's own requests. |
| `WaitRequest` | `WaitRequestRequest` | `WaitRequestResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns 1 of the agent's own requests, held for up to 25 seconds as `Fetch` is. |
| `ListRequests` | `ListRequestsRequest` | `ListRequestsResponse` | read | 1,048,576 (default) | 2,097,152 (2 MiB) | Pages through the agent's own requests, newest first. |
| `GetPolicy` | `AgentServiceGetPolicyRequest` | `AgentServiceGetPolicyResponse` | read | 1,048,576 (default) | 5,767,168 (5.5 MiB) | Returns a stored policy document, the head when no version is named. |
| `GetHostKey` | `AgentServiceGetHostKeyRequest` | `AgentServiceGetHostKeyResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns the host key document that the coordinator holds for a host. |
| `RequestCert` | `RequestCertRequest` | `RequestCertResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Relays the agent's signed ask to the CA, and returns the certificate that the CA issued, held for up to 25 seconds. |
| `JoinInvite` | `JoinInviteRequest` | `JoinInviteResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Binds a new agent key to an open invite, in the namespace `tlmaccess-agent-join`, or a new owner device's keys to an open device invite, in `tlmaccess-device-join`. |
| `GetInvite` | `GetInviteRequest` | `GetInviteResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Returns the state of the invite of the calling invite key, the invite as the owner signed it, and the owner devices' reveals. |
| `ProveInvite` | `ProveInviteRequest` | `ProveInviteResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Stores a new owner device's proof of the role swap for a device invite, which the approver reads in `StoredInvite.proof` (pairing.md, "The proof of the role swap"). v0.2.1. |

The cap of 2,097,152 holds a page of 100 requests at their largest, as `ListRequestsResponse` below limits them, each with its document, its signature and its certificate at the caps below. The cap of 5,767,168 is that of a policy entry, as for `OwnerService.GetPolicy`. (no vector: the corpus holds no proto message, and the tests of `pkg/proto/wire` build the largest message that the validation accepts for each of the 2 caps that are not the default, and check that its JSON encoding fits)

`WaitRequest` is the long-poll of `GetRequest`, with the shape of `Fetch`'s hold. It answers at once when the request's state differs from `state_was`, or when `state_was` is absent. Otherwise a coordinator MUST hold the call for up to 25 seconds, answer as soon as the state changes, and answer with the request as it is when the hold ends, changed or not. A coordinator MUST hold at most 2 calls of 1 agent at once, and MUST answer a further call at once with the request as it is. A hold on a pending request MUST end at the request's expiry, 15 minutes after its `ts`, at the latest, and the call then answers with `REQUEST_STATE_EXPIRED`, because the expiry is derived and fires no event that would wake a hold. A client that sets a timeout MUST make it more than 25 seconds, as for `Fetch`. (no vector: the coordinator implements this)

`ListRequests` gives the agent's own requests, newest first, under the paging rule of `ListRecords` above, with a `limit` from 1 to 100. A cursor of this service is text that only the coordinator reads. (no vector: the coordinator implements this)

`GetPolicy` returns the stored policy document of the version, or of the head, exactly as the owner signed it, and an agent verifies it as `policydoc.md` says, because the coordinator's word decides nothing. An agent that holds an older version walks the chain forward, because each document follows its predecessor (`policydoc.md`, "Following the head"). With `if_not` set and the head's hash equal to it, the answer holds no document. A request with no `if_not` for a version that is not stored MUST be answered with `not_found`, and never with an answer that holds no document. A client that sent no `if_not` MUST refuse an answer that holds none. The agent receives the whole policy document and not a view of it, so it sees every host's name and address, which accounts reach root, the other agents' names and keys, each delegation's keys and scope, and the admin keys. (no vector: the coordinator implements this, and the second rule needs the request that goes with the response)

`GetHostKey` returns the document of `hostreport.md` that the owner signed in the namespace `tlmaccess-host-key`, as `OwnerService.GetHostKey` does, and a coordinator MUST answer `not_found` when it holds none that counts. The document names the host's report key and not sshd's host key, so it is no pin. An agent trusts a host's key only through the host's certificate (bundle.md, `host_cert`), with `@cert-authority` lines in its `known_hosts` that name the admin keys of the policy document that it verified, which every grants document copies, under the patterns of each host's name, `names` and `addrs`, and through nothing else, and it refuses a key that the policy's `revoked_host_keys` lists, plain or certified (`policydoc.md`, "Revoked host keys"). An agent can't reach a host that serves no host certificate, by `host_cert` or `host_cert_keep`, until the owner certifies that host. (no vector: the coordinator implements this)

### The `CreateRequestRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request` | `request` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The request document and the agent's signature over it, in the namespace `tlmaccess-agent-request`. The payload is at most 2,048 bytes. |

### The `CreateRequestResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the request was refused. |
| `id` | `id` | `optional string` | 3 | Explicit presence. Set when the verdict is not `UPLOAD_VERDICT_REFUSED` and only then. | The request's `id` from the document, 32 lower-case hexadecimal characters. |
| `state` | `state` | `optional RequestState` | 4 | Explicit presence. Set exactly when `id` is. | The request's state, which for `UPLOAD_VERDICT_DUPLICATE` is its current one. |

### The `GetRequestRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `id` | `id` | `string` | 1 | No presence. Absent and empty are the same, and an empty `id` is refused. | The `id` of 1 of the agent's own requests, 32 lower-case hexadecimal characters. |

### The `GetRequestResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request` | `request` | `AccessRequest` | 1 | Message field with presence. Absent is refused as a request with no document. | The request. |

### The `WaitRequestRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `id` | `id` | `string` | 1 | No presence. Absent and empty are the same, and an empty `id` is refused. | The `id` of 1 of the agent's own requests. |
| `state_was` | `stateWas` | `optional RequestState` | 2 | Explicit presence. Absent means the caller holds no state, and the call answers at once. | The state that the caller holds. |

### The `WaitRequestResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `request` | `request` | `AccessRequest` | 1 | Message field with presence. Absent is refused as a request with no document. | The request. |

### The `ListRequestsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `after` | `after` | `optional string` | 1 | Explicit presence. Absent means the first page. Present and empty is refused. | The `next` of the previous page, in the form of `ListRecordsRequest.after`. |
| `limit` | `limit` | `uint32` | 2 | No presence. Absent and 0 are the same, and a limit of 0 is refused. | The most requests in the page, from 1 to 100. |

### The `ListRequestsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `requests` | `requests` | `repeated AccessRequest` | 1 | Repeated. Absent is an empty list, which is legal at the end of the list. | The requests of the page, newest first, at most 100. |
| `next` | `next` | `optional string` | 2 | Explicit presence. Absent means the end of the list. Present and empty is refused. | The cursor for the next page. |

### The `AgentServiceGetPolicyRequest` message

The name has the service in it because this file describes each message under a heading of its short name, and `OwnerService` has a `GetPolicyRequest`, which has no `if_not`.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `version` | `version` | `optional uint64` | 1 | Explicit presence. Absent means the head. Present and 0 is refused. | The version to return, from 1 to 2^53-1. It is not sent with `if_not`. |
| `if_not` | `ifNot` | `optional string` | 2 | Explicit presence. Absent means no condition. Present and empty is refused. | The hash of a policy document, as `sha256:` and 64 lower-case hexadecimal digits. When the head has it, the answer holds no document. |

### The `AgentServiceGetPolicyResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `policy` | `policy` | `Entry` | 1 | Message field with presence. Unset is legal, because the response alone cannot say whether the request had `if_not`. | The stored policy document, unset only when the request had `if_not` and the head has that hash. The object is at most 4,194,304 bytes. |

### The `AgentServiceGetHostKeyRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `host` | `host` | `string` | 1 | No presence. Absent and empty are the same, and an empty host is refused. | The host, as a host name. |

### The `AgentServiceGetHostKeyResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `key_doc` | `keyDoc` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The host key document exactly as the owner signed it, in the namespace `tlmaccess-host-key`. The payload is at most 2,048 bytes. |

### The `RequestCertRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `ask` | `ask` | `Signed` | 1 | Message field with presence. Absent is refused as a payload that is empty. | The agent's ask document and its signature, in the namespace `tlmaccess-cert-ask`. The payload is at most 4,096 bytes. The coordinator does not alter the ask, and decodes it only to check a posted cert, as "The `CAService` service" says. |

`RequestCert` is 1 call. The coordinator relays the ask to the CA, which only makes outbound connections, through the jobs of `CAService`, and the CA decides. The coordinator holds the call for up to 25 seconds, and at most 8 calls of 1 agent at once, so a further call ends at once, and a call that ends with no result is `unavailable`, which a client retries with the same bytes. The ask holds a 16-byte `id` and a `ts`, and the CA refuses a `ts` outside its window and remembers each spent `id` for that window. A retry of the same signed bytes, after a lost answer, gets the certificate that the CA already issued for that `id` and spends nothing, and a new `id` is a new certificate. A refusal of the CA is `permission_denied`, as "CAService refusals" says. A coordinator MUST NOT issue, re-sign or alter anything of what the CA returns, and MUST record a certificate and answer the held call with it in 1 transaction, as `PostResult` below says. A client that sets a timeout MUST make it more than 25 seconds, as for `Fetch`. (no vector: the coordinator and the CA implement this)

### The `RequestCertResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `certs` | `certs` | `repeated bytes` | 1 | Repeated. Absent is an empty list, which is refused. | The certificate that the CA issued, exactly 1, 1 to 4,096 bytes and as the CA made it. The field is repeated in the published schema, and the validation holds it to 1, because 1 ask names 1 command. |
| `not_after` | `notAfter` | `uint64` | 2 | No presence. Absent and 0 are the same, and a time of 0 is refused. | When the certificate ends, in Unix seconds, from 1 to 2^53-1. |

### The routine certificate

The certificate that the routine CA signs for an ask, under a routine grant or an envelope grant, is an OpenSSH user certificate in the wire form of "The delegate's certificate", and it has the same shape. The unsigned certificate is made from the policy head that the CA verified and the ask that it verified, and the agent accepts a certificate only when that same certificate is made for the same head and ask, so that the CA and the agent cannot disagree about its shape. Nothing in it comes from the coordinator. A CA MUST sign no certificate that has other fields than these, and an agent MUST NOT use one. (no vector: the corpus holds no certificate; pkg/routinecert's tests hold each field, `routinecert.Build` makes the certificate from the head and the ask that `agentdoc.VerifyAsk` returned, and `routinecert.Check` accepts a certificate only when `Build` makes the same one, and no other code decides what it holds, with internal/certshape holding the shape that it shares with the delegate's certificate)

| Field | Value |
|---|---|
| type | A user certificate. |
| key | The agent's key in the policy head. |
| key ID | The agent's name, which an `id` entry of a revocation record revokes (`revocation.md`). |
| serial | The first 8 bytes of the ask's `id`, as an unsigned integer. An ask whose first 8 bytes are 0 gets no certificate, because a KRL cannot hold serial 0. |
| principals | The 1 principal `account@host` of the ask. |
| `valid_after` | The time of issue minus 60 seconds, which covers a host whose clock runs behind. |
| `valid_before` | The time of issue plus the ask's `ttl_s`, or the head's `expires` when that is earlier. "What the routine CA may issue" in `policydoc.md` holds `ttl_s` to the grant's, and the ask's format holds it to at least 60 (`agentdoc.md`), which is the floor: no more is added to it, because a shorter certificate gives less. A certificate ends no later than the head that judged it, so that a coordinator that withholds a newer head cannot get one that outlives this head by up to the grant's lifetime. The lifetime is clamped to the head's `expires` and not refused, so that a login asked for in the last day of a head still works, and a host drops the routine CA's line when its grants document expires anyway. A time of issue at or after the head's `expires` gets no certificate. |
| critical options | `source-address` set to the agent's `from` in the head when it has one, `force-command` set to the ask's `command` when it has one, and no other. An envelope grant's certificate always has a `force-command`, because the grant lists its commands. |
| extensions | `permit-pty` and no other, which is what a host's `restrict,pty` line of the routine CA allows (bundle.md). |

The check of a routine certificate takes the head, the caller's tenant, the ask, the certificate and the agent's clock. It refuses a certificate that has no key, no signing key or no signature, and a signing key that is not the head's `routine_ca`, compared by its wire form. It reads the time of issue as `valid_after` plus 60 seconds and refuses a time more than 30 seconds ahead of the clock or more than 15 minutes behind it, the window of "The delegate's certificate", which covers a certificate that the CA stored and returns to a retry of the ask, up to 330 seconds after it signed. It then judges the ask by "What the routine CA may issue" and compares the certificate with the one that is made for that head and ask at that time, apart from the nonce and the signature. The signature MUST verify under `routine_ca`, and the certificate MUST NOT have ended. (no vector: pkg/routinecert's tests have a row for each refusal that it adds to the shared shape, and pkg/approval's for the shape)

| Refusal | Meaning |
|---|---|
| `UntrustedKey` | The head has no `routine_ca`, or a key other than it signed the certificate. |
| `Invalid` | The ask is for another tenant than the caller's, names an agent that the head does not have, or has an `id` that starts with 8 zero bytes, or the clock is before 1970. Or the certificate lacks a key, a signing key or a signature, is not the one that is made for that head and ask, has a time of issue outside the window, has a signature that does not verify, or has ended. |

An ask that no grant covers is refused with the `Scope` refusal of `policydoc.md`, and so is a `ttl_s` over 86,400, which is refused before any lifetime is computed from it, and a time of issue at or after the head's `expires`. A certificate that ends later than the head's `expires` is not the one that is made for that head and ask, so the check refuses it as `Invalid`. The signature MUST be `rsa-sha2-256` or `rsa-sha2-512` when `routine_ca` is an RSA key, and `ssh-rsa` (SHA-1) is refused as `Invalid`, because a host refuses it by default. A key of another type signs in its own algorithm. (no vector: pkg/routinecert's tests)

### The `JoinInviteRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `join` | `join` | `Entry` | 1 | Message field with presence. Absent is refused as an entry with no object. | The join document, in the namespace `tlmaccess-agent-join`, or `tlmaccess-device-join` for a device invite, with exactly 2 signatures over the same bytes: the invite key's, which shows that the joiner holds the token, and the joining key's, the `agent_key` or the device join's `key`, which shows that it holds the key. The object is at most 2,048 bytes. |

`join` is an `Entry` because a `Signed` holds 1 signature. A coordinator MUST verify both signatures before it stores the document, taking the invite key from the stored invite and never from the document, and MUST fail the call with `invalid_argument` when the signatures name a namespace other than the join namespace of the stored invite's kind, or more than 1. A signature that does not verify is `UPLOAD_VERDICT_REFUSED` with the reason that `sshsig.md` gives, as for `PutKeyHandle`, and a join document whose `tenant` or `invite_id` is not the calling invite's is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_SCOPE`, as `CreateRequest` refuses a `tenant` or `agent` that is not the caller's. It MUST then store the document with both signatures, so that the owner's device can verify them again. `JoinInvite` is single use. The invite key stops working for it when the invite leaves `INVITE_STATE_OPEN` and `INVITE_STATE_JOINED` or expires, and a call that finds the invite no longer open in the storing transaction answers `UPLOAD_VERDICT_DUPLICATE` with `INVITE_STATE_JOINED` when its bytes are those of the stored join document, and `UPLOAD_VERDICT_REFUSED` with `REFUSAL_STALE` otherwise, which here means that the invite is no longer open. A `JoinInvite` for a joined invite whose bytes differ from the stored join, and whose invite-key signature verifies over those bytes, moves the invite to `INVITE_STATE_CANCELLED` in the step that answers `REFUSAL_STALE`, because a second use shows that the token leaked, as agentdoc.md's rules of the invite say. The stored join stays. A retry of the stored bytes after a lost answer is `UPLOAD_VERDICT_DUPLICATE`, as above. A client whose join is refused with `REFUSAL_STALE`, or whose token is refused, calls `GetInvite`: `INVITE_STATE_JOINED` means that its own join stood, and `INVITE_STATE_CANCELLED` means that someone else used the token, so the agent MUST stop and show nothing, no pairing code included. (no vector: the coordinator implements this)

### The `JoinInviteResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the join was refused. |
| `state` | `state` | `optional InviteState` | 3 | Explicit presence. Set when the verdict is not `UPLOAD_VERDICT_REFUSED` and only then. | The invite's state after the call, which is `INVITE_STATE_JOINED` for a join that was stored. |

### The `GetInviteRequest` message

`GetInviteRequest` has no fields, so it is written `{}`, and it always passes the request check. The invite is the one of the key that signed the token.

### The `GetInviteResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `state` | `state` | `InviteState` | 1 | No presence. Absent and unspecified are the same, and an unspecified state is refused. | The invite's state. |
| `invite` | `invite` | `Signed` | 2 | Message field with presence. Absent is refused from v0.2. | The invite document exactly as the owner signed it, in the namespace `tlmaccess-agent-invite` or `tlmaccess-device-invite`, at most 4,096 bytes. The joiner authenticates it by its token's `INVITE_HASH` (agentdoc.md, "The agent's wait"). v0.2 (access#893). |
| `reveals` | `reveals` | `repeated InviteReveal` | 3 | Repeated. Absent is an empty list. | The reveals that `RevealInvite` stored, oldest first, at most 16, with no `device` twice. v0.2 (access#893). |

`GetInvite` gives the agent what its wait needs: the state, the invite's bytes, which it checks against its token, and the reveals, of which it takes the first that meets its commitment (agentdoc.md, "The agent's wait"). A coordinator MUST return the invite exactly as it stored it and the reveals in the order in which it stored them. (no vector: the coordinator implements this) The agent polls `GetInvite` while it waits, and MUST NOT call it more than once every 2 seconds. (no vector: the agent implements this) The invite key stops working at the invite's expiry time, so the coordinator's `unauthenticated` after `expires` ends the agent's wait as its own clock does.

### The `ProveInviteRequest` message

v0.2.1. The device invite is the one of the key that signed the token.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `proof` | `proof` | `bytes` | 1 | No presence. Absent and empty are the same, and an empty proof is refused. | The new device's proof of the role swap, exactly 32 bytes (pairing.md, "The proof of the role swap"). |

### The `ProveInviteResponse` message

v0.2.1.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision, by pairing.md's "Storage" of a proof. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the proof was refused. |

### AgentService validation

The checks below are run as the validation section above says, by a handler on a request and by a client on a response. The signed check and the hash check are the ones given there, and the entry check is the one for an `Entry`. The id check, the cursor check, the certificate check and the enum check are shared by several messages, and the table gives them first. The verdict check is that of OwnerService validation. A message that is not named has no check of its own.

| Check | What it refuses |
|---|---|
| Id check | A string that is not exactly 32 characters, each a digit or a lower-case letter from `a` to `f`. |
| Cursor check | A cursor that is present and empty, longer than 128 bytes, or not printable ASCII. |
| Certificate check | A certificate that is empty or longer than 4,096 bytes. It does not look inside the certificate. |
| Enum check | A value that is unspecified or a number that names no value. |
| CreateRequestRequest | A `request` that fails the signed check with a limit of 2,048. |
| CreateRequestResponse | A failed verdict check. An `id` that is set on a refusal or missing on any other verdict. A failed id check on `id`. A `state` that is set when `id` is not, missing when it is, or that fails the enum check. |
| GetRequestRequest | A failed id check on `id`. |
| GetRequestResponse and WaitRequestResponse | A `request` that fails the `AccessRequest` check. |
| WaitRequestRequest | A failed id check on `id`. A `state_was` that is present and fails the enum check. |
| ListRequestsRequest | A failed cursor check on `after`. A `limit` of 0 or above 100. |
| ListRequestsResponse | More than 100 requests. A request that fails the `AccessRequest` check. A failed cursor check on `next`. No requests passes. |
| AgentServiceGetPolicyRequest | A `version` that is present and is 0 or above 2^53-1. An `if_not` that is present and fails the hash check. A request that sets both. |
| AgentServiceGetPolicyResponse | A `policy` that is set and fails the entry check with a limit of 4,194,304. An unset `policy` passes. |
| AgentServiceGetHostKeyRequest | A `host` that is not a host name. |
| AgentServiceGetHostKeyResponse | A `key_doc` that fails the signed check with a limit of 2,048. |
| RequestCertRequest | An `ask` that fails the signed check with a limit of 4,096. |
| RequestCertResponse | Not exactly 1 cert. A cert that fails the certificate check. A `not_after` of 0 or above 2^53-1. |
| JoinInviteRequest | A `join` that fails the entry check with a limit of 2,048, or that has any number of signatures but 2. |
| JoinInviteResponse | A failed verdict check. A `state` that is set on a refusal or missing on any other verdict. A `state` that fails the enum check. |
| GetInviteRequest | Nothing. This always passes. |
| GetInviteResponse | A `state` that fails the enum check. An `invite` that is missing or fails the signed check with a limit of 4,096. More than 16 `reveals`, a reveal that fails the `InviteReveal` check of OwnerService validation, or 2 reveals with 1 `device`. |
| ProveInviteRequest | A `proof` that is not exactly 32 bytes. |
| ProveInviteResponse | A failed verdict check. |

A receiver MUST refuse every message that the table says its check refuses, and MUST NOT refuse a message that the table says passes. A handler gives `invalid_argument` and a client gives `internal`. (no vector: the corpus holds no proto message, and pkg/proto/agent/v1's tests have 1 row for each refusal in this table)

### AgentService refusals

The Connect codes are those of the refusals section above, with these additions. A request that is not authenticated is `unauthenticated`, as `readauth.md` says, and so is an invite key that `JoinInvite` receives when its invite is in neither `INVITE_STATE_OPEN` nor `INVITE_STATE_JOINED`, or has expired, and one that `GetInvite` receives after the invite's expiry time. An agent's token while the head has expired is `permission_denied` that names `Expired`, by the token rule above. A `GetRequest`, `WaitRequest`, `GetPolicy` or `GetHostKey` for an `id`, a version or a host that is not stored, or that is another agent's, is `not_found`. A `RequestCert` whose ask has the key of a job that the coordinator keeps, but other signature bytes or another calling agent than that job's, is `failed_precondition`. A `RequestCert` from an agent that already has 8 open jobs is `permission_denied` and names `Cap`, as "The `CAService` service" says. A `CreateRequest` or a `JoinInvite` whose signatures name a namespace that the procedure does not take, or more than 1 namespace, is `invalid_argument`. Every other refusal of a request or a join is a response with a `Refusal`, and not an error, so a client can tell a queue that will drain from a document that never will be accepted. A `CreateRequest` answers as follows, and a refused one stores no request:

| Verdict | Refusal | When |
|---|---|---|
| `UPLOAD_VERDICT_DUPLICATE` | none | The tenant holds a request with these bytes. The answer has its `id` and its current state. The coordinator looks this up after the signature and scope checks and before the `ts` window and the cap, so a retry after 300 seconds, or one made at 10 pending, is a duplicate and not a refusal. |
| `UPLOAD_VERDICT_REFUSED` | the reason of `sshsig.md` | The signature does not verify under the calling agent's key, as `PutHostKey` gives it. A document that fails its format gives the refusal that the format names. |
| `UPLOAD_VERDICT_REFUSED` | `REFUSAL_SCOPE` | The `tenant` or the `agent` of the document is not the caller. |
| `UPLOAD_VERDICT_REFUSED` | `REFUSAL_WINDOW` | The `ts` is more than 300 seconds behind the coordinator's clock or more than 30 seconds ahead of it, by agentdoc.md's clock window. |
| `UPLOAD_VERDICT_REFUSED` | `REFUSAL_INVALID` | The `id` is held for the tenant by a request whose bytes differ. |
| `UPLOAD_VERDICT_REFUSED` | `REFUSAL_CAP` | The agent already has 10 pending requests. The coordinator counts them, so that concurrent calls cannot pass the cap, and it does not count a request that has expired. |

Here `REFUSAL_WINDOW` means that the `ts` is outside the window, `REFUSAL_INVALID` that the `id` is taken, and `REFUSAL_CAP` that the queue is full and will drain. A retry of the same bytes is safe after a lost answer. The coordinator MUST NOT refuse a request because no grant covers it, or because a revocation record revokes the agent, because the owner may approve anything that their own keys can sign, and may retire a record first. A certificate that the owner signs for a key that a record still revokes opens nothing, because every host refuses it, and the routine CA refuses it by its check 6, so revocation is enforced where it decides access. An owner's device or a delegate reads a stored request by agentdoc.md's reader rule. A `JoinInvite` answers as `CreateRequest` does for a signature, a `tenant` or `invite_id` that is not the invite's, and a call that finds the invite no longer open, with the refusals that its section gives. (no vector: the coordinator implements this)

### AgentService examples

A request that is stored and still pending, a request that was refused because the agent has 10 pending, and a pending request that the owner approved.

```
{"verdict":"UPLOAD_VERDICT_STORED","id":"00112233445566778899aabbccddeeff","state":"REQUEST_STATE_PENDING"}
{"verdict":"UPLOAD_VERDICT_REFUSED","refusal":"REFUSAL_CAP"}
{"request":{"request":{"payload":"AA==","sig":"AA=="},"state":"REQUEST_STATE_APPROVED","cert":"AA=="}}
```

## The ApproverService schema

This schema is v0.3 (access#38, access-coordinator#45), because v0.1 and v0.2 ship no delegated approver. A v0.1 or v0.2 coordinator serves none of its procedures. The host's delegation of v0.2 (access-coordinator#154) takes for its `ListPending` and `Approve` in `HostSyncService` ("The host's delegation") the rules of "Who may call ApproverService", the rules of `ListPending` and `Approve` in "The `ApproverService` service", the race of an owner's and a delegate's approval there, and "The delegate's certificate", which is why those rules are v0.2.

`tilism/access/approver/v1/approver.proto` defines the package `tilism.access.approver.v1`, which holds the service `ApproverService` that `tlmaccess-approver` calls for a delegation. It uses `AccessRequest`, `UploadVerdict`, `Refusal` and `RecordResult` of the owner schema. This part gives what differs. A delegate is a key that the owner's policy names in a delegation, and what it may sign is in `policydoc.md`, under "What a delegate may sign". (no vector: the corpus holds no proto message)

### Procedures and paths

Every procedure is unary. The service name is `tilism.access.approver.v1.ApproverService`, so the paths are these.

| Path | Method |
|---|---|
| `/tilism.access.approver.v1.ApproverService/ListPending` | `ListPending` |
| `/tilism.access.approver.v1.ApproverService/Approve` | `Approve` |
| `/tilism.access.approver.v1.ApproverService/GetPolicy` | `GetPolicy` |
| `/tilism.access.approver.v1.ApproverService/GetGrants` | `GetGrants` |
| `/tilism.access.approver.v1.ApproverService/ListPendingGrants` | `ListPendingGrants` |
| `/tilism.access.approver.v1.ApproverService/Cosign` | `Cosign` |
| `/tilism.access.approver.v1.ApproverService/PostRecords` | `PostRecords` |

### Who may call ApproverService

A procedure with the method option `idempotency_level = NO_SIDE_EFFECTS` takes a read token, and every other procedure takes a call token, as `readauth.md` says. A coordinator MUST accept a token only when it is signed by a key of a delegation in the tenant's stored policy head, compared by the exact encoding of the key, and only while that delegation has not expired, and the caller is that delegation. A key appears in 1 place of a policy, so the caller is never ambiguous. A coordinator MUST NOT accept an admin key, a read key or an agent key for any procedure of this service. It MUST NOT accept a key of a delegation that has `host` either, so that such a delegation acts only through `HostSyncService` and the host that mutual TLS authenticates. A coordinator MUST NOT accept a delegate token while the head has expired. `OwnerService` reads an expired head's keys only so that the owner can publish its renewal, and no procedure of this service publishes a policy, so an expired head admits no delegate, and `Approve` would otherwise store certificates under an expired policy. `ListPending` and `Approve` are for a delegation whose scope has the `cert` kind, and `ListPendingGrants` and `Cosign` for one that has the `policy` kind. A delegation without the kind gets an empty list from a list, `not_found` from `Approve`, because the request lies outside what it may see, and a refusal from `Cosign`. (no vector: the coordinator holds the keys and `readauth.md` leaves the key policy to the verifier)

A procedure that takes an `id` or a server MUST answer `not_found` for one that lies outside the delegation's scope, as it does for an unknown one, so that no procedure of this service reads beyond what the delegation may sign. For a request, the scope is checks 1 to 7 of "What a delegate may sign" in `policydoc.md`, as `Approve` below says. The token only says who is calling. A coordinator MUST NOT decide anything from an envelope field beyond the token, and every document it stores is verified over its bytes. (no vector: the coordinator implements this)

### The `ApproverService` service

The caps are in bytes, and the default of 1,048,576 applies where the method has no option for it.

| Method | Request | Response | Token | Request cap | Response cap | Meaning |
|---|---|---|---|---|---|---|
| `ListPending` | `ListPendingRequest` | `ListPendingResponse` | read | 1,048,576 (default) | 2,097,152 (2 MiB) | Pages through the pending requests that the delegation may approve. |
| `Approve` | `ApproveRequest` | `ApproveResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Stores a certificate for a pending request. |
| `GetPolicy` | `ApproverServiceGetPolicyRequest` | `ApproverServiceGetPolicyResponse` | read | 1,048,576 (default) | 5,767,168 (5.5 MiB) | Returns a stored policy document, the head when no version is named. |
| `GetGrants` | `ApproverServiceGetGrantsRequest` | `ApproverServiceGetGrantsResponse` | read | 1,048,576 (default) | 5,767,168 (5.5 MiB) | Returns a stored grants document of a server, the head when no hash is named. |
| `ListPendingGrants` | `ListPendingGrantsRequest` | `ListPendingGrantsResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Pages through the delegated grants documents that are short of the delegation's quorum. |
| `Cosign` | `CosignRequest` | `CosignResponse` | call | 5,767,168 (5.5 MiB) | 1,048,576 (default) | Uploads a delegated grants document that the delegation signed, in the namespace `tlmaccess-grants-delegated`. |
| `PostRecords` | `ApproverServicePostRecordsRequest` | `ApproverServicePostRecordsResponse` | call | 3,407,872 (3.25 MiB) | 1,048,576 (default) | Uploads delegated revocation records, in the namespace `tlmaccess-revoke-delegated`. |

The caps are those of the `OwnerService` procedures that have the same shape. (no vector: the corpus holds no proto message, and the tests of `pkg/proto/wire` build the largest legal message for each of the 5 caps that are not the default)

A delegation sees a request when checks 1 to 7 of "What a delegate may sign" in `policydoc.md` accept it, and a request that they do not accept is `not_found` for that delegation, whether it is unknown, outside the scope or any other delegation's, so that a delegate learns nothing beyond its own authority. Checks 1 to 7 are that authority: the delegation, its kind, and the host, account and agent it covers. Checks 8 to 11 judge the lifetime and command that the agent chose, and check 9 depends on the clock, so a request that the delegation sees stays seen while it is pending. `ListPending` gives the pending requests that the delegation sees, and `Approve` answers `not_found` for any other. A coordinator MUST decide what a delegation sees by checks 1 to 7, and MUST NOT implement the scope checks again, because the agent and `tlmaccess-approver` apply the same checks. Checks 1 to 11 together are what a delegation may sign, so a listed request may still be one that the delegate cannot approve, and `Approve` answers it with `REFUSAL_SCOPE`. `tlmaccess-approver` repeats the check on the policy and grants documents that it fetches and verifies itself, before it signs. A delegate approves and never denies, and a denial is the owner's. (no vector: the coordinator implements this, and the reference calls `policydoc.DelegateCovers` for checks 1 to 7 and `policydoc.DelegateAllows` for checks 1 to 11)

`Approve` stores a certificate for a request that the delegation sees only when the certificate check of "The delegate's certificate" below accepts it. That check runs checks 1 to 11 itself, and checks the certificate against the policy head, the stored request document and the coordinator's clock, as that section says, and a coordinator MUST use it and MUST NOT implement its checks itself. It takes the caller's delegation and refuses a certificate that no key of that delegation signed. The answer is `UPLOAD_VERDICT_STORED` for a certificate that is now the request's approval. A request outside checks 1 to 7 is `not_found`, as above, and checks 8 to 11 and the certificate checks are typed refusals of a request that the delegation sees, each `UPLOAD_VERDICT_REFUSED`: a failure of checks 8 to 11 is `REFUSAL_SCOPE`, a certificate that no key of the caller's delegation signed is `REFUSAL_UNTRUSTED_KEY`, and a failed certificate check is `REFUSAL_INVALID`. (no vector: the checks are `approval.CheckDelegateCert` in `pkg/approval`, which runs `policydoc.DelegateAllows` itself)

An owner's approval and a delegate's approval of 1 request race, and a coordinator MUST decide it, so that the first to arrive wins. The loser is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_STALE`, which here means that the request is no longer pending, so that a delegate learns that the owner got there first and is not told that the request is unknown. The same refusal answers a request that is denied. A request that is `REQUEST_STATE_EXPIRED` when the approval arrives, derived from its `ts` and the coordinator's clock as a read derives it, is `REFUSAL_WINDOW`, from the owner and from a delegate, because it is still inside the delegate's authority and the delegate should learn why. The coordinator looks for a duplicate before any of these refusals, so certificate bytes sent again for a request that holds them are `UPLOAD_VERDICT_DUPLICATE` at any age, and change nothing. (no vector: the coordinator implements this)

`GetPolicy` and `GetGrants` have the rules of `AgentService.GetPolicy` and `OwnerService.GetGrants`, with the scope rule above for a server. `ListPendingGrants` gives the server and the hash of each stored delegated grants document of a server in the caller's scope whose signatures are the caller's delegation's and fewer than its quorum, and `GetGrants` with that hash gives the bytes, so that a second delegate fetches what it is meant to cosign and verifies it itself. `GetGrants` with a hash serves a document of the chain and a delegated document that `ListPendingGrants` lists, and never an owner's candidate, which only `OwnerService`'s reads serve. (no vector: the coordinator implements this)

`Cosign` uploads a delegated grants document. A coordinator MUST read the namespace from the armor of every signature before it verifies anything, and MUST fail the call with `invalid_argument` when the signatures name more than 1 namespace or one other than `tlmaccess-grants-delegated`. It takes the delegation from the document's signers, never from the caller, and an upload by a delegation without the `policy` kind is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_SCOPE`. It merges a document whose bytes it holds as `OwnerService` does, with 1 rule added, which `bundle.md` states: the signatures that the merge keeps all belong to 1 delegation, so an upload that would mix the signatures of 2 is `UPLOAD_VERDICT_REFUSED` with `REFUSAL_INVALID`, and so is a first upload whose signatures already span 2. The quorum is counted by the check of `bundle.md`, and the coordinator does not count it. `hash` is that of the stored document. (no vector: the coordinator implements this, and `pkg/bundle` counts the quorum)

`PostRecords` is the upload path of delegated records, which `PostRecords` of `OwnerService` leaves to another service. It has the caps, the verdicts and the failures of that procedure, and it takes only the namespace `tlmaccess-revoke-delegated`. A coordinator MUST hold a delegated record to the steps of `revocation.md`, "The agent and delegated rooms", as `OwnerService.PostRecords` holds an agent record, and so refuse it as `UPLOAD_VERDICT_REFUSED` with `REFUSAL_QUORUM` when it fails that section's step 1, and with `REFUSAL_CAP` when it fails its step 2 or 3. (no vector: the coordinator implements this)

### The delegate's certificate

The certificate that a delegate signs for `Approve` is an OpenSSH user certificate. Its `cert` bytes are its SSH wire form, which a reader refuses when any byte follows the certificate, so 1 certificate has 1 encoding. The unsigned certificate is made from the policy head that the approver verified and the request that it verified, and the coordinator accepts a certificate only when that same certificate is made for the same head, request and signing key, so that the approver and the coordinator cannot disagree about its shape. Nothing in it comes from the coordinator. A delegate MUST sign no certificate that has other fields than these, and a coordinator MUST NOT store one. (no vector: the corpus holds no certificate; pkg/approval's tests hold each field, `ssh.Certificate.Marshal` writes the wire form and `ssh.ParsePublicKey` reads it, `approval.Build` makes the certificate, `approval.CheckDelegateCert` accepts a certificate only when `Build` makes the same one, and no other code decides what it holds)

| Field | Value |
|---|---|
| type | A user certificate. |
| key | The agent's key in the policy head. |
| key ID | The agent's name, which an `id` entry of a revocation record revokes (`revocation.md`). |
| serial | The first 8 bytes of the request's `id`, as an unsigned integer. A request whose first 8 bytes are 0 gets no certificate, because a KRL cannot hold serial 0. |
| principals | The 1 principal `account@host` of the request. |
| `valid_after` | The time of issue minus 60 seconds, which covers a host whose clock runs behind. |
| `valid_before` | The time of issue plus the request's `ttl_s`, which is `valid_after` plus 60 plus `ttl_s`. Check 9 of "What a delegate may sign" holds it to the delegation's `expires`, so a request whose lifetime would end later is refused with `Scope`. The certificate is clamped to the head's `expires` and is otherwise never shortened, because a delegation's `expires` is the owner's choice while the head renews on its own schedule, and a certificate that outlived its head would let a coordinator that withholds a newer head get more than the head gives. A time of issue at or after the head's `expires` gets no certificate. The owner's certificate has the same end. |
| critical options | `source-address` set to the agent's `from` in the head when it has one, `force-command` set to the request's `command` when it has one, and no other. |
| extensions | `permit-pty` and no other. The host's bounded line is what bounds forwarding, with `restrict,pty` (bundle.md), and the extensions are the set that the line allows, so the certificate asks for no more than the line gives. The certificate alone is not the bound, because a stolen delegate key signs certificates of its own, which no check here sees. |

The certificate check takes the head, the caller's tenant and delegation, the verified request, the certificate and the coordinator's clock. It refuses a certificate that has no key, no signing key or no signature, and a signing key that is not a key of the caller's delegation, which is the only place that holds the caller to the delegation. It reads the time of issue as `valid_after` plus 60 seconds and refuses a time more than 30 seconds ahead of the clock or more than 15 minutes behind it, which is the window of a stored request (`agentdoc.md`). It then judges the request by checks 1 to 11 as of that time and not as of the clock, because check 9 holds `valid_before` to the delegation's `expires` and the certificate's `valid_before` is made from the time of issue, so a certificate that ends exactly at `expires` would fail check 9 at any later clock. It compares the certificate with the one that is made for it, apart from the nonce and the signature. The signature MUST verify under the signing key, which a delegation of the head lists, and the certificate MUST NOT have ended. (no vector: the corpus holds no certificate, and pkg/approval's tests have a row for each refusal of this check) Its refusals are these.

| Refusal | Meaning | Answer of `Approve` |
|---|---|---|
| `UntrustedKey` | No delegation of the head lists the key that signed the certificate, or the delegation that lists it is not the caller's. | `REFUSAL_UNTRUSTED_KEY` |
| `Invalid` | The request is for another tenant than the caller's, its `id` is not 32 lower-case hexadecimal digits or starts with 8 zero bytes, or the clock is before 1970. Or the certificate lacks a key, a signing key or a signature, is not the one that is made for that head, request and signing key, has a time of issue outside the window, has a signature that does not verify, or has ended. | `REFUSAL_INVALID` |

A request that the delegation may not approve is refused with the `Scope` or `Expired` refusal of `policydoc.md`, which `Approve` answers with `REFUSAL_SCOPE`, and so is a time of issue at or after the head's `expires`, which is a `Scope`. A `ttl_s` over 86,400 is a `Scope` of check 8, which is refused before any lifetime is computed from it. When the delegate's key is an RSA key, the signature MUST be `rsa-sha2-256` or `rsa-sha2-512`, and `ssh-rsa` (SHA-1) is `Invalid`, because a host refuses it by default. A key of another type signs in its own algorithm. (no vector: pkg/approval's tests have a row for each refusal and each field, including the row "a life that ends when the delegation does" of `TestCheckAcceptsTheCertificateThatBuildMakes`, and `approval.Build` and `policydoc.Doc.DelegationOf` are the reference)

### The `ListPendingRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `after` | `after` | `optional string` | 1 | Explicit presence. Absent means the first page. Present and empty is refused. | The `next` of the previous page, in the form of `ListRecordsRequest.after`. |
| `limit` | `limit` | `uint32` | 2 | No presence. Absent and 0 are the same, and a limit of 0 is refused. | The most requests in the page, from 1 to 100. |

### The `ListPendingResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `requests` | `requests` | `repeated AccessRequest` | 1 | Repeated. Absent is an empty list, which is legal at the end of the list. | The pending requests of the page, at most 100. |
| `next` | `next` | `optional string` | 2 | Explicit presence. Absent means the end of the list. Present and empty is refused. | The cursor for the next page. |

### The `ApproveRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `id` | `id` | `string` | 1 | No presence. Absent and empty are the same, and an empty `id` is refused. | The `id` of a pending request, 32 lower-case hexadecimal characters. |
| `cert` | `cert` | `bytes` | 2 | No presence. Absent and empty are the same, and an empty certificate is refused. | The certificate as its signer made it, 1 to 4,096 bytes. |

### The `ApproveResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the certificate was refused. |

### The `ApproverServiceGetPolicyRequest` message

The name has the service in it for the reason that `AgentServiceGetPolicyRequest` has. Its fields are that message's.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `version` | `version` | `optional uint64` | 1 | Explicit presence. Absent means the head. Present and 0 is refused. | The version to return, from 1 to 2^53-1. It is not sent with `if_not`. |
| `if_not` | `ifNot` | `optional string` | 2 | Explicit presence. Absent means no condition. Present and empty is refused. | The hash of a policy document, as `sha256:` and 64 lower-case hexadecimal digits. When the head has it, the answer holds no document. |

### The `ApproverServiceGetPolicyResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `policy` | `policy` | `Entry` | 1 | Message field with presence. Unset is legal, because the response alone cannot say whether the request had `if_not`. | The stored policy document, unset only when the request had `if_not` and the head has that hash. |

### The `ApproverServiceGetGrantsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `server` | `server` | `string` | 1 | No presence. Absent and empty are the same, and an empty server is refused. | The server, as a host name. |
| `hash` | `hash` | `optional string` | 2 | Explicit presence. Absent means the head. Present and empty is refused. | The hash of a stored document, as `sha256:` and 64 lower-case hexadecimal digits. It is not sent with `if_not`. |
| `if_not` | `ifNot` | `optional string` | 3 | Explicit presence. Absent means no condition. Present and empty is refused. | A hash in the same form. When the head has it, the answer holds no document. |

### The `ApproverServiceGetGrantsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `grants` | `grants` | `Entry` | 1 | Message field with presence. Unset is legal, because the response alone cannot say whether the request had `if_not`. | The stored grants document, unset only when the request had `if_not` and the head has that hash. |

### The `ApproverServicePostRecordsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `entries` | `entries` | `repeated Entry` | 1 | Repeated. Absent is an empty list, which is refused. | Delegated revocation records, 1 to 16 per call. The object of each is at most 65,536 bytes. |

### The `ApproverServicePostRecordsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `results` | `results` | `repeated RecordResult` | 1 | Repeated. Absent is an empty list, which is refused. | 1 result for each uploaded record, in the order of the request, so there are 1 to 16. |

A coordinator MUST send exactly 1 result for each record of the request, and a client MUST compare the number of results with the number of records it sent. (no vector: the check needs the request that goes with the response)

### The `PendingGrant` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `server` | `server` | `string` | 1 | No presence. Absent and empty are the same, and an empty server is refused. | The server that the document belongs to, as a host name. |
| `hash` | `hash` | `string` | 2 | No presence. Absent and empty are the same, and an empty hash is refused. | The hash of the document, as `sha256:` and 64 lower-case hexadecimal digits. |

### The `ListPendingGrantsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `after` | `after` | `optional string` | 1 | Explicit presence. Absent means the first page. Present and empty is refused. | The `next` of the previous page, in the form of `ListRecordsRequest.after`. |
| `limit` | `limit` | `uint32` | 2 | No presence. Absent and 0 are the same, and a limit of 0 is refused. | The most documents in the page, from 1 to 100. |

### The `ListPendingGrantsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `grants` | `grants` | `repeated PendingGrant` | 1 | Repeated. Absent is an empty list, which is legal at the end of the list. | The documents of the page, at most 100. |
| `next` | `next` | `optional string` | 2 | Explicit presence. Absent means the end of the list. Present and empty is refused. | The cursor for the next page. |

### The `CosignRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `grants` | `grants` | `Entry` | 1 | Message field with presence. Absent is refused as an entry with no object. | The delegated grants document and its signatures, in the namespace `tlmaccess-grants-delegated`. The object is at most 4,194,304 bytes. |

### The `CosignResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `verdict` | `verdict` | `UploadVerdict` | 1 | No presence. Absent and unspecified are the same, and an unspecified verdict is refused. | The coordinator's decision. |
| `refusal` | `refusal` | `optional Refusal` | 2 | Explicit presence. Set when the verdict is `UPLOAD_VERDICT_REFUSED` and only then. | Why the document was refused. |
| `hash` | `hash` | `optional string` | 3 | Explicit presence. Set when the verdict is not `UPLOAD_VERDICT_REFUSED` and only then. | The hash of the grants document, as `sha256:` and 64 lower-case hexadecimal digits. |

### ApproverService validation

The checks below are run as the validation section above says. The cursor check, the id check and the certificate check are those of AgentService validation, and the verdict check is that of OwnerService validation. A message that is not named has no check of its own.

| Check | What it refuses |
|---|---|
| ListPendingRequest and ListPendingGrantsRequest | A failed cursor check on `after`. A `limit` of 0 or above 100. |
| ListPendingResponse | More than 100 requests. A request that fails the `AccessRequest` check. A failed cursor check on `next`. No requests passes. |
| ApproveRequest | A failed id check on `id`. A `cert` that fails the certificate check. |
| ApproveResponse | A failed verdict check. |
| ApproverServiceGetPolicyRequest | The checks of AgentServiceGetPolicyRequest. |
| ApproverServiceGetPolicyResponse | The checks of AgentServiceGetPolicyResponse. |
| ApproverServiceGetGrantsRequest | The checks of GetGrantsRequest. |
| ApproverServiceGetGrantsResponse | The checks of GetGrantsResponse. |
| ApproverServicePostRecordsRequest | The checks of OwnerServicePostRecordsRequest. |
| ApproverServicePostRecordsResponse | The checks of OwnerServicePostRecordsResponse. |
| ListPendingGrantsResponse | More than 100 documents. A document whose `server` is not a host name or whose `hash` fails the hash check. A failed cursor check on `next`. No documents passes. |
| CosignRequest | A `grants` that fails the entry check with a limit of 4,194,304. |
| CosignResponse | A failed verdict check. A `hash` that is set on a refusal or missing on any other verdict. A `hash` that fails the hash check. |

A receiver MUST refuse every message that the table says its check refuses, and MUST NOT refuse a message that the table says passes. A handler gives `invalid_argument` and a client gives `internal`. (no vector: the corpus holds no proto message, and pkg/proto/approver/v1's tests have 1 row for each refusal in this table that is not an `OwnerService` check)

### ApproverService refusals

The Connect codes are those of the refusals section above, with these additions. A request that is not authenticated is `unauthenticated`, as `readauth.md` says. An `Approve` for an `id` that is unknown or that checks 1 to 7 of "What a delegate may sign" do not accept for the caller's delegation, and a `GetPolicy` or `GetGrants` for a version, hash or server that is not stored or is outside the scope, is `not_found`. A `Cosign` or a `PostRecords` whose signatures name a namespace that the procedure does not take, or more than 1 namespace, is `invalid_argument`. Every other refusal of a certificate, a document or a record is a response with a `Refusal`, and not an error.

### ApproverService examples

A certificate that lost the race to the owner's approval, and a cosigned document.

```
{"verdict":"UPLOAD_VERDICT_REFUSED","refusal":"REFUSAL_STALE"}
{"verdict":"UPLOAD_VERDICT_STORED","hash":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
```

## The CAService schema

`tilism/access/ca/v1/ca.proto` defines the package `tilism.access.ca.v1`, which holds the service `CAService` that `tlmaccess-ca`, the routine CA, calls. It uses `Entry`, `Signed` and the `Refusal` enum of the sections above. The CA dials the coordinator and accepts no connection, so it takes the asks that agents send to `AgentService.RequestCert` as jobs from `Poll`, and answers each with `PostResult`. The coordinator can delay, drop or replay a job but cannot change one, because the check of an ask in `agentdoc.md` binds an ask to its agent and the agent checks its certificate as "The routine certificate" says. (no vector: the corpus holds no proto message, and the reference uses `agentdoc.VerifyAsk` and `routinecert.Check`)

### Procedures and paths

Every procedure is unary. The service name is `tilism.access.ca.v1.CAService`, so the paths are these.

| Path | Method |
|---|---|
| `/tilism.access.ca.v1.CAService/Lease` | `Lease` |
| `/tilism.access.ca.v1.CAService/Poll` | `Poll` |
| `/tilism.access.ca.v1.CAService/PostResult` | `PostResult` |
| `/tilism.access.ca.v1.CAService/GetPolicy` | `GetPolicy` |
| `/tilism.access.ca.v1.CAService/GetRecords` | `GetRecords` |

### Who may call CAService

A procedure with the method option `idempotency_level = NO_SIDE_EFFECTS` takes a read token, and every other procedure takes a call token, as `readauth.md` says. A coordinator MUST accept a token only when it is signed by the `relay_key` of the `ca_host` of the tenant's stored policy head, compared by the exact encoding of the key, and MUST NOT accept one while the head has expired. The exception is the reserved tenant below, which has no policy, and for which a coordinator MUST accept only the vendor relay key that its own configuration names. A key appears in 1 place of a policy, so no admin, read, agent or delegation key can call this service. A managed tenant's policy names the vendor relay key there, so the hosted CA and a customer's CA meet 1 rule. (no vector: the coordinator holds the keys and `readauth.md` leaves the key policy to the verifier)

The tenant `00000000-0000-0000-0000-000000000000`, the vendor tenant, is reserved for the hosted CA's bind jobs, and a coordinator MUST NOT give it to a customer. Its `Poll` gives only bind jobs and a customer tenant's gives only ask jobs, so a `PollResponse` never holds both kinds. Its `Lease` carries no policy, and its `GetPolicy` and `GetRecords` are `not_found`. The vendor tenant and its bind jobs are newer than v0.2.1 (access#676, access-coordinator#150): a coordinator that names no vendor relay key verifies no token of that tenant, refuses every `binding` and answers `OwnerService.BindHostedCA` with `unimplemented`. (no vector: the coordinator implements this)

A token binds its call to 1 tenant, 1 procedure and 300 seconds, and a call token to its body, so the relay needs no signed format of its own. A token for another tenant is refused with `Audience`, and a token signed by a key other than the relay key that the head names is refused with `Key` or `UntrustedKey`, as `readauth.md` gives them. A token in the namespace of the other kind is refused with `Namespace`, a token for another procedure with `Procedure`, a `PostResult` whose body names another job with `Body`, and a token outside its time with `Expired` or `NotYetValid`. A coordinator MUST spend the spend ID of a `Lease`, so that a captured `Lease` cannot hold the lease of a CA that has stopped. `PostResult` spends nothing, because a repeat of it changes nothing. A read token is a cache hit for 300 seconds. The reference CA sends 1 read token for 240 seconds of its life, so that none arrives in its last minute, and the coordinator then verifies about 1 signature for every 10 polls. (no vector: pkg/readauth's tests cover the refusals, and the coordinator holds the spend record)

### The `CAService` service

The caps are in bytes, and the default of 1,048,576 applies where the method has no option for it.

| Method | Request | Response | Token | Request cap | Response cap | Meaning |
|---|---|---|---|---|---|---|
| `Lease` | `LeaseRequest` | `LeaseResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Takes or renews the tenant's 1 lease, and reports the policy head that the CA judges under. |
| `Poll` | `PollRequest` | `PollResponse` | read | 1,048,576 (default) | 2,097,152 (2 MiB) | Returns every job of the tenant with no result, held for up to 25 seconds as `Fetch` is. |
| `PostResult` | `PostResultRequest` | `PostResultResponse` | call | 1,048,576 (default) | 1,048,576 (default) | Records the CA's answer to 1 job. |
| `GetPolicy` | `CAServiceGetPolicyRequest` | `CAServiceGetPolicyResponse` | read | 1,048,576 (default) | 5,767,168 (5.5 MiB) | Returns a stored policy document, the head when no version is named. |
| `GetRecords` | `GetRecordsRequest` | `GetRecordsResponse` | read | 1,048,576 (default) | 1,048,576 (default) | Pages through the tenant's revocation records in every scope, in ascending ID order. |

The cap of 2,097,152 holds 64 bind jobs at their largest, which encode to about 2,030,800 bytes. A bind job has 16 admin key lines of at most 1,024 bytes, which JSON writes in up to 2,048 when a comment is backslashes, so it is about 31,700 bytes, and 64 ask jobs, each a 4,096-byte payload and a 4,096-byte signature as base64, are about 710,000. The 64-job limit is checked after decoding, and a 2 MiB `Poll` body can decode into about 700,000 empty jobs (`{}` and a comma are 3 bytes) before that check runs, so the CA's memory limit is sized for that. The cap of 5,767,168 is that of a policy entry, as for `AgentService.GetPolicy`. A page of `GetRecords` is held to 524,288, so it fits the default, and so does a `PostResult` with a binding of 65,536 bytes. (no vector: the corpus holds no proto message, and the tests of `pkg/proto/wire` build the largest message that the validation accepts for each of the 2 caps that are not the default, and for `PostResult` and `GetRecords`, and check that its JSON encoding fits)

`AgentService.RequestCert` stores the ask as a job of the agent's tenant, keyed by the SHA-256 of its payload, and a coordinator MUST keep the job and its result for the whole 330 seconds, the window of the ask, even after the job has a result. A retry of the same bytes finds the job and waits on it again. A `RequestCert` under the same key whose signature bytes or calling agent differ from the kept job's is refused with `failed_precondition` and is not joined to that job. A coordinator MUST count the agent's open jobs, which are its jobs with no result, so that concurrent calls cannot pass the cap. It MUST refuse a `RequestCert` that would make a job for an agent that already has 8 open jobs, with `permission_denied` that names `Cap`, which is `REFUSAL_CAP` as `AgentService.CreateRequest` gives it for pending requests, and it does not count a retry of the same bytes, which joins its job. (no vector: the coordinator implements this)

The lease gives each tenant exactly 1 poller, because 2 CAs with 2 spend stores could each sign 1 `id`. A CA chooses 16 random bytes as its `lease_id` when it starts and calls `Lease` every 20 seconds. A coordinator MUST grant a `Lease` when the tenant holds no live lease or holds one under the same `lease_id`, and the lease then lasts 60 seconds from the call. It MUST answer a `Lease` under any other `lease_id` with `failed_precondition`, and so a `Poll` or a `PostResult` whose `lease_id` is not the tenant's live lease. A CA that restarts takes a new `lease_id` and gets the lease once the old one lapses. A CA MUST sign nothing more than 55 seconds after it sent its last granted `Lease`, so that it has stopped before the coordinator's 60 seconds end and another CA can take the lease. `policy_version` and `policy_hash` are the head that the CA has verified and judges under, which the coordinator records as the CA's lag and which decide nothing. (no vector: the coordinator implements the lease, and internal/ca's `TestRelaySignsNothingWithoutTheLease` holds the CA's 55 seconds)

`Poll` returns every job of the tenant that has no result, oldest first and at most 64, and changes nothing, so it renews no lease. It answers at once when there is a job. Otherwise a coordinator MUST hold the call for up to 25 seconds, answer as soon as a job arrives, and answer with no jobs when the hold ends. A new `Poll` under a lease ends the previous hold of that lease with no jobs, so that a replayed token cannot open more than 1 hold. A job is in every answer until it has a result, so the CA deduplicates by the ask's `id`. `policy_version` and `policy_hash` name the tenant's stored head, which is the coordinator's word, and a CA that lacks that head advances to it through `GetPolicy`, following the head as `policydoc.md`, "Following the head", says, before it judges the batch. A client that sets a timeout MUST make it more than 25 seconds, as for `Fetch`. (no vector: the coordinator implements this)

An ask job takes a `cert` or a `refusal`, and a bind job takes a `binding` or a `refusal` of `REFUSAL_INVALID`, and a `PostResult` of any other kind or value is `invalid_argument`. A refused bind job has a result, so it leaves `Poll` as any job with a result does. A `key` that names no kept job of the tenant is `not_found`. A coordinator MUST record a `cert` and answer the agent's held `RequestCert` with it in 1 transaction, so that no agent holds a certificate that the coordinator has not recorded. For a job that has a result, a `PostResult` with the same result succeeds and changes nothing, and one with another result is `already_exists` and the stored result stands. The issuance record is the certificate and its signed ask, which need no other signature, and the `not_after` of a narrowing serial entry is the certificate's `valid_before`, so it is never 0. A coordinator MUST check a posted `cert` for the job's ask as "The routine certificate" says, under the head that the result's `policy_version` and `policy_hash` name, and that head MUST be the stored head. A CA that lags a publish therefore gets `invalid_argument`, the job stays open, and the agent's retry of the same bytes joins it, so that a narrowing always takes effect at once. If either check fails, the coordinator refuses the `PostResult` with `invalid_argument` and records nothing, so that no one who holds the relay key and the lease can record bytes that `routine_ca` did not sign for that ask. For a `cert` result the version and hash are therefore binding, and the `PostResultRequest` check of "CAService validation" refuses a `cert` that sets neither. For a `refusal` they are the head that the CA judged under, which the coordinator does not keep, and for a bind job they are absent. (no vector: the coordinator implements this)

`GetPolicy` has the rules of `AgentService.GetPolicy` and returns policy documents only. `GetRecords` gives the tenant's revocation records of every scope whose ID is above `after`, in ascending ID order, and a coordinator MUST stop a page before the entry that would take its encoded length past 524,288, as rule 3 of `Fetch` does. An empty page is the end of the list. The CA sends the ID of the last record of a page as the next `after`, and it verifies each record under the head that it judges by, as `revocation.md` says. (no vector: the coordinator implements this)

The hosted CA has no owner device to take its anchor from, so the owner's device sends it 1 with `OwnerService.BindHostedCA` ("Hosted CA bindings"), and the coordinator makes a bind job of the vendor tenant from that call. The job carries the caller's tenant, the anchor that the call sent (its admin keys and threshold) and the call's `nonce`. A bind job's `key` is the coordinator's own, distinct among the kept jobs of the vendor tenant, and the hosted CA posts it back as it came. A coordinator MUST keep a bind job and its result for 330 seconds from when it made the job, as it keeps an ask job, so that the run that asked reads the result in that time. The hosted CA answers a bind job with a `binding`, the document of hostedca.md with exactly 2 signatures, the first by the new `routine_ca` key and the second by the vendor relay key, which lives on the hosted CA's machine apart from the coordinator. Its only refusal of a bind job is `REFUSAL_INVALID` (hostedca.md, "The pending slot"), and a refused job clears as any job with a result does. What the hosted CA does with the key that a bind job makes is hostedca.md's "The pending slot", and how the owner's device checks a binding is its "Checking a binding". (no vector: the coordinator and the hosted CA implement this)

### The `LeaseRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `lease_id` | `leaseId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `lease_id` is refused. | The lease, 16 random bytes that the CA chose, as 32 lower-case hexadecimal characters. |
| `policy_version` | `policyVersion` | `optional uint64` | 2 | Explicit presence. A CA leaves it out for the vendor tenant and for a tenant whose head it has not yet verified, which the hosted CA has not until it takes one (hostedca.md, "The pending slot"), and sets it exactly when `policy_hash` is set. A coordinator grants a `Lease` without it, because the lag that it reports decides nothing. | The version of the head that the CA judges under, from 1 to 2^53-1. |
| `policy_hash` | `policyHash` | `optional string` | 3 | Explicit presence. Set exactly when `policy_version` is. | The hash of that head, as `sha256:` and 64 lower-case hexadecimal digits. |

### The `LeaseResponse` message

`LeaseResponse` has no fields, so it is written `{}`, and it always passes the response check. A refused lease is `failed_precondition`.

### The `PollRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `lease_id` | `leaseId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `lease_id` is refused. | The tenant's lease, as `Lease` took it. |

### The `PollResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `jobs` | `jobs` | `repeated Job` | 1 | Repeated. Absent is an empty list, which is legal when the hold ends with no job. | The jobs with no result, oldest first, at most 64. |
| `policy_version` | `policyVersion` | `optional uint64` | 2 | Explicit presence. Absent only for the vendor tenant, and set exactly when `policy_hash` is. Absent with an ask job is refused, and so is set with a bind job. | The version of the tenant's stored head, the coordinator's word. |
| `policy_hash` | `policyHash` | `optional string` | 3 | Explicit presence. Set exactly when `policy_version` is. | The hash of that head. |

### The `Job` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `key` | `key` | `string` | 1 | No presence. Absent and empty are the same, and an empty key is refused. | The job's key, as `sha256:` and 64 lower-case hexadecimal digits, which `PostResult` names. An ask job's key is the SHA-256 of the ask's payload. |
| `ask` | `ask` | `AskJob` | 2 | Member of the `work` oneof. Exactly 1 member is set. | An ask that an agent sent to `RequestCert`. |
| `bind` | `bind` | `BindJob` | 3 | Member of the `work` oneof. Exactly 1 member is set. | A request of the hosted CA for a new tenant key, only in the vendor tenant. |

### The `AskJob` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `agent` | `agent` | `string` | 1 | No presence. Absent and empty are the same, and an empty agent is refused. | The agent whose call token carried the ask, in the account grammar. The CA verifies the ask under that agent's key in the head, and the check of an ask refuses an ask that names another agent. |
| `ask` | `ask` | `Signed` | 2 | Message field with presence. Absent is refused as a payload that is empty. | The ask document exactly as the agent signed it, in the namespace `tlmaccess-cert-ask`. The payload is at most 4,096 bytes, as in `RequestCertRequest`. |

### The `BindJob` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `tenant` | `tenant` | `string` | 1 | No presence. Absent and empty are the same, and an empty tenant is refused. | The tenant that the key is for, a lower-case UUID as `readauth.md` writes one, and never the vendor tenant. |
| `admin_keys` | `adminKeys` | `repeated string` | 2 | Repeated. Absent is an empty list, which is refused. | The admin key lines of the anchor that the run sent, 1 to 16 (hostedca.md, "Terms"). |
| `threshold` | `threshold` | `uint32` | 3 | No presence. Absent and 0 are the same, and a threshold of 0 is refused. | The admin threshold of the anchor. |
| `nonce` | `nonce` | `bytes` | 4 | No presence. Absent and empty are the same, and a length other than 32 is refused. | 32 random bytes that the run made (hostedca.md, "Terms"). The binding document covers them, and the client refuses a binding that holds another nonce. |

### The `PostResultRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `lease_id` | `leaseId` | `string` | 1 | No presence. Absent and empty are the same, and an empty `lease_id` is refused. | The tenant's lease, as `Lease` took it. |
| `key` | `key` | `string` | 2 | No presence. Absent and empty are the same, and an empty key is refused. | The key of the job that this answers. |
| `cert` | `cert` | `bytes` | 3 | Member of the `result` oneof. Exactly 1 member is set, and a `cert` that is set and empty is refused. | The certificate that the CA issued for an ask job, 1 to 4,096 bytes, as the CA made it. |
| `refusal` | `refusal` | `Refusal` | 4 | Member of the `result` oneof. A value that is not 1 of the 7 of the table is refused. | Why the CA refused a job, from the table of "CAService refusals". A bind job takes only `REFUSAL_INVALID`. |
| `binding` | `binding` | `Entry` | 5 | Member of the `result` oneof. When set, an object that is empty and a count of signatures other than 2 are refused, and so is a `policy_version`. | The binding document of a bind job, with 2 signatures: the new `routine_ca` key's first and the vendor relay key's second. The object is at most 65,536 bytes. |
| `policy_version` | `policyVersion` | `optional uint64` | 6 | Explicit presence. Absent for a bind job and refused with a `binding`, required for a `cert`, and set exactly when `policy_hash` is. | The version of the head that the CA judged under. A `cert` is checked under that head, and for a `refusal` it is advisory. |
| `policy_hash` | `policyHash` | `optional string` | 7 | Explicit presence. Set exactly when `policy_version` is. | The hash of that head. |

### The `PostResultResponse` message

`PostResultResponse` has no fields, so it is written `{}`, and it always passes the response check.

### The `CAServiceGetPolicyRequest` message

The name has the service in it for the reason that `AgentServiceGetPolicyRequest` has. Its fields are that message's.

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `version` | `version` | `optional uint64` | 1 | Explicit presence. Absent means the head. Present and 0 is refused. | The version to return, from 1 to 2^53-1. It is not sent with `if_not`. |
| `if_not` | `ifNot` | `optional string` | 2 | Explicit presence. Absent means no condition. Present and empty is refused. | The hash of a policy document, as `sha256:` and 64 lower-case hexadecimal digits. When the head has it, the answer holds no document. |

### The `CAServiceGetPolicyResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `policy` | `policy` | `Entry` | 1 | Message field with presence. Unset is legal, because the response alone cannot say whether the request had `if_not`. | The stored policy document, unset only when the request had `if_not` and the head has that hash. |

### The `GetRecordsRequest` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `after` | `after` | `optional string` | 1 | Explicit presence. Absent means the first page. Present and empty is refused. | The ID of the last record of the previous page, which is the record ID of `revocation.md` as `sha256:` and 64 lower-case hexadecimal digits. |

### The `GetRecordsResponse` message

| Field | JSON name | Type | Number | Presence | Meaning |
|---|---|---|---|---|---|
| `entries` | `entries` | `repeated Entry` | 1 | Repeated. Absent is an empty list, which is the end of the list. | The records with an ID above `after`, in ascending ID order. Their encoded lengths total at most 524,288. |

### CAService validation

The checks below are run as the validation section above says. The id check, the certificate check and the enum check are those of AgentService validation, the policy check is the 1 below, and a message that is not named has no check of its own.

| Check | What it refuses |
|---|---|
| Policy check | A `policy_version` and a `policy_hash` of which only 1 is set. A `policy_version` of 0 or above 2^53-1. A `policy_hash` that fails the hash check. Both absent passes. |
| LeaseRequest | A failed id check on `lease_id`. A failed policy check. |
| PollRequest | A failed id check on `lease_id`. |
| PollResponse | More than 64 jobs. A job whose `key` fails the hash check or whose `work` is unset. An ask job whose `agent` is not in the account grammar or whose `ask` fails the signed check with a limit of 4,096. A bind job whose `tenant` is not a lower-case UUID or is the vendor tenant, or whose `admin_keys` are not 1 to 16 key lines of which no 2 are 1 secret, or whose `threshold` is below 1, above the number of keys or above 15, which are the rules of an anchor in `policydoc.md`, or whose `nonce` is not 32 bytes. A job of another kind than the first job. A failed policy check. Ask jobs with no `policy_version` and `policy_hash`. Bind jobs with a `policy_version` and `policy_hash`. No jobs passes. |
| PostResultRequest | A failed id check on `lease_id`. A `key` that fails the hash check. A `result` that is unset. A `cert` that fails the certificate check or comes with no `policy_version` and `policy_hash`, a `refusal` that fails the enum check or is not 1 of the 7 values of the table in "CAService refusals" (`REFUSAL_EXPIRED`, `REFUSAL_RELEASED`, `REFUSAL_UNTRUSTED_KEY`, `REFUSAL_SCOPE`, `REFUSAL_INVALID`, `REFUSAL_WINDOW` and `REFUSAL_REVOKED`), or a `binding` that fails the entry check with a limit of 65,536, has other than 2 signatures, or comes with a `policy_version` and `policy_hash`. A failed policy check. |
| CAServiceGetPolicyRequest | The checks of AgentServiceGetPolicyRequest. |
| CAServiceGetPolicyResponse | The checks of AgentServiceGetPolicyResponse. |
| GetRecordsRequest | An `after` that is present and fails the hash check. |
| GetRecordsResponse | An entry that fails the entry check with a limit of 65,536. A total encoded length of the entries above 524,288. No entries passes. |

A receiver MUST refuse every message that the table says its check refuses, and MUST NOT refuse a message that the table says passes. A handler gives `invalid_argument` and a client gives `internal`. (no vector: the corpus holds no proto message, and pkg/proto/ca/v1's tests have 1 row for each refusal in this table)

### CAService refusals

The Connect codes are those of the refusals section above, with these additions. A request that is not authenticated is `unauthenticated`, as `readauth.md` says. A `Lease` refused for another live lease, and a `Poll` or `PostResult` under a `lease_id` that is not the tenant's live lease, is `failed_precondition`. A `PostResult` for a job that is not kept, and a `GetPolicy` for a version that is not stored or in the vendor tenant, are `not_found`, and so is any `GetRecords` in the vendor tenant. A `PostResult` whose result is of the wrong kind for its job is `invalid_argument`, and one with another result for a job that has one is `already_exists`.

A CA MUST judge an ask by these checks, in the order of their numbers, and MUST post the refusal of the first that fails. A coordinator MUST answer the agent's held `RequestCert` with the Connect code `permission_denied`, with a message that names the refusal for a person, and MUST answer a retry of the same bytes the same way for as long as it keeps the job, which is the whole 330 seconds. While the stored head has expired, `RequestCert` gets the token rule's answer of `AgentService` (`permission_denied` that names `Expired`) and makes no job, and no CA could post the refusal then, because the coordinator accepts no token of the CA. That answer wins over a kept job, so a retry of the same bytes is answered `Expired` too while the head has expired. An agent decides nothing from the message, and `tlmaccess test` explains it. (no vector: the CA implements the checks and the coordinator the code)

| Refusal | Check that fails |
|---|---|
| `Expired` | 1. The tenant has a head, and it has not expired. The coordinator answers `Expired` itself while its stored head has expired, so the CA posts this only on clock skew. |
| `Released` | 2. `routine_ca` and `ca_host.relay_key` are this CA's keys, and `routine_ca_operator` is absent for the hosted CA and `customer` for a customer's CA. The hosted CA also fails it for a stored head that does not name its current key, and for a tenant whose head it has not verified or cannot follow, as hostedca.md, "The pending slot", rule 5, says. |
| `UntrustedKey` | 3. The check of an ask in `agentdoc.md`, through the dual verifier, accepts the ask's signature under the head's key of the job's agent. |
| `Scope` | 3. The ask names the job's tenant and agent, which the check of an ask also makes. 7. The lookup of `policydoc.md`, "What the routine CA may issue", allows the ask. |
| `Invalid` | 4. The ask's `id` is not spent with other bytes. A spent `id` with the same bytes is no refusal, and the CA posts the certificate it stored for it once checks 6 and 7 pass again under the current head, so that a narrowing since the certificate was issued is `Revoked` or `Scope` and not a post that the coordinator refuses for 330 seconds. A stored certificate that the current head no longer gives for another reason, such as a changed `from`, is `Invalid`, and the CA signs no second certificate for the `id`. |
| `Window` | 5. The clock window of `agentdoc.md`, "The clock window", accepts the `ts`, which it allows 300 seconds behind and 30 seconds ahead. |
| `Revoked` | 6. No active record revokes the agent's key, its name or the principal. |

Check 6 reads the tenant's records as the routine CA admits them by the head, for the ask's host ("Admission by the policy" in `revocation.md`). It fails when an active entry is a key entry on the agent's key in the head or on `routine_ca`, or an entry under `routine_ca` that names the certificate's serial, the agent's name as an ID, the principal `account@host`, or that principal and the ask's `command` as a line. A key matches by its secret, so either form of a FIDO key matches, and the CA matches by its exact encoding, as a host's KRL and lines do. The serial is the one that "The routine certificate" gives, so a certificate that the CA stored for an `id` matches as the new one would. A key entry on `routine_ca` is outside the check's wording, but every host then drops the CA's lines, so the CA refuses too. Entries under a delegation's CA are not read. A principal that the head grants is a routine principal or a routine line in every owner document, and a delegate that moves it into its own `delegated` list makes that host refuse a certificate that the CA issued, which grants nothing. (no vector: the CA implements the check; pkg/bundle's tests hold a row for each entry kind, and `bundle.Revoked.RevokesCert` is the match)

### CAService examples

A poll that held for 25 seconds and ended with no job, and a certificate posted for a job.

```
{"policyVersion":"7","policyHash":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
{"leaseId":"00112233445566778899aabbccddeeff","key":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","cert":"AA==","policyVersion":"7","policyHash":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
```

## Security considerations

This file assumes a hostile network between a client and a service, a client that sends oversize or malformed messages, a hostile or compromised coordinator, and a thief who holds a read key of an owner device or the client certificate of a host. Each defence below is held by the rule that is named beside it, and this section adds no rule.

Against a hostile network and a hostile client, a handler serves only a POST of Connect JSON with the header `Connect-Protocol-Version: 1`, refuses compression, and refuses a body over the request cap ("What a handler enforces"). A cap of 0 is refused ("Size caps"), and a reader refuses an unknown field and a field that is given twice, so a message that carries data the schema does not name is refused and not reduced ("The JSON encoding"). The wire layer decides nothing about security from a header or any other metadata, so how a call is authenticated is the business of `readauth.md` and, for a host, of mutual TLS, which this file does not specify beyond what the schema says ("What a handler enforces" and the start of this file).

Against a hostile coordinator, a receiver verifies a signature over the bytes of a signed object as received (the start of this file), and a client takes its decisions from the signed documents that it verifies and not from a state or a column that the coordinator relays ("The `OwnerService` service", under `GetHostReport`, `ListLoginReports` and `GetInvite`). A client refuses a response that fails the response checks ("What a client enforces"), and when a record that could be for a host does not load, the coordinator gives that host no proof, so the host stops counting as synced once its window ends, which fails closed ("The `HostSyncService` service", rule 5 of `Fetch`). What stays open is that a coordinator can withhold a report, though it cannot forge one ("The `OwnerService` service", under `ListLoginReports`), and can delay, drop or replay a job for the CA, though it cannot change one ("The CAService schema"). A binding that `BindHostedCA` relays decides nothing until the owner's device checks it under the vendor relay key of its own release, and a coordinator can make bind jobs of its own, which deny the hosted CA and grant nothing (hostedca.md, "Security considerations").

Against a hostile coordinator that forges an owner change, an owner device builds the change only from its own verified head, shows the change that it computed and never text from the request, and acts only on a change that reads pending, while the policy changes only by a publish that admin keys sign ("Owner changes"). Such a coordinator can post an owner change with any `session_key`, so it can show a device a prompt for a lasting grant that no one signed, where every earlier request that led a device to sign was signed by an agent key. A change of `OWNER_CHANGE_ACTION_CA_SERVER` carries a relay key that the owner can't check by eye, and its harm is bounded to the routine CA's availability, because the coordinator records only results that `routine_ca` signed for the ask ("The `CAService` service", under `PostResult`). What stays open is that the owner's approval of the computed change is the only defence against a forged owner change that asks for a lasting grant, and that a forged `OWNER_CHANGE_ACTION_CA_SERVER` change that the owner approves can name a relay key that the coordinator holds and so stop the routine CA.

Against a thief who holds the read key of an owner device, the act that counts is the signed document, so such a key can deliver only a certificate that an admin key signed already, and its acts that carry no document can only move something toward no or give a nonce that approves nothing by itself ("Who may call OwnerService"). A policy head that no recovery key signed takes a token from a bucket of at most 10 that refills 1 token for each 60 seconds, so the thief empties it at most once and is then held to 1 head a minute ("The `OwnerService` service"). A `RegisterNotifications` or `UnregisterNotifications` call of a read key that a later call of the same key overtook is `aborted`, which lets the app warn the owner ("Notifications"). What stays open is that such a key still revokes an agent with no touch, as "Who may call OwnerService" says, and that such a key makes device invites, which add no device without the publish (pairing.md) but can hold the tenant's 16 invite rows until the owner removes the key. The same stays open for a compromised `tlmaccess` on that device, which can fill the 16 invite rows, and that costs invites, grants nothing and ends when the owner removes that device's read key.

Against a caller that holds no token, `GetKeyHandle`, `SignUp`, `RedeemJoinCode` and `PostClosure` are rate-limited per source before the body is read, and the first 3 by the tenant or the code that the request names when the coordinator cannot track the source, so that a flood cannot keep a device from its handle, its sign-up or its join ("Who may call OwnerService", "Sign-up" and "Join requests"), and `PostClosure` past the sources that it tracks as step 1 of "Closing an account" bounds it. A repeat of an applied closure answers only from the row that the closure kept ("Closing an account"). `SignUp` checks a live code and its verifier before any signature, so a request with no live code never costs an `ssh-keygen` run ("Sign-up"). `CreateJoinRequest` is in no limiter, because only a live handle authenticates it, but each call under a handle that reaches step 3 of pairing.md's "Verifying a join request" costs a signature check, refused or not, so a stored request spends its handle and the 3rd call under a handle that is refused or answered as a duplicate spends it too, and 1 handle pays for at most 3 signature checks, after which the device signs in again ("Join requests"). The key handle document that `GetKeyHandle` returns holds nothing that gives a signature ("Who may call OwnerService"), and the offline guess at its passphrase is the open item of `policydoc.md`, "Security considerations". The server's 3 calls of a host join are rate-limited per source as far as the coordinator tracks sources, and past them `RegisterHostJoin` is bounded by the budgets of "Host joins" and the other 2 only by the cost of 1 indexed read ("Who may call OwnerService"). A record is claimed by its handle and after the claim is found only by its poll secret or by its `sid` with its claiming tenant, with 1 `not_found` for every miss, and the budgets of "Host joins" bound what a caller with no code can claim, burn or hold open. What stays open is that a tenant that claims a live handle by chance learns that server's offer, which is public, and can burn its code, which is a denial of service that the miss bucket bounds and the server's next code absorbs ("Host joins", and hostjoin.md, "Security considerations").

Against a stolen host key, a call from a host whose stored host key document does not count is `unauthenticated` from v0.2, except `Fetch` ("The host's delegation" and "Refusals"). What stays open is that such a host's `Fetch` still answers under the binding that the coordinator keeps, which is how the grants documents of a recovery reach a host whose only counting document a lost key signed ("The `HostSyncService` service").
