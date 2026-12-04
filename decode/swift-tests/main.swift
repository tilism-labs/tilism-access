// Drives the generated Swift bindings against the built library, with the bytes that the helper reads from stdin. The
// expectations are the ones of the key-check test in crates/tlmaccess-decode/tests/sign.rs, so a change to what the
// decoder describes fails here and there together. swift-test.sh compiles this file with the bindings and runs it.
import Foundation

var failures = 0

func expect(_ condition: Bool, _ what: String) {
    if !condition {
        failures += 1
        print("FAIL: \(what)")
    }
}

// The key-check message: its text and 32 random bytes, here 0xab each.
let keyCheckNamespace = "tlmaccess-key-check"
let keyCheckMessage = Data((keyCheckNamespace + "\n").utf8) + Data(repeating: 0xab, count: 32)
// sha512 of `keyCheckMessage`, from `sha512sum`: the test builds the SSHSIG preimage by hand and has no hash of its own to trust.
let digestHex = "e040fcfc40ae152b0b93fdbb045204928373df454d322e0ce886dc5801b321d9"
    + "0cdd23840d7e7c250df86905990d9ff6f5337c25bc281cc80c8795a8ea9c6ad7"

func hex(_ text: String) -> Data {
    var bytes = Data()
    var index = text.startIndex
    while index < text.endIndex {
        let next = text.index(index, offsetBy: 2)
        bytes.append(UInt8(text[index ..< next], radix: 16)!)
        index = next
    }
    return bytes
}

func bigEndian(_ length: Int) -> Data {
    withUnsafeBytes(of: UInt32(length).bigEndian) { Data($0) }
}

func sshString(_ bytes: Data) -> Data {
    bigEndian(bytes.count) + bytes
}

// "SSHSIG", then the namespace, the reserved field, the hash algorithm and the hash, each as a length-prefixed string.
func preimage(namespace: String, digest: Data) -> Data {
    Data("SSHSIG".utf8) + sshString(Data(namespace.utf8)) + sshString(Data()) + sshString(Data("sha512".utf8)) + sshString(digest)
}

// What `--message-stdin` reads: the length of the preimage, the preimage, then the message. It is the key check unless
// a test names another namespace and message, and then it needs that message's own digest.
func stdin(
    digest: Data, namespace: String = keyCheckNamespace, message: Data = keyCheckMessage
) -> Data {
    let head = preimage(namespace: namespace, digest: digest)
    return bigEndian(head.count) + head + message
}

let digest = hex(digestHex)

// The digest of `data` that `tool` (a coreutils `shaNNNsum` of the image) writes, which is `hexLength` characters, for a
// message that only exists at run time.
func checksum(_ data: Data, tool: String, hexLength: Int) -> Data {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/\(tool)")
    let input = Pipe()
    let output = Pipe()
    process.standardInput = input
    process.standardOutput = output
    try! process.run()
    input.fileHandleForWriting.write(data)
    try! input.fileHandleForWriting.close()
    let line = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    process.waitUntilExit()
    return hex(String(line.prefix(hexLength)))
}

func sha512(_ data: Data) -> Data {
    checksum(data, tool: "sha512sum", hexLength: 128)
}

func sha256(_ data: Data) -> Data {
    checksum(data, tool: "sha256sum", hexLength: 64)
}

// The clock that every call below passes, the `now` of the corpus's accepting cases (testvectors/signer/context). The
// library reads no clock, so these checks give the same answer on every day.
let corpusClock: Int64 = 1_700_000_000

// A read token for a tenant that is not the one the device is enrolled in. Its window starts at the clock that the calls
// pass. The key claim is the fingerprint of `ownKey`, from `ssh-keygen -lf testvectors/keys/ed25519.pub`.
let enrolledTenant = "01234567-89ab-cdef-0123-456789abcdef"
let otherTenant = "fedcba98-7654-3210-fedc-ba9876543210"
let issued = Int(corpusClock)
let otherTenantToken = Data(
    ("{\"aud\":\"\(otherTenant) https://coord.example.org:8443 sha256:\(String(repeating: "ab", count: 32))\","
        + "\"exp\":\(issued + 300),\"iat\":\(issued),\"key\":\"SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q\","
        + "\"proc\":\"/tilism.access.owner.v1.OwnerService/ListRecords\"}").utf8
)

// A store of the grants documents that fails on every call, as a keychain read that failed does. The core asks a store
// only for a grants document, so the key check below never reaches it, and the test shows that a Swift class can be given
// as the store.
final class UnreadableStore: BundleStore {
    func stored(server: String) throws -> StoredBundle? {
        throw BundleStoreError.Unreadable
    }
}

// The helper's own key line, which is testvectors/keys/ed25519.pub: the key that the core's own tests build their
// context from.
let ownKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519"

do {
    let decoded = try decode(
        subcommand: .sign(messageStdin: true), role: .admin, ownKey: ownKey, policy: nil, baselineOrigin: nil, tenant: nil, anchor: nil, heldTenants: [], sealPub: nil, secondVerifier: nil, bundles: UnreadableStore(), certificateRecord: [], now: corpusClock,
        stdin: stdin(digest: digest)
    )
    let description = decoded.description()
    expect(description.reason == "check that this key signs", "reason is \(description.reason)")
    expect(description.kind == "Key check", "kind is \(description.kind)")
    expect(description.headlines == ["Check that this key signs"], "headlines are \(description.headlines)")
    expect(description.change == nil, "a key check has no change line")
    let details = description.details.map { [$0.label, $0.value] }
    expect(
        details == [["namespace", keyCheckNamespace], ["random bytes", String(repeating: "ab", count: 32)]],
        "details are \(details)"
    )
    let toSign = decoded.toSign()
    expect(toSign.count == 1, "a key check signs 1 thing, not \(toSign.count)")
    expect(toSign.first?.namespace() == keyCheckNamespace, "the signature is in the key-check namespace")
    expect(toSign.first?.bytes() == preimage(namespace: keyCheckNamespace, digest: digest), "the key signs the preimage and nothing else")
    expect(decoded.policyHead() == nil, "a key check gives no policy head")
    expect(decoded.bundleHeads().isEmpty, "a key check gives no bundle head")
} catch {
    expect(false, "a key check was refused: \(error)")
}

// Each refusal must cross as the 1 typed error with the core's own line, never as a crash and never as a description.
var wrongHash = digest
wrongHash[0] ^= 0x01
let refusals: [(name: String, ownKey: String, policy: PolicyHead?, tenant: String?, stdin: Data, line: String)] = [
    (
        "a hash that is not the message's", ownKey, nil, nil, stdin(digest: wrongHash),
        "refusing to sign: the message does not match the hash in the preimage"
    ),
    (
        "stdin one byte over the limit", ownKey, nil, nil, Data(count: Int(stdinLimit()) + 1),
        "refusing to sign: stdin is longer than \(stdinLimit()) bytes"
    ),
    (
        // The valid request of the test above, so only the own key can be what the core refuses.
        "an own key that is not a key line", "not a key line", nil, nil, stdin(digest: digest),
        "refusing to sign: the helper's own key is not a valid key line"
    ),
    (
        // The valid request again, so only the stored policy's hash, which is 31 bytes, can be what the core refuses.
        "a stored policy whose hash is not 32 bytes", ownKey,
        PolicyHead(version: 1, hash: Data(count: 31), document: Data("{}".utf8)), nil, stdin(digest: digest),
        "refusing to sign: the stored policy is refused: its hash is not 32 bytes"
    ),
    (
        // The valid request again, so only the tenant ID, which is not a UUID, can be what the core refuses.
        "a tenant ID that is not a UUID", ownKey, nil, "a1.example.test", stdin(digest: digest),
        "refusing to sign: the tenant ID of this device is not a UUID of 36 bytes in lower case"
    ),
    (
        // A valid tenant ID must reach the core and bind, so a token for another tenant is refused for its audience.
        "a read token for another tenant than the valid tenant ID", ownKey, nil, enrolledTenant,
        stdin(digest: sha512(otherTenantToken), namespace: "tlmaccess-read", message: otherTenantToken),
        "refusing to sign: a tlmaccess-read message is malformed: the audience is for another tenant than this device's"
    ),
]
for refusal in refusals {
    do {
        _ = try decode(
            subcommand: .sign(messageStdin: true), role: .admin, ownKey: refusal.ownKey, policy: refusal.policy,
            baselineOrigin: refusal.policy.map { _ in .followed }, tenant: refusal.tenant, anchor: nil, heldTenants: [], sealPub: nil, secondVerifier: nil, bundles: nil, certificateRecord: [], now: corpusClock, stdin: refusal.stdin
        )
        expect(false, "\(refusal.name) was described")
    } catch DecodeError.Refused(let line) {
        expect(line == refusal.line, "\(refusal.name) reads \(line)")
    } catch {
        expect(false, "\(refusal.name) is not a DecodeError.Refused: \(error)")
    }
}

// A grants document is signed only as the compile of the stored policy, and described against the stored grants document
// that the app's store gives. The policy is the corpus's accepting document, and the grants document of its server `s1`
// copies the fields that signer.md ties to it, so the 3 answers that a store can give are the only thing that differs
// between the calls below. The policy expires at 1,750,000,000, after `corpusClock`.
func corpus(_ path: String) -> Data {
    try! Data(contentsOf: URL(fileURLWithPath: "../testvectors/" + path))
}

func corpusLine(_ path: String) -> String {
    String(decoding: corpus(path), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
}

let policyText = corpus("policydoc/msg/policy-accept-base.json")
let policyHead = PolicyHead(version: 1, hash: sha256(policyText), document: policyText)
let grantsKeys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBG3c9B02GKG5KwL91+XmbQZXmD7Oidj0C2I6UMoiCqV testvectors-ed25519",
    corpusLine("keys/ecdsa-p256.pub"),
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDl7W68PlJF7Af3PrV7U11eW1L7iTy1qtjfA3ObeeDrJ k3",
]
let grantsReadKey =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOd9kMuRnmyQb1xZx+5oIm58d+oQrtI5kHgM+Uy/vkLP testvectors-ed25519-other"
let corpusPolicyTenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"
let grantsMembers: [String] = [
    "\"admin_keys\":[" + grantsKeys.map { "\"\($0)\"" }.joined(separator: ",") + "]",
    "\"admin_threshold\":2",
    "\"break_glass\":[\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKuk/sOqEsl9ubtQq8nfN/OwmkklXEbhZeQHmJ4OdwqX k9\"]",
    "\"expires\":2000000000",
    "\"narrowing_key\":\"" + corpusLine("keys/ecdsa-p521.pub") + "\"",
    "\"read_keys\":[\"\(grantsReadKey)\"]",
    "\"routine_ca\":\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdgsfYmcMZD3a+tGTeqmB9mlCbVJUpQZEBHCDDDSGrC k5\"",
    "\"routine_ca_operator\":\"customer\"",
    "\"routine_sync_hours\":24",
    "\"server\":\"s1\"",
    "\"sync_keys\":[\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqDN7Q8+funwFiPVrYld/RuA5BBg11e7EXnP07oKYK5 k8\"]",
    "\"tenant\":\"\(corpusPolicyTenant)\"",
    "\"version\":1",
]
let grantsDocument = Data(("{" + grantsMembers.joined(separator: ",") + "}").utf8)
let grantsStdin = stdin(digest: sha512(grantsDocument), namespace: "tlmaccess-grants", message: grantsDocument)

/// A store that has nothing for any server, as the app of a server that it never signed for.
final class EmptyStore: BundleStore {
    func stored(server: String) throws -> StoredBundle? {
        nil
    }
}

/// A store whose document hashes to 31 bytes, which no hash is.
final class ShortHashStore: BundleStore {
    func stored(server: String) throws -> StoredBundle? {
        StoredBundle(version: 1, hash: Data(count: 31), document: Data("{}".utf8), delegated: false)
    }
}

let grantsRefusals: [(name: String, policy: PolicyHead?, bundles: BundleStore?, line: String)] = [
    (
        "a store that throws", policyHead, UnreadableStore(),
        "refusing to sign: the app could not read the grants document that it stored for this server"
    ),
    (
        "a stored document whose hash is not 32 bytes", policyHead, ShortHashStore(),
        "refusing to sign: the stored grants document is refused: its hash is not 32 bytes"
    ),
    (
        "no stored policy", nil, EmptyStore(),
        "refusing to sign: the grants document is refused: this machine has signed no policy, and a grants document is signed only as the compile of the policy that it signed"
    ),
]
for refusal in grantsRefusals {
    do {
        _ = try decode(
            subcommand: .sign(messageStdin: true), role: .admin, ownKey: ownKey, policy: refusal.policy, baselineOrigin: refusal.policy.map { _ in .followed }, tenant: nil, anchor: nil, heldTenants: [], sealPub: nil, secondVerifier: nil,
            bundles: refusal.bundles, certificateRecord: [], now: corpusClock, stdin: grantsStdin
        )
        expect(false, "\(refusal.name) was described")
    } catch DecodeError.Refused(let line) {
        expect(line == refusal.line, "\(refusal.name) reads \(line)")
    } catch {
        expect(false, "\(refusal.name) is not a DecodeError.Refused: \(error)")
    }
}

do {
    let decoded = try decode(
        subcommand: .sign(messageStdin: true), role: .admin, ownKey: ownKey, policy: policyHead, baselineOrigin: .followed, tenant: nil, anchor: nil, heldTenants: [], sealPub: nil, secondVerifier: nil,
        bundles: EmptyStore(), certificateRecord: [], now: corpusClock, stdin: grantsStdin
    )
    expect(decoded.description().reason == "apply the access rules of server s1 in full, because none for it are stored here", "reason is \(decoded.description().reason)")
    expect(decoded.toSign().first?.namespace() == "tlmaccess-grants", "the signature is in the grants namespace")
    let signed = decoded.bundleHeads().first
    expect(signed?.server == "s1", "the bundle head is for the server of the document")
    expect(signed?.bundle.version == 1, "the bundle head is at the version of the document")
    expect(signed?.bundle.hash == sha256(grantsDocument), "the bundle head is the hash of the document")
    expect(signed?.bundle.document == grantsDocument, "the bundle head holds the document")
} catch {
    expect(false, "a grants document with nothing stored was refused: \(error)")
}

// A publish is described once for everything it signs, and what the app stores afterwards comes back across the
// boundary: the next policy, its key list and the grants documents of 2 servers, under the first admin key of the policy,
// which is `ownKey`. The next policy changes only `routine_sync_hours`, which every grants document copies, so a change
// needs 1 signature. No server has a stored document, so each is shown in full.
func hexString(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

/// A pair of a publish: the preimage of `message` in `namespace`, then the message, each as a string.
func publishPair(_ namespace: String, _ message: Data) -> Data {
    sshString(preimage(namespace: namespace, digest: sha512(message))) + sshString(message)
}

/// The grants document of `server` under the next policy, whose fields are in the order of their names.
func nextGrants(server: String, extra: [String] = []) -> Data {
    let members = grantsMembers.map { member -> String in
        switch member {
        case "\"routine_sync_hours\":24": return "\"routine_sync_hours\":12"
        case "\"server\":\"s1\"": return "\"server\":\"\(server)\""
        default: return member
        }
    }
    let body = (members + extra).sorted().joined(separator: ",")
    return Data("{\(body)}".utf8)
}

let nextPolicy = Data(
    String(decoding: policyText, as: UTF8.self)
        .replacingOccurrences(
            of: ",\"read_keys\":[", with: ",\"previous\":\"sha256:\(hexString(sha256(policyText)))\",\"read_keys\":["
        )
        .replacingOccurrences(of: "\"version\":1}", with: "\"version\":2}")
        .replacingOccurrences(of: "\"routine_sync_hours\":24", with: "\"routine_sync_hours\":12").utf8
)
// Written as parts, which the compiler type-checks one by one: as 1 chain of `+` it gives up.
let nextKeyListParts: [String] = [
    "{\"admin_keys\":[{\"key\":\"\(grantsKeys[0])\",\"kind\":\"se\",\"label\":\"laptop\"},",
    "{\"key\":\"\(grantsKeys[1])\",\"kind\":\"software\",\"label\":\"phone\"},",
    "{\"key\":\"\(grantsKeys[2])\",\"kind\":\"sk\",\"label\":\"backup-1\"}],",
    "\"policy\":\"sha256:\(hexString(sha256(nextPolicy)))\",",
    "\"read_keys\":[{\"device\":\"phone\",\"key\":\"\(grantsReadKey)\"}],",
    "\"tenant\":\"\(corpusPolicyTenant)\",\"version\":2}",
]
let nextKeyList = Data(nextKeyListParts.joined().utf8)
let s1Grants = nextGrants(server: "s1")
let s2Grants = nextGrants(server: "s2", extra: ["\"root_account\":\"admin\"", "\"break_glass_account\":\"aaraj\""])
let policyPair = publishPair("tlmaccess-policy", nextPolicy)
let keyListPair = publishPair("tlmaccess-keylist", nextKeyList)
let publishStdin = [
    policyPair, keyListPair, publishPair("tlmaccess-grants", s1Grants), publishPair("tlmaccess-grants", s2Grants),
].reduce(Data(), +)

do {
    let decoded = try decode(
        subcommand: .signPublish, role: .admin, ownKey: ownKey, policy: policyHead, baselineOrigin: .followed, tenant: nil, anchor: nil, heldTenants: [], sealPub: nil, secondVerifier: nil,
        bundles: EmptyStore(), certificateRecord: [], now: corpusClock, stdin: publishStdin
    )
    expect(decoded.description().kind == "Apply", "kind is \(decoded.description().kind)")
    let signed = decoded.toSign().map { $0.namespace() }
    expect(
        signed == ["tlmaccess-policy", "tlmaccess-keylist", "tlmaccess-grants", "tlmaccess-grants"],
        "a publish signs the pair and the 2 bundles in the order of the request, not \(signed)"
    )
    expect(decoded.policyHead()?.version == 2, "the policy head is the next version")
    let heads = decoded.bundleHeads()
    expect(heads.map { $0.server } == ["s1", "s2"], "a bundle head for each server, in the order of the request")
    expect(
        heads.map { $0.bundle.hash } == [sha256(s1Grants), sha256(s2Grants)],
        "each bundle head is the hash of its document"
    )
    // The digest frames the pair as it came and then each bundle's canonical bytes, with no preimage.
    let framedBundles = [policyPair, keyListPair, sshString(s1Grants), sshString(s2Grants)].reduce(Data(), +)
    expect(decoded.publishDigest() == sha256(framedBundles), "the publish digest holds the pair and the bundles")
    // With no bundle, the digest frames the policy pair and the key list pair as they came.
    let pairOnly = try decode(
        subcommand: .signPublish, role: .admin, ownKey: ownKey, policy: policyHead, baselineOrigin: .followed, tenant: nil, anchor: nil, heldTenants: [], sealPub: nil, secondVerifier: nil,
        bundles: EmptyStore(), certificateRecord: [], now: corpusClock, stdin: policyPair + keyListPair
    )
    expect(pairOnly.publishDigest() == sha256(policyPair + keyListPair), "the publish digest")
} catch {
    expect(false, "a publish was refused: \(error)")
}

// A policy with no stored one is a tenant's first, which brings in the key of each agent for the owner to pair.
do {
    let first = try decode(
        subcommand: .sign(messageStdin: true), role: .admin, ownKey: ownKey, policy: nil, baselineOrigin: nil, tenant: nil, anchor: nil, heldTenants: [], sealPub: nil, secondVerifier: nil,
        bundles: EmptyStore(), certificateRecord: [], now: corpusClock,
        stdin: stdin(digest: sha512(policyText), namespace: "tlmaccess-policy", message: policyText)
    )
    let keys = first.agentKeys()
    expect(keys.map { $0.name } == ["agent-m", "agent-n"], "the first policy names its agents, not \(keys.map { $0.name })")
    expect(
        keys.last?.keyLine
            == "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINZpJ8n4XlnaUzhkvE3f+XmXFdrEXer9y/mxAMSiMhCo k11",
        "an agent key crosses as its key line"
    )
} catch {
    expect(false, "a first policy was refused: \(error)")
}

expect(
    batchStdinLimit() >= 4_268_265 + 16_777_216,
    "the publish limit \(batchStdinLimit()) leaves less than 16,777,216 bytes after the pair"
)
do {
    _ = try decode(
        subcommand: .signPublish, role: .admin, ownKey: ownKey, policy: policyHead, baselineOrigin: .followed, tenant: nil, anchor: nil, heldTenants: [], sealPub: nil, secondVerifier: nil,
        bundles: EmptyStore(), certificateRecord: [], now: corpusClock, stdin: Data(count: Int(batchStdinLimit()) + 1)
    )
    expect(false, "a publish one byte over the limit was described")
} catch DecodeError.Refused(let line) {
    expect(
        batchStdinLimit() == 21_045_737
            && line == "bad sign-publish framing: the request is longer than 21,045,737 bytes",
        "a publish one byte over the limit reads \(line)"
    )
} catch {
    expect(false, "a publish over the limit is not a DecodeError.Refused: \(error)")
}

do {
    _ = try decode(
        subcommand: .signRecoveryPublish, role: .admin, ownKey: ownKey, policy: nil, baselineOrigin: nil, tenant: nil, anchor: nil, heldTenants: [], sealPub: nil, secondVerifier: nil,
        bundles: EmptyStore(), certificateRecord: [], now: corpusClock, stdin: Data(count: Int(recoveryStdinLimit()) + 1)
    )
    expect(false, "a recovery publish one byte over the limit was described")
} catch DecodeError.Refused(let line) {
    expect(
        recoveryStdinLimit() == 4_514_089
            && line == "bad sign-recovery-publish framing: the request is longer than 4,514,089 bytes",
        "a recovery publish one byte over a limit of \(recoveryStdinLimit()) reads \(line)"
    )
} catch {
    expect(false, "a recovery publish over the limit is not a DecodeError.Refused: \(error)")
}

// `sign-move-publish` has its own limit, the pair, the chunk of the head and the chunk of signatures (signer.md, "The
// batches"), which the app reads from the library.
expect(moveStdinLimit() == 8_708_397, "the move limit is \(moveStdinLimit())")
do {
    _ = try decode(
        subcommand: .signMovePublish, role: .admin, ownKey: ownKey, policy: nil, baselineOrigin: nil, tenant: nil, anchor: nil, heldTenants: [], sealPub: nil,
        secondVerifier: nil, bundles: nil, certificateRecord: [], now: corpusClock, stdin: Data(count: Int(moveStdinLimit()) + 1)
    )
    expect(false, "a move publish one byte over the limit was described")
} catch DecodeError.Refused(let line) {
    expect(
        line == "bad sign-move-publish framing: the request is longer than 8,708,397 bytes",
        "a move publish one byte over the limit reads \(line)"
    )
} catch {
    expect(false, "a move publish over the limit is not a DecodeError.Refused: \(error)")
}

// `sign-record` has its own limit, the preimage, the record and 256 named records of 64 KiB (signer.md,
// "`sign-record`"), which the app reads from the library. A request over it is a framing refusal, as for the other
// batches.
expect(signRecordStdinLimit() == 16_843_898, "the sign-record limit is \(signRecordStdinLimit())")
do {
    _ = try decode(
        subcommand: .signRecord, role: .admin, ownKey: ownKey, policy: nil, baselineOrigin: nil, tenant: nil,
        anchor: nil, heldTenants: [], sealPub: nil, secondVerifier: nil, bundles: nil, certificateRecord: [],
        now: corpusClock, stdin: Data(count: Int(signRecordStdinLimit()) + 1)
    )
    expect(false, "a sign-record request one byte over the limit was described")
} catch DecodeError.Refused(let line) {
    expect(
        line == "bad sign-record framing: the request is longer than 16,843,898 bytes",
        "a sign-record request one byte over the limit reads \(line)"
    )
} catch {
    expect(false, "a sign-record request over the limit is not a DecodeError.Refused: \(error)")
}

// A helper that holds an anchor and no baseline takes the corpus policy as its first baseline when the policy is the one
// that the anchor names (signer.md, "`follow`", step 2). The anchor's entry is taken by its hash, and its signature is
// not verified, so a verifier that refuses everything shows that no signature was checked.
final class RefusingVerifier: SecondVerifier {
    func verify(namespace: String, message: Data, signature: Data, allowedKey: String) throws -> Verdict {
        .refused
    }
}

let anchor = Anchor(tenant: corpusPolicyTenant, version: 1, hash: sha256(policyText))
let policyHash = "sha256:" + hexString(sha256(policyText))
// 1 entry: the policy as a chunk, then 1 chunk that holds its 1 signature as a chunk.
let anchorEntry = sshString(policyText) + sshString(sshString(corpus("policydoc/sig/policy-accept-base.sig")))
do {
    let held = try followAnchor(anchor: anchor, stdin: Data(), verifier: RefusingVerifier())
    expect(
        held.answer == "anchor 1 \(policyHash)" && held.baseline == nil && held.fromAnchor == nil,
        "an empty request to an anchor answers \(String(describing: held.answer))"
    )
    let taken = try followAnchor(anchor: anchor, stdin: anchorEntry, verifier: RefusingVerifier())
    expect(taken.refusal == nil, "the anchor's policy was refused: \(String(describing: taken.refusal))")
    expect(taken.answer == "policy 1 \(policyHash)", "the anchor's policy answers \(String(describing: taken.answer))")
    expect(
        taken.baseline == Baseline(head: policyHead, origin: .followed) && taken.fromAnchor == anchor && taken.moved,
        "the anchor's policy is the baseline, from the anchor"
    )
    let otherVersion = Anchor(tenant: corpusPolicyTenant, version: 2, hash: sha256(policyText))
    let refused = try followAnchor(anchor: otherVersion, stdin: anchorEntry, verifier: RefusingVerifier())
    expect(
        refused.refusal
            == "refusing to follow: the anchor's policy version 2 has its hash in the first policy entry, which is a policy at another version"
            && refused.baseline == nil && refused.answer == nil,
        "an anchor at another version reads \(String(describing: refused.refusal))"
    )
} catch {
    expect(false, "follow from an anchor threw: \(error)")
}
do {
    _ = try followAnchor(
        anchor: Anchor(tenant: corpusPolicyTenant, version: 1, hash: Data(count: 31)), stdin: Data(), verifier: RefusingVerifier()
    )
    expect(false, "an anchor whose hash is 31 bytes was taken")
} catch DecodeError.Refused(let line) {
    expect(
        line == "refusing to follow: the anchor that the app holds cannot be used, its hash is not 32 bytes",
        "an anchor of a 31-byte hash reads \(line)"
    )
} catch {
    expect(false, "an anchor of a 31-byte hash is not a DecodeError.Refused: \(error)")
}

// A baseline that `sign-recovery-publish` or `sign-move-publish` stored crosses both ways: `follow` answers `recovery`
// for it until an entry with its bytes matches it, and `decode` signs nothing on it while it is unmatched (signer.md,
// "`follow`" and "The checks"). The corpus policy stands in for the recovery or move publish, and its entry's signature
// is never checked.
let recoveryKinds: [(String, BaselineOrigin, BaselineOrigin)] = [
    ("recovery", .recovery(matched: false), .recovery(matched: true)),
    ("move", .move(matched: false), .move(matched: true)),
]
for (kind, unmatched, matchedOrigin) in recoveryKinds {
    do {
        let recovered = Baseline(head: policyHead, origin: unmatched)
        let held = try follow(baseline: recovered, stdin: Data(), verifier: RefusingVerifier())
        expect(held.answer == "recovery 1 \(policyHash)", "an unmatched \(kind) baseline answers \(String(describing: held.answer))")
        let matched = try follow(baseline: recovered, stdin: anchorEntry, verifier: RefusingVerifier())
        expect(
            matched.answer == "policy 1 \(policyHash)"
                && matched.baseline == Baseline(head: policyHead, origin: matchedOrigin) && !matched.moved,
            "an entry with the \(kind) baseline's bytes answers \(String(describing: matched.answer))"
        )
    } catch {
        expect(false, "follow of a \(kind) baseline threw: \(error)")
    }
    do {
        _ = try decode(
            subcommand: .signPublish, role: .admin, ownKey: ownKey, policy: policyHead, baselineOrigin: unmatched,
            tenant: nil, anchor: nil, heldTenants: [], sealPub: nil, secondVerifier: nil, bundles: EmptyStore(), certificateRecord: [], now: corpusClock, stdin: publishStdin
        )
        expect(false, "a publish on an unmatched \(kind) baseline was described")
    } catch DecodeError.Refused(let line) {
        expect(
            line == "refusing to sign this publish as a pair: the policy that this machine holds is its \(kind) publish at version 1, which no follow has matched to the chain yet",
            "a publish on an unmatched \(kind) baseline reads \(line)"
        )
    } catch {
        expect(false, "a publish on an unmatched \(kind) baseline is not a DecodeError.Refused: \(error)")
    }
}

// `open-seal` opens the app's own entry of a seal through the app's key agreement, so the seal key never leaves the
// Secure Enclave (signer.md, "`seal-pub` and `open-seal`"). The seal is agentdoc.md's open vector, sealed under the
// `invite_key` of its invite example. The agreement answers `laptop`'s encapsulated key with x(02..02 * enc), the
// constant that crates/tlmaccess-decode/tests/open_seal.rs asserts, and throws for any other point.
let agentdocText = String(decoding: try! Data(contentsOf: URL(fileURLWithPath: "../spec/agentdoc.md")), as: UTF8.self)
let sealLine = agentdocText.split(separator: "\n")
    .first { $0.hasPrefix("{\"invite_id\":\"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f\",\"recipients\":") }.map(String.init)!

/// The value of the first string field `field` in `text`.
func firstString(_ field: String, in text: String) -> String {
    let start = text.range(of: "\"\(field)\":\"")!.upperBound
    return String(text[start...].prefix { $0 != "\"" })
}

let sealInviteKey = Data(firstString("invite_key", in: agentdocText).utf8)
let laptopSealKey = firstString("key", in: sealLine)
let laptopEnc = Data(base64Encoded: firstString("sealed", in: sealLine))!.prefix(65)
let phoneSealKey = firstString("key", in: String(sealLine[sealLine.range(of: "\"device\":\"phone\"")!.upperBound...]))

final class VectorAgreement: SealAgreement {
    func agree(ephemeral: Data) throws -> Data {
        guard ephemeral == laptopEnc else { throw SealAgreementError.Failed }
        return hex("c3a941f043cc44e2f3906bc5b02a09ce92b837c55dd37887e6d7ea7ad51fdacd")
    }
}

expect(openSealStdinLimit() == 9_224, "the open-seal limit is \(openSealStdinLimit())")
do {
    let nonce = try openSeal(
        seal: Data(sealLine.utf8), inviteKey: sealInviteKey, ownSealKey: laptopSealKey, agreement: VectorAgreement()
    )
    expect(nonce == Data(repeating: 0x11, count: 32), "laptop's entry opens to \(hexString(nonce))")
} catch {
    expect(false, "laptop's entry of the open vector did not open: \(error)")
}
do {
    _ = try openSeal(
        seal: Data(sealLine.utf8), inviteKey: sealInviteKey, ownSealKey: phoneSealKey, agreement: VectorAgreement()
    )
    expect(false, "phone's entry opened through an agreement that throws")
} catch DecodeError.CannotRun(let line) {
    expect(line.hasPrefix("cannot open this seal: "), "an agreement that throws reads \(line)")
} catch {
    expect(false, "an agreement that throws is not a DecodeError.CannotRun: \(error)")
}

// A device join is signed only for the tenant of the anchor that the app gives (pairing.md, "The device join object"),
// so an anchor of another tenant must cross the boundary and reach the core. The join is pairing.md's example, and its
// `key` is the call's own key.
let pairingLines = String(decoding: try! Data(contentsOf: URL(fileURLWithPath: "../spec/pairing.md")), as: UTF8.self)
    .split(separator: "\n")
let joinText = pairingLines.first { $0.hasPrefix("{\"invite_id\":\"3f3f") }.map(String.init)!
let joinKeyStart = joinText.range(of: "\"key\":\"")!.upperBound
let joinKey = String(joinText[joinKeyStart...].prefix { $0 != "\"" })
let joinMessage = Data(joinText.utf8)
let joinTenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
do {
    _ = try decode(
        subcommand: .sign(messageStdin: true), role: .admin, ownKey: joinKey, policy: nil, baselineOrigin: nil, tenant: nil,
        anchor: Anchor(tenant: otherTenant, version: 7, hash: Data(repeating: 0xab, count: 32)), heldTenants: [], sealPub: nil, secondVerifier: nil, bundles: nil,
        certificateRecord: [], now: corpusClock, stdin: stdin(digest: sha512(joinMessage), namespace: "tlmaccess-device-join", message: joinMessage)
    )
    expect(false, "a device join for another tenant than the anchor's was described")
} catch DecodeError.Refused(let line) {
    expect(
        line == "refusing to sign this join: it joins the account \"0b9c7a0e\", and the anchor that "
            + "this device holds, which the owner compared, is for the account \"fedcba98\", so the 2 accounts differ",
        "a device join for another tenant than the anchor's reads \(line)"
    )
} catch {
    expect(false, "a device join for another tenant than the anchor's is not a DecodeError.Refused: \(error)")
}

// A seal-pub answer that is not a seal key refuses the call, so the argument crosses and is never read as no answer.
do {
    _ = try decode(
        subcommand: .signFirstPublish, role: .admin, ownKey: ownKey, policy: nil, baselineOrigin: nil, tenant: nil,
        anchor: nil, heldTenants: [], sealPub: String(repeating: "B", count: 87), secondVerifier: nil, bundles: nil, certificateRecord: [], now: corpusClock, stdin: Data()
    )
    expect(false, "a malformed seal-pub answer was described")
} catch DecodeError.Refused(let line) {
    expect(
        line == "refusing to sign: the seal key that the app gives as its seal-pub answer is not a P-256 point in its 1 spelling",
        "a malformed seal-pub answer reads \(line)"
    )
} catch {
    expect(false, "a malformed seal-pub answer is not a DecodeError.Refused: \(error)")
}

// The held tenants cross the boundary and refuse a first publish of a held tenant before any prompt, and the library
// reads the tenant of a stored policy, so the app parses no policy. The first publish is the corpus's policy at version 1
// with its own key list.
let firstKeyListParts: [String] = [
    "{\"admin_keys\":[{\"key\":\"\(grantsKeys[0])\",\"kind\":\"se\",\"label\":\"laptop\"},",
    "{\"key\":\"\(grantsKeys[1])\",\"kind\":\"software\",\"label\":\"phone\"},",
    "{\"key\":\"\(grantsKeys[2])\",\"kind\":\"sk\",\"label\":\"backup-1\"}],",
    "\"policy\":\"sha256:\(hexString(sha256(policyText)))\",",
    "\"read_keys\":[{\"device\":\"phone\",\"key\":\"\(grantsReadKey)\"}],",
    "\"tenant\":\"\(corpusPolicyTenant)\",\"version\":1}",
]
let firstPublishStdin =
    publishPair("tlmaccess-policy", policyText) + publishPair("tlmaccess-keylist", Data(firstKeyListParts.joined().utf8))
do {
    _ = try decode(
        subcommand: .signFirstPublish, role: .admin, ownKey: ownKey, policy: nil, baselineOrigin: nil, tenant: nil,
        anchor: nil, heldTenants: [otherTenant, corpusPolicyTenant], sealPub: nil, secondVerifier: nil, bundles: nil,
        certificateRecord: [], now: corpusClock, stdin: firstPublishStdin
    )
    expect(false, "a first publish of a held tenant was described")
} catch DecodeError.Refused(let line) {
    expect(
        line == "refusing to sign the first publish: this device has held the account \"0b1f4c9e\", whose chain "
            + "may hold this device's key, and a device whose key an account already holds takes its first baseline by a "
            + "device invite, a recovery or a move",
        "a first publish of a held tenant reads \(line)"
    )
} catch {
    expect(false, "a first publish of a held tenant is not a DecodeError.Refused: \(error)")
}
do {
    let tenant = try policyTenant(policy: policyHead)
    expect(tenant == corpusPolicyTenant, "the tenant of the corpus policy reads \(tenant)")
} catch {
    expect(false, "the tenant of the corpus policy was refused: \(error)")
}

// Who can log in to a server is read from the stored policy and the base that the app's store holds, so the app parses
// neither. A store with no base for the server gives no lines and the sentence that says so.
do {
    let logins = try whoCanLogIn(policy: policyHead, server: "s1", bundles: EmptyStore())
    expect(logins.lines.isEmpty, "a server with no base lists \(logins.lines.count) logins")
    expect(
        logins.noneHeld == "This device cannot show yet who can log in to s1.",
        "a server with no base says \(String(describing: logins.noneHeld))"
    )
} catch {
    expect(false, "who can log in to a server with no base was refused: \(error)")
}

// The app reads the device token that the owner gives it through the decoder (pairing.md, "The device token"). The
// token is pairing.md's worked one, and a join token is text that is no device token.
let deviceToken = pairingLines.first { $0.hasPrefix("tlmaccess-device-v1 desktop ") }.map(String.init)!
do {
    let record = try readDeviceToken(text: deviceToken)
    expect(
        record.label == "desktop" && record.tenant == joinTenant && record.url == "https://coordinator.example.test"
            && record.pin == "sha256:" + String(repeating: "a", count: 64)
            && record.inviteId == String(repeating: "3f", count: 16)
            && record.inviteHash == hex("b4d83ef6babedd54bd584786f5929e62c4b6db3e691f54eb7271683eb46fd396")
            && record.version == 7
            && record.hash == hex("ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658")
            && record.line == deviceToken,
        "the worked device token reads as label \(record.label), tenant \(record.tenant), version \(record.version)"
    )
    expect(record.anchorCheck == "0668b55b7b6def802a9fc267eb1304d3", "the anchor check is \(record.anchorCheck)")
} catch {
    expect(false, "the worked device token was refused: \(error)")
}
let agentdocJoinToken = agentdocText.split(separator: "\n").first { $0.hasPrefix("tlmaccess-join-v2 agent-m ") }.map(String.init)!
do {
    _ = try readDeviceToken(text: agentdocJoinToken)
    expect(false, "a join token read as a device token")
} catch DeviceTokenError.NotAToken(let message) {
    expect(
        message == "that is not a device token. Make a new device invite on one of your devices and give its token",
        "a join token is refused with \(message)"
    )
} catch {
    expect(false, "a join token is not a DeviceTokenError.NotAToken: \(error)")
}

// The 2 calls of `read-join-confirm` cross with the core's own line as the 1 typed error. The helper's own key is
// parsed before stdin is read, so a key that is no key line is refused by both, and the second judges no code. The
// checks of the run are the core's, which crates/tlmaccess-decode/tests/join_confirm.rs drives.
let notAKeyLine = "refusing to sign: the helper's own key is not a valid key line"
do {
    _ = try readJoinHead(ownKey: "not a key line", stdin: Data())
    expect(false, "the first call of read-join-confirm took an own key that is no key line")
} catch DecodeError.Refused(let line) {
    expect(line == notAKeyLine, "the first call of read-join-confirm refuses an own key that is no key line with \(line)")
} catch {
    expect(false, "the first call of read-join-confirm is not a DecodeError.Refused: \(error)")
}
do {
    _ = try checkJoinConfirmation(ownKey: "not a key line", stdin: Data(), input: .typed(line: "65E6-H7P0"))
    expect(false, "the second call of read-join-confirm judged a code under an own key that is no key line")
} catch DecodeError.Refused(let line) {
    expect(line == notAKeyLine, "the second call of read-join-confirm refuses an own key that is no key line with \(line)")
} catch {
    expect(false, "the second call of read-join-confirm is not a DecodeError.Refused: \(error)")
}

if failures > 0 {
    print("\(failures) expectation(s) failed")
    exit(1)
}
print("swift decode tests passed")
