package signer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

var signerCorpusIDs = []string{
	"forget-first-publish-accept-version-1",
	"sign-accept-host-cert",
	"sign-first-publish-accept-own-version-1-forgot",
	"sign-first-publish-accept-pair",
	"sign-first-publish-refuse-bundle-has-previous",
	"sign-first-publish-refuse-held-tenant-anchor-lapsed",
	"sign-first-publish-refuse-held-tenant-forgot-recovery",
	"sign-first-publish-refuse-helper-key-recovery",
	"sign-first-publish-refuse-version-2",
	"sign-host-certs-accept-one-cert",
	"sign-host-certs-refuse-bundle-has-host-cert",
	"sign-message-accept-host-role-removal-widens",
	"sign-message-accept-policy-next",
	"sign-message-refuse-held-tenant-version-1",
	"sign-move-publish-accept-old-key-signs",
	"sign-move-publish-refuse-admin-threshold-2",
	"sign-move-publish-refuse-head-not-previous",
	"sign-move-publish-refuse-head-not-version-below",
	"sign-move-publish-refuse-head-other-tenant",
	"sign-move-publish-refuse-helper-key-in-head",
	"sign-move-publish-refuse-helper-key-not-admin",
	"sign-move-publish-refuse-helper-key-recovery",
	"sign-move-publish-refuse-key-list-not-the-policys",
	"sign-move-publish-refuse-policy-not-head-plus-helper-key",
	"sign-move-publish-refuse-signer-not-old",
	"sign-move-publish-refuse-version-1",
	"sign-publish-accept-bundle-host-key",
	"sign-publish-accept-carry-agents-pair-after-entry-pair",
	"sign-publish-accept-carry-headline-dropped-carried-entry",
	"sign-publish-accept-carry-headline-kept-narrowed-tenant-entry",
	"sign-publish-accept-carry-headline-lapsing-retire",
	"sign-publish-accept-carry-listed-record-entry-and-retire-pairs",
	"sign-publish-accept-carry-server-pair-for-listed-entry",
	"sign-publish-refuse-bundle-not-tied",
	"sign-publish-refuse-bundle-server-twice",
	"sign-publish-refuse-carry-agents-pair-bundle-lists-agent",
	"sign-publish-refuse-carry-agents-pair-entry-on-no-agents-key",
	"sign-publish-refuse-carry-agents-pair-holds-retire",
	"sign-publish-refuse-carry-agents-pair-not-last",
	"sign-publish-refuse-carry-agents-pair-policy-keeps-agent",
	"sign-publish-refuse-carry-agents-pair-server-scope",
	"sign-publish-refuse-carry-agents-pair-server-without-bundle",
	"sign-publish-refuse-carry-entry-after-record-pair",
	"sign-publish-refuse-carry-entry-no-listed-record-holds",
	"sign-publish-refuse-carry-entry-on-principal-bundle-makes-admin",
	"sign-publish-refuse-carry-listed-record-no-dropped-signature",
	"sign-publish-refuse-carry-pair-holds-add-and-retire",
	"sign-publish-refuse-carry-record-bad-trusted-signature",
	"sign-publish-refuse-carry-record-pair-at-threshold-2",
	"sign-publish-refuse-carry-tenant-pair-base-missing",
	"sign-publish-refuse-host-key-other-tenant",
	"sign-publish-refuse-host-keys-over-servers",
	"sign-publish-refuse-key-list-not-the-policys",
	"sign-publish-refuse-login-cert-sshsig",
	"sign-publish-refuse-policy-namespace",
	"sign-publish-refuse-policy-not-a-policy",
	"sign-publish-refuse-version-1",
	"sign-publish-refuse-version-gap",
	"sign-record-accept-256-named-records",
	"sign-record-accept-server-record-ends-other-server-target-nowhere",
	"sign-record-accept-server-record-ends-same-server-target",
	"sign-record-accept-server-record-ends-tenant-target-on-its-server",
	"sign-record-accept-tenant-record-ends-server-target-on-its-server",
	"sign-record-accept-tenant-record-ends-tenant-target-everywhere",
	"sign-record-refuse-259-chunks",
	"sign-record-refuse-add-beside-retire",
	"sign-record-refuse-named-record-extra",
	"sign-record-refuse-named-record-missing",
	"sign-record-refuse-named-record-wrong-hash",
	"sign-record-refuse-named-records-out-of-order",
	"sign-record-refuse-preimage-namespace",
	"sign-record-refuse-preimage-of-another-message",
	"sign-record-refuse-request-over-size-limit",
	"sign-record-refuse-retire-names-other-tenant-record",
	"sign-record-refuse-retire-names-record-that-retires",
	"sign-recovery-publish-accept-recovery-key-signs",
	"sign-recovery-publish-refuse-admin-threshold-2",
	"sign-recovery-publish-refuse-helper-key-not-admin",
	"sign-recovery-publish-refuse-helper-key-recovery",
	"sign-recovery-publish-refuse-key-list-not-the-policys",
	"sign-recovery-publish-refuse-no-recovery-key-signer",
	"sign-recovery-publish-refuse-version-1",
	"sign-refuse-sshsig-preimage",
}

// reasonCarry is the reason of the cases that the owner's tool refuses before the gate is reached. Only the order of the
// chunks is this package's check, so such a case passes [checkPublish] unless its stdin is in an order that [Publish.Stdin]
// never writes ([errCarryOrder]).
const reasonCarry = "Carry"

var errCarryOrder = errors.New("the dropped keys' records are in an order that Publish never frames")

// moveCorpusIDs are the cases of sign-move-publish, which this package does not call yet. A case that is not listed here is
// run, so a new move case fails until it is listed or implemented.
var moveCorpusIDs = []string{
	"sign-move-publish-accept-old-key-signs",
	"sign-move-publish-refuse-admin-threshold-2",
	"sign-move-publish-refuse-head-not-previous",
	"sign-move-publish-refuse-head-not-version-below",
	"sign-move-publish-refuse-head-other-tenant",
	"sign-move-publish-refuse-helper-key-in-head",
	"sign-move-publish-refuse-helper-key-not-admin",
	"sign-move-publish-refuse-helper-key-recovery",
	"sign-move-publish-refuse-key-list-not-the-policys",
	"sign-move-publish-refuse-policy-not-head-plus-helper-key",
	"sign-move-publish-refuse-signer-not-old",
	"sign-move-publish-refuse-version-1",
}

var corpusReasons = map[string]error{"Shape": ErrShape, "PlainSSHSIG": ErrPlainSSHSIG}

func chunksOf(t *testing.T, stdin []byte) [][]byte {
	t.Helper()
	var chunks [][]byte
	for rest := stdin; len(rest) > 0; {
		if len(rest) < 4 {
			t.Fatalf("%d bytes are left, too few for a length", len(rest))
		}
		n := int64(binary.BigEndian.Uint32(rest))
		if n > int64(len(rest)-4) {
			t.Fatalf("a chunk of %d bytes runs past the %d that are left", n, len(rest)-4)
		}
		chunks = append(chunks, rest[4:4+n])
		rest = rest[4+n:]
	}
	return chunks
}

func pairsOf(t *testing.T, chunks [][]byte) []Document {
	t.Helper()
	if len(chunks)%2 != 0 {
		t.Fatalf("%d chunks, which are not pairs", len(chunks))
	}
	docs := make([]Document, 0, len(chunks)/2)
	for i := 0; i < len(chunks); i += 2 {
		docs = append(docs, Document{Data: chunks[i], Msg: chunks[i+1]})
	}
	return docs
}

// publishOfStdin rebuilds the Publish of a sign-first-publish or sign-publish request. An entry after a record pair is
// [errCarryOrder], since a Publish can't hold that order.
func publishOfStdin(t *testing.T, stdin []byte) (Publish, error) {
	t.Helper()
	chunks := chunksOf(t, stdin)
	if len(chunks) < pairChunks {
		t.Fatalf("%d chunks, and a publish has at least the pair", len(chunks))
	}
	pair := pairsOf(t, chunks[:pairChunks])
	p := Publish{Policy: pair[0], KeyList: pair[1]}
	rest := chunks[pairChunks:]
	if len(rest)%2 == 1 {
		p.LoginCert, rest = rest[len(rest)-1], rest[:len(rest)-1]
	}
	for _, d := range pairsOf(t, rest) {
		ns, preimage := sshsig.PreimageNamespace(d.Data)
		switch {
		case !preimage && len(p.Records) > 0:
			return Publish{}, errCarryOrder
		case !preimage:
			p.Entries = append(p.Entries, Entry{Doc: d.Data, Sigs: chunksOf(t, d.Msg)})
		case ns == bundle.NamespaceGrants:
			p.Bundles = append(p.Bundles, d)
		case ns == bundle.NamespaceRevokeOwner:
			p.Records = append(p.Records, d)
		default:
			p.HostKeys = append(p.HostKeys, d)
		}
	}
	return p, nil
}

func recoveryOfStdin(t *testing.T, stdin []byte) (p Publish, sigs [][]byte) {
	t.Helper()
	chunks := chunksOf(t, stdin)
	if len(chunks) != pairChunks+1 {
		t.Fatalf("%d chunks, and a recovery request has the pair and a chunk of signatures", len(chunks))
	}
	pair := pairsOf(t, chunks[:pairChunks])
	return Publish{Policy: pair[0], KeyList: pair[1]}, chunksOf(t, chunks[pairChunks])
}

func hostCertsOfStdin(t *testing.T, stdin []byte) (nonce []byte, expiry int64, p Publish, tbs [][]byte) {
	t.Helper()
	chunks := chunksOf(t, stdin)
	if len(chunks) < 1+pairChunks {
		t.Fatalf("%d chunks, and a request has at least the line and the pair", len(chunks))
	}
	nonce, expiry = nonceAndExpiry(t, chunks[0])
	// Each count is bounded by the chunks before they are added, so that a hostile count fails here and does not overflow
	// the sum.
	fields := strings.Fields(string(chunks[0]))
	n, errN := strconv.Atoi(fields[4])
	k, errK := strconv.Atoi(fields[5])
	if err := errors.Join(errN, errK); err != nil || n < 0 || k < 0 || n > len(chunks) || k > len(chunks) ||
		len(chunks) < 1+pairChunks+n+2*k {
		t.Fatalf("the request line %q is malformed or does not count the chunks that follow it: %v", chunks[0], err)
	}
	pair := pairsOf(t, chunks[1:1+pairChunks])
	p = Publish{Policy: pair[0], KeyList: pair[1]}
	rest := chunks[1+pairChunks:]
	for _, msg := range rest[:n] {
		p.Bundles = append(p.Bundles, document(bundle.NamespaceGrants, msg))
	}
	p.HostKeys = pairsOf(t, rest[n:n+2*k])
	return nonce, expiry, p, rest[n+2*k:]
}

func messageOfStdin(t *testing.T, stdin []byte) (data, msg []byte) {
	t.Helper()
	if len(stdin) < 4 {
		t.Fatalf("stdin is %d bytes, too few for a length", len(stdin))
	}
	n := int64(binary.BigEndian.Uint32(stdin))
	if n > int64(len(stdin)-4) {
		t.Fatalf("the preimage is %d bytes and stdin holds %d after its length", n, len(stdin)-4)
	}
	return stdin[4 : 4+n], stdin[4+n:]
}

func holdFraming(t *testing.T, stdin, framed []byte) {
	t.Helper()
	if !bytes.Equal(stdin, framed) {
		t.Errorf("the case's stdin is %d bytes and the builder frames %d, and they differ", len(stdin), len(framed))
	}
}

func goVerdict(t *testing.T, c testvectors.SignerCase) error {
	t.Helper()
	argv := make([]string, 0, c.Argv.Len())
	for _, token := range c.Argv.All() {
		argv = append(argv, token)
	}
	stdin := c.File("stdin")
	switch {
	case slices.Equal(argv, []string{"sign"}):
		return refusePlain(stdin)
	case slices.Equal(argv, []string{"sign", "--message-stdin"}):
		data, msg := messageOfStdin(t, stdin)
		holdFraming(t, stdin, MessageStdin(data, msg))
		return nil
	case argv[0] == firstPublishCmd || argv[0] == publishCmd:
		p, err := publishOfStdin(t, stdin)
		if err != nil {
			return err
		}
		holdFraming(t, stdin, p.Stdin())
		return checkPublish(p, argv[0] == firstPublishCmd)
	case argv[0] == recoveryPublishCmd:
		p, sigs := recoveryOfStdin(t, stdin)
		holdFraming(t, stdin, recoveryStdin(p, sigs))
		return checkRecovery(p, sigs)
	case argv[0] == hostCertsCmd:
		nonce, expiry, p, tbs := hostCertsOfStdin(t, stdin)
		holdFraming(t, stdin, p.HostCertsStdin(nonce, expiry, tbs))
		if c.Digest != "" && c.Digest != HostCertDigest(tbs) {
			t.Errorf("the case's digest is %s, and the certificates' is %s", c.Digest, HostCertDigest(tbs))
		}
		return checkHostCerts(p, tbs)
	case argv[0] == recordCmd:
		chunks := chunksOf(t, stdin)
		if len(chunks) < 2 {
			t.Fatalf("%d chunks, and a sign-record request has at least the record's preimage and message", len(chunks))
		}
		record, named := Document{Data: chunks[0], Msg: chunks[1]}, chunks[2:]
		holdFraming(t, stdin, frameChunks(recordChunks(record, named)))
		return checkRecord(record, named)
	case argv[0] == "forget-first-publish":
		if len(stdin) != 0 {
			t.Errorf("stdin is %d bytes, and forget-first-publish reads none", len(stdin))
		}
		if hash := policydoc.Hash(c.File("baseline")); argv[1] != hash {
			t.Errorf("the case names the hash %s, and its baseline's is %s", argv[1], hash)
		}
		return nil
	}
	t.Fatalf("argv %q is a call that this test does not know", argv)
	return nil
}

func holdBaseline(t *testing.T, baseline []byte) {
	t.Helper()
	draft, err := policydoc.ParseDraft(baseline)
	if err != nil {
		t.Fatalf("the baseline is no policy: %v", err)
	}
	pub, err := os.ReadFile("../../testvectors/keys/ecdsa-p256.pub")
	if err != nil {
		t.Fatal(err)
	}
	keyOf := func(line string) string { return strings.Join(strings.Fields(line)[:2], " ") }
	helper := keyOf(string(pub))
	for _, k := range draft.DraftDoc().AdminKeys.All() {
		if keyOf(k.Key) == helper {
			return
		}
	}
	t.Errorf("the baseline's admin keys do not hold keys/ecdsa-p256.pub")
}

// The stdin of each case is the framing that the exported builder gives, so a case cannot be a request that the client
// would never write.
func TestTheSignerCorpusHoldsGoToTheVerdictOfEachCase(t *testing.T) {
	cases, err := testvectors.LoadSigner()
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, len(cases))
	for i, c := range cases {
		ids[i] = c.ID
	}
	slices.Sort(ids)
	if !slices.Equal(ids, signerCorpusIDs) {
		t.Fatalf("the family has the cases\n%q\nand this test holds it to\n%q", ids, signerCorpusIDs)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			if slices.Contains(moveCorpusIDs, c.ID) {
				t.Skip("sign-move-publish is not called here yet, which the CLI half of access#1128 builds and which retires this skip")
			}
			if baseline := c.File("baseline"); baseline != nil {
				holdBaseline(t, baseline)
			}
			got := goVerdict(t, c)
			if c.Reason == reasonCarry {
				if got != nil && !errors.Is(got, errCarryOrder) {
					t.Errorf("Go says %v, and a case of the reason %q passes the signer's check or is out of the order that Publish frames", got, c.Reason)
				}
				return
			}
			var want error
			if c.Reason != "" {
				var ok bool
				if want, ok = corpusReasons[c.Reason]; !ok {
					t.Fatalf("the reason %q has no sentinel in this test", c.Reason)
				}
			}
			if !errors.Is(got, want) {
				t.Errorf("Go says %v, and the case's reason %q wants %v", got, c.Reason, want)
			}
		})
	}
}
