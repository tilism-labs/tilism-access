package publish

import (
	"bytes"
	"encoding/binary"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const fixtureDir = "../../../decode/crates/tlmaccess-decode/tests/fixtures/signer/"

func framedChunks(t *testing.T, stream []byte) [][]byte {
	t.Helper()
	var chunks [][]byte
	for rest := stream; len(rest) > 0; {
		if len(rest) < 4 || int64(binary.BigEndian.Uint32(rest)) > int64(len(rest)-4) {
			t.Fatalf("%d bytes are left, and they hold no whole chunk", len(rest))
		}
		n := binary.BigEndian.Uint32(rest)
		chunks, rest = append(chunks, rest[4:4+n]), rest[4+n:]
	}
	return chunks
}

type requestOfCase struct {
	head    policydoc.Doc
	change  bundle.CarryChange
	plan    bundle.Plan
	signers map[string][]ssh.PublicKey
	pairs   []bundle.Revocation
	served  map[string]*commonv1.Entry
}

func readRequest(t *testing.T, c testvectors.SignerCase) requestOfCase {
	t.Helper()
	headDraft, err := policydoc.ParseDraft(c.File("baseline"))
	if err != nil {
		t.Fatal(err)
	}
	chunks := framedChunks(t, c.File("stdin"))
	if len(chunks) < 4 {
		t.Fatalf("the request has %d chunks, and a publish has at least its pair", len(chunks))
	}
	nextDraft, err := policydoc.ParseDraft(chunks[1])
	if err != nil {
		t.Fatal(err)
	}
	head, next := headDraft.DraftDoc(), nextDraft.DraftDoc()
	req := requestOfCase{head: head, change: policydoc.CarryFor(head, next), signers: map[string][]ssh.PublicKey{}, served: map[string]*commonv1.Entry{}}
	grants := func(raw []byte) bundle.Grants {
		draft, err := bundle.ParseDraft(bundle.KindGrants, raw)
		if err != nil {
			t.Fatal(err)
		}
		g, _ := draft.DraftGrants()
		return g
	}
	bundles, bases := map[string]bundle.Grants{}, map[string]bundle.Grants{}
	for chunk := framedChunks(t, c.File("bases")); len(chunk) > 0; chunk = chunk[2:] {
		g := grants(chunk[0])
		bases[g.Server] = g
	}
	var records []bundle.Stored
	for rest := chunks[4:]; len(rest) > 0; {
		switch {
		case bytes.Equal(rest[0], sshsig.Preimage(bundle.NamespaceGrants, rest[1])):
			g := grants(rest[1])
			bundles[g.Server] = g
		case bytes.Equal(rest[0], sshsig.Preimage(bundle.NamespaceRevokeOwner, rest[1])):
			draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, rest[1])
			if err != nil {
				t.Fatal(err)
			}
			rev, _ := draft.DraftRevocation()
			req.pairs = append(req.pairs, rev)
		default:
			records = append(records, storedOf(t, req.change, rest[0], framedChunks(t, rest[1])))
			req.served[bundle.RecordID(rest[0])] = &commonv1.Entry{Object: rest[0]}
		}
		rest = rest[2:]
	}
	for _, r := range records {
		req.signers[r.ID] = r.Signers
	}
	in := bundle.CarryInput{Change: req.change, Records: records}
	for _, name := range slices.Compact(slices.Sorted(slices.Values(slices.Concat(hostNames(head), hostNames(next))))) {
		s := bundle.CarryServer{Name: name}
		_, s.InHead = head.Hosts.Get(name)
		_, s.InNext = next.Hosts.Get(name)
		if base, ok := bases[name]; ok {
			s.Head = &base
		}
		if s.InNext {
			s.Next = s.Head
			if b, ok := bundles[name]; ok {
				s.Next = &b
			}
		}
		in.Servers = append(in.Servers, s)
	}
	if req.plan, err = bundle.PlanCarry(in); err != nil {
		t.Fatal(err)
	}
	return req
}

func storedOf(t *testing.T, change bundle.CarryChange, raw []byte, sigs [][]byte) bundle.Stored {
	t.Helper()
	if len(sigs) == 0 {
		t.Fatal("an entry of the request holds no signature")
	}
	ns, err := sshsig.Namespace(sigs[0])
	if err != nil {
		t.Fatal(err)
	}
	inHead, _ := bundle.NamespaceKeys(change.HeadKeys, ns)
	inNext, _ := bundle.NamespaceKeys(change.NextKeys, ns)
	var signers []ssh.PublicKey
	for _, sig := range sigs {
		if k, err := sshsig.Verify(slices.Concat(inHead, inNext), ns, raw, sig); err == nil {
			signers = append(signers, k)
		}
	}
	return bundle.Stored{ID: bundle.RecordID(raw), Namespace: ns, Signers: signers, Load: func() ([]byte, error) { return raw, nil }}
}

func TestTheGoLinesOfADroppedKeysRecordsAreThoseOfTheDecoderForTheSameRequest(t *testing.T) {
	t.Parallel()
	cases, err := testvectors.LoadSigner()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{
		"sign-publish-accept-carry-headline-dropped-carried-entry",
		"sign-publish-accept-carry-headline-kept-narrowed-tenant-entry",
		"sign-publish-accept-carry-headline-lapsing-retire",
	} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			at := slices.IndexFunc(cases, func(c testvectors.SignerCase) bool { return c.ID == id })
			if at < 0 {
				t.Fatalf("the signer corpus has no case %s", id)
			}
			c := cases[at]
			fixture, err := os.ReadFile(fixtureDir + id + ".txt") //nolint:gosec // G304: a fixture of the repo, named by a case of this test
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			var kept string
			for _, line := range strings.Split(string(fixture), "\n") {
				if headline, ok := strings.CutPrefix(line, "headline: "); ok {
					want = append(want, headline)
				}
				if row, ok := strings.CutPrefix(line, "detail: kept = "); ok {
					kept = row
				}
			}
			if len(want) == 0 {
				t.Fatalf("the fixture of %s holds no headline", id)
			}
			req := readRequest(t, c)
			cr := &carry{change: req.change, plan: req.plan, entries: req.served, keep: keepEvery(nil), held: req.pairs}
			for id, signers := range req.signers {
				cr.records = append(cr.records, bundle.Stored{ID: id, Signers: signers})
			}
			text, err := cr.text(req.head)
			if err != nil {
				t.Fatal(err)
			}
			got := text.lead
			if len(got) >= len(want) || !strings.HasPrefix(want[len(got)], "This applies version 2 of the policy") {
				t.Fatalf("the fixture's headlines are\n%s\nwant the publish's own after the %d lines of Go's lead\n%s", strings.Join(want, "\n"), len(got), strings.Join(got, "\n"))
			}
			if want = want[:len(got)]; !slices.Equal(got, want) {
				t.Errorf("the lines are\n%s\nthe decoder's are\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if text.kept != kept {
				t.Errorf("the count of what is kept is %q, the decoder's row is %q", text.kept, kept)
			}
		})
	}
}
