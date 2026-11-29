package apply

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const firstPolicy = 7

func policyAdmin(t *testing.T) ssh.Signer { return signer(t, "policy admin") }

func policyDoc(t *testing.T, v uint64, previous string, n int64, by ssh.Signer) policydoc.Signed {
	t.Helper()
	d := policydoc.Doc{
		Tenant: tenant, Version: v, Previous: previous, Expires: 2_000_000_000 + n,
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: line(policyAdmin(t).PublicKey()), Label: "laptop", Kind: "software"}),
		AdminThreshold: 1,
	}
	raw, err := policydoc.Encode(&d)
	must(t, err)
	sig, err := sshsig.Sign(by, policydoc.Namespace, raw)
	must(t, err)
	return policydoc.Signed{Doc: raw, Sigs: [][]byte{sig}}
}

type policyChain map[uint64]policydoc.Signed

func newPolicyChain(t *testing.T, last uint64) policyChain {
	t.Helper()
	c := policyChain{}
	previous := policydoc.Hash([]byte("a policy before the anchor's"))
	for v := uint64(firstPolicy); v <= last; v++ {
		c[v] = policyDoc(t, v, previous, 0, policyAdmin(t))
		previous = policydoc.Hash(c[v].Doc)
	}
	return c
}

func (c policyChain) anchor(t *testing.T, v uint64) policydoc.Anchor {
	t.Helper()
	return policydoc.Anchor{Keys: []string{line(policyAdmin(t).PublicKey())}, Threshold: 1, Version: v, Hash: policydoc.Hash(c[v].Doc)}
}

func (r *rig) anchored(a policydoc.Anchor) {
	r.t.Helper()
	must(r.t, r.store().WriteAnchor(r.t.Context(), a))
}

func (r *rig) followed() policydoc.Saved {
	r.t.Helper()
	saved, ok, err := r.store().Follower().Load(r.t.Context())
	if err != nil || !ok {
		r.t.Fatalf("the host's record = ok %v, %v; want a record", ok, err)
	}
	return saved
}

func (r *rig) marker() (state.PolicyMarker, bool) {
	r.t.Helper()
	m, ok, err := r.store().PolicyMarker(r.t.Context())
	must(r.t, err)
	return m, ok
}

func (r *rig) file(name string) []byte {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.stateDir, name)) //nolint:gosec // G304: a path of the test's own fixture
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	must(r.t, err)
	return b
}

func (b *inbox) putPolicy(v uint64, s policydoc.Signed) {
	b.t.Helper()
	b.putPolicyEnvelope(wire.Envelope{Kind: wire.KindPolicy, Object: s.Doc, Sigs: s.Sigs, Version: v})
}

func (b *inbox) putMarker(head uint64) {
	b.t.Helper()
	version, hash := uint64(firstPolicy), ""
	if held, ok := b.policyJSON(); ok {
		version, hash = held.Version, held.Hash
	}
	b.putMarkerFor(head, version, hash)
}

func (b *inbox) putMarkerFor(head, version uint64, hash string) {
	b.t.Helper()
	b.putPolicyEnvelope(wire.Envelope{Kind: wire.KindMarker, Head: head, Gone: head == 0, Version: version, Hash: hash})
}

func (b *inbox) putPolicyEnvelope(e wire.Envelope) {
	b.t.Helper()
	e.Build = build
	raw, err := wire.Encode(e)
	must(b.t, err)
	sum := sha256.Sum256(raw)
	must(b.t, os.WriteFile(filepath.Join(b.base, "inbox", spool.PolicyPrefix+hex.EncodeToString(sum[:16])), raw, 0o600))
}

func (b *inbox) policyJSON() (spool.PolicyHeld, bool) {
	b.t.Helper()
	raw, err := os.ReadFile(filepath.Join(b.base, "outbox", spool.PolicyName))
	if errors.Is(err, os.ErrNotExist) {
		return spool.PolicyHeld{}, false
	}
	must(b.t, err)
	h, err := spool.DecodePolicyHeld(raw)
	must(b.t, err)
	return h, true
}

func policyDangers(rep Report) []string {
	var out []string
	for _, d := range rep.Dangers {
		if strings.HasPrefix(d, "the policy that sync delivered was refused") {
			out = append(out, d)
		}
	}
	return out
}

func TestARolledBackRunDrainsAndFollowsPolicyFiles(t *testing.T) {
	r := newRig(t)
	r.enrol()
	_, _, err := r.apply(Options{}, r.docs().first)
	must(t, err)
	c := newPolicyChain(t, 8)
	r.anchored(c.anchor(t, firstPolicy))
	_, err = r.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
	must(t, err)
	b := newInbox(t)
	b.putPolicy(7, c[7])
	b.putPolicy(8, c[8])
	b.putMarker(8)
	_, _, err = r.walk(b)
	must(t, err)
	if m, ok := r.marker(); r.followed().Version != 8 || len(b.left()) != 0 || !ok || m.Head != 8 {
		t.Errorf("after a rolled-back run the head is version %d, the inbox holds %v and the marker is %+v, %v; want version 8, an empty inbox and head 8",
			r.followed().Version, b.left(), m, ok)
	}
}

func TestThePolicyPassMovesNoHeadOnAFileTheChainRefuses(t *testing.T) {
	for _, c := range []struct {
		name string
		file func(t *testing.T, chain policyChain) (label uint64, s policydoc.Signed)
	}{
		{"version 8 that no admin key signed", func(t *testing.T, chain policyChain) (uint64, policydoc.Signed) {
			return 8, policyDoc(t, 8, policydoc.Hash(chain[7].Doc), 0, signer(t, "a stranger"))
		}},
		{"version 8 whose previous is not the head's hash", func(t *testing.T, _ policyChain) (uint64, policydoc.Signed) {
			return 8, policyDoc(t, 8, policydoc.Hash([]byte("another document")), 0, policyAdmin(t))
		}},
		{"a file labelled 8 that holds version 9", func(_ *testing.T, chain policyChain) (uint64, policydoc.Signed) { return 8, chain[9] }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			chain := newPolicyChain(t, 9)
			r.anchored(chain.anchor(t, firstPolicy))
			b := newInbox(t)
			b.putPolicy(7, chain[7])
			_, _, err := r.walk(b)
			must(t, err)
			before := r.file("follower.json")
			label, s := c.file(t, chain)
			b.putPolicy(label, s)
			_, rep, err := r.walk(b)
			must(t, err)
			held, ok := b.policyJSON()
			if !bytes.Equal(r.file("follower.json"), before) || len(policyDangers(rep)) != 1 || !ok || held.Version != 7 || held.Hash != policydoc.Hash(chain[7].Doc) {
				t.Errorf("the record changed: %v, the run has %d danger lines of the refusal, policy.json is %+v, %v; want the record as it was, 1 line and version 7 with its hash",
					!bytes.Equal(r.file("follower.json"), before), len(policyDangers(rep)), held, ok)
			}
		})
	}
}
