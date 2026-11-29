package apply

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestThePolicyPassAdvancesTheHeadFromTheSpooledFiles(t *testing.T) {
	for _, c := range []struct {
		name   string
		rounds [][]uint64
		head   uint64
		json   uint64
		marker uint64
		names  string
	}{
		{"an anchor and a round with no file", [][]uint64{{}}, 0, 7, 0, ""},
		{"an anchor at 7 and files 7 and 8", [][]uint64{{7, 8}}, 8, 8, 0, ""},
		{"a head at 7 and a round with file 8 only", [][]uint64{{7}, {8}}, 8, 8, 0, ""},
		{"a head at 8 and a round with no file", [][]uint64{{7, 8}, {}}, 8, 8, 0, ""},
		{"a head at 7 and a round with file 9 only", [][]uint64{{7}, {9}}, 7, 7, 0, ""},
		{"an anchor and a marker with no file", [][]uint64{{}}, 0, 7, 8, ""},
		{"an anchor and a marker that names no version", [][]uint64{{}}, 0, 7, 8, "version"},
		{"an anchor and a marker that answers the version with another hash", [][]uint64{{}}, 0, 7, 8, "hash"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			chain := newPolicyChain(t, 9)
			r.anchored(chain.anchor(t, firstPolicy))
			b := newInbox(t)
			wantRefused := 0
			if c.names != "" {
				wantRefused = 1
			}
			for _, round := range c.rounds {
				for _, v := range round {
					b.putPolicy(v, chain[v])
				}
				switch {
				case c.marker == 0:
				case c.names == "version":
					b.putMarkerFor(c.marker, 0, "")
				case c.names == "hash":
					b.putMarkerFor(c.marker, firstPolicy, "sha256:another record")
				default:
					b.putMarker(c.marker)
				}
				pulled, rep, err := r.walk(b)
				must(t, err)
				if len(policyDangers(rep)) != 0 {
					t.Fatalf("a round of files %v was refused: %q", round, rep.Dangers)
				}
				if got := pulled.Inbox.Refused[spool.RefusedKind]; got != wantRefused {
					t.Errorf("a round of files %v counts %d kind refusals; want %d", round, got, wantRefused)
				}
			}
			kept := c.marker
			if c.names != "" {
				kept = 0
			}
			wantHash := ""
			if c.head != 0 {
				wantHash = policydoc.Hash(chain[c.head].Doc)
			}
			held, ok := b.policyJSON()
			if want := (spool.PolicyHeld{Version: c.json, Hash: wantHash, Head: kept}); r.followed().Version != c.head || !ok || held != want {
				t.Errorf("the record is at version %d and policy.json is %+v, %v; want version %d and %+v", r.followed().Version, held, ok, c.head, want)
			}
		})
	}
}

func TestAForkAtTheHeldVersionPausesSigningUntilTheCoordinatorShowsTheHeldBytesOrTheHeadMoves(t *testing.T) {
	r := newRig(t)
	r.enrol()
	chain := newPolicyChain(t, 8)
	r.anchored(chain.anchor(t, firstPolicy))
	b := newInbox(t)
	b.putPolicy(7, chain[7])
	b.putMarker(7)
	_, _, err := r.walk(b)
	must(t, err)
	if m, ok := r.marker(); !ok || !m.Allows(7) {
		t.Fatalf("after the first round the marker is %+v, %v; want one that allows signing at version 7", m, ok)
	}
	other := policyDoc(t, 7, policydoc.Hash([]byte("a policy before the anchor's")), 1, policyAdmin(t))
	for _, c := range []struct {
		name   string
		putFor func(*inbox)
		forked bool
		allows bool
	}{
		{"another document as version 7", func(b *inbox) { b.putPolicy(7, other) }, true, false},
		{"its marker, drained a run later, does not end it", func(b *inbox) { b.putMarker(7) }, true, false},
		{"version 7's own bytes end it", func(b *inbox) { b.putPolicy(7, chain[7]) }, false, true},
		{"another document again", func(b *inbox) { b.putPolicy(7, other) }, true, false},
		{"a head that moves on to 8 ends it", func(b *inbox) { b.putPolicy(8, chain[8]); b.putMarker(8) }, false, true},
	} {
		c.putFor(b)
		_, _, err := r.walk(b)
		must(t, err)
		m, _ := r.marker()
		held, _ := b.policyJSON()
		if m.Forked != c.forked || m.Allows(r.followed().Version) != c.allows || held.Forked != c.forked {
			t.Errorf("%s: the marker is %+v and policy.json says forked %v; want forked %v, and signing allowed at the head: %v",
				c.name, m, held.Forked, c.forked, c.allows)
		}
	}
}

func TestThePolicyPassFailsOnAStateItCannotBelieve(t *testing.T) {
	for _, c := range []struct {
		name   string
		damage string
	}{
		{"a marker that does not decode", "policy-marker.json"},
		{"a record that does not decode", "follower.json"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			chain := newPolicyChain(t, 8)
			r.anchored(chain.anchor(t, firstPolicy))
			must(t, os.WriteFile(filepath.Join(r.stateDir, c.damage), []byte("{"), 0o600))
			b := newInbox(t)
			b.putPolicy(7, chain[7])
			b.putMarker(7)
			_, _, err := r.walk(b)
			_, held := b.policyJSON()
			if !errors.Is(err, state.ErrDamaged) || held {
				t.Errorf("the run's error is %v and policy.json is there: %v; want ErrDamaged and no policy.json", err, held)
			}
			if c.damage == "policy-marker.json" && r.followed().Version != 0 {
				t.Errorf("the record advanced to version %d past a marker that cannot be read", r.followed().Version)
			}
		})
	}
}

func TestAHostWithNoAnchorFollowsNothingAndStopsSyncAsking(t *testing.T) {
	r := newRig(t)
	r.enrol()
	chain := newPolicyChain(t, 8)
	b := newInbox(t)
	stale, err := spool.EncodePolicyHeld(spool.PolicyHeld{Version: 7, Head: 8})
	must(t, err)
	must(t, os.WriteFile(filepath.Join(b.base, "outbox", spool.PolicyName), stale, 0o600))
	b.putPolicy(7, chain[7])
	b.putMarker(8)
	_, _, err = r.walk(b)
	must(t, err)
	_, hasRecord, rerr := r.store().Follower().Load(t.Context())
	_, hasMarker := r.marker()
	_, hasJSON := b.policyJSON()
	if rerr != nil || hasRecord || hasMarker || hasJSON || len(b.left()) != 0 {
		t.Errorf("after the run: a record %v (%v), a marker %v, policy.json %v, the inbox %v; want none of them", hasRecord, rerr, hasMarker, hasJSON, b.left())
	}
}

func TestPolicyJSONEchoesOnlyTheMarkerTheStoreHolds(t *testing.T) {
	r := newRig(t)
	r.enrol()
	chain := newPolicyChain(t, 8)
	r.anchored(chain.anchor(t, firstPolicy))
	b := newInbox(t)
	b.putPolicy(7, chain[7])
	b.putMarker(7)
	_, _, err := r.walk(b)
	must(t, err)
	r.writeFail = func(path string) error {
		if filepath.Base(path) == "policy-marker.json" {
			return errFailed
		}
		return nil
	}
	b.putMarker(8)
	_, _, err = r.walk(b)
	held, _ := b.policyJSON()
	if m, _ := r.marker(); !errors.Is(err, errFailed) || held.Head != 7 || m.Head != 7 {
		t.Errorf("the run's error is %v, policy.json echoes head %d and the store holds %d; want the write's error and head 7 in both", err, held.Head, m.Head)
	}
	r.writeFail = nil
	b.putMarker(8)
	_, _, err = r.walk(b)
	held, _ = b.policyJSON()
	if m, _ := r.marker(); err != nil || held.Head != 8 || m.Head != 8 {
		t.Errorf("the next run's error is %v, policy.json echoes head %d and the store holds %d; want head 8 in both", err, held.Head, m.Head)
	}
}

func TestARunWithNothingNewReadsNoRecord(t *testing.T) {
	r := newRig(t)
	r.enrol()
	chain := newPolicyChain(t, 8)
	r.anchored(chain.anchor(t, firstPolicy))
	b := newInbox(t)
	b.putPolicy(7, chain[7])
	_, _, err := r.walk(b)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(r.stateDir, "follower.json"), []byte("{"), 0o600))
	if _, _, err := r.walk(b); err != nil {
		t.Errorf("a run with an empty inbox failed on a record that it has no use for: %v", err)
	}
}

func TestARunWithNothingNewRepairsAPolicyJSONThatMissesTheStoredFork(t *testing.T) {
	r := newRig(t)
	r.enrol()
	chain := newPolicyChain(t, 8)
	r.anchored(chain.anchor(t, firstPolicy))
	b := newInbox(t)
	b.putPolicy(7, chain[7])
	b.putMarker(7)
	_, _, err := r.walk(b)
	must(t, err)
	must(t, r.store().SetPolicyMarker(t.Context(), state.PolicyMarker{Forked: true, Head: 7}))
	_, _, err = r.walk(b)
	must(t, err)
	if held, ok := b.policyJSON(); !ok || !held.Forked || held.Head != 7 {
		t.Errorf("policy.json is %+v, %v after a run with nothing new over a forked marker; want forked at head 7", held, ok)
	}
}

func TestThePolicyPassConvergesFromEachCrashPoint(t *testing.T) {
	for _, c := range []struct {
		name   string
		crash  string
		prior  []uint64
		forked bool
		files  []uint64
		next   []uint64
	}{
		{"a crash after the marker", "policy-marked", nil, false, []uint64{7, 8}, []uint64{7, 8}},
		{"a crash after the follow, with no policy.json yet", "policy-followed", nil, false, []uint64{7, 8}, nil},
		{"a crash after the follow, with a policy.json of the old version", "policy-followed", []uint64{7}, false, []uint64{8}, []uint64{8}},
		{"a crash after the follow, from a fork at 7", "policy-followed", []uint64{7}, true, []uint64{8}, []uint64{8}},
	} {
		t.Run(c.name, func(t *testing.T) {
			chain := newPolicyChain(t, 8)
			run := func(crash string) (*rig, *inbox) {
				r := newRig(t)
				r.enrol()
				r.anchored(chain.anchor(t, firstPolicy))
				b := newInbox(t)
				deliver := func(versions []uint64) {
					for _, v := range versions {
						b.putPolicy(v, chain[v])
					}
					if len(versions) > 0 {
						b.putMarker(8)
					}
				}
				if len(c.prior) > 0 {
					for _, v := range c.prior {
						b.putPolicy(v, chain[v])
					}
					_, _, err := r.walk(b)
					must(t, err)
				}
				if c.forked {
					b.putPolicy(7, policyDoc(t, 7, policydoc.Hash([]byte("a policy before the anchor's")), 1, policyAdmin(t)))
					_, _, err := r.walk(b)
					must(t, err)
					if m, _ := r.marker(); !m.Forked {
						t.Fatalf("the setup left the marker %+v; want a fork at 7", m)
					}
				}
				deliver(c.files)
				r.crash = crash
				_, _, err := r.walk(b)
				if crash != "" && err == nil {
					t.Fatalf("the run was not killed at %s", crash)
				}
				r.crash = ""
				if crash != "" {
					deliver(c.next)
				}
				_, _, err = r.walk(b)
				must(t, err)
				return r, b
			}
			clean, cb := run("")
			cut, ub := run(c.crash)
			want, got := summary(clean, cb), summary(cut, ub)
			if got != want {
				t.Errorf("after the crash and a run the state is\n%s\nwant the state of a run without the crash:\n%s", got, want)
			}
		})
	}
}

func summary(r *rig, b *inbox) string {
	held, ok := b.policyJSON()
	m, hasMarker := r.marker()
	return fmt.Sprintf("%s\npolicy.json %+v, there: %v\nmarker %+v, there: %v", r.file("follower.json"), held, ok, m, hasMarker)
}
