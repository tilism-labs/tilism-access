package publish

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestALaterPublishNamesTheForgetOnlyWhereTheBaselineMayBeARecovery(t *testing.T) {
	t.Parallel()
	signertest.NeedVerifier(t)
	for _, row := range []struct {
		name     string
		phone    int
		above    bool
		recovery bool
		want     error
		forget   bool
		revoke   bool
	}{
		{name: "a policy above the head", above: true, want: signer.ErrHelperAhead, forget: true},
		{name: "a fork at version 3", phone: 2, want: signer.ErrOffChain, forget: true, revoke: true},
		{name: "a recovery baseline that the chain does not hold", phone: 1, recovery: true, want: signer.ErrRecoveryNotOnChain, forget: true},
		{name: "a fork at version 1", want: signer.ErrOffChain, revoke: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", nil)
			if err := w.publish(t); err != nil {
				t.Fatalf("the first publish: %v", err)
			}
			for range row.phone {
				w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
			}
			draft, err := policydoc.ParseDraft(w.co.head.GetObject())
			if err != nil {
				t.Fatal(err)
			}
			other := draft.DraftDoc()
			if row.above {
				other.Version, other.Previous = other.Version+1, policydoc.Hash(w.co.head.GetObject())
			}
			other.Expires += 100
			raw, err := policydoc.Encode(&other)
			if err != nil {
				t.Fatal(err)
			}
			state := t.TempDir()
			w.helper.set(t, signertest.StateEnv, state)
			hold := signertest.HoldBaseline
			if row.recovery {
				hold = signertest.HoldRecoveryBaseline
			}
			if err := hold(state, raw); err != nil {
				t.Fatal(err)
			}
			w.writePolicy(t, changedFile)
			w.admin.In = strings.NewReader("y\n")
			err = w.publish(t)
			if !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			text := err.Error()
			mentions, named := strings.Contains(text, "forget-first-publish"), strings.Contains(text, "forget-first-publish "+policydoc.Hash(raw))
			versioned := strings.Contains(text, fmt.Sprintf("version %d (%s)", other.Version, policydoc.Hash(raw)))
			if mentions != row.forget || named != row.forget || versioned != row.forget {
				t.Errorf("the advice mentions a forget: %v, names it with the baseline's hash: %v, and names the baseline's version and hash: %v, want all %v, in %v",
					mentions, named, versioned, row.forget, err)
			}
			if got := strings.Contains(text, "tilism key revoke mac on another of your devices"); got != row.revoke {
				t.Errorf("the advice names a revoke of mac: %v, want %v, in %v", got, row.revoke, err)
			}
		})
	}
}

func TestALaterPublishBringsTheHelperAcrossTheVersionsThatAnotherDevicePublished(t *testing.T) {
	t.Parallel()
	signertest.NeedVerifier(t)
	w := newWorld(t, "", nil)
	state := t.TempDir()
	w.helper.set(t, signertest.StateEnv, state)
	if err := w.publish(t); err != nil {
		t.Fatalf("the first publish: %v", err)
	}
	w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
	w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
	w.writePolicy(t, changedFile)
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); err != nil {
		t.Fatalf("the publish over the phone's 2 versions: %v", err)
	}
	if v, hash, err := signertest.Baseline(state); err != nil || v != 4 || hash != policydoc.Hash(w.co.head.GetObject()) {
		t.Errorf("the helper holds version %d (%s, %v), want the head that this device published, version 4", v, hash, err)
	}
}

func TestALaterPublishSendsTheHelperTheBaseOfEachBundle(t *testing.T) {
	t.Parallel()
	signertest.NeedVerifier(t)
	w, _ := serverWorld(t, "")
	if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
		t.Fatalf("the publish of the first documents: %v", err)
	}
	state := t.TempDir()
	w.helper.set(t, signertest.StateEnv, state)
	if err := signertest.HoldBaseline(state, w.co.head.GetObject()); err != nil {
		t.Fatal(err)
	}
	w.helper.set(t, signertest.FaultEnv, signertest.FaultFail)
	if _, err := w.publishFile(t, serversChanged); err == nil {
		t.Fatal("the publish succeeded with a helper that fails every batch")
	}
	bases, err := signertest.Bases(state)
	want := map[string]string{"web1": bundle.RecordID(w.co.heldObject("web1")), "web2": bundle.RecordID(w.co.heldObject("web2"))}
	if err != nil || len(bases) != len(want) || bases["web1"] != want["web1"] || bases["web2"] != want["web2"] {
		t.Errorf("the helper holds the bases %v (%v), want %v", bases, err, want)
	}
}
