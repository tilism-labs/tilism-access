package publish

import (
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestALaterPublishTellsTheOwnerToRevokeAHelperOffTheChain(t *testing.T) {
	t.Parallel()
	signertest.NeedVerifier(t)
	w := newWorld(t, "", nil)
	if err := w.publish(t); err != nil {
		t.Fatalf("the first publish: %v", err)
	}
	draft, err := policydoc.ParseDraft(w.co.head.GetObject())
	if err != nil {
		t.Fatal(err)
	}
	other := draft.DraftDoc()
	other.Expires++
	raw, err := policydoc.Encode(&other)
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	w.helper.set(t, signertest.StateEnv, state)
	if err := signertest.HoldBaseline(state, raw); err != nil {
		t.Fatal(err)
	}
	w.writePolicy(t, changedFile)
	w.admin.In = strings.NewReader("y\n")
	err = w.publish(t)
	if !errors.Is(err, signer.ErrOffChain) || !strings.Contains(err.Error(), "A rerun won't help. Run tilism key revoke mac on another of your devices") {
		t.Errorf("got %v, want %v with the advice to revoke mac", err, signer.ErrOffChain)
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
