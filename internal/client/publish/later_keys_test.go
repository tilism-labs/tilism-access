package publish

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestAStagedKeyStaysStagedThroughAFailedUploadAndClearsOnTheRetry(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	pubFile := filepath.Join(t.TempDir(), "tablet.pub")
	if err := os.WriteFile(pubFile, ssh.MarshalAuthorizedKey(p256Key(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.admin.Add(t.Context(), "tablet", pubFile); err != nil {
		t.Fatal(err)
	}
	w.co.downPublish.Store(true)
	if err := w.publish(t); err == nil {
		t.Fatal("the publish succeeded against a coordinator that refuses to take a policy")
	}
	if s := w.state(t); !s.Keys[4].Staged || s.Head.Version != 1 {
		t.Errorf("after the failed upload the state holds %+v at version %d, want the key staged and version 1", s.Keys[4], s.Head.Version)
	}
	w.co.downPublish.Store(false)
	w.admin.In = strings.NewReader("n\n")
	if err := w.publish(t); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if s := w.state(t); s.Keys[3].Staged || s.Head.Version != 2 {
		t.Errorf("after the accepted retry the state holds %+v at version %d, want the key held and version 2", s.Keys[3], s.Head.Version)
	}
}

func TestARaisedThresholdWaitsForTheRecoveryKeyAndClearsOnceAnotherDevicePublishesIt(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	pub := p256Key(t)
	pubFile := filepath.Join(t.TempDir(), "tablet.pub")
	if err := os.WriteFile(pubFile, ssh.MarshalAuthorizedKey(pub), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.admin.Add(t.Context(), "tablet", pubFile); err != nil {
		t.Fatal(err)
	}
	if err := w.admin.Require(2); err != nil {
		t.Fatal(err)
	}
	if err := w.publish(t); !errors.Is(err, ErrChangeWaits) {
		t.Fatalf("publish = %v, want %v", err, ErrChangeWaits)
	}
	if s := w.state(t); s.Require != 2 || !s.Keys[4].Staged || s.Head.Version != 1 {
		t.Errorf("after the change was kept the state asks for %d and holds %+v at version %d, want the key staged, 2 asked and version 1", s.Require, s.Keys[4], s.Head.Version)
	}
	kept := w.keptChange(t)
	draft, err := kept.Doc()
	if err != nil {
		t.Fatal(err)
	}
	backup, err := w.tryBackupSigner()
	if err != nil {
		t.Fatal(err)
	}
	w.co.put(draft.Version, alsoSignedBy(t, kept, backup).Pair.GetPolicy())
	w.admin.In = strings.NewReader("n\n")
	if err := w.publish(t); err != nil {
		t.Fatalf("the publish after the change was completed: %v", err)
	}

	doc := w.headDoc(t)
	var held []string
	for _, k := range doc.AdminKeys.All() {
		held = append(held, k.Label)
	}
	if !slices.Equal(slices.Sorted(slices.Values(held)), []string{"backup-1", "backup-2", "mac", "phone", "tablet"}) || doc.AdminThreshold != 2 {
		t.Errorf("the policy holds the admin keys %v with a threshold of %d, want backup-1, backup-2, mac, phone and tablet with 2", held, doc.AdminThreshold)
	}
	if s := w.state(t); s.Require != 0 || s.Keys[3].Staged || s.Head.Version != 2 || s.Head.Threshold != 2 {
		t.Errorf("after the accepted publish the state asks for %d and holds %+v at version %d with a head threshold of %d, want nothing asked, the key held, version 2 and 2", s.Require, s.Keys[3], s.Head.Version, s.Head.Threshold)
	}
	for _, line := range strings.Split(w.out.String(), "\n") {
		marked := strings.HasSuffix(line, "(widens access)")
		switch {
		case strings.Contains(line, `the admin key "tablet" ("device", `+ssh.FingerprintSHA256(pub)+")") && !marked:
			t.Errorf("the new key is shown as %q, want it marked as widening access", line)
		case strings.Contains(line, "a key change needs 2 of your admin keys, and the head needs 1") && marked:
			t.Errorf("the higher threshold is shown as %q, want it unmarked", line)
		}
	}
	for _, want := range []string{`the admin key "tablet" ("device", `, "a key change needs 2 of your admin keys, and the head needs 1"} {
		if !strings.Contains(w.out.String(), want) {
			t.Errorf("the owner was shown %q, want it to say %q", w.out.String(), want)
		}
	}
}
