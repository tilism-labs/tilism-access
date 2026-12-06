package publish

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func headKey(t *testing.T, head policydoc.Doc, kind string) ssh.PublicKey {
	t.Helper()
	var line string
	if kind == "read" {
		line = head.ReadKeys.At(0).Key
	}
	for _, k := range head.AdminKeys.All() {
		if k.Kind == kind {
			line = k.Key
		}
	}
	key, err := names.KeyLine(line)
	if err != nil {
		t.Fatalf("the head's %s key: %v", kind, err)
	}
	return key
}

func TestPublishBreakGlassRefusesOrPublishesByWhatTheHeadHolds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		key      func(t *testing.T, head policydoc.Doc, held ssh.PublicKey) ssh.PublicKey
		held     bool
		err      error
		keptPair bool
	}{
		{name: "a new key is added and published"},
		{name: "a key that the head holds as break-glass", held: true, err: ErrBreakGlassHeld,
			key: func(_ *testing.T, _ policydoc.Doc, held ssh.PublicKey) ssh.PublicKey { return held }},
		{name: "the head's admin key", err: ErrBreakGlassOtherRole,
			key: func(t *testing.T, head policydoc.Doc, _ ssh.PublicKey) ssh.PublicKey {
				return headKey(t, head, policydoc.KindSoftware)
			}},
		{name: "the head's recovery key", err: ErrBreakGlassOtherRole,
			key: func(t *testing.T, head policydoc.Doc, _ ssh.PublicKey) ssh.PublicKey {
				return headKey(t, head, policydoc.KindRecovery)
			}},
		{name: "the head's read key", err: ErrBreakGlassOtherRole,
			key: func(t *testing.T, head policydoc.Doc, _ ssh.PublicKey) ssh.PublicKey { return headKey(t, head, "read") }},
		{name: "a new key beside a pair that waits", keptPair: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			held := keyLineOf(t)
			var edit []func(*policydoc.Doc)
			if tc.held {
				edit = append(edit, func(d *policydoc.Doc) { d.BreakGlass = policydoc.NewList(held) })
			}
			rw := newRevokeWorld(t, edit...)
			if tc.held {
				rw.original += "break_glass: [\"" + held + "\"]\n"
				rw.writePolicy(t, rw.original)
			}
			add := keyOfLine(t, keyLineOf(t))
			if tc.key != nil {
				add = tc.key(t, rw.headDoc(t), keyOfLine(t, held))
			}
			publishes := tc.err == nil && !tc.keptPair
			if tc.keptPair {
				rw.writePolicy(t, strings.Replace(rw.original, "roles:\n", "roles:\n  ops: {account: ops}\n", 1))
				rw.co.downPublish.Store(true)
				if err := rw.publisher().Publish(t.Context()); err == nil {
					t.Fatal("a publish succeeded against a coordinator that refuses to take a policy")
				}
				rw.co.downPublish.Store(false)
				rw.writePolicy(t, rw.original)
			}
			file := filepath.Join(rw.paths.Owner, policyFile)
			before, signed, kept, version := readFile(t, file), len(rw.asked(t)), rw.pending(t), rw.headDoc(t).Version
			res, err := rw.publisher().PublishBreakGlass(t.Context(), add)
			if !errors.Is(err, tc.err) || (err == nil) != (res.Policy != nil && res.Waiting == "") && !tc.keptPair {
				t.Fatalf("PublishBreakGlass = %+v, %v, want %v", res, err, tc.err)
			}
			if publishes {
				if want := []keys.StagedChange{policyEdit}; res.Policy.Version != version+1 || !slices.Equal(res.Changes, want) {
					t.Errorf("PublishBreakGlass = %+v, want version %d published with %v", res, version+1, want)
				}
				if !rw.headDoc(t).HoldsBreakGlass(add) || !strings.Contains(readFile(t, file), keyLine(add)) {
					t.Error("the head or policy.yaml lacks the break-glass key after the publish")
				}
				if got := rw.signedSince(t, signed); !slices.Contains(got, "sign-publish") {
					t.Errorf("the helper was asked %v, want a sign-publish", got)
				}
				return
			}
			if tc.keptPair && res.Waiting != WaitOtherChanges {
				t.Errorf("waiting = %q, want %q", res.Waiting, WaitOtherChanges)
			}
			if got := rw.signedSince(t, signed); len(got) != 0 || readFile(t, file) != before || rw.pending(t) != kept || rw.headDoc(t).Version != version {
				t.Errorf("the run asked the helper %v and changed policy.yaml, the kept pair or the head, and it may do none", got)
			}
		})
	}
}

func keyOfLine(t *testing.T, line string) ssh.PublicKey {
	t.Helper()
	key, err := names.KeyLine(line)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
