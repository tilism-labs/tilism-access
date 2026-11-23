package publish

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestAPublishLeavesTheStoredHeadAtTheStateHead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		publish func(t *testing.T) *world
		version uint64
	}{
		{"the first publish", func(t *testing.T) *world {
			w := newWorld(t, "", nil)
			if err := w.publish(t); err != nil {
				t.Fatal(err)
			}
			return w
		}, 1},
		{"a later publish", func(t *testing.T) *world {
			w := publishedWorld(t)
			w.writePolicy(t, changedFile)
			if err := w.publish(t); err != nil {
				t.Fatal(err)
			}
			return w
		}, 2},
		{"a publish after another device's", func(t *testing.T) *world {
			w := publishedWorld(t)
			w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
			w.writePolicy(t, changedFile)
			if err := w.publish(t); err != nil {
				t.Fatal(err)
			}
			return w
		}, 3},
		{"a publish after an older binary left the record 1 version behind", func(t *testing.T) *world {
			w := publishedWorld(t)
			w.publishSecond(t)
			w.writePolicy(t, "hosts: {}\nroles:\n  deploy: {account: deploy}\n  ops: {account: ops}\n")
			if err := w.publish(t); err != nil {
				t.Fatal(err)
			}
			return w
		}, 3},
		{"the publish of host add", func(t *testing.T) *world {
			w := enrolWorld(t)
			if _, err := w.publisher().PublishEnrolment(t.Context(), w.enrolment(t, hosts.PinFirstUse)); err != nil {
				t.Fatal(err)
			}
			return w
		}, 2},
		{"the publish of a CA move", func(t *testing.T) *world {
			w := serversPublished(t)
			if err := w.moveCA(t, caMove(t)); err != nil {
				t.Fatal(err)
			}
			return w
		}, 3},
		{"the publish of agent revoke", func(t *testing.T) *world {
			w := newRevokeWorld(t)
			if err := w.publisher().RevokeAgent(t.Context(), botName); err != nil {
				t.Fatal(err)
			}
			return w.world
		}, 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.publish(t)
			s := w.state(t)
			head, err := w.publisher().StateHead(t.Context(), w.paths, s)
			if err != nil {
				t.Fatalf("StateHead = %v, want the head that the state records", err)
			}
			if head.Doc().Version != tc.version || s.Head.Version != tc.version {
				t.Errorf("the stored head is version %d and the state's is %d, want both %d", head.Doc().Version, s.Head.Version, tc.version)
			}
			if got, want := head.Hash(), policydoc.Hash(w.co.requests[len(w.co.requests)-1].GetPolicy().GetObject()); got != want {
				t.Errorf("the stored head is %s, want the policy that the last publish sent, %s", got, want)
			}
			if strings.Contains(w.out.String(), "could not store") {
				t.Errorf("the output says that the head could not be stored: %q", w.out.String())
			}
		})
	}
}

func TestStoreOwnHeadStoresNothingThatTheChainRefuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		pair func(t *testing.T, w *world) policydoc.Signed
		is   error
	}{
		{"a pair signed by a key that the head does not hold", func(t *testing.T, w *world) policydoc.Signed {
			return w.signedAfter(t, w.headDoc(t), p256Signer(t))
		}, sshsig.ErrUntrustedKey},
		{"a pair 2 versions on, which the record cannot walk to", func(t *testing.T, w *world) policydoc.Signed {
			w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
			return w.signedAfter(t, w.headDoc(t), w.phone)
		}, policydoc.ErrChain},
		{"another document at the version that the record holds", func(t *testing.T, w *world) policydoc.Signed {
			fork := w.headDoc(t)
			fork.Expires++
			return w.signed(t, fork, w.phone)
		}, policydoc.ErrChain},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedWorld(t)
			pair := tc.pair(t, w)
			draft, err := policydoc.ParseDraft(pair.Doc)
			if err != nil {
				t.Fatal(err)
			}
			s := w.state(t)
			s.Accepted(draft.DraftDoc(), pair.Doc)
			before := w.followerRecord(t)
			err = w.publisher().storeOwnHead(t.Context(), w.paths, s, pair)
			if !errors.Is(err, tc.is) {
				t.Errorf("storeOwnHead = %v, want an error that is %v", err, tc.is)
			}
			if after := w.followerRecord(t); !bytes.Equal(before, after) {
				t.Error("the follower's record changed")
			}
		})
	}
}

func TestAPublishWhoseHeadCannotBeStoredIsStillPublished(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		world   func(t *testing.T) *world
		version uint64
	}{
		{"the first publish", func(t *testing.T) *world { return newWorld(t, "", nil) }, 1},
		{"a later publish", func(t *testing.T) *world {
			w := publishedWorld(t)
			w.writePolicy(t, changedFile)
			return w
		}, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			record := filepath.Join(w.paths.Owner, localstate.FollowerFile)
			afterStore := func() error {
				if err := os.RemoveAll(record); err != nil {
					return err
				}
				return os.Mkdir(record, 0o700)
			}
			w.co.afterStore.Store(&afterStore)
			if err := w.publish(t); err != nil {
				t.Fatalf("publish = %v, want the publish to end well", err)
			}
			if got := w.state(t).Head.Version; got != tc.version {
				t.Errorf("the state records version %d, want %d", got, tc.version)
			}
			if got := strings.Count(w.out.String(), "could not store version"); got != 1 {
				t.Errorf("the output says that the head could not be stored %d times, want 1", got)
			}
			if _, err := w.publisher().StateHead(t.Context(), w.paths, w.state(t)); err == nil {
				t.Error("StateHead gave a head from a record that could not be written")
			}
		})
	}
}

func (w *world) signed(t *testing.T, doc policydoc.Doc, key ssh.Signer) policydoc.Signed {
	t.Helper()
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(key, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	return policydoc.Signed{Doc: raw, Sigs: [][]byte{sig}}
}

func (w *world) signedAfter(t *testing.T, prev policydoc.Doc, key ssh.Signer) policydoc.Signed {
	t.Helper()
	raw, err := policydoc.Encode(&prev)
	if err != nil {
		t.Fatal(err)
	}
	next := prev
	next.Previous, next.Version, next.Expires = policydoc.Hash(raw), prev.Version+1, prev.Expires+1
	return w.signed(t, next, key)
}
