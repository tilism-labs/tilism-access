package publish

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func caMove(t *testing.T) CAMove {
	t.Helper()
	ca, _ := ed25519Signer(t)
	relay, _ := ed25519Signer(t)
	return CAMove{CA: ca.PublicKey(), Relay: relay.PublicKey(), Name: "ca1"}
}

func serversPublished(t *testing.T) *world {
	t.Helper()
	w := publishedWorld(t)
	narrowing, sync := keyLineOf(t), keyLineOf(t)
	w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	if _, err := w.publishFile(t, serversFile); err != nil {
		t.Fatalf("publishing the servers: %v", err)
	}
	w.admin.In = strings.NewReader("y\n")
	return w
}

func (w *world) moveCA(t *testing.T, m CAMove) error {
	t.Helper()
	w.admin.In = strings.NewReader("y\n")
	p := w.publisher()
	p.Republish = w.republish
	return p.PublishCAMove(t.Context(), m)
}

func (w *world) lastPolicy(t *testing.T) policydoc.Doc {
	t.Helper()
	draft, err := policydoc.ParseDraft(w.co.requests[len(w.co.requests)-1].GetPolicy().GetObject())
	if err != nil {
		t.Fatal(err)
	}
	return draft.DraftDoc()
}

func holdsMove(ca, operator string, host policydoc.CAHost, m CAMove) string {
	if ca != keyLine(m.CA) || operator != names.OperatorCustomer || host != (policydoc.CAHost{Name: m.Name, RelayKey: keyLine(m.Relay)}) {
		return "the CA is " + ca + " run by " + operator + " at " + host.Name + ", want the move's"
	}
	return ""
}

func TestACAMovePublishesOnlyTheCAThisRunInstalled(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world, m CAMove)
		noRelay bool
		wantErr error
		sent    int
	}{
		{name: "a policy.yaml with a role that is not published", wantErr: ErrCAMoveDiffers, prepare: func(t *testing.T, w *world, _ CAMove) {
			w.writePolicy(t, serversChanged)
		}},
		{name: "a staged admin key", wantErr: ErrCAMoveDiffers, prepare: func(t *testing.T, w *world, _ CAMove) {
			w.setState(t, func(s *keys.State) {
				s.Keys = append(s.Keys, keys.Key{Label: "added", Pub: keyLineOf(t), Storage: "device", Kind: "device", Staged: true})
			})
		}},
		{name: "a key require 2", wantErr: ErrCAMoveDiffers, prepare: func(t *testing.T, w *world, _ CAMove) {
			w.setState(t, func(s *keys.State) { s.Require = 2 })
		}},
		{name: "a coordinator that offers a new narrowing key", wantErr: ErrCAMoveDiffers, prepare: func(t *testing.T, w *world, _ CAMove) {
			var sync []string
			for _, k := range w.headDoc(t).SyncKeys.All() {
				sync = append(sync, k)
			}
			narrowing := keyLineOf(t)
			w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: sync, NarrowingKey: &narrowing})
		}},
		{name: "a move with no relay key", wantErr: ErrCAKeys, noRelay: true},
		{name: "a head with no CA", sent: 1},
		{name: "a head with another CA", sent: 1, prepare: func(t *testing.T, w *world, _ CAMove) {
			if err := w.moveCA(t, caMove(t)); err != nil {
				t.Fatalf("the first move: %v", err)
			}
		}},
		{name: "a head that holds the move", wantErr: ErrCAUnchanged, prepare: func(t *testing.T, w *world, m CAMove) {
			if err := w.moveCA(t, m); err != nil {
				t.Fatalf("the first move: %v", err)
			}
		}},
		// A move is never the publish that adds this device's seal key, which changes nothing else.
		{name: "a head that holds the move, on a device with no seal key yet", wantErr: ErrCAUnchanged, prepare: func(t *testing.T, w *world, m CAMove) {
			if err := w.moveCA(t, m); err != nil {
				t.Fatalf("the first move: %v", err)
			}
			withKeyOf(signer.KindFile)(t, w)
		}},
		// A move is never a renewal, so --republish makes no new expiry of a move that changes nothing.
		{name: "a head that holds the move, under --republish", wantErr: ErrCAUnchanged, prepare: func(t *testing.T, w *world, m CAMove) {
			if err := w.moveCA(t, m); err != nil {
				t.Fatalf("the first move: %v", err)
			}
			w.republish = true
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, m := serversPublished(t), caMove(t)
			if tc.prepare != nil {
				tc.prepare(t, w, m)
			}
			if tc.noRelay {
				m.Relay = nil
			}
			policies, asked, documents := len(w.co.requests), len(w.asked(t)), len(w.co.grants)
			w.out.Reset()
			err := w.moveCA(t, m)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("the move failed with %v, want %v", err, tc.wantErr)
			}
			if got := len(w.co.requests) - policies; got != tc.sent {
				t.Errorf("the coordinator took %d policies, want %d", got, tc.sent)
			}
			if tc.sent == 0 {
				if got := len(w.asked(t)) - asked; got != 0 || len(w.co.grants) != documents {
					t.Errorf("the helper was asked %d times and the coordinator took %d documents, want none: the move is refused before a key opens", got, len(w.co.grants)-documents)
				}
				return
			}
			doc := w.lastPolicy(t)
			if bad := holdsMove(doc.RoutineCA, doc.RoutineCAOperator, doc.CAHost, m); bad != "" {
				t.Error(bad)
			}
			head := w.headDoc(t)
			head.RoutineCA, head.RoutineCAOperator, head.CAHost = doc.RoutineCA, doc.RoutineCAOperator, doc.CAHost
			if same, err := policy.Unchanged(head, doc); err != nil || !same {
				t.Errorf("the published policy differs from the head in more than the CA: %v, %v", same, err)
			}
			for _, want := range []string{"the routine CA " + ssh.FingerprintSHA256(m.CA), `the machine "ca1" runs the routine CA`} {
				if !strings.Contains(w.out.String(), want) {
					t.Errorf("the owner was shown %q, want it to say %q", w.out.String(), want)
				}
			}
		})
	}
}

func TestACAMoveSignsEveryServersGrantsDocumentInItsOneApproval(t *testing.T) {
	t.Parallel()
	t.Run("2 servers in 1 approval", func(t *testing.T) {
		t.Parallel()
		w, m := serversPublished(t), caMove(t)
		asked, documents := len(w.asked(t)), len(w.co.grants)
		if err := w.moveCA(t, m); err != nil {
			t.Fatalf("the move: %v", err)
		}
		if got := w.asked(t)[asked:]; !slices.Equal(got, []string{"sign-publish"}) {
			t.Errorf("the helper was asked %v, want 1 sign-publish for the policy and both documents", got)
		}
		sent := w.sent(t, documents)
		if got := len(sent); got != 2 {
			t.Fatalf("the coordinator took the documents of %d servers, want 2", got)
		}
		for server, g := range sent {
			if g.RoutineCA != keyLine(m.CA) || g.RoutineCAOperator != names.OperatorCustomer {
				t.Errorf("the document of %s holds the CA %q run by %q, want the move's", server, g.RoutineCA, g.RoutineCAOperator)
			}
		}
	})
	// The coordination service of this world gives no keys, as one that cannot is, so a move that asked for them would fail.
	t.Run("a policy with no server, which needs no coordinator keys and no grants document", func(t *testing.T) {
		t.Parallel()
		w, m := publishedWorld(t), caMove(t)
		asked, documents := len(w.asked(t)), len(w.co.grants)
		if err := w.moveCA(t, m); err != nil {
			t.Fatalf("the move: %v", err)
		}
		if got := w.asked(t)[asked:]; !slices.Equal(got, []string{"sign-publish"}) || len(w.co.grants) != documents {
			t.Errorf("the helper was asked %v and the coordinator took %d documents, want 1 sign-publish and none", got, len(w.co.grants)-documents)
		}
	})
	t.Run("a server that can't be followed", func(t *testing.T) {
		t.Parallel()
		w, _ := serverWorld(t, "")
		w.reissueHeld(t, p256Signer(t), func(*bundle.Grants) {})
		w.writePolicy(t, serversFile)
		m, policies, documents := caMove(t), len(w.co.requests), len(w.co.grants)
		err := w.moveCA(t, m)
		if err == nil || !strings.Contains(err.Error()+w.out.String(), `"web1"`) || !strings.Contains(err.Error(), "1 of its servers got no grants document") {
			t.Fatalf("the move failed with %v and said %q, want an error that names web1", err, w.out.String())
		}
		if got := len(w.co.requests) - policies; got != 1 {
			t.Errorf("the coordinator took %d policies, want the move's", got)
		}
		sent := w.sent(t, documents)
		if g, ok := sent["web2"]; len(sent) != 1 || !ok || g.RoutineCA != keyLine(m.CA) {
			t.Errorf("the coordinator took the documents %+v, want web2's alone, with the new CA", sent)
		}
	})
}

func TestCASetupRefusesAStateNoCAMoveCanFollow(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		world func(t *testing.T) *world
		want  error
	}{
		{"an account with no published policy", func(t *testing.T) *world {
			w := newWorld(t, "", nil)
			w.setState(t, func(s *keys.State) { s.Published, s.Head, s.NewAccount = false, nil, true })
			return w
		}, ErrCANoHead},
		{"a signed pair that waits", failedLaterWorld, ErrCAPairFirst},
		{"a head that has lapsed", func(t *testing.T) *world {
			w := publishedWorld(t)
			w.later(2 * DefaultLife)
			return w
		}, policydoc.ErrExpired},
	}
	for _, tc := range tests {
		for _, run := range []struct {
			name string
			do   func(t *testing.T, w *world, m CAMove) error
		}{
			{"setup", func(t *testing.T, w *world, _ CAMove) error {
				_, err := w.publisher().CASetup(t.Context(), "web1")
				return err
			}},
			{"move", func(t *testing.T, w *world, m CAMove) error { return w.moveCA(t, m) }},
		} {
			t.Run(tc.name+"/"+run.name, func(t *testing.T) {
				t.Parallel()
				w := tc.world(t)
				asked, policies := len(w.asked(t)), len(w.co.requests)
				if err := run.do(t, w, caMove(t)); !errors.Is(err, tc.want) {
					t.Fatalf("it failed with %v, want %v", err, tc.want)
				}
				if got := len(w.asked(t)) - asked; got != 0 || len(w.co.requests) != policies {
					t.Errorf("the helper was asked %d times and the coordinator took %d policies, want none", got, len(w.co.requests)-policies)
				}
			})
		}
	}
}

func TestTheCAAnchorIsTheVerifiedHead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world) (staged string)
	}{
		{"the head that this device published", nil},
		{"a head that another device published and this one follows", func(t *testing.T, w *world) string {
			w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
			return ""
		}},
		{"a head, with a key that this device staged", func(t *testing.T, w *world) string {
			staged := keyLineOf(t)
			w.setState(t, func(s *keys.State) {
				s.Keys = append(s.Keys, keys.Key{Label: "added", Pub: staged, Storage: "device", Kind: "device", Staged: true})
			})
			return staged
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := addedWorld(t).world
			staged := ""
			if tc.prepare != nil {
				staged = tc.prepare(t, w)
			}
			got, err := w.publisher().CASetup(t.Context(), "web1")
			if err != nil {
				t.Fatalf("CASetup: %v", err)
			}
			head, s := w.headDoc(t), w.state(t)
			var lines []string
			for _, k := range head.AdminKeys.All() {
				lines = append(lines, k.Key)
			}
			threshold := int(head.AdminThreshold) //nolint:gosec // G115: the threshold is at most 15
			want := policydoc.Anchor{Keys: lines, Threshold: threshold, Version: head.Version, Hash: policydoc.Hash(w.co.head.GetObject())}
			if !reflect.DeepEqual(got.Anchor, want) {
				t.Errorf("the anchor is %+v, want the head's, %+v", got.Anchor, want)
			}
			if err := policydoc.CheckAnchor(got.Anchor); err != nil {
				t.Errorf("CheckAnchor refuses the anchor: %v", err)
			}
			own := s.Anchor()
			slices.Sort(own.Keys)
			if sorted := slices.Sorted(slices.Values(got.Anchor.Keys)); !slices.Equal(sorted, own.Keys) || got.Anchor.Threshold != own.Threshold || got.Anchor.Version != own.Version || got.Anchor.Hash != own.Hash {
				t.Errorf("the anchor is %+v, and this device's follower is anchored on %+v", got.Anchor, own)
			}
			if staged != "" && slices.Contains(got.Anchor.Keys, staged) {
				t.Errorf("the anchor holds the staged key %q", staged)
			}
			if got.Tenant != tenant || got.CoordinatorURL != w.co.service.URL() || got.CoordinatorPin != w.co.service.Pin().String() {
				t.Errorf("CASetup names the tenant %q at %q pinned %q, want the account's, %q at %q", got.Tenant, got.CoordinatorURL, got.CoordinatorPin, tenant, w.co.service.URL())
			}
		})
	}
}

func (w *world) keepSignedPair(t *testing.T, edit func(*policydoc.Doc)) {
	t.Helper()
	doc := w.headDoc(t)
	doc.Previous, doc.Version = policydoc.Hash(w.co.head.GetObject()), doc.Version+1
	edit(&doc)
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	list, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(raw)))
	if err != nil {
		t.Fatal(err)
	}
	w.keepPair(t, &ownerv1.PublishPolicyRequest{
		Policy:  &commonv1.Entry{Object: raw, Sigs: [][]byte{w.sign(t, policydoc.Namespace, raw)}},
		Keylist: &commonv1.Entry{Object: list, Sigs: [][]byte{w.sign(t, policydoc.KeyListNamespace, list)}},
	})
}

func TestASavedPairIsAMoveOnlyWhenTheCAIsAllItChanges(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		first   bool
		edit    func(d *policydoc.Doc, m CAMove)
		wantErr error
		want    string
	}{
		{name: "a move that also changes the sync hours", wantErr: ErrCAMoveDiffers, edit: func(d *policydoc.Doc, m CAMove) {
			d.RoutineCA, d.RoutineCAOperator, d.CAHost = keyLine(m.CA), names.OperatorCustomer, policydoc.CAHost{Name: m.Name, RelayKey: keyLine(m.Relay)}
			d.RoutineSyncHours = 12
		}},
		{name: "a pair that drops the CA of the head", first: true, want: "the routine CA of the saved policy", edit: func(d *policydoc.Doc, _ CAMove) {
			d.RoutineCA, d.RoutineCAOperator, d.CAHost = "", "", policydoc.CAHost{}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, m := serversPublished(t), caMove(t)
			if tc.first {
				if err := w.moveCA(t, caMove(t)); err != nil {
					t.Fatalf("the first move: %v", err)
				}
			}
			w.keepSignedPair(t, func(d *policydoc.Doc) { tc.edit(d, m) })
			policies, asked := len(w.co.requests), len(w.asked(t))
			err := w.publish(t)
			switch {
			case err == nil:
				t.Fatal("the kept pair was sent")
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr), !strings.Contains(err.Error(), tc.want):
				t.Fatalf("the publish failed with %v, want %v and %q", err, tc.wantErr, tc.want)
			}
			if len(w.co.requests) != policies || len(w.asked(t)) != asked {
				t.Errorf("the coordinator took %d policies and the helper was asked %d more times, want none", len(w.co.requests)-policies, len(w.asked(t))-asked)
			}
		})
	}
}

func TestAMoveThatCouldNotBeSentIsSentByTilismPublish(t *testing.T) {
	t.Parallel()
	w, m := serversPublished(t), caMove(t)
	w.co.downPublish.Store(true)
	if err := w.moveCA(t, m); err == nil {
		t.Fatal("the move was published to a coordinator that is down")
	}
	w.co.downPublish.Store(false)
	if err := w.moveCA(t, m); !errors.Is(err, ErrCAPairFirst) {
		t.Fatalf("a second move failed with %v, want %v", err, ErrCAPairFirst)
	}
	asked, policies := len(w.asked(t)), len(w.co.requests)
	if err := w.publish(t); err != nil {
		t.Fatalf("tilism publish did not send the kept pair: %v", err)
	}
	if got := len(w.co.requests) - policies; got != 1 || len(w.asked(t)) != asked {
		t.Errorf("the coordinator took %d policies and the helper was asked %d more times, want the kept pair and no approval", got, len(w.asked(t))-asked)
	}
	if doc := w.lastPolicy(t); holdsMove(doc.RoutineCA, doc.RoutineCAOperator, doc.CAHost, m) != "" {
		t.Errorf("the kept pair holds the CA %q, want the move's", doc.RoutineCA)
	}
}
