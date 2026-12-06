package publish

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostedca"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func TestACAMoveStopHasTheIDOfItsSentinel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err  error
		want string
	}{
		{CAConfirmStop{Err: ErrCAConfirm}, "confirm-move"},
		{CAGrantsStop{Err: ErrCAManagedGrants}, "blocking-grants"},
		{fmt.Errorf("%w (refused)", ErrCAHostedRefused), "hosted-refused"},
		{ErrCABindUnanswered, "hosted-unanswered"},
		{fmt.Errorf("%w (%w)", ErrCANotHosted, hostedca.ErrUnpinned), "not-hosted"},
		{fmt.Errorf("%w. web1 hasn't reported", ErrOldReport), "old-report"},
		{ErrCAPairFirst, "pair-first"},
		{ErrCAMoveDiffers, "other-changes"},
		{signer.ErrDeclined, "declined"},
		{ErrCAKeyHeld, "other"},
		{errors.New("a failure that no row names"), "other"},
	}
	for _, tc := range tests {
		if got := CAMoveStopID(tc.err); got != tc.want {
			t.Errorf("the stop of %v is %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestTheAppFormsOfTheCAMoveAskNoQuestionWhateverTheTerminal(t *testing.T) {
	t.Parallel()
	t.Run("ca host", func(t *testing.T) {
		t.Parallel()
		a := addedWorld(t)
		a.reportCA(caKeysOf(t, hostreport.CustodyTPM))
		signWithKeyFile(t, a.world)
		in := &readCounter{}
		a.admin.Terminal, a.admin.In = true, io.Reader(in)
		policies := len(a.co.requests)
		if head, err := a.publisher().HostCAApp(t.Context(), HostCAArgs{Server: "web1"}); !errors.Is(err, ErrNeedsTerminal) || head != nil || in.n != 0 || len(a.co.requests) != policies {
			t.Errorf("HostCAApp = %v, %v, read %d bytes and sent %d policies, want %v with nothing read or sent", head, err, in.n, len(a.co.requests)-policies, ErrNeedsTerminal)
		}
	})
	t.Run("ca managed", func(t *testing.T) {
		t.Parallel()
		w, h := managedWorld(t)
		signWithKeyFile(t, w)
		in := &readCounter{}
		w.admin.Terminal, w.admin.In = true, io.Reader(in)
		policies := len(w.co.requests)
		p := w.publisher()
		p.RelayPins = pinned(t, w.co.service, h.relayLine)
		if head, err := p.ManagedCAApp(t.Context(), ""); !errors.Is(err, ErrNeedsTerminal) || head != nil || in.n != 0 || len(w.co.requests) != policies {
			t.Errorf("ManagedCAApp = %v, %v, read %d bytes and sent %d policies, want %v with nothing read or sent", head, err, in.n, len(w.co.requests)-policies, ErrNeedsTerminal)
		}
	})
}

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
	_, err := p.PublishCAMove(t.Context(), m)
	return err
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

func caHeadDoc(t *testing.T, was CAMove) policydoc.Doc {
	t.Helper()
	_, macKey := ed25519Signer(t)
	_, phoneKey := ed25519Signer(t)
	_, readKey := ed25519Signer(t)
	return policydoc.Doc{
		Tenant: tenant, Version: 2, Previous: "sha256:" + strings.Repeat("a", 64), Expires: 2_000_000_000,
		AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: macKey, Label: "mac", Kind: "software"},
			policydoc.AdminKey{Key: phoneKey, Label: "phone", Kind: "software"}), AdminThreshold: 1,
		ReadKeys:          policydoc.NewList(policydoc.ReadKey{Key: readKey, Device: "mac"}),
		RoutineCA:         keyLine(was.CA),
		RoutineCAOperator: names.OperatorCustomer,
		CAHost:            policydoc.CAHost{Name: was.Name, RelayKey: keyLine(was.Relay)},
		SyncKeys:          policydoc.NewList(keyLineOf(t)),
		RoutineSyncHours:  24,
		Hosts:             entries(t, policydoc.Entry[policydoc.Host]{Name: was.Name, Value: policydoc.Host{Target: "root@" + was.Name}}),
	}
}

func withCA(d policydoc.Doc, m CAMove) policydoc.Doc {
	d.RoutineCA, d.RoutineCAOperator, d.CAHost = keyLine(m.CA), names.OperatorCustomer, policydoc.CAHost{Name: m.Name, RelayKey: keyLine(m.Relay)}
	return d
}

func TestOnlyCADiffersRefusesWhatTheMoveWouldSignBesidesTheCA(t *testing.T) {
	t.Parallel()
	was, moved := caMove(t), caMove(t)
	head := caHeadDoc(t, was)
	tests := []struct {
		name    string
		edit    func(d *policydoc.Doc)
		wantErr error
	}{
		{name: "a compile that is the head", edit: func(*policydoc.Doc) {}},
		{name: "a compile with another CA, relay key and host", edit: func(d *policydoc.Doc) { *d = withCA(*d, moved) }},
		{name: "a compile with no CA", edit: func(d *policydoc.Doc) { d.RoutineCA, d.RoutineCAOperator, d.CAHost = "", "", policydoc.CAHost{} }},
		{name: "a compile with a later version, link and expiry", edit: func(d *policydoc.Doc) {
			*d = withCA(*d, moved)
			d.Version, d.Previous, d.Expires = d.Version+1, "sha256:"+strings.Repeat("b", 64), d.Expires+1
		}},
		{name: "a policy.yaml with a role that is not published", wantErr: ErrCAMoveDiffers, edit: func(d *policydoc.Doc) {
			d.Roles = entries(t, policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy"}})
		}},
		{name: "a staged admin key", wantErr: ErrCAMoveDiffers, edit: func(d *policydoc.Doc) {
			d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: keyLineOf(t), Label: "added", Kind: "device"})...)
		}},
		{name: "a key require 2", wantErr: ErrCAMoveDiffers, edit: func(d *policydoc.Doc) { d.AdminThreshold = 2 }},
		{name: "a coordinator that offers a new narrowing key", wantErr: ErrCAMoveDiffers, edit: func(d *policydoc.Doc) { d.NarrowingKey = keyLineOf(t) }},
		{name: "a coordinator that rotated its sync keys", wantErr: ErrCAMoveDiffers, edit: func(d *policydoc.Doc) { d.SyncKeys = policydoc.NewList(keyLineOf(t)) }},
		{name: "a move that also changes the sync hours", wantErr: ErrCAMoveDiffers, edit: func(d *policydoc.Doc) {
			*d = withCA(*d, moved)
			d.RoutineSyncHours = 12
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := head
			tc.edit(&doc)
			if err := onlyCADiffers(head, doc); !errors.Is(err, tc.wantErr) {
				t.Errorf("onlyCADiffers = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestACAMoveVetRunsTheMakersCheckOnlyOverACompileThatDiffersByTheCA(t *testing.T) {
	t.Parallel()
	errMaker := errors.New("the maker's check")
	was, moved := caMove(t), caMove(t)
	head := caHeadDoc(t, was)
	other := head
	other.AdminThreshold = 2
	tests := []struct {
		name      string
		doc       policydoc.Doc
		beforeAsk func(policydoc.Doc) error
		wantErr   error
		wantRuns  int
	}{
		{name: "a move with no check of its own", doc: withCA(head, moved)},
		{name: "a check that passes", doc: withCA(head, moved), beforeAsk: func(policydoc.Doc) error { return nil }, wantRuns: 1},
		{name: "a check that refuses", doc: withCA(head, moved), beforeAsk: func(policydoc.Doc) error { return errMaker }, wantErr: errMaker, wantRuns: 1},
		{name: "a compile that differs by more than the CA, whatever the check says", doc: other, wantErr: ErrCAMoveDiffers,
			beforeAsk: func(policydoc.Doc) error { return errMaker }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runs := 0
			m := CAMove{CA: moved.CA, Relay: moved.Relay, Name: moved.Name}
			if tc.beforeAsk != nil {
				m.beforeAsk = func(h policydoc.Doc) error {
					runs++
					if keyLine(moved.CA) == h.RoutineCA {
						t.Error("the check was given the compile, want the head that the compile follows")
					}
					return tc.beforeAsk(h)
				}
			}
			if err := m.vet(head, compiled{doc: tc.doc}); !errors.Is(err, tc.wantErr) || runs != tc.wantRuns {
				t.Errorf("vet = %v after %d runs of the check, want %v after %d", err, runs, tc.wantErr, tc.wantRuns)
			}
		})
	}
}

func TestACAMoveWithNoKeyIsRefusedAndWritesNothing(t *testing.T) {
	t.Parallel()
	m := caMove(t)
	tests := []struct {
		name    string
		move    CAMove
		wantErr error
	}{
		{name: "a move with both keys", move: m},
		{name: "a move with no CA key", move: CAMove{Relay: m.Relay, Name: m.Name}, wantErr: ErrCAKeys},
		{name: "a move with no relay key", move: CAMove{CA: m.CA, Name: m.Name}, wantErr: ErrCAKeys},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var src policy.Sources
			err := tc.move.setOn(&src)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("setOn = %v, want %v", err, tc.wantErr)
			}
			var want policy.Sources
			if tc.wantErr == nil {
				want.RoutineCA, want.RoutineCAOperator = keyLine(m.CA), names.OperatorCustomer
				want.CAHost = policydoc.CAHost{Name: m.Name, RelayKey: keyLine(m.Relay)}
			}
			if !reflect.DeepEqual(src, want) {
				t.Errorf("the sources are %+v, want %+v", src, want)
			}
		})
	}
}

func TestACAMovePublishesOnlyTheCAThisRunNamed(t *testing.T) {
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
		if err == nil || !strings.Contains(err.Error()+w.out.String(), `"web1"`) || !strings.Contains(err.Error(), "1 of its servers got no access rules") {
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

func TestAPairThatWaitsIsTheCallersPairWaitsAndNoPairIsNoRefusal(t *testing.T) {
	t.Parallel()
	errNoHead, errPairWaits := errors.New("no head"), errors.New("a pair waits")
	published := keys.State{Published: true, Head: &keys.Head{Version: 1}}
	for _, tc := range []struct {
		name string
		pair bool
		want error
	}{
		{name: "no pair", want: nil},
		{name: "a pair that waits", pair: true, want: errPairWaits},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			owner := t.TempDir()
			if tc.pair {
				if err := os.WriteFile(filepath.Join(owner, localstate.PendingPublishFile), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := checkLaterWithNoPair(localstate.Paths{Owner: owner}, published, errNoHead, errPairWaits); !errors.Is(err, tc.want) {
				t.Errorf("checkLaterWithNoPair = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestACAMoveRefusesAStateThatNoMoveCanFollow(t *testing.T) {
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
		{"a head that has lapsed", func(t *testing.T) *world {
			w := publishedWorld(t)
			w.later(2 * DefaultLife)
			return w
		}, policydoc.ErrExpired},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			asked, policies := len(w.asked(t)), len(w.co.requests)
			if err := w.moveCA(t, caMove(t)); !errors.Is(err, tc.want) {
				t.Fatalf("it failed with %v, want %v", err, tc.want)
			}
			if got := len(w.asked(t)) - asked; got != 0 || len(w.co.requests) != policies {
				t.Errorf("the helper was asked %d times and the coordinator took %d policies, want none", got, len(w.co.requests)-policies)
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
	was, moved := caMove(t), caMove(t)
	head := caHeadDoc(t, was)
	web1 := policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{Target: "root@web1"}}
	addsWeb1 := func(d *policydoc.Doc) {
		d.Hosts = entries(t, policydoc.Entry[policydoc.Host]{Name: was.Name, Value: policydoc.Host{Target: "root@" + was.Name}}, web1)
	}
	onWeb1 := CAMove{CA: moved.CA, Relay: moved.Relay, Name: "web1"}
	tests := []struct {
		name    string
		edit    func(d *policydoc.Doc)
		want    *CAMove
		wantErr error
		says    string
		noCA    bool
	}{
		{name: "a pair that holds the head's own CA", edit: func(*policydoc.Doc) {}},
		{name: "a pair that gives the hosted CA to a head with no CA, with more changed", noCA: true, edit: func(d *policydoc.Doc) {
			d.RoutineCA, d.RoutineCAOperator = keyLine(moved.CA)+" "+names.HostedCAHost, ""
			d.CAHost = policydoc.CAHost{Name: names.HostedCAHost, RelayKey: keyLine(moved.Relay)}
			d.RoutineSyncHours = 12
		}, want: &CAMove{CA: moved.CA, Relay: moved.Relay, Name: names.HostedCAHost, Hosted: true}},
		{name: "a pair that gives a customer-run CA to a head with no CA, with more changed", noCA: true, wantErr: ErrCAMoveDiffers, edit: func(d *policydoc.Doc) {
			*d = withCA(*d, moved)
			d.RoutineSyncHours = 12
		}},
		{name: "a pair that moves the CA and nothing else", edit: func(d *policydoc.Doc) { *d = withCA(*d, moved) }, want: &moved},
		{name: "a pair that moves the CA to the hosted CA, which has no operator", edit: func(d *policydoc.Doc) {
			d.RoutineCA, d.RoutineCAOperator = keyLine(moved.CA)+" "+names.HostedCAHost, ""
			d.CAHost = policydoc.CAHost{Name: names.HostedCAHost, RelayKey: keyLine(moved.Relay)}
		}, want: &CAMove{CA: moved.CA, Relay: moved.Relay, Name: names.HostedCAHost, Hosted: true}},
		{name: "a pair that removes the CA's server, and its host with it", edit: func(d *policydoc.Doc) {
			d.CAHost, d.Hosts = policydoc.CAHost{}, policydoc.Entries[policydoc.Host]{}
		}},
		{name: "a pair that makes a server that it adds the CA, with more changed", edit: func(d *policydoc.Doc) {
			*d = withCA(*d, onWeb1)
			addsWeb1(d)
			d.RoutineSyncHours = 12
		}, want: &onWeb1},
		{name: "a pair that also changes the sync hours", wantErr: ErrCAMoveDiffers, edit: func(d *policydoc.Doc) {
			*d = withCA(*d, moved)
			d.RoutineSyncHours = 12
		}},
		{name: "a pair that names a CA host that it has no entry for, with more changed", wantErr: ErrCAMoveDiffers, edit: func(d *policydoc.Doc) {
			*d = withCA(*d, onWeb1)
			d.RoutineSyncHours = 12
		}},
		{name: "a pair that removes the CA's server and changes the CA key", wantErr: ErrCAMoveDiffers, edit: func(d *policydoc.Doc) {
			d.RoutineCA, d.CAHost, d.Hosts = keyLine(moved.CA), policydoc.CAHost{}, policydoc.Entries[policydoc.Host]{}
		}},
		{name: "a pair that drops the CA of the head", says: "the routine CA of the saved policy", edit: func(d *policydoc.Doc) {
			d.RoutineCA, d.RoutineCAOperator, d.CAHost = "", "", policydoc.CAHost{}
		}},
		{name: "a pair that drops the CA host and keeps its server", says: "the relay key of the saved policy", edit: func(d *policydoc.Doc) {
			d.CAHost = policydoc.CAHost{}
		}},
		{name: "a pair whose CA key does not read", says: "the routine CA of the saved policy", edit: func(d *policydoc.Doc) { d.RoutineCA = "not a key" }},
		{name: "a pair whose relay key does not read", says: "the relay key of the saved policy", edit: func(d *policydoc.Doc) { d.CAHost.RelayKey = "not a key" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			head := head
			if tc.noCA {
				head.RoutineCA, head.RoutineCAOperator, head.CAHost = "", "", policydoc.CAHost{}
			}
			saved := head
			tc.edit(&saved)
			got, err := caMoveOf(head, saved)
			refused := tc.wantErr != nil || tc.says != ""
			switch {
			case refused != (err != nil), tc.wantErr != nil && !errors.Is(err, tc.wantErr), tc.says != "" && !strings.Contains(err.Error(), tc.says):
				t.Fatalf("caMoveOf = %v, want a refusal: %t, wrapping %v and saying %q", err, refused, tc.wantErr, tc.says)
			case !reflect.DeepEqual(got, tc.want):
				t.Errorf("caMoveOf = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestAKeptPairThatChangesMoreThanTheCAIsNeitherSentNorSigned(t *testing.T) {
	t.Parallel()
	w, m := serversPublished(t), caMove(t)
	w.keepSignedPair(t, func(d *policydoc.Doc) {
		*d = withCA(*d, m)
		d.RoutineSyncHours = 12
	})
	policies, asked := len(w.co.requests), len(w.asked(t))
	if err := w.publish(t); !errors.Is(err, ErrCAMoveDiffers) {
		t.Fatalf("the publish of the kept pair = %v, want %v", err, ErrCAMoveDiffers)
	}
	if len(w.co.requests) != policies || len(w.asked(t)) != asked {
		t.Errorf("the coordinator took %d policies and the helper was asked %d more times, want none", len(w.co.requests)-policies, len(w.asked(t))-asked)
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
