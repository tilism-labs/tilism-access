package publish

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/names"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type methodsFake struct {
	mu            sync.Mutex
	listed        []*ownerv1.SignInMethod
	listFails     bool
	lists         int
	policiesFirst int
	refuses       map[string]bool
	dropAfter     bool
	keepsListed   bool
	relisted      *ownerv1.SignInMethod
	tries         int
	spent         map[string][]byte
	applied       [][]byte
	sigs          [][]byte
}

func (f *coordinatorFake) ListSignInMethods(context.Context, *ownerv1.ListSignInMethodsRequest) (*ownerv1.ListSignInMethodsResponse, error) {
	f.mu.Lock()
	policies := len(f.requests)
	f.mu.Unlock()
	m := &f.signIn
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lists == 0 {
		m.policiesFirst = policies
	}
	m.lists++
	if m.listFails {
		return nil, connect.NewError(connect.CodeUnavailable, "down")
	}
	return &ownerv1.ListSignInMethodsResponse{Methods: slices.Clone(m.listed), AccountCreatedAt: methodAddedAt}, nil
}

func (f *coordinatorFake) ApplyMethodChange(_ context.Context, req *ownerv1.ApplyMethodChangeRequest) (*ownerv1.ApplyMethodChangeResponse, error) {
	m := &f.signIn
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tries++
	doc := req.GetChange().GetPayload()
	c, err := readauth.ParseMethodChange(doc)
	if err != nil || c.Op != readauth.OpRemove {
		return nil, connect.NewError(connect.CodeInvalidArgument, "no remove")
	}
	if held, ok := m.spent[c.Change]; ok {
		if bytes.Equal(held, doc) {
			return &ownerv1.ApplyMethodChangeResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE}, nil
		}
		return &ownerv1.ApplyMethodChangeResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: ownerv1.Refusal_REFUSAL_SPENT.Enum()}, nil
	}
	i := slices.IndexFunc(m.listed, func(l *ownerv1.SignInMethod) bool {
		return l.GetKind() == c.Provider && l.GetSubject() == c.Subject && l.GetCredential() == c.Credential
	})
	if i < 0 || m.refuses[m.listed[i].GetId()] || (m.keepsListed && len(m.applied) > 0) {
		return &ownerv1.ApplyMethodChangeResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: ownerv1.Refusal_REFUSAL_METHOD.Enum()}, nil
	}
	if m.spent == nil {
		m.spent = map[string][]byte{}
	}
	m.spent[c.Change] = doc
	m.applied, m.sigs = append(m.applied, doc), append(m.sigs, req.GetChange().GetSig())
	if !m.keepsListed {
		m.listed = slices.Delete(slices.Clone(m.listed), i, i+1)
	}
	if r := m.relisted; r != nil {
		m.relisted = nil
		if j := slices.IndexFunc(m.listed, func(l *ownerv1.SignInMethod) bool { return l.GetId() == r.GetId() }); j >= 0 {
			m.listed[j] = r
		}
	}
	if m.dropAfter {
		m.dropAfter = false
		return nil, connect.NewError(connect.CodeUnavailable, "the connection dropped")
	}
	return &ownerv1.ApplyMethodChangeResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}, nil
}

func (f *coordinatorFake) serveMethods(methods []*ownerv1.SignInMethod, refuses ...string) {
	m := &f.signIn
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listed, m.refuses = methods, map[string]bool{}
	for _, id := range refuses {
		m.refuses[id] = true
	}
}

func (f *coordinatorFake) withMethods(change func(*methodsFake)) {
	f.signIn.mu.Lock()
	defer f.signIn.mu.Unlock()
	change(&f.signIn)
}

func (f *coordinatorFake) methodsNow() (listed []*ownerv1.SignInMethod, lists int, applied [][]byte) {
	m := &f.signIn
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.listed), m.lists, slices.Clone(m.applied)
}

// testRemover is the test's [MethodRemover], because this package's tests can't import signin, which imports publish.
type testRemover struct{}

func (testRemover) BuildRemove(m *ownerv1.SignInMethod, aud string, now time.Time) (readauth.MethodChange, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return readauth.MethodChange{}, err
	}
	email, _ := readauth.MethodEmail(m.GetEmail())
	c := readauth.MethodChange{
		Aud: aud, Change: hex.EncodeToString(b[:]), Op: readauth.OpRemove, Provider: m.GetKind(), Subject: m.GetSubject(),
		Email: email, Login: m.GetLogin(), Credential: m.GetCredential(), KeyHash: m.GetKeyHash(),
		Iat: now.Unix(), Exp: now.Unix() + int64(readauth.Life/time.Second),
	}
	if _, err := c.Encode(); err != nil {
		return readauth.MethodChange{}, err
	}
	return c, nil
}

func (testRemover) Apply(ctx context.Context, s MethodSender, doc, sig []byte) error {
	service, err := s.Account().Service()
	if err != nil {
		return err
	}
	resp, err := coordinator.ApplyMethodChange(ctx, service, s.Account().Tenant, s.Call, &commonv1.Signed{Payload: doc, Sig: sig})
	if err != nil {
		return err
	}
	switch resp.GetVerdict() {
	case ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE:
		return nil
	case ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, ownerv1.UploadVerdict_UPLOAD_VERDICT_UNSPECIFIED:
	}
	return fmt.Errorf("refused with %v", resp.GetRefusal())
}

const methodAddedAt = 1_764_000_000

func methodID(d string) string { return strings.Repeat(d, 32) }

func googleMethod() *ownerv1.SignInMethod {
	return &ownerv1.SignInMethod{Id: methodID("1"), AddedAt: methodAddedAt, Kind: names.MethodGoogle, Email: proto.String("owner@example.com"), Subject: proto.String("109876543210")}
}

func githubMethod() *ownerv1.SignInMethod {
	return &ownerv1.SignInMethod{Id: methodID("2"), AddedAt: methodAddedAt, Kind: names.MethodGitHub, Login: proto.String("octo-owner"), Subject: proto.String("583231")}
}

func appleMethod() *ownerv1.SignInMethod {
	return &ownerv1.SignInMethod{Id: methodID("3"), AddedAt: methodAddedAt, Kind: names.MethodApple, Email: proto.String("x7k2mq@privaterelay.appleid.com"), Subject: proto.String("001234.5678abcd.0910")}
}

func passkeyMethod() *ownerv1.SignInMethod {
	return &ownerv1.SignInMethod{Id: methodID("4"), AddedAt: methodAddedAt, Kind: names.MethodPasskey, PasskeyLabel: proto.String("iCloud Keychain"), Credential: proto.String("q83vEjRWeJA"),
		KeyHash: proto.String("sha256:" + strings.Repeat("ab", 32))}
}

func signUpMethod() *ownerv1.SignInMethod {
	return &ownerv1.SignInMethod{Id: methodID("5"), AddedAt: methodAddedAt, Kind: names.MethodGoogle, Email: proto.String("first@example.com"), Subject: proto.String("100000000001")}
}

func (f *coordinatorFake) relistThePasskey() {
	changed := passkeyMethod()
	changed.Credential = proto.String("thief-credential")
	f.withMethods(func(m *methodsFake) { m.relisted = changed })
}

func methodIDs(methods ...*ownerv1.SignInMethod) []string {
	var ids []string
	for _, m := range methods {
		ids = append(ids, m.GetId())
	}
	return ids
}

func methodsRecovery(t *testing.T, listed []*ownerv1.SignInMethod, refuses ...string) *appRecovery {
	t.Helper()
	a := newAppRecovery(t, withoutTheMac, withTheAppsKeys, withoutThePhone)
	a.lost = nil
	a.tune = func(p *Publisher) { p.Methods = testRemover{} }
	a.old.co.serveMethods(listed, refuses...)
	return a
}

func (a *appRecovery) pick(t *testing.T, drop ...string) {
	t.Helper()
	listed, _, _ := a.old.co.methodsNow()
	hash, err := methodsHash(methodDocsOf(listed, drop))
	if err != nil {
		t.Fatal(err)
	}
	a.dropMethods, a.confirmMethods = drop, hash
}

func TestTheAppsRecoveryDropsEachPickedSignInMethodWithTheRecoveryKeyAndIsDoneOnceTheListHoldsNone(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		listed []*ownerv1.SignInMethod
		drop   []*ownerv1.SignInMethod
	}{
		{"a Google identity with its email", []*ownerv1.SignInMethod{googleMethod()}, []*ownerv1.SignInMethod{googleMethod()}},
		{"a GitHub identity with its login", []*ownerv1.SignInMethod{githubMethod()}, []*ownerv1.SignInMethod{githubMethod()}},
		{"an Apple identity with a relay address", []*ownerv1.SignInMethod{appleMethod()}, []*ownerv1.SignInMethod{appleMethod()}},
		{"a passkey", []*ownerv1.SignInMethod{passkeyMethod()}, []*ownerv1.SignInMethod{passkeyMethod()}},
		{"the sign-up identity", []*ownerv1.SignInMethod{signUpMethod()}, []*ownerv1.SignInMethod{signUpMethod()}},
		{"a Google identity and a passkey of 3 methods", []*ownerv1.SignInMethod{googleMethod(), githubMethod(), passkeyMethod()},
			[]*ownerv1.SignInMethod{googleMethod(), passkeyMethod()}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := methodsRecovery(t, tc.listed)
			a.pick(t, methodIDs(tc.drop...)...)
			if err := a.run(t); err != nil {
				t.Fatalf("the run = %v, want exit 0", err)
			}
			left, _, applied := a.old.co.methodsNow()
			want := slices.DeleteFunc(methodIDs(tc.listed...), func(id string) bool { return slices.Contains(methodIDs(tc.drop...), id) })
			if got := methodIDs(left...); !slices.Equal(got, want) || len(applied) != len(tc.drop) {
				t.Errorf("the service lists %v after %d removals, want %v after %d", got, len(applied), want, len(tc.drop))
			}
			a.old.co.signIn.mu.Lock()
			sigs := slices.Clone(a.old.co.signIn.sigs)
			a.old.co.signIn.mu.Unlock()
			for i, doc := range applied {
				if _, err := sshsig.Verify([]ssh.PublicKey{a.old.backupPub}, readauth.SignInMethodNamespace, doc, sigs[i]); err != nil {
					t.Errorf("removal %d does not verify under the recovery key: %v", i+1, err)
				}
			}
			if s := a.state(t); s.Recovery == nil || !s.Recovery.Done || s.RecordedMethods() != nil || a.mode(t) != machine.Done {
				t.Errorf("the record is %+v with the mode %v, want the Done mark with no choice of methods and a done mode", s.Recovery, a.mode(t))
			}
		})
	}
}

func TestTheDropsOfSignInMethodsEndTheRunWithNoDoneMarkUntilEveryPickIsGone(t *testing.T) {
	t.Parallel()
	both := []*ownerv1.SignInMethod{googleMethod(), passkeyMethod()}
	tests := []struct {
		name        string
		refuses     []string
		prepare     func(t *testing.T, a *appRecovery)
		wantErr     error
		wantApplied int
		check       func(t *testing.T, a *appRecovery, err error)
	}{
		{name: "the service applies 1 of 2 picks and refuses the other", refuses: methodIDs(passkeyMethod()),
			prepare: func(t *testing.T, a *appRecovery) { a.pick(t, methodIDs(both...)...) },
			wantErr: errRecoverMethodNotRemoved, wantApplied: 1,
			check: func(t *testing.T, a *appRecovery, _ error) {
				if r := a.state(t).RecordedMethods(); r == nil || r.Removal == nil || r.Removal.Method != passkeyMethod().GetId() {
					t.Errorf("the record holds %+v, want the choice kept with the refused passkey's removal", r)
				}
			}},
		{name: "a service that applies a removal and still lists the method",
			prepare: func(t *testing.T, a *appRecovery) {
				a.pick(t, methodIDs(googleMethod())...)
				a.old.co.withMethods(func(m *methodsFake) { m.keepsListed = true })
			},
			wantErr: errRecoverMethodNotRemoved, wantApplied: 1,
			check: func(t *testing.T, a *appRecovery, _ error) {
				var tries int
				a.old.co.withMethods(func(m *methodsFake) { tries = m.tries })
				if tries != 1 {
					t.Errorf("the run sent %d removals, want 1 and no second for a method that the service took", tries)
				}
			}},
		{name: "a list that the service can't give",
			prepare: func(t *testing.T, a *appRecovery) {
				a.pick(t, methodIDs(googleMethod())...)
				a.old.co.withMethods(func(m *methodsFake) { m.listFails = true })
			},
			wantErr: errRecoverMethodsUnlisted},
		{name: "a pick that the service lists with another credential after the first apply",
			prepare: func(t *testing.T, a *appRecovery) {
				a.pick(t, methodIDs(both...)...)
				a.old.co.relistThePasskey()
			},
			wantErr: machine.ErrSetupWaiting, wantApplied: 1,
			check: func(t *testing.T, a *appRecovery, _ error) {
				checkLetGoAfterTheGoogleRemoval(t, a.old.co, a.state(t))
				var doc recoverAppDoc
				if err := json.Unmarshal(a.stdout.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				if len(doc.Methods) != 1 || doc.Methods[0].Credential != "thief-credential" || doc.Methods[0].Dropped || doc.ConfirmMethods != nil ||
					!slices.Equal(doc.WaitingFor, []string{appRecoverWaitMethods}) {
					t.Errorf("the run printed\n%s\nwant the sign-in-methods wait with the passkey that the service lists now, not dropped, and a null hash", a.stdout)
				}
				a.dropMethods = methodIDs(passkeyMethod())
				var err error
				if a.confirmMethods, err = methodsHash(methodDocsOf([]*ownerv1.SignInMethod{passkeyMethod()}, a.dropMethods)); err != nil {
					t.Fatal(err)
				}
				a.stdout.Reset()
				if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) || json.Unmarshal(a.stdout.Bytes(), &doc) != nil {
					t.Fatalf("the rerun = %v printing\n%s\nwant the sign-in-methods wait", err, a.stdout)
				}
				if len(doc.Methods) != 1 || doc.Methods[0].Credential != "thief-credential" || doc.ConfirmMethods == nil || *doc.ConfirmMethods == a.confirmMethods {
					t.Errorf("the rerun printed\n%s\nwant the passkey with the credential that the service lists now and a fresh hash", a.stdout)
				}
				checkLetGoAfterTheGoogleRemoval(t, a.old.co, a.state(t))
			}},
		{name: "a Publisher with no remover",
			prepare: func(t *testing.T, a *appRecovery) {
				a.pick(t, methodIDs(googleMethod())...)
				a.tune = nil
			},
			wantErr: errRecoverNoRemover,
			check: func(t *testing.T, a *appRecovery, _ error) {
				var doc recoverAppDoc
				if err := json.Unmarshal(a.stdout.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				if doc.Stop == nil || *doc.Stop != stopMethodKept {
					t.Errorf("the run printed\n%s\nwant the stop %s", a.stdout, stopMethodKept)
				}
			}},
		{name: "a held removal that another key than the recovery key signed",
			prepare: func(t *testing.T, a *appRecovery) {
				if err := a.writeStep5(t); err != nil {
					t.Fatal(err)
				}
				s := a.state(t)
				if err := s.RecordMethods([]keys.ShownMethod{shownOf(googleMethod())}); err != nil {
					t.Fatal(err)
				}
				c, err := testRemover{}.BuildRemove(googleMethod(), removalAud, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				doc, err := c.Encode()
				if err != nil {
					t.Fatal(err)
				}
				sig, err := sshsig.Sign(newSigner(t), readauth.SignInMethodNamespace, doc)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.RecordRemoval(keys.RecordedRemoval{Method: googleMethod().GetId(), Doc: doc, Sig: sig}); err != nil {
					t.Fatal(err)
				}
				if err := keys.Save(a.paths.Owner, s); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: errRecoverRemovalSigner},
		{name: "a --drop-method of an ID that the list doesn't hold",
			prepare: func(_ *testing.T, a *appRecovery) { a.dropMethods = []string{methodID("9")} },
			wantErr: machine.ErrUsage},
		{name: "a --confirm-methods of other methods than the list gives now",
			prepare: func(t *testing.T, a *appRecovery) {
				a.pick(t, methodIDs(googleMethod())...)
				a.old.co.serveMethods([]*ownerv1.SignInMethod{{Id: methodID("1"), AddedAt: methodAddedAt, Kind: names.MethodGoogle, Email: proto.String("thief@example.com"), Subject: proto.String("109876543210")}, passkeyMethod()})
			},
			wantErr: machine.ErrSetupWaiting,
			check: func(t *testing.T, a *appRecovery, _ error) {
				var doc recoverAppDoc
				if err := json.Unmarshal(a.stdout.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				if doc.ConfirmMethods == nil || *doc.ConfirmMethods == a.confirmMethods || doc.Methods[0].Email != "thief@example.com" || !doc.Methods[0].Dropped || doc.Methods[1].Dropped ||
					!slices.Equal(doc.WaitingFor, []string{appRecoverWaitMethods}) {
					t.Errorf("the run printed\n%s\nwant the sign-in-methods wait with the email that the service lists now, the Google method dropped and a fresh hash", a.stdout)
				}
			}},
		{name: "a rerun whose --drop-method names other methods than the record", refuses: methodIDs(googleMethod()),
			prepare: func(t *testing.T, a *appRecovery) {
				a.pick(t, methodIDs(googleMethod())...)
				if err := a.run(t); !errors.Is(err, errRecoverMethodNotRemoved) {
					t.Fatalf("the first run = %v, want the refused removal", err)
				}
				a.pick(t, methodIDs(passkeyMethod())...)
			},
			wantErr: machine.ErrUsage,
			check: func(t *testing.T, _ *appRecovery, err error) {
				if !strings.Contains(err.Error(), googleMethod().GetId()) {
					t.Errorf("the rerun = %v, want its line to name the recorded pick %s", err, googleMethod().GetId())
				}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := methodsRecovery(t, both, tc.refuses...)
			tc.prepare(t, a)
			a.stdout.Reset()
			err := a.run(t)
			if _, _, applied := a.old.co.methodsNow(); !errors.Is(err, tc.wantErr) || len(applied) != tc.wantApplied {
				t.Errorf("the run = %v after %d removals, want %v after %d", err, len(applied), tc.wantErr, tc.wantApplied)
			}
			if s := a.state(t); (s.Recovery != nil && s.Recovery.Done) || a.mode(t) != machine.Started {
				t.Errorf("the record is %+v with the mode %v, want no Done mark and a started mode", s.Recovery, a.mode(t))
			}
			if tc.check != nil {
				tc.check(t, a, err)
			}
		})
	}
}

func TestTheTerminalSignsNoRemovalOfAPickThatTheServiceListsWithOtherAttributes(t *testing.T) {
	t.Parallel()
	r := newRecovery(t, staleReadKeys)
	r.old.co.serveMethods([]*ownerv1.SignInMethod{googleMethod(), passkeyMethod()})
	r.old.co.relistThePasskey()
	if err := r.recoverAll(t); !errors.Is(err, machine.ErrUsage) || r.mode(t) != machine.Started {
		t.Fatalf("the run = %v with the mode %v, want exit 2 and a started mode", err, r.mode(t))
	}
	checkLetGoAfterTheGoogleRemoval(t, r.old.co, r.state(t))
	r.out.Reset()
	if err := r.recoverAll(t); err != nil || !strings.Contains(r.out.String(), `Credential ID: "thief-credential"`) {
		t.Errorf("the rerun = %v printing\n%s\nwant exit 0 after the owner was asked over the passkey with the credential that the service lists now", err, r.out)
	}
}

func checkLetGoAfterTheGoogleRemoval(t *testing.T, co *coordinatorFake, s keys.State) {
	t.Helper()
	var tries, applied int
	co.withMethods(func(m *methodsFake) { tries, applied = m.tries, len(m.applied) })
	if r := s.RecordedMethods(); tries != 1 || applied != 1 || r != nil {
		t.Errorf("the service took %d of %d removals and the record holds %+v, want 1 of 1 and no choice", applied, tries, r)
	}
}

func TestARerunOfTheDropsOfSignInMethodsFinishesThemFromTheList(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		first       func(t *testing.T, a *appRecovery)
		wantApplied int
		wantNew     bool
	}{
		{name: "an apply whose answer was lost after the service applied it",
			first: func(t *testing.T, a *appRecovery) {
				a.old.co.withMethods(func(m *methodsFake) { m.dropAfter = true })
				if err := a.run(t); !errors.Is(err, errRecoverMethodNotRemoved) {
					t.Fatalf("the first run = %v, want the stop of a removal with no answer", err)
				}
			},
			wantApplied: 1},
		{name: "a recorded removal whose exp is behind the clock",
			first: func(t *testing.T, a *appRecovery) {
				a.old.co.serveMethods([]*ownerv1.SignInMethod{googleMethod()}, googleMethod().GetId())
				if err := a.run(t); !errors.Is(err, errRecoverMethodNotRemoved) {
					t.Fatalf("the first run = %v, want the refused removal", err)
				}
				s := a.state(t)
				r := *s.RecordedMethods().Removal
				c, err := readauth.ParseMethodChange(r.Doc)
				if err != nil {
					t.Fatal(err)
				}
				c.Iat, c.Exp = c.Iat-600, c.Exp-600
				if r.Doc, err = c.Encode(); err != nil {
					t.Fatal(err)
				}
				if err := s.RecordRemoval(r); err != nil {
					t.Fatal(err)
				}
				if err := keys.Save(a.paths.Owner, s); err != nil {
					t.Fatal(err)
				}
				a.old.co.serveMethods([]*ownerv1.SignInMethod{googleMethod()})
			},
			wantApplied: 1, wantNew: true},
		{name: "a choice recorded and no removal signed",
			first: func(t *testing.T, a *appRecovery) {
				s := a.state(t)
				if err := s.RecordMethods([]keys.ShownMethod{shownOf(googleMethod())}); err != nil {
					t.Fatal(err)
				}
				if err := keys.Save(a.paths.Owner, s); err != nil {
					t.Fatal(err)
				}
				a.dropMethods, a.confirmMethods = nil, ""
			},
			wantApplied: 1, wantNew: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := methodsRecovery(t, []*ownerv1.SignInMethod{googleMethod()})
			if err := a.writeStep5(t); err != nil {
				t.Fatal(err)
			}
			a.pick(t, methodIDs(googleMethod())...)
			tc.first(t, a)
			held := a.state(t).RecordedMethods()
			if err := a.run(t); err != nil {
				t.Fatalf("the rerun = %v, want exit 0", err)
			}
			left, _, applied := a.old.co.methodsNow()
			if len(left) != 0 || len(applied) != tc.wantApplied {
				t.Errorf("the service lists %d methods after %d removals, want none after %d", len(left), len(applied), tc.wantApplied)
			}
			signedNew := held == nil || held.Removal == nil || !slices.ContainsFunc(applied, func(d []byte) bool { return bytes.Equal(d, held.Removal.Doc) })
			if signedNew != tc.wantNew {
				t.Errorf("the rerun sent a new removal: %v, want %v", signedNew, tc.wantNew)
			}
			if s := a.state(t); !s.Recovery.Done || a.mode(t) != machine.Done {
				t.Errorf("the record is %+v with the mode %v, want the Done mark and a done mode", s.Recovery, a.mode(t))
			}
		})
	}
}

func (a *appRecovery) writeStep5(t *testing.T) error {
	t.Helper()
	a.old.co.withMethods(func(m *methodsFake) { m.listFails = true })
	err := a.run(t)
	a.old.co.withMethods(func(m *methodsFake) { m.listFails = false })
	if !errors.Is(err, errRecoverMethodsUnlisted) {
		return fmt.Errorf("the run that writes step 5 = %w, want the stop of a list that can't be read", err)
	}
	a.stdout.Reset()
	return nil
}

func TestTheDropsOfSignInMethodsComeOnlyOnceTheRecoveryIsTheHeadAndNeverOverADoneMark(t *testing.T) {
	t.Parallel()
	t.Run("a head that lacks the device's keys", func(t *testing.T) {
		t.Parallel()
		a, _ := publishRecovery(t)
		a.tune = func(p *Publisher) { p.Methods = testRemover{} }
		a.old.co.serveMethods([]*ownerv1.SignInMethod{googleMethod()})
		a.pick(t, methodIDs(googleMethod())...)
		a.old.co.mu.Lock()
		before := len(a.old.co.requests)
		a.old.co.mu.Unlock()
		err := a.run(t)
		a.old.co.signIn.mu.Lock()
		at := a.old.co.signIn.policiesFirst
		a.old.co.signIn.mu.Unlock()
		if err != nil || at <= before {
			t.Errorf("the run = %v, and the methods were first listed after %d policies, want exit 0 and the first list after the recovery publish, the %dth", err, at, before+1)
		}
	})
	t.Run("a Done mark under a started mode", func(t *testing.T) {
		t.Parallel()
		a := methodsRecovery(t, nil)
		if err := a.run(t); err != nil {
			t.Fatalf("the run = %v, want exit 0", err)
		}
		if err := machine.SetState(a.paths.Mode, machine.Owner, machine.Started); err != nil {
			t.Fatal(err)
		}
		a.old.co.serveMethods([]*ownerv1.SignInMethod{googleMethod()})
		_, lists, _ := a.old.co.methodsNow()
		err := a.run(t)
		if _, after, _ := a.old.co.methodsNow(); err != nil || after != lists || a.mode(t) != machine.Done {
			t.Errorf("the rerun = %v after %d lists with the mode %v, want exit 0, no list and a done mode", err, after-lists, a.mode(t))
		}
	})
}

var removalAud = tenant + " https://coordinator.example.com:8443 sha256:" + strings.Repeat("9f", 32)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestARemovalThatTheRecoveryKeyDidNotSignIsNeverReturned(t *testing.T) {
	t.Parallel()
	recovery, device := newSigner(t), newSigner(t)
	c, err := testRemover{}.BuildRemove(googleMethod(), removalAud, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := signRemoval(gate.New(recovery), recovery.PublicKey(), c); err != nil {
		t.Fatalf("the recovery key's removal = %v, want it signed", err)
	}
	if doc, sig, err := signRemoval(gate.New(device), recovery.PublicKey(), c); !errors.Is(err, errRecoverRemovalSigner) || doc != nil || sig != nil {
		t.Errorf("the device key's removal = %v with %d bytes and a signature of %d, want errRecoverRemovalSigner and nothing returned", err, len(doc), len(sig))
	}
}

func TestTheTerminalShowsWhatTheRecoveryKeySignsAsTheServicesWordBeforeItAsks(t *testing.T) {
	t.Parallel()
	forged := passkeyMethod()
	forged.PasskeyLabel = proto.String("iCloud\n  Sign-in method: Google")
	outside := googleMethod()
	outside.Email = proto.String("not an email")
	tests := []struct {
		name         string
		method       *ownerv1.SignInMethod
		want, absent []string
	}{
		{"a GitHub identity", githubMethod(), []string{"GitHub", `Subject: "583231"`, `GitHub login: "octo-owner"`, methodVerified, methodStarted}, nil},
		{"a passkey label that holds a newline", forged, []string{`Passkey label: "iCloud\n  Sign-in method: Google"`}, []string{"\n  Sign-in method: Google"}},
		{"an email that a removal can't hold", outside, []string{`Subject: "109876543210"`}, []string{"Email:"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			chooser := terminalMethods{
				a: keys.Admin{Err: &out}, in: bufio.NewReader(strings.NewReader("n\n")),
				build: func(m *ownerv1.SignInMethod) (readauth.MethodChange, error) {
					return testRemover{}.BuildRemove(m, removalAud, time.Now())
				},
			}
			if _, err := chooser.chooseMethods(t.Context(), keys.State{}, []*ownerv1.SignInMethod{tc.method}); err != nil {
				t.Fatal(err)
			}
			got := out.String()
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("the screen\n%s\ndoes not hold %q", got, want)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(got, absent) {
					t.Errorf("the screen\n%s\nholds %q", got, absent)
				}
			}
		})
	}
}

func TestTheTerminalKeepsAMethodThatNoRemovalCanHoldAndAsksAboutTheOthers(t *testing.T) {
	t.Parallel()
	unknown := &ownerv1.SignInMethod{Id: methodID("6"), AddedAt: methodAddedAt, Kind: "pas\nskey", Subject: proto.String("abc")}
	tests := []struct {
		name     string
		remover  MethodRemover
		wantErr  error
		wantPick []string
		wantOut  []string
	}{
		{"an unknown kind beside a Google one", testRemover{}, nil, methodIDs(googleMethod()),
			[]string{`Sign-in method: "pas\nskey"`, `Subject: "abc"`, methodKept, "Sign-in method: Google"}},
		{"a Publisher with no remover", nil, errRecoverNoRemover, nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			p := Publisher{Admin: keys.Admin{Now: time.Now}, Methods: tc.remover}
			chooser := terminalMethods{
				a: keys.Admin{Err: &out}, in: bufio.NewReader(strings.NewReader("y\n")),
				build: func(m *ownerv1.SignInMethod) (readauth.MethodChange, error) { return p.buildRemoval(m, removalAud) },
			}
			picks, err := chooser.chooseMethods(t.Context(), keys.State{}, []*ownerv1.SignInMethod{unknown, googleMethod()})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("the chooser = %v, want %v", err, tc.wantErr)
			}
			if got := pickIDs(picks); !slices.Equal(got, tc.wantPick) {
				t.Errorf("the picks = %v, want %v", got, tc.wantPick)
			}
			for _, want := range tc.wantOut {
				if !strings.Contains(out.String(), want) {
					t.Errorf("the screen\n%s\ndoes not hold %q", out.String(), want)
				}
			}
			if n := strings.Count(out.String(), "Drop this sign-in method?"); tc.wantErr == nil && n != 1 {
				t.Errorf("the chooser asked %d times, want 1, about the Google method alone", n)
			}
		})
	}
}

func pickIDs(picks []keys.ShownMethod) []string {
	var ids []string
	for _, p := range picks {
		ids = append(ids, p.ID)
	}
	return ids
}

func TestTheConfirmMethodsHashIsOverTheJSONThatRule18Gives(t *testing.T) {
	t.Parallel()
	m := passkeyMethod()
	m.PasskeyLabel = proto.String("Tom & Jerry's <keys>")
	got, err := methodsHash(methodDocsOf([]*ownerv1.SignInMethod{googleMethod(), m}, methodIDs(m)))
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"id":"` + m.GetId() + `","kind":"passkey","email":"","login":"","passkey_label":"Tom & Jerry's <keys>","subject":"","credential":"q83vEjRWeJA","key_hash":"` + m.GetKeyHash() + `","dropped":true}]`
	if sum := sha256.Sum256([]byte(want)); got != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Errorf("the hash = %s, want the SHA-256 of %s", got, want)
	}
}
