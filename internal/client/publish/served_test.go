package publish

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type delegates struct {
	lead, other   ssh.Signer
	file, rekeyed func(extra string) string
}

func (w *world) withDelegation(t *testing.T) delegates {
	t.Helper()
	lead, leadLine := ed25519Signer(t)
	other, otherLine := ed25519Signer(t)
	_, newLine := ed25519Signer(t)
	expires := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	delegation := func(id, key, host string) string {
		return fmt.Sprintf("  %s:\n    keys: [%s]\n    quorum: 1\n    expires: %s\n    scope: {hosts: [%s], kinds: [policy], accounts: [deploy]}\n", id, key, expires, host)
	}
	file := func(extra, leadKey string) string {
		return serversFile + "roles:\n  deploy: {account: deploy}\n" + extra + "delegations:\n" + delegation("lead", leadKey, "web1") + delegation("other", otherLine, "web2")
	}
	d := delegates{
		lead: lead, other: other,
		file:    func(extra string) string { return file(extra, leadLine) },
		rekeyed: func(extra string) string { return file(extra, newLine) },
	}
	if _, err := w.publishFile(t, d.file("")); err != nil {
		t.Fatalf("publishing the delegations: %v", err)
	}
	return d
}

func delegatedWorld(t *testing.T) (*world, delegates) {
	t.Helper()
	w, _ := serverWorld(t, "")
	_, ca := ed25519Signer(t)
	w.phonePublishes(t, func(d *policydoc.Doc) { d.RoutineCA = ca })
	return w, w.withDelegation(t)
}

func (w *world) recordsRun(t *testing.T) {
	t.Helper()
	documents := len(w.co.grants)
	w.admin.In = strings.NewReader("y\n")
	if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
		t.Fatalf("recording the run: %v", err)
	}
	if floor := w.state(t).Grants["web1"]; floor.RunHash == "" || len(w.co.grants) != documents {
		t.Fatalf("the floor of web1 is %+v after %d documents were sent, want a run and none sent", floor, len(w.co.grants)-documents)
	}
}

func grantsOf(t *testing.T, entry *commonv1.Entry) bundle.Grants {
	t.Helper()
	draft, err := bundle.ParseDraft(bundle.KindGrants, entry.GetObject())
	if err != nil {
		t.Fatal(err)
	}
	g, _ := draft.DraftGrants()
	return g
}

func (w *world) serveNext(t *testing.T, namespace string, by ssh.Signer, edit func(*bundle.Grants)) {
	t.Helper()
	w.co.mu.Lock()
	chain := w.co.chains["web1"]
	w.co.mu.Unlock()
	if len(chain) == 0 {
		t.Fatal("the coordinator holds no document for web1")
	}
	head := chain[len(chain)-1]
	g := grantsOf(t, head)
	g.Version, g.Previous = g.Version+1, bundle.RecordID(head.GetObject())
	edit(&g)
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	var sig []byte
	if by == nil {
		sig = w.sign(t, namespace, raw)
	} else if sig, err = sshsig.Sign(by, namespace, raw); err != nil {
		t.Fatal(err)
	}
	entry := &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}}
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	w.co.chains["web1"] = append(w.co.chains["web1"], entry)
}

func noChange(*bundle.Grants) {}

func (w *world) serveSteps(t *testing.T, d delegates, n int) {
	t.Helper()
	for range n {
		w.serveNext(t, bundle.NamespaceGrantsDelegated, d.lead, noChange)
	}
}

func listsDelegation(t *testing.T, id string, delegation bundle.Delegation) func(*bundle.Grants) {
	return func(g *bundle.Grants) {
		pairs := []bundle.Entry[bundle.Delegation]{{Name: id, Value: delegation}}
		for e := range g.Delegations.All() {
			pairs = append(pairs, e)
		}
		var err error
		if g.Delegations, err = bundle.NewEntries(pairs...); err != nil {
			t.Fatal(err)
		}
	}
}

func setDelegated(t *testing.T, id string, principals ...string) func(*bundle.Grants) {
	return func(g *bundle.Grants) {
		deploy, _ := g.Accounts.Get("deploy")
		var lists []bundle.Entry[bundle.List[string]]
		if len(principals) > 0 {
			lists = append(lists, bundle.Entry[bundle.List[string]]{Name: id, Value: bundle.NewList(principals...)})
		}
		delegated, err := bundle.NewEntries(lists...)
		if err != nil {
			t.Fatal(err)
		}
		deploy.Delegated = delegated
		pairs := []bundle.Entry[bundle.Account]{{Name: "deploy", Value: deploy}}
		for e := range g.Accounts.All() {
			if e.Name != "deploy" {
				pairs = append(pairs, e)
			}
		}
		if g.Accounts, err = bundle.NewEntries(pairs...); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAPublishCarriesNoPrincipalsOfAnOwnerDocumentTheCurrentKeysDidNotSign(t *testing.T) {
	t.Parallel()
	const dropped = "delegated principals of its current grants document are dropped from the next one, because fewer of this policy's admin keys signed"
	for _, tc := range []struct {
		name      string
		removed   bool
		delegated bool
		after     func(*policydoc.Doc)
		waits     bool
	}{
		{"signed by a key that the policy still has", false, false, nil, false},
		{"signed by a key that the policy removed", true, false, func(d *policydoc.Doc) { withoutAdmin(d, "lost") }, false},
		{"signed by 1 current key under a policy of threshold 1, when the head's is 2", false, false, func(d *policydoc.Doc) { d.AdminThreshold = 2 }, true},
		{"finding 4: signed by 1 current key under a policy of threshold 1, when the head's is 2, under a delegate's document", false, true, func(d *policydoc.Doc) { d.AdminThreshold = 2 }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			lost := p256Signer(t)
			_, ca := ed25519Signer(t)
			w.phonePublishes(t, func(d *policydoc.Doc) {
				d.RoutineCA = ca
				d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: lineOf(lost.PublicKey()), Label: "lost", Kind: "software"})...)
			})
			d := w.withDelegation(t)
			var by ssh.Signer
			if tc.removed {
				by = lost
			}
			w.serveNext(t, bundle.NamespaceGrants, by, setDelegated(t, "lead", "deploy@web1"))
			if tc.delegated {
				w.serveNext(t, bundle.NamespaceGrantsDelegated, d.lead, func(*bundle.Grants) {})
			}
			if tc.after != nil {
				w.phonePublishes(t, tc.after)
			}
			w.setState(t, func(s *keys.State) { s.Grants = nil })
			documents := len(w.co.grants)
			w.out.Reset()
			_, err := w.publishFile(t, d.file("  ops: {account: ops}\n"))
			told := strings.Contains(w.out.String(), dropped)
			if tc.waits {
				if !errors.Is(err, ErrChangeWaits) {
					t.Errorf("the publish ends with %v, want %v", err, ErrChangeWaits)
				}
			} else {
				if err != nil {
					t.Fatalf("the publish: %v", err)
				}
				deploy, _ := w.sent(t, documents)["web1"].Accounts.Get("deploy")
				if carried := deploy.Delegated.Len() == 1; carried == tc.removed {
					t.Errorf("the principal is carried: %v, want %v", carried, !tc.removed)
				}
			}
			if wantTold := tc.removed || tc.waits; told != wantTold {
				t.Errorf("the owner was told of a drop: %v, want %v, in %q", told, wantTold, w.out.String())
			}
		})
	}
}

func TestAWalkBackToARevertedDocumentStopsAtItsCap(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	w.publishUpTo(t, 3)
	reader := w.chainReader(t)
	headEntry, _ := w.co.chainAt(t, "web1", 2)
	served, err := reader.head(t.Context(), "web1", headEntry)
	if err != nil {
		t.Fatal(err)
	}
	_, first := w.co.chainAt(t, "web1", 0)
	report := hostreport.AppliedReport{Hash: first, Version: 1, RolledBack: true, Rejected: w.co.rejection(t, "web1", 2)}
	for _, tc := range []struct {
		steps int
		want  string
	}{{1, "no further back"}, {2, ""}} {
		reader.steps = tc.steps
		base, _, _, err := reader.chainBase(t.Context(), "web1", served, report)
		switch {
		case tc.want == "" && (err != nil || base.Hash != first || base.Above != 3):
			t.Errorf("steps %d: chainBase = %q above %d, %v, want the first document above version 3", tc.steps, base.Hash, base.Above, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("steps %d: chainBase = %v, want an error that says %q", tc.steps, err, tc.want)
		}
	}
}

func TestAWalkDownADelegatedRunStopsAtItsCap(t *testing.T) {
	t.Parallel()
	w, d := delegatedWorld(t)
	w.serveSteps(t, d, 2)
	reader := w.chainReader(t)
	headEntry, headHash := w.co.chainAt(t, "web1", 2)
	for _, tc := range []struct {
		steps int
		want  string
	}{{1, "no further back"}, {2, ""}} {
		reader.steps = tc.steps
		served, err := reader.head(t.Context(), "web1", headEntry)
		switch {
		case tc.want == "" && (err != nil || served.head.Hash != headHash || len(served.run) != 2):
			t.Errorf("steps %d: head = %q with a run of %d, %v, want the head with a run of 2", tc.steps, served.head.Hash, len(served.run), err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("steps %d: head = %v, want an error that says %q", tc.steps, err, tc.want)
		}
	}
}

func (w *world) chainReader(t *testing.T) servedReader {
	t.Helper()
	s := w.state(t)
	read, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, s)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := w.publisher().newServedReader(t.Context(), w.paths, w.co.service, &s, read.Read, w.headDoc(t))
	if err != nil {
		t.Fatal(err)
	}
	return reader
}
