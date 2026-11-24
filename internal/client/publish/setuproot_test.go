package publish

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const setupRootFile = "hosts:\n  db1: {root_account: rescue}\n  web1: {tags: [web]}\nroutine_sync_hours: 24\n"

type setupRootWorld struct {
	*world
	approvals string
}

func newSetupRootWorld(t *testing.T, grants string) *setupRootWorld {
	t.Helper()
	w := publishedWorld(t)
	now := time.Now().Truncate(time.Second)
	w.admin.Now = func() time.Time { return now }
	w.co.now = w.admin.Now
	narrowing, sync := keyLineOf(t), keyLineOf(t)
	w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	w.saveStore(t, enrolledHosts(t, "db1", "web1"))
	if _, err := w.publishFile(t, setupRootFile+grants); err != nil {
		t.Fatalf("the publish of the head: %v", err)
	}
	w.follow(t)
	s := &setupRootWorld{world: w, approvals: t.TempDir()}
	w.helper.set(t, signertest.StateEnv, s.approvals)
	w.admin.In = strings.NewReader("y\n")
	return s
}

func enrolledHosts(t *testing.T, names ...string) hosts.Hosts {
	t.Helper()
	store := hosts.Hosts{}
	for _, name := range names {
		signer, line := ed25519Signer(t)
		store[name] = hosts.Host{Key: line, ReportKey: keyLineOf(t), Pin: hosts.PinKnownHosts, HostCert: hostCertLine(t, signer.PublicKey()), EnrolledAt: 1}
	}
	return store
}

func (s *setupRootWorld) setUp(t *testing.T, name string) error {
	t.Helper()
	return s.publisher().SetupRoot(t.Context(), name)
}

func (s *setupRootWorld) asks(t *testing.T) []string {
	t.Helper()
	got, err := signertest.Approvals(s.approvals)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (s *setupRootWorld) file(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(s.paths.Owner, policy.FileName))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (s *setupRootWorld) grantsOf(t *testing.T) map[string]policy.HostGrants {
	t.Helper()
	docs, err := policy.HeadGrants(s.headDoc(t))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]policy.HostGrants{}
	for _, d := range docs {
		out[d.Server] = d
	}
	return out
}

func TestSetupRootRefusesWhatItCannotSetUpAndChangesNothing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		host    string
		prepare func(t *testing.T, s *setupRootWorld)
		want    string
		wantIs  error
	}{
		{name: "a server that this device holds no record of", host: "web1", want: "holds no record of host web1",
			prepare: func(t *testing.T, s *setupRootWorld) { s.saveStore(t, enrolledHosts(t, "db1")) }},
		{name: "a server that policy.yaml does not name", host: "web2", want: "names no host web2",
			prepare: func(t *testing.T, s *setupRootWorld) { s.saveStore(t, enrolledHosts(t, "db1", "web1", "web2")) }},
		{name: "a name that is no host name", host: "Web1", want: "is not a host name in lower case"},
		{name: "a stored head that is damaged", host: "web1", want: "can't be read, so nothing was changed", wantIs: followerstore.ErrDamaged,
			prepare: func(t *testing.T, s *setupRootWorld) {
				if err := os.WriteFile(filepath.Join(s.paths.Owner, localstate.FollowerFile), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "a device that stored no head", host: "web1", want: "can't be read, so nothing was changed", wantIs: ErrNoStoredHead,
			prepare: func(t *testing.T, s *setupRootWorld) {
				if err := os.Remove(filepath.Join(s.paths.Owner, localstate.FollowerFile)); err != nil {
					t.Fatal(err)
				}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newSetupRootWorld(t, "")
			if tc.prepare != nil {
				tc.prepare(t, s)
			}
			before, requests := s.file(t), len(s.co.requests)
			err := s.setUp(t, tc.host)
			if err == nil || !strings.Contains(err.Error(), tc.want) || (tc.wantIs != nil && !errors.Is(err, tc.wantIs)) {
				t.Fatalf("SetupRoot = %v, want an error that says %q and wraps %v", err, tc.want, tc.wantIs)
			}
			if !bytes.Equal(s.file(t), before) || len(s.co.requests) != requests || len(s.asks(t)) != 0 {
				t.Errorf("policy.yaml is %q, the coordinator took %d more requests and the helper asked %v, want none of them", s.file(t), len(s.co.requests)-requests, s.asks(t))
			}
		})
	}
}

func TestSetupRootGivesTheLoginOfTheServersAccountOnThatServerAlone(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		grants  string
		host    string
		account string
	}{
		{"a server with a root account, and a root grant that gives nothing there", "grants:\n  - {who: owner, as: root, on: \"*\"}\n", "db1", "rescue"},
		{"a server with no root account", "", "web1", "root"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newSetupRootWorld(t, tc.grants)
			before, out := s.grantsOf(t), s.out.Len()
			if err := s.setUp(t, tc.host); err != nil {
				t.Fatalf("SetupRoot: %v", err)
			}
			after := s.grantsOf(t)
			login := tc.account + "@" + tc.host
			account, _ := after[tc.host].Grants.Accounts.Get(tc.account)
			if !canon.ListHas(account.AdminPrincipals, login) {
				t.Errorf("the document of %s has the admin principals %v for %s, want %s", tc.host, account.AdminPrincipals, tc.account, login)
			}
			for server, doc := range after {
				if server != tc.host && !slices.Equal(doc.Raw, before[server].Raw) {
					t.Errorf("the document of %s changed, though only %s was set up", server, tc.host)
				}
			}
			if told := s.out.String()[out:]; !strings.Contains(told, "log in as "+tc.account+" on "+tc.host) || !strings.Contains(told, tc.host+" takes your root login once it applies the policy. Run tilism login next") {
				t.Errorf("the owner was told:\n%s", told)
			}
		})
	}
}

func TestSetupRootSaysWhatItCheckedWhenTheHeadAlreadyGivesTheLogin(t *testing.T) {
	t.Parallel()
	const grant = "grants:\n  - {who: owner, as: root, on: %s}\n"
	tests := []struct {
		name     string
		on       string
		dropFile bool
	}{
		{name: "a grant for every server", on: `"*"`},
		{name: "a grant for a tag of the server", on: `"tag:web"`},
		{name: "a grant for the server", on: "web1"},
		{name: "a file that has dropped the grant", on: "web1", dropFile: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newSetupRootWorld(t, fmt.Sprintf(grant, tc.on))
			if tc.dropFile {
				s.writePolicy(t, setupRootFile)
			}
			s.admin.Terminal = false
			before, requests, out := s.file(t), len(s.co.requests), s.out.Len()
			if err := s.setUp(t, "web1"); err != nil {
				t.Fatalf("SetupRoot: %v", err)
			}
			told := s.out.String()[out:]
			if !strings.Contains(told, "The published policy already holds root@web1") || strings.Contains(told, "set up") || !bytes.Equal(s.file(t), before) || len(s.co.requests) != requests || len(s.asks(t)) != 0 {
				t.Errorf("the owner was told %q, policy.yaml is %q, and the coordinator took %d more requests and the helper was asked %v", told, s.file(t), len(s.co.requests)-requests, s.asks(t))
			}
		})
	}
}

func TestSetupRootRefusesWhileASignedPolicyWaits(t *testing.T) {
	t.Parallel()
	s := newSetupRootWorld(t, "")
	s.co.downPublish.Store(true)
	if err := s.setUp(t, "web1"); !errors.Is(err, ErrPairWaits) {
		t.Fatalf("the run that keeps the pair = %v, want %v", err, ErrPairWaits)
	}
	s.co.downPublish.Store(false)
	s.admin.In = strings.NewReader("y\n")
	before, requests, asked, out := s.file(t), len(s.co.requests), len(s.asks(t)), s.out.Len()
	err := s.setUp(t, "web1")
	if err == nil || !strings.Contains(err.Error(), "Run tilism publish to send it") || !strings.Contains(err.Error(), "so nothing was changed") {
		t.Fatalf("SetupRoot = %v, want an error that says how to send the pair and that nothing was changed", err)
	}
	if told := s.out.String()[out:]; told != "" || !bytes.Equal(s.file(t), before) || len(s.co.requests) != requests || len(s.asks(t)) != asked {
		t.Errorf("the owner was told %q, policy.yaml is %q, and the coordinator took %d more requests and the helper was asked %d more times, want none of them", told, s.file(t), len(s.co.requests)-requests, len(s.asks(t))-asked)
	}
}

func TestSetupRootWithNoTerminalNamesItselfAsTheCommandToRun(t *testing.T) {
	t.Parallel()
	s := newSetupRootWorld(t, "")
	s.admin.Terminal = false
	before, requests := s.file(t), len(s.co.requests)
	err := s.setUp(t, "web1")
	advice := regexp.MustCompile(`Run (tilism host setup-root \S+) in one`).FindStringSubmatch(fmt.Sprint(err))
	if !errors.Is(err, ErrNeedsTerminal) || advice == nil {
		t.Fatalf("SetupRoot = %v, want an error that wraps %v and names tilism host setup-root", err, ErrNeedsTerminal)
	}
	if !bytes.Equal(s.file(t), before) || len(s.co.requests) != requests || len(s.asks(t)) != 0 {
		t.Errorf("policy.yaml is %q, the coordinator took %d more requests and the helper asked %v, want none of them", s.file(t), len(s.co.requests)-requests, s.asks(t))
	}
	words := strings.Fields(advice[1])
	s.admin.Terminal = true
	if err := s.setUp(t, words[len(words)-1]); err != nil {
		t.Fatalf("the advice %q = %v", advice[1], err)
	}
	if !slices.Contains(policydoc.OwnerLogins(s.headDoc(t)), "root@web1") {
		t.Errorf("the head does not give root@web1 after the advice was run")
	}
}

func TestSetupRootLeavesPolicyYAMLAsThePublishNeedsIt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		prepare   func(s *setupRootWorld)
		noBatch   bool
		answer    string
		want      string
		wantIs    error
		fileKept  bool
		wantPairs bool
	}{
		{name: "the owner answers no", noBatch: true, answer: "n\n", want: "restored", fileKept: true},
		{name: "the upload fails after the pair is signed", prepare: func(s *setupRootWorld) { s.co.downPublish.Store(true) }, answer: "y\n", want: "which sends the saved pair", wantIs: ErrPairWaits, wantPairs: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newSetupRootWorld(t, "")
			if tc.prepare != nil {
				tc.prepare(s)
			}
			if tc.noBatch {
				s.helper.withoutBatches(t)
			}
			s.admin.In = strings.NewReader(tc.answer)
			before, head := s.file(t), s.headDoc(t).Version
			err := s.setUp(t, "web1")
			if err == nil || !strings.Contains(err.Error(), tc.want) || (tc.wantIs != nil && !errors.Is(err, tc.wantIs)) {
				t.Fatalf("SetupRoot = %v, want an error that says %q and wraps %v", err, tc.want, tc.wantIs)
			}
			if bytes.Equal(s.file(t), before) != tc.fileKept || s.headDoc(t).Version != head {
				t.Errorf("policy.yaml is as it was: %v, want %v, and the head is version %d, want %d\n%s", bytes.Equal(s.file(t), before), tc.fileKept, s.headDoc(t).Version, head, s.file(t))
			}
			if waits, statErr := localstate.PendingPublishExists(s.paths.Owner); statErr != nil || waits != tc.wantPairs {
				t.Errorf("a signed pair waits = %v (%v), want %v", waits, statErr, tc.wantPairs)
			}
		})
	}
}

func TestSetupRootFollowsTheHeadThatIsAheadOfTheStoredOne(t *testing.T) {
	t.Parallel()
	s := newSetupRootWorld(t, "")
	stored := s.followerRecord(t)
	if _, err := s.publishFile(t, setupRootFile+"grants:\n  - {who: owner, as: root, on: web1}\n"); err != nil {
		t.Fatalf("the publish that the stored head lags: %v", err)
	}
	s.putFollowerRecord(t, stored)
	s.writePolicy(t, setupRootFile)
	s.admin.In = strings.NewReader("y\n")
	requests, asked, out := len(s.co.requests), len(s.asks(t)), s.out.Len()
	if err := s.setUp(t, "web1"); err != nil {
		t.Fatalf("SetupRoot: %v", err)
	}
	if told := s.out.String()[out:]; !strings.Contains(told, "Nothing to publish") || len(s.co.requests) != requests || len(s.asks(t)) != asked {
		t.Errorf("the owner was told %q, the coordinator took %d more requests and the helper was asked %d more times, want \"Nothing to publish\" and none", told, len(s.co.requests)-requests, len(s.asks(t))-asked)
	}
}
