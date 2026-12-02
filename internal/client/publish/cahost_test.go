package publish

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func addedWorld(t *testing.T) *addWorld {
	t.Helper()
	a := newAddWorld(t)
	a.vouch(t)
	if err := a.addNamed(t); err != nil {
		t.Fatalf("host add: %v\n%s", err, a.out)
	}
	a.admin.In = strings.NewReader("y\n")
	a.out.Reset()
	return a
}

func waitingPairWorld(t *testing.T) *addWorld {
	t.Helper()
	a := addedWorld(t)
	kept := a.policyBytes(t)
	a.writePolicy(t, string(kept)+"break_glass: ["+emergencyKey(t)+"]\n")
	a.co.downPublish.Store(true)
	if err := a.publish(t); err == nil {
		t.Fatal("a publish succeeded against a coordinator that is down")
	}
	a.co.downPublish.Store(false)
	a.writePolicy(t, string(kept))
	a.admin.In = strings.NewReader("y\n")
	return a
}

func (a *addWorld) reportCA(k hostreport.CAKeys, shift time.Duration) {
	a.co.mu.Lock()
	defer a.co.mu.Unlock()
	if a.co.reports == nil {
		a.co.reports = map[string]func(*hostreport.AppliedReport){}
	}
	a.co.reports["web1"] = func(r *hostreport.AppliedReport) {
		r.SetCAKeys(k)
		at := uint64(int64(r.TS) + int64(shift/time.Second)) //nolint:gosec // G115: the fake's clock is far from 0
		r.TS, r.TimeMark = at, at
	}
}

func (a *addWorld) hostCA(t *testing.T, args HostCAArgs) error {
	t.Helper()
	return a.publisher().HostCA(t.Context(), args)
}

func (a *addWorld) commandsWith(marker string) []enroltest.Conn {
	var out []enroltest.Conn
	for _, c := range a.host.Seen() {
		if strings.Contains(c.Command, marker) {
			out = append(out, c)
		}
	}
	return out
}

func TestCAHostRefusesBeforeItPublishes(t *testing.T) {
	t.Parallel()
	tpm := func(t *testing.T, a *addWorld) { a.reportCA(caKeysOf(t, hostreport.CustodyTPM), 0) }
	tests := []struct {
		name    string
		world   func(t *testing.T) *addWorld
		report  func(t *testing.T, a *addWorld)
		args    func(h *HostCAArgs)
		wantErr error
		want    string
		usage   bool
	}{
		{name: "a name that is no host name", usage: true, want: "is not a host name", world: addedWorld, args: func(h *HostCAArgs) { h.Server = "Web 1" }},
		{name: "no terminal", wantErr: ErrNeedsTerminal, world: func(t *testing.T) *addWorld {
			a := addedWorld(t)
			a.admin.Terminal = false
			return a
		}},
		{name: "a server that the head names and this device did not add", wantErr: ErrCANotAdded, want: "tilism host add web1", world: func(t *testing.T) *addWorld {
			a := newAddWorld(t)
			a.co.keyHost(t, "web1")
			if _, err := a.publishFile(t, namedPolicy); err != nil {
				t.Fatalf("publishing a policy that names web1: %v", err)
			}
			return a
		}},
		{name: "a record that the head does not name", wantErr: ErrNotHeadHost, world: func(t *testing.T) *addWorld {
			a := newAddWorld(t)
			a.saveStore(t, hosts.Hosts{"web1": {Key: a.hostKeyLine(), ReportKey: keyLineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}})
			return a
		}},
		{name: "a pin that nothing but an answer vouched for", wantErr: ErrCAPinUnconfirmed, world: func(t *testing.T) *addWorld {
			a := newAddWorld(t)
			a.admin.In = strings.NewReader("y\ny\n")
			var look *LookError
			if err := a.add(t, a.args(t)); !errors.As(err, &look) {
				t.Fatalf("host add with a first-use pin = %v, want the look that says the key is not confirmed", err)
			}
			a.admin.In = strings.NewReader("y\n")
			return a
		}},
		{name: "a policy.yaml that no longer names the server", want: "names no host web1", world: func(t *testing.T) *addWorld {
			a := addedWorld(t)
			a.writePolicy(t, addPolicy)
			return a
		}},
		{name: "an account with no published policy", wantErr: ErrCANoHead, world: func(t *testing.T) *addWorld {
			a := addedWorld(t)
			a.setState(t, func(s *keys.State) { s.Published, s.Head, s.NewAccount = false, nil, true })
			return a
		}},
		{name: "a signed pair that waits", wantErr: ErrCAPairFirst, world: waitingPairWorld},
		{name: "a head that has lapsed", wantErr: policydoc.ErrExpired, world: func(t *testing.T) *addWorld {
			a := addedWorld(t)
			a.later(2 * DefaultLife)
			return a
		}},
		{name: "a server that never reported", wantErr: enrol.ErrNoReport, world: addedWorld, report: func(_ *testing.T, a *addWorld) {
			a.co.mu.Lock()
			defer a.co.mu.Unlock()
			a.co.reports = map[string]func(*hostreport.AppliedReport){"web1": nil}
		}},
		{name: "a report more than 10 minutes old", wantErr: ErrOldReport, want: "hasn't reported in the last 10 minutes", world: addedWorld,
			report: func(t *testing.T, a *addWorld) { a.reportCA(caKeysOf(t, hostreport.CustodyTPM), -11*time.Minute) }},
		{name: "a report more than 10 minutes ahead", wantErr: ErrOldReport, world: addedWorld,
			report: func(t *testing.T, a *addWorld) { a.reportCA(caKeysOf(t, hostreport.CustodyTPM), 11*time.Minute) }},
		{name: "a report with no routine CA key", wantErr: ErrCAKey, want: "It makes one on its next run", world: addedWorld,
			report: func(_ *testing.T, a *addWorld) { a.reportCA(hostreport.CAKeys{}, 0) }},
		{name: "a report whose key the removal mark holds", wantErr: ErrCARemoved, world: addedWorld, report: func(t *testing.T, a *addWorld) {
			k := caKeysOf(t, hostreport.CustodyTPM)
			a.reportCA(k, 0)
			if err := markCARemoved(a.paths.Owner, "web1", k.RelayPub); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a report whose key the head holds", wantErr: ErrCAKeyHeld, world: addedWorld,
			report: func(t *testing.T, a *addWorld) { a.reportCA(heldCAKeys(t, a), 0) }},
		{name: "a key in a file and no --no-tpm", wantErr: ErrCACustody, want: "Run it again with --no-tpm", world: addedWorld,
			report: func(t *testing.T, a *addWorld) { a.reportCA(caKeysOf(t, hostreport.CustodyFile), 0) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := tc.world(t)
			report := tc.report
			if report == nil {
				report = tpm
			}
			report(t, a)
			args := HostCAArgs{Server: "web1"}
			if tc.args != nil {
				tc.args(&args)
			}
			seen, policies := len(a.host.Seen()), len(a.co.requests)
			err := a.hostCA(t, args)
			var usage *UsageError
			switch {
			case err == nil:
				t.Fatal("HostCA succeeded")
			case tc.usage != errors.As(err, &usage), tc.wantErr != nil && !errors.Is(err, tc.wantErr), !strings.Contains(err.Error(), tc.want):
				t.Fatalf("HostCA = %v, want usage: %v, %v and text %q", err, tc.usage, tc.wantErr, tc.want)
			}
			if got := len(a.host.Seen()) - seen; got != 0 || len(a.co.requests) != policies {
				t.Errorf("the host was connected to %d more times and the coordinator took %d policies, want none", got, len(a.co.requests)-policies)
			}
		})
	}
}

func TestCAHostPublishesTheReportedKeysInOneApprovalWithNoSSH(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		custody string
		noTPM   bool
	}{
		{"a TPM key", hostreport.CustodyTPM, false},
		{"a file key with --no-tpm", hostreport.CustodyFile, true},
		{"a TPM key with --no-tpm", hostreport.CustodyTPM, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := addedWorld(t)
			k := caKeysOf(t, tc.custody)
			a.reportCA(k, 0)
			approvals := t.TempDir()
			a.helper.set(t, signertest.StateEnv, approvals)
			seen, policies := len(a.host.Seen()), len(a.co.requests)
			args := HostCAArgs{Server: "web1", NoTPM: tc.noTPM}
			if err := a.hostCA(t, args); err != nil {
				t.Fatalf("HostCA: %v\n%s", err, a.out)
			}
			if got, err := signertest.Approvals(approvals); err != nil || !slices.Equal(got, []string{"sign-host-certs"}) || len(a.co.requests)-policies != 1 {
				t.Errorf("the owner was asked %v (%v) and %d policies went out, want 1 approval of sign-host-certs and 1 policy", got, err, len(a.co.requests)-policies)
			}
			if got := len(a.host.Seen()) - seen; got != 0 {
				t.Errorf("the host was connected to %d times, want none", got)
			}
			doc := a.headDoc(t)
			if got := holdsMove(doc.RoutineCA, doc.RoutineCAOperator, doc.CAHost, CAMove{CA: k.Pub, Relay: k.RelayPub, Name: "web1"}); got != "" {
				t.Errorf("%s, of web1's report", got)
			}
			for _, s := range []string{"Signing this makes web1 your routine CA (key " + ssh.FingerprintSHA256(k.Pub) + ")", "web1 is now your routine CA"} {
				if !strings.Contains(a.out.String(), s) {
					t.Errorf("the output lacks %q:\n%s", s, a.out)
				}
			}
			a.admin.In = strings.NewReader("y\n")
			if err := a.hostCA(t, args); err != nil || !strings.Contains(a.out.String(), "web1 is already your routine CA.") || len(a.co.requests)-policies != 1 {
				t.Errorf("the run again = %v with %d policies, want nil, none more, and a line that says that web1 is already the CA:\n%s", err, len(a.co.requests)-policies-1, a.out)
			}
		})
	}
}

func TestCAHostHoldsTheReportToTheHeadThatItsPublishFollows(t *testing.T) {
	t.Parallel()
	a := addedWorld(t)
	k := caKeysOf(t, hostreport.CustodyTPM)
	a.reportCA(k, 0)
	move, err := a.publisher().reportedCA(t.Context(), HostCAArgs{Server: "web1"})
	if err != nil {
		t.Fatalf("the checks of ca host: %v", err)
	}
	other := caMove(t)
	other.CA = k.Pub
	if err := a.moveCA(t, other); err != nil {
		t.Fatalf("the other device's move: %v", err)
	}
	policies := len(a.co.requests)
	a.admin.In = strings.NewReader("y\n")
	if err := a.publisher().PublishCAMove(t.Context(), move); !errors.Is(err, ErrCAKeyHeld) || len(a.co.requests) != policies {
		t.Errorf("the publish = %v with %d policies, want %v and none", err, len(a.co.requests)-policies, ErrCAKeyHeld)
	}
}

func TestTheWordsBeforeTheApprovalNameTheCAThatAMoveReplaces(t *testing.T) {
	t.Parallel()
	const other, hosted = "Your routine CA is on ca1 now. Once this publish is out ca1 signs nothing, and tilism ca uninstall ca1 removes its key.", "Your routine CA is tilism's hosted CA now."
	ca, relay := keyLineOf(t), keyLineOf(t)
	for _, tc := range []struct {
		name string
		head policydoc.Doc
		want string
	}{
		{name: "no CA", head: policydoc.Doc{}},
		{name: "the owner's CA on ca1", head: policydoc.Doc{RoutineCA: ca, RoutineCAOperator: names.OperatorCustomer, CAHost: policydoc.CAHost{Name: "ca1", RelayKey: relay}}, want: other},
		{name: "the owner's CA on web1", head: policydoc.Doc{RoutineCA: ca, RoutineCAOperator: names.OperatorCustomer, CAHost: policydoc.CAHost{Name: "web1", RelayKey: relay}}},
		{name: "the owner's CA with no host", head: policydoc.Doc{RoutineCA: ca, RoutineCAOperator: names.OperatorCustomer}},
		{name: "tilism's hosted CA", head: policydoc.Doc{RoutineCA: ca}, want: hosted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			p := Publisher{Admin: keys.Admin{Out: &out}}
			k := caKeysOf(t, hostreport.CustodyTPM)
			p.sayCAChoice(tc.head, CAMove{CA: k.Pub, Relay: k.RelayPub, Name: "web1"})
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if moved := lines[len(lines)-1]; (tc.want == "") != (len(lines) == 1) || (tc.want != "" && !strings.HasPrefix(moved, tc.want)) {
				t.Errorf("the words are %q, want the line %q after the first", out.String(), tc.want)
			}
		})
	}
}

const uninstallMarker = "tlmaccess-ca --uninstall"

func (a *addWorld) uninstallArgs(t *testing.T, yes bool) UninstallCAArgs {
	t.Helper()
	return UninstallCAArgs{Server: "web1", Yes: yes, Environ: os.Environ()}
}

func (a *addWorld) uninstallCA(t *testing.T, args UninstallCAArgs) error {
	t.Helper()
	return a.publisher().UninstallCA(t.Context(), args)
}

func caNamedWorld(t *testing.T) *addWorld {
	t.Helper()
	a := addedWorld(t)
	m := caMove(t)
	m.Name = "web1"
	if err := a.moveCA(t, m); err != nil {
		t.Fatalf("naming web1 as the CA: %v", err)
	}
	a.admin.In = strings.NewReader("y\n")
	a.out.Reset()
	return a
}

func TestCAUninstallMarksTheKeysThatItRemovesBeforeItsSSH(t *testing.T) {
	t.Parallel()
	a := caNamedWorld(t)
	head := a.headDoc(t)
	old := caKeysOf(t, hostreport.CustodyTPM)
	a.reportCA(old, 0)
	a.host.ScriptContaining(uninstallMarker, enroltest.Reply{Status: 1, Stderr: "sudo: a password is required\n"})
	if err := a.uninstallCA(t, a.uninstallArgs(t, true)); err == nil {
		t.Fatal("a removal that the host failed succeeded")
	}
	marked, err := caRemoved(a.paths.Owner, "web1")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, k := range marked {
		lines = append(lines, keyLine(k))
	}
	for _, want := range []string{head.RoutineCA, head.CAHost.RelayKey, keyLine(old.Pub), keyLine(old.RelayPub)} {
		if !slices.Contains(lines, want) {
			t.Errorf("the mark holds %q, want %q among them", lines, want)
		}
	}
	policies := len(a.co.requests)
	if err := a.hostCA(t, HostCAArgs{Server: "web1"}); !errors.Is(err, ErrCARemoved) || len(a.co.requests) != policies {
		t.Fatalf("ca host over the removed pair = %v with %d policies, want %v and none", err, len(a.co.requests)-policies, ErrCARemoved)
	}
	fresh := caKeysOf(t, hostreport.CustodyTPM)
	a.reportCA(fresh, 0)
	if err := a.hostCA(t, HostCAArgs{Server: "web1"}); err != nil {
		t.Fatalf("ca host over the new pair: %v\n%s", err, a.out)
	}
	if doc := a.headDoc(t); doc.RoutineCA != keyLine(fresh.Pub) {
		t.Errorf("the head names the CA %q, want the new pair's", doc.RoutineCA)
	}
}

func TestCAUninstallWithNoReportMarksTheHeadsKeysAndSaysWhatThatLeavesOpen(t *testing.T) {
	t.Parallel()
	a := caNamedWorld(t)
	head := a.headDoc(t)
	a.co.mu.Lock()
	a.co.reports = map[string]func(*hostreport.AppliedReport){"web1": nil}
	a.co.mu.Unlock()
	a.host.ScriptContaining(uninstallMarker, enroltest.Reply{})
	if err := a.uninstallCA(t, a.uninstallArgs(t, true)); err != nil {
		t.Fatalf("UninstallCA: %v\n%s", err, a.out)
	}
	if !strings.Contains(a.out.String(), "Couldn't read web1's latest report, so for the next 10 minutes tilism ca host web1 may not tell its removed key from its new one.") {
		t.Errorf("the run said\n%s\nwant the line on the report that it couldn't read", a.out)
	}
	marked, err := caRemoved(a.paths.Owner, "web1")
	if err != nil || len(marked) != 2 || keyLine(marked[0]) == keyLine(marked[1]) ||
		!slices.ContainsFunc(marked, func(k ssh.PublicKey) bool { return keyLine(k) == head.RoutineCA }) {
		t.Errorf("the mark holds %d keys (%v), want the head's CA key and relay key", len(marked), err)
	}
}

func TestARemovalMarkRefusesAFileThatIsNotItsKeysName(t *testing.T) {
	t.Parallel()
	owner := t.TempDir()
	ca, relay := caKeysOf(t, hostreport.CustodyTPM).Pub, caKeysOf(t, hostreport.CustodyTPM).RelayPub
	if err := markCARemoved(owner, "web1", ca, relay); err != nil {
		t.Fatal(err)
	}
	if marked, err := caRemoved(owner, "web1"); err != nil || len(marked) != 2 {
		t.Fatalf("a mark of 2 keys reads as %d keys (%v), want 2", len(marked), err)
	}
	if err := localstate.WriteFile(filepath.Join(caRemovedPath(owner, "web1"), caRemovedName(ca)), []byte(keyLine(relay)+"\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := caRemoved(owner, "web1"); err == nil {
		t.Error("a mark whose file holds another key than its name reads, want a refusal")
	}
}

func TestCAUninstallReachesOnlyAnAddedServer(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		world   func(t *testing.T) *addWorld
		args    func(h *UninstallCAArgs)
		wantErr error
		want    string
		usage   bool
	}{
		{name: "a name that is no host name", usage: true, want: "is not a host name", world: addedWorld, args: func(h *UninstallCAArgs) { h.Server = "Web 1" }},
		{name: "a server that the head names and this device did not add", wantErr: ErrCANotAdded, want: "tilism host add web1", world: func(t *testing.T) *addWorld {
			a := newAddWorld(t)
			a.co.keyHost(t, "web1")
			if _, err := a.publishFile(t, namedPolicy); err != nil {
				t.Fatalf("publishing a policy that names web1: %v", err)
			}
			return a
		}},
		{name: "a policy.yaml that no longer names the server", want: "names no host web1", world: func(t *testing.T) *addWorld {
			a := addedWorld(t)
			a.writePolicy(t, addPolicy)
			return a
		}},
		{name: "a stored head that has lapsed, which no ssh config can be written from and which only a republish renews", wantErr: policydoc.ErrExpired, want: republishAdvice, world: func(t *testing.T) *addWorld {
			a := addedWorld(t)
			a.later(2 * DefaultLife)
			return a
		}},
		{name: "a device that has stored no head, which a login brings", wantErr: ErrNoStoredHead, want: "Run tilism login", world: func(t *testing.T) *addWorld {
			a := addedWorld(t)
			if err := os.Remove(filepath.Join(a.paths.Owner, localstate.FollowerFile)); err != nil {
				t.Fatal(err)
			}
			return a
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := tc.world(t)
			a.host.ScriptContaining(uninstallMarker, enroltest.Reply{})
			args := a.uninstallArgs(t, true)
			if tc.args != nil {
				tc.args(&args)
			}
			seen := len(a.host.Seen())
			err := a.uninstallCA(t, args)
			var usage *UsageError
			switch {
			case err == nil:
				t.Fatal("UninstallCA succeeded")
			case tc.usage != errors.As(err, &usage), tc.wantErr != nil && !errors.Is(err, tc.wantErr), !strings.Contains(err.Error(), tc.want):
				t.Fatalf("UninstallCA = %v, want usage: %v, %v and text %q", err, tc.usage, tc.wantErr, tc.want)
			}
			if got := len(a.host.Seen()) - seen; got != 0 {
				t.Errorf("the host was connected to %d more times, want none: nothing runs as root for a refusal", got)
			}
		})
	}
}

func TestCAUninstallRemovesNothingWithoutAYes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		terminal bool
		answer   string
		want     string
		usage    bool
	}{
		{name: "no terminal and no --yes", answer: "y\n", want: "or add --yes", usage: true},
		{name: "an answer of n", terminal: true, answer: "n\n", want: "not removed"},
		{name: "no answer", terminal: true, answer: "", want: "not removed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := addedWorld(t)
			a.host.ScriptContaining(uninstallMarker, enroltest.Reply{})
			a.admin.Terminal, a.admin.In = tc.terminal, strings.NewReader(tc.answer)
			err := a.uninstallCA(t, a.uninstallArgs(t, false))
			var usage *UsageError
			if err == nil || !strings.Contains(err.Error(), tc.want) || tc.usage != errors.As(err, &usage) || tc.usage != errors.Is(err, ErrNeedsTerminal) {
				t.Fatalf("UninstallCA = %v, want usage and a terminal refusal: %v, and text %q", err, tc.usage, tc.want)
			}
			if got := a.uninstalls(); len(got) != 0 {
				t.Errorf("the host was asked to remove the CA %d times, want none", len(got))
			}
		})
	}
}

func (a *addWorld) uninstalls() []enroltest.Conn { return a.commandsWith(uninstallMarker) }

func TestCAUninstallSaysWhatRemovingTheCAStops(t *testing.T) {
	t.Parallel()
	const (
		cost   = "the CA's key for good, and agents get no routine certificates on any server until tilism ca host names a new CA"
		strong = "Removing it deletes " + cost
		mild   = "Your stored policy names no CA on web1, so removing it stops nothing that the policy uses."
		stale  = "Your policy still names its key, which nobody holds now."
		claim  = "Your policy names web1 as your routine CA"
		waits  = "A signed policy waits on this device. If it names web1's CA, run tilism change cancel before tilism publish sends it."
	)
	tests := []struct {
		name      string
		world     func(t *testing.T) *addWorld
		want, not []string
		key       bool
	}{
		{name: "a stored head that names the server", world: caNamedWorld, key: true, want: []string{claim, strong, stale, "If you think the key was stolen"}, not: []string{mild, waits}},
		{name: "a stored head that names another server", world: func(t *testing.T) *addWorld {
			a := addedWorld(t)
			if err := a.moveCA(t, caMove(t)); err != nil {
				t.Fatalf("naming ca1 as the CA: %v", err)
			}
			a.admin.In = strings.NewReader("y\n")
			return a
		}, want: []string{mild}, not: []string{strong, stale, waits}},
		{name: "a signed policy that waits", world: waitingPairWorld, want: []string{mild, waits}, not: []string{strong, stale}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := tc.world(t)
			a.out.Reset()
			a.host.ScriptContaining(uninstallMarker, enroltest.Reply{})
			if err := a.uninstallCA(t, a.uninstallArgs(t, false)); err != nil {
				t.Fatalf("UninstallCA: %v\n%s", err, a.out)
			}
			out := a.out.String()
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("the output lacks %q:\n%s", w, out)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(out, n) {
					t.Errorf("the output holds %q:\n%s", n, out)
				}
			}
			if tc.key {
				ca, err := names.KeyLine(a.headDoc(t).RoutineCA)
				if err != nil || !strings.Contains(out, "(key "+ssh.FingerprintSHA256(ca)+")") {
					t.Errorf("the output does not name the fingerprint of the head's CA key (%v):\n%s", err, out)
				}
			}
			if got := len(a.uninstalls()); got != 1 || !strings.Contains(out, "web1 has no routine CA now.") {
				t.Errorf("the host was asked to remove the CA %d times, and the output lacks the line that it is gone:\n%s", got, out)
			}
		})
	}
}

func TestCAUninstallARemovalThatFailsIsAnError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		reply   enroltest.Reply
		wantErr error
		want    string
	}{
		{name: "a sudo that needs a password", reply: enroltest.Reply{Status: 1, Stderr: "sudo: a password is required\n"}, want: "Running tilism ca uninstall web1 again finishes what it began"},
		{name: "an account that is not the CA's", reply: enroltest.Reply{Status: 5}, wantErr: enrol.ErrCAUserTaken, want: "Nothing was removed on web1, because tilism never deletes an account that it did not make"},
		{name: "no tlmaccess-ca on the server", reply: enroltest.Reply{Status: 127}, wantErr: enrol.ErrCAPlatform, want: "Nothing was removed on web1, because a CA runs only on a server that has Linux with systemd"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := addedWorld(t)
			a.host.ScriptContaining(uninstallMarker, tc.reply, enroltest.Reply{})
			err := a.uninstallCA(t, a.uninstallArgs(t, true))
			if err == nil || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "upgrade web1") || strings.Contains(a.out.String(), "has no routine CA now") {
				t.Fatalf("UninstallCA = %v with output %q, want %v, text %q and no line that the CA is gone", err, a.out, tc.wantErr, tc.want)
			}
			if err := a.uninstallCA(t, a.uninstallArgs(t, true)); err != nil || !strings.Contains(a.out.String(), "web1 has no routine CA now.") {
				t.Errorf("the run again = %v with output %q, want nil and the line that the CA is gone", err, a.out)
			}
		})
	}
}

func TestCAUninstallWritesNoSharedSSHFileAndRemovesItsPrivateDirectory(t *testing.T) {
	// Serial, because each row sets the process's TMPDIR with t.Setenv to see what the run leaves there.
	tests := []struct {
		name        string
		reply       enroltest.Reply
		prepare     func(t *testing.T, a *addWorld)
		asks, fails bool
	}{
		{name: "a removal that finishes"},
		{name: "a removal that the host fails", reply: enroltest.Reply{Status: 1, Stderr: "sudo: a password is required\n"}, fails: true},
		{name: "an answer of n", asks: true, fails: true, prepare: func(_ *testing.T, a *addWorld) {
			a.admin.Terminal, a.admin.In = true, strings.NewReader("n\n")
		}},
		{name: "a server with no block in the config", fails: true, prepare: func(t *testing.T, a *addWorld) {
			if err := os.WriteFile(filepath.Join(a.paths.Owner, sshconfig.HopsFile), []byte(`{"version":1,"hops":{"web1":["ghost"]}}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := addedWorld(t)
			a.host.ScriptContaining(uninstallMarker, tc.reply)
			if tc.prepare != nil {
				tc.prepare(t, a)
			}
			config := sshconfig.ConfigPath(a.paths.Owner)
			shared := map[string][]byte{config: []byte("# a newer login wrote this\n"), filepath.Join(filepath.Dir(config), "known_hosts"): []byte("web1 newer-pin\n")}
			if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
				t.Fatal(err)
			}
			for path, text := range shared {
				if err := os.WriteFile(path, text, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			scratch := t.TempDir()
			t.Setenv("TMPDIR", scratch)
			if err := a.uninstallCA(t, a.uninstallArgs(t, !tc.asks)); (err != nil) != tc.fails {
				t.Fatalf("UninstallCA = %v, want an error: %v\n%s", err, tc.fails, a.out)
			}
			for path, want := range shared {
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) { //nolint:gosec // G304: a file in the test's own temporary directory
					t.Errorf("%s is %q (%v), want it as it was: %q", path, got, err, want)
				}
			}
			if left, err := os.ReadDir(scratch); err != nil || len(left) != 0 {
				t.Errorf("the run's scratch directory holds %d entries (%v), want none", len(left), err)
			}
		})
	}
}

func TestCAUninstallNeedsNoLockNoVouchingPinAndWritesOnlyItsMark(t *testing.T) {
	t.Parallel()
	a := newAddWorld(t)
	a.admin.In = strings.NewReader("y\ny\n")
	var look *LookError
	if err := a.addNamed(t); !errors.As(err, &look) {
		t.Fatalf("host add with a first-use pin = %v, want the look that says the key is not confirmed", err)
	}
	a.host.ScriptContaining(uninstallMarker, enroltest.Reply{})
	held, err := localstate.LockMode(a.paths)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := held.Release(); err != nil {
			t.Error(err)
		}
	}()
	a.admin.Terminal = false
	hostsBefore, policyBefore, requests := a.hostsBytes(t), a.policyBytes(t), len(a.co.requests)
	if err := a.uninstallCA(t, a.uninstallArgs(t, true)); err != nil {
		t.Fatalf("UninstallCA: %v\n%s", err, a.out)
	}
	if !bytes.Equal(a.hostsBytes(t), hostsBefore) || !bytes.Equal(a.policyBytes(t), policyBefore) || len(a.co.requests) != requests || len(a.uninstalls()) != 1 {
		t.Errorf("the run changed hosts.json or policy.yaml, or published (%d requests, was %d), or asked the host %d times, want none and 1", len(a.co.requests), requests, len(a.uninstalls()))
	}
	if marked, err := caRemoved(a.paths.Owner, "web1"); err != nil || len(marked) != 0 {
		t.Errorf("the mark holds %d keys (%v), want none", len(marked), err)
	}
}
