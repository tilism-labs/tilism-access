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
	"github.com/tilism-labs/tilism-access/internal/client/policy"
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

func (a *addWorld) reportCA(k hostreport.CAKeys) {
	a.co.mu.Lock()
	defer a.co.mu.Unlock()
	if a.co.reports == nil {
		a.co.reports = map[string]func(*hostreport.AppliedReport){}
	}
	a.co.reports["web1"] = func(r *hostreport.AppliedReport) {
		r.SetCAKeys(k)
		r.TimeMark = r.TS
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

func caReportAt(t *testing.T, k hostreport.CAKeys, at time.Time) hostreport.AppliedReport {
	t.Helper()
	r := hostreport.AppliedReport{TS: uint64(at.Unix()), FetcherKey: keyLineOf(t)} //nolint:gosec // G115: the test's clock is far from 0
	r.SetCAKeys(k)
	return r
}

func TestCAOfReportHoldsTheReportToSteps2To6OfTheReportSpec(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	head := caHeadDoc(t, caMove(t))
	adminKey, err := names.KeyLine(head.AdminKeys.At(0).Key)
	if err != nil {
		t.Fatal(err)
	}
	tpm, file := caKeysOf(t, hostreport.CustodyTPM), caKeysOf(t, hostreport.CustodyFile)
	heldRelay, heldCA := caKeysOf(t, hostreport.CustodyTPM), caKeysOf(t, hostreport.CustodyFile)
	heldRelay.RelayPub, heldCA.Pub = adminKey, adminKey
	tests := []struct {
		name    string
		keys    hostreport.CAKeys
		age     time.Duration
		head    policydoc.Doc
		removed []ssh.PublicKey
		noTPM   bool
		wantErr error
		want    string
	}{
		{name: "a TPM key in a report of this minute", keys: tpm, head: head},
		{name: "a report exactly 10 minutes old", keys: tpm, head: head, age: 10 * time.Minute},
		{name: "a report exactly 10 minutes ahead", keys: tpm, head: head, age: -10 * time.Minute},
		{name: "a key in a file with --no-tpm", keys: file, head: head, noTPM: true},
		{name: "a TPM key with --no-tpm", keys: tpm, head: head, noTPM: true},
		{name: "a report more than 10 minutes old", keys: tpm, head: head, age: 10*time.Minute + time.Second, wantErr: ErrOldReport, want: "hasn't reported in the last 10 minutes"},
		{name: "a report more than 10 minutes ahead", keys: tpm, head: head, age: -10*time.Minute - time.Second, wantErr: ErrOldReport},
		{name: "a report with no routine CA key", head: head, wantErr: ErrCAKey, want: "It makes one on its next run"},
		{name: "a report whose relay key the removal mark holds", keys: tpm, head: head, removed: []ssh.PublicKey{tpm.RelayPub}, wantErr: ErrCARemoved},
		{name: "a report whose CA key the removal mark holds", keys: tpm, head: head, removed: []ssh.PublicKey{tpm.Pub}, wantErr: ErrCARemoved},
		{name: "a report whose relay key is a key of the head", keys: heldRelay, head: head, wantErr: ErrCAKeyHeld},
		{name: "a report whose CA key is a key of the head", keys: heldCA, head: head, noTPM: true, wantErr: ErrCAKeyHeld},
		{name: "a report whose pair the head names on another server", keys: tpm, head: withCA(head, CAMove{CA: tpm.Pub, Relay: tpm.RelayPub, Name: "ca1"}), wantErr: ErrCAKeyHeld},
		{name: "a report whose pair the head names on this server", keys: tpm, head: withCA(head, CAMove{CA: tpm.Pub, Relay: tpm.RelayPub, Name: "web1"}), wantErr: ErrCAUnchanged},
		{name: "a key in a file and no --no-tpm", keys: file, head: head, wantErr: ErrCACustody, want: "Run it again with --no-tpm"},
		{name: "a report that is old and has no key", head: head, age: 11 * time.Minute, wantErr: ErrOldReport},
		{name: "a key that the removal mark and the head both hold is the removal's refusal", keys: heldRelay, head: head, removed: []ssh.PublicKey{heldRelay.RelayPub}, wantErr: ErrCARemoved},
		{name: "a key in a file that the head holds is the head's refusal, not the custody's", keys: heldCA, head: head, wantErr: ErrCAKeyHeld},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			report := caReportAt(t, tc.keys, now.Add(-tc.age))
			got, err := caOfReport(HostCAArgs{Server: "web1", NoTPM: tc.noTPM}, tc.head, report, tc.removed, now)
			switch {
			case !errors.Is(err, tc.wantErr), tc.want != "" && !strings.Contains(err.Error(), tc.want):
				t.Fatalf("caOfReport = %v, want %v with text %q", err, tc.wantErr, tc.want)
			case err != nil:
				return
			case keyLine(got.CA) != keyLine(tc.keys.Pub) || keyLine(got.Relay) != keyLine(tc.keys.RelayPub) || got.Name != "web1":
				t.Errorf("caOfReport made the move %+v, want the report's pair on web1", got)
			}
		})
	}
}

func TestCheckCAServerNamesOnlyAServerThatThisDeviceAddedAndThePolicyNames(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		server    string
		pin       hosts.Pin
		policy    string
		mustVouch bool
		wantErr   error
		usage     bool
		want      string
	}{
		{name: "a server added with a known_hosts pin", server: "web1", pin: hosts.PinKnownHosts, policy: namedPolicy, mustVouch: true},
		{name: "a name that is no host name", server: "Web 1", pin: hosts.PinKnownHosts, policy: namedPolicy, usage: true, want: "is not a host name"},
		{name: "a server with no record", server: "web1", policy: namedPolicy, wantErr: ErrCANotAdded, want: "tilism host add web1"},
		{name: "a first-use pin where the server's words are trusted", server: "web1", pin: hosts.PinFirstUse, policy: namedPolicy, mustVouch: true, wantErr: ErrCAPinUnconfirmed},
		{name: "a first-use pin where nothing of the server is trusted", server: "web1", pin: hosts.PinFirstUse, policy: namedPolicy},
		{name: "a policy.yaml that no longer names the server", server: "web1", pin: hosts.PinKnownHosts, policy: addPolicy, mustVouch: true, want: "names no host web1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			owner := t.TempDir()
			if tc.pin != "" {
				store := hosts.Hosts{"web1": {Key: keyLineOf(t), ReportKey: keyLineOf(t), Pin: tc.pin, EnrolledAt: 1}}
				if err := hosts.Save(owner, store); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(owner, policy.FileName), []byte(tc.policy), 0o600); err != nil {
				t.Fatal(err)
			}
			err := checkCAServer(localstate.Paths{Owner: owner}, tc.server, tc.mustVouch)
			var usage *UsageError
			switch {
			case tc.want == "" && tc.wantErr == nil && !tc.usage:
				if err != nil {
					t.Errorf("checkCAServer = %v, want none", err)
				}
			case err == nil:
				t.Error("checkCAServer succeeded")
			case tc.usage != errors.As(err, &usage), tc.wantErr != nil && !errors.Is(err, tc.wantErr), !strings.Contains(err.Error(), tc.want):
				t.Errorf("checkCAServer = %v, want usage: %v, %v and text %q", err, tc.usage, tc.wantErr, tc.want)
			}
		})
	}
}

// TestTheCAVerbsRefuseABadNameAndNoTerminalBeforeTheyTouchAnyState uses a publisher whose Getenv names no config directory, so
// that any read of its state fails with ErrNoConfigDir, which no row wants.
func TestTheCAVerbsRefuseABadNameAndNoTerminalBeforeTheyTouchAnyState(t *testing.T) {
	t.Parallel()
	p := Publisher{Life: DefaultLife, Admin: keys.Admin{Getenv: func(string) string { return "" }}}
	tests := []struct {
		name    string
		run     func() error
		usage   bool
		wantErr error
		want    string
	}{
		{name: "ca host with a name that is no host name", run: func() error { return p.HostCA(t.Context(), HostCAArgs{Server: "Web 1"}) }, usage: true, want: "is not a host name"},
		{name: "ca host with no terminal", run: func() error { return p.HostCA(t.Context(), HostCAArgs{Server: "web1"}) }, wantErr: ErrNeedsTerminal, want: "Run tilism ca host web1 in one"},
		{name: "ca host with no terminal and --no-tpm", run: func() error { return p.HostCA(t.Context(), HostCAArgs{Server: "web1", NoTPM: true}) }, wantErr: ErrNeedsTerminal, want: "Run tilism ca host web1 --no-tpm in one"},
		{name: "ca uninstall with a name that is no host name", run: func() error { return p.UninstallCA(t.Context(), UninstallCAArgs{Server: "Web 1", Yes: true}) }, usage: true, want: "is not a host name"},
		{name: "ca uninstall with no terminal and no --yes", run: func() error { return p.UninstallCA(t.Context(), UninstallCAArgs{Server: "web1"}) }, usage: true, wantErr: ErrNeedsTerminal, want: "or add --yes"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.run()
			var usage *UsageError
			if err == nil || tc.usage != errors.As(err, &usage) || tc.wantErr != nil && !errors.Is(err, tc.wantErr) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("the verb = %v, want usage: %v, %v and text %q", err, tc.usage, tc.wantErr, tc.want)
			}
		})
	}
}

func TestCAHostRefusesBeforeItPublishes(t *testing.T) {
	t.Parallel()
	tpm := func(t *testing.T, a *addWorld) { a.reportCA(caKeysOf(t, hostreport.CustodyTPM)) }
	tests := []struct {
		name    string
		world   func(t *testing.T) *addWorld
		report  func(t *testing.T, a *addWorld)
		wantErr error
		want    string
	}{
		{name: "a record that the head does not name", wantErr: ErrNotHeadHost, world: func(t *testing.T) *addWorld {
			a := newAddWorld(t)
			a.saveStore(t, hosts.Hosts{"web1": {Key: a.hostKeyLine(), ReportKey: keyLineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}})
			return a
		}},
		{name: "a pin that nothing but an answer vouched for", wantErr: ErrCAPinUnconfirmed, world: func(t *testing.T) *addWorld {
			a := newAddWorld(t)
			a.admin.In = strings.NewReader("\ny\n")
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
		{name: "a key in a file and no --no-tpm", wantErr: ErrCACustody, want: "Run it again with --no-tpm", world: addedWorld,
			report: func(t *testing.T, a *addWorld) { a.reportCA(caKeysOf(t, hostreport.CustodyFile)) }},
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
			seen, policies := len(a.host.Seen()), len(a.co.requests)
			err := a.hostCA(t, HostCAArgs{Server: "web1"})
			switch {
			case err == nil:
				t.Fatal("HostCA succeeded")
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr), !strings.Contains(err.Error(), tc.want):
				t.Fatalf("HostCA = %v, want %v and text %q", err, tc.wantErr, tc.want)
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
			a.reportCA(k)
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

func TestCAHostAppPublishesInTheHelpersApprovalWithNoTerminal(t *testing.T) {
	t.Parallel()
	a := addedWorld(t)
	a.reportCA(caKeysOf(t, hostreport.CustodyTPM))
	a.admin.Terminal = false
	approvals := t.TempDir()
	a.helper.set(t, signertest.StateEnv, approvals)
	args := HostCAArgs{Server: "web1"}
	policies := len(a.co.requests)
	if err := a.hostCA(t, args); !errors.Is(err, ErrNeedsTerminal) || len(a.co.requests) != policies {
		t.Fatalf("the terminal's form = %v with %d policies more, want %v and none", err, len(a.co.requests)-policies, ErrNeedsTerminal)
	}
	head, err := a.publisher().HostCAApp(t.Context(), args)
	if want := a.state(t).Head; err != nil || head == nil || want == nil || *head != *want || len(a.co.requests) != policies+1 {
		t.Fatalf("HostCAApp = %+v, %v with %d policies more, want the head %+v and 1 policy", head, err, len(a.co.requests)-policies, want)
	}
	if got, err := signertest.Approvals(approvals); err != nil || !slices.Equal(got, []string{"sign-host-certs"}) {
		t.Errorf("the owner was asked %v (%v), want 1 approval of sign-host-certs", got, err)
	}
	if head, err := a.publisher().HostCAApp(t.Context(), args); !errors.Is(err, ErrCAUnchanged) || head != nil || len(a.co.requests) != policies+1 {
		t.Errorf("the run again = %+v, %v with %d policies, want %v, no head and no policy", head, err, len(a.co.requests), ErrCAUnchanged)
	}
}

func TestCAHostHoldsTheReportToTheHeadThatItsPublishFollows(t *testing.T) {
	t.Parallel()
	a := addedWorld(t)
	k := caKeysOf(t, hostreport.CustodyTPM)
	a.reportCA(k)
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
	if _, err := a.publisher().PublishCAMove(t.Context(), move); !errors.Is(err, ErrCAKeyHeld) || len(a.co.requests) != policies {
		t.Errorf("the publish = %v with %d policies, want %v and none", err, len(a.co.requests)-policies, ErrCAKeyHeld)
	}
}

func TestTheWordsBeforeTheApprovalNameTheCAThatAMoveReplaces(t *testing.T) {
	t.Parallel()
	const other, hosted = "Your routine CA is on ca1 now. Once this publish is out ca1 signs nothing, and tilism ca uninstall ca1 removes its key.", "Your routine CA is Tilism Access's hosted CA now."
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
		{name: "Tilism Access's hosted CA", head: policydoc.Doc{RoutineCA: ca}, want: hosted},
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
	a.reportCA(old)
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
	a.reportCA(fresh)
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

func TestStoredCAIsTheHeadsPairOnlyOnTheServerThatItNames(t *testing.T) {
	t.Parallel()
	web1 := CAMove{CA: caMove(t).CA, Relay: caMove(t).Relay, Name: "web1"}
	named := caHeadDoc(t, web1)
	tests := []struct {
		name string
		head policydoc.Doc
		want []ssh.PublicKey
		says string
	}{
		{name: "a head that names the server", head: named, want: []ssh.PublicKey{web1.CA, web1.Relay}},
		{name: "a head that names another server", head: withCA(named, caMove(t))},
		{name: "a head with no CA", head: policydoc.Doc{}},
		{name: "a head whose CA key does not read", head: func() policydoc.Doc { d := named; d.RoutineCA = "not a key"; return d }(), says: "the routine CA of the stored policy"},
		{name: "a head whose relay key does not read", head: func() policydoc.Doc { d := named; d.CAHost.RelayKey = "not a key"; return d }(), says: "the relay key of the stored policy"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := storedCA(tc.head, "web1")
			if (err != nil) != (tc.says != "") || err != nil && !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("storedCA = %v, want an error with %q", err, tc.says)
			}
			var gotLines, wantLines []string
			for _, k := range got {
				gotLines = append(gotLines, keyLine(k))
			}
			for _, k := range tc.want {
				wantLines = append(wantLines, keyLine(k))
			}
			if !slices.Equal(gotLines, wantLines) {
				t.Errorf("storedCA = %v, want %v", gotLines, wantLines)
			}
		})
	}
}

func TestCAUninstallReachesOnlyAnAddedServer(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		world   func(t *testing.T) *addWorld
		wantErr error
		want    string
	}{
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
			seen := len(a.host.Seen())
			err := a.uninstallCA(t, a.uninstallArgs(t, true))
			switch {
			case err == nil:
				t.Fatal("UninstallCA succeeded")
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr), !strings.Contains(err.Error(), tc.want):
				t.Fatalf("UninstallCA = %v, want %v and text %q", err, tc.wantErr, tc.want)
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
		name   string
		answer string
	}{
		{name: "an answer of n", answer: "n\n"},
		{name: "no answer", answer: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := addedWorld(t)
			a.host.ScriptContaining(uninstallMarker, enroltest.Reply{})
			a.admin.Terminal, a.admin.In = true, strings.NewReader(tc.answer)
			var usage *UsageError
			if err := a.uninstallCA(t, a.uninstallArgs(t, false)); err == nil || !strings.Contains(err.Error(), "not removed") || errors.As(err, &usage) {
				t.Fatalf("UninstallCA = %v, want an error that says that it is not removed and is no usage error", err)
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
		{name: "an account that is not the CA's", reply: enroltest.Reply{Status: 5}, wantErr: enrol.ErrCAUserTaken, want: "Nothing was removed on web1, because Tilism Access never deletes an account that it did not make"},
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
	a.admin.In = strings.NewReader("\ny\n")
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
