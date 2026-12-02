package publish

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/cahost"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// caMarker is in the command that installs the CA and also in `tlmaccess-ca --installed`, which host remove sends, so a
// script that answers the marker answers that check too.
const caMarker = "tlmaccess-ca --install"

func addedWorld(t *testing.T) *addWorld {
	t.Helper()
	return addedWorldWith(t)
}

func addedWorldWith(t *testing.T, opts ...worldOption) *addWorld {
	t.Helper()
	a := newAddWorld(t, opts...)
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

func newCAKeys(t *testing.T, custody string) (ca, relay string, reply enroltest.Reply) {
	t.Helper()
	if custody == cacmd.CustodyTPM {
		ca = lineOf(p256Signer(t).PublicKey())
	} else {
		_, ca = ed25519Signer(t)
	}
	_, relay = ed25519Signer(t)
	var out bytes.Buffer
	if err := json.NewEncoder(&out).Encode(cacmd.Keys{CA: ca, Relay: relay}); err != nil {
		t.Fatal(err)
	}
	return ca, relay, enroltest.Reply{Text: out.String()}
}

func (a *addWorld) caArgs(t *testing.T) HostCAArgs {
	t.Helper()
	return HostCAArgs{Server: "web1", Environ: os.Environ()}
}

func (a *addWorld) hostCA(t *testing.T, args HostCAArgs) error {
	t.Helper()
	return a.publisher().HostCA(t.Context(), args)
}

func (a *addWorld) installs() []enroltest.Conn { return a.commandsWith(caMarker) }

func (a *addWorld) commandsWith(marker string) []enroltest.Conn {
	var out []enroltest.Conn
	for _, c := range a.host.Seen() {
		if strings.Contains(c.Command, marker) {
			out = append(out, c)
		}
	}
	return out
}

func TestCAHostReachesOnlyAnAddedServerWithAPinThatVouches(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		world   func(t *testing.T) *addWorld
		args    func(a *addWorld, h *HostCAArgs)
		wantErr error
		want    string
		usage   bool
	}{
		{name: "a name that is no host name", usage: true, want: "is not a host name", world: addedWorld,
			args: func(_ *addWorld, h *HostCAArgs) { h.Server = "Web 1" }},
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
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := tc.world(t)
			_, _, reply := newCAKeys(t, cacmd.CustodyTPM)
			a.host.ScriptContaining(caMarker, reply)
			args := a.caArgs(t)
			if tc.args != nil {
				tc.args(a, &args)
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
				t.Errorf("the host was connected to %d more times and the coordinator took %d policies, want none: nothing runs as root for a refusal", got, len(a.co.requests)-policies)
			}
		})
	}
}

// TestCAHostRunsNoSSHUnderTheOwnerLock has the host try the owner lock on each command, which only a run that holds it would
// meet busy, and checks that the host was asked to install, so that a run that never reached it cannot pass.
func TestCAHostRunsNoSSHUnderTheOwnerLock(t *testing.T) {
	t.Parallel()
	a := addedWorld(t)
	_, _, reply := newCAKeys(t, cacmd.CustodyTPM)
	a.host.ScriptContaining(caMarker, reply)
	var mu sync.Mutex
	var busy []string
	a.host.OnCommand(func(command string) {
		err := a.admin.LockedState(func(localstate.Paths, *keys.State) error { return nil })
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			busy = append(busy, fmt.Sprintf("%q met %v", command, err))
		}
	})
	if err := a.hostCA(t, a.caArgs(t)); err != nil {
		t.Fatalf("HostCA: %v\n%s", err, a.out)
	}
	if mu.Lock(); len(a.installs()) != 1 || len(busy) != 0 {
		t.Errorf("the host was asked to install the CA %d times, and the owner lock was held when it was asked: %q", len(a.installs()), busy)
	}
	mu.Unlock()
}

func TestCAHostPublishesTheKeysThisRunInstalled(t *testing.T) {
	t.Parallel()
	a := addedWorld(t)
	ca, relay, reply := newCAKeys(t, cacmd.CustodyTPM)
	a.host.ScriptContaining(caMarker, reply)
	seen, asked := len(a.host.Seen()), len(a.asked(t))
	if err := a.hostCA(t, a.caArgs(t)); err != nil {
		t.Fatalf("HostCA: %v\n%s", err, a.out)
	}
	if got := len(a.host.Seen()) - seen; got != 1 || len(a.installs()) != 1 {
		t.Errorf("the host saw %d connections, %d of them to install the CA, want 1 of each", got, len(a.installs()))
	}
	asks := a.asked(t)
	if got := len(asks) - asked; got != 2 || !slices.Contains(asks, "sign-host-certs") || strings.Contains(a.out.String(), "Sign and publish this?") {
		t.Errorf("the helper was asked %d times and the terminal asked = %v, want its 2 signing calls and no question at the terminal", got, strings.Contains(a.out.String(), "Sign and publish this?"))
	}
	doc := a.headDoc(t)
	if doc.RoutineCA != ca || doc.CAHost.Name != "web1" || doc.CAHost.RelayKey != relay {
		t.Errorf("the head names the CA %q at %q with the relay key %q, want %q at web1 with %q", doc.RoutineCA, doc.CAHost.Name, doc.CAHost.RelayKey, ca, relay)
	}
	for _, s := range []string{"Signing this makes web1 your routine CA (key SHA256:", "web1 is now your routine CA."} {
		if !strings.Contains(a.out.String(), s) {
			t.Errorf("the output lacks %q:\n%s", s, a.out)
		}
	}
}

func TestTheCASpecIsTheVerifiedHeadsAndOneCahostReads(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		noTPM   bool
		custody string
		caPin   bool
	}{
		{"the TPM by default", false, cacmd.CustodyTPM, false},
		{"a file with --no-tpm", true, cacmd.CustodyFile, false},
		{"a ca-sha256 pin, with the head's root", false, cacmd.CustodyTPM, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var opts []worldOption
			wantRoot := ""
			if tc.caPin {
				opt, root := caCoordinator(t)
				opts, wantRoot = []worldOption{opt}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))
			}
			a := addedWorldWith(t, opts...)
			_, _, reply := newCAKeys(t, tc.custody)
			a.host.ScriptContaining(caMarker, reply)
			want, err := a.publisher().CASetup(t.Context(), "web1")
			if err != nil {
				t.Fatalf("CASetup: %v", err)
			}
			args := a.caArgs(t)
			args.NoTPM = tc.noTPM
			if err := a.hostCA(t, args); err != nil {
				t.Fatalf("HostCA: %v\n%s", err, a.out)
			}
			spec := readSpec(t, a.installs()[0])
			if spec.Custody != tc.custody {
				t.Errorf("the custody is %q, want %q", spec.Custody, tc.custody)
			}
			if spec.Tenant != tenant || spec.CoordinatorURL != a.co.service.URL() || spec.CoordinatorPin != a.co.service.Pin().String() || spec.CoordinatorRoot != wantRoot {
				t.Errorf("the spec names the tenant %q at %q pinned %q with the root %q, want this device's, %q at %q and the root %q", spec.Tenant, spec.CoordinatorURL, spec.CoordinatorPin, spec.CoordinatorRoot, tenant, a.co.service.URL(), wantRoot)
			}
			if !reflect.DeepEqual(spec.Anchor, want.Anchor) {
				t.Errorf("the anchor is %+v, want the head's, %+v", spec.Anchor, want.Anchor)
			}
		})
	}
	t.Run("a run again after the policy names the CA", func(t *testing.T) {
		t.Parallel()
		a := addedWorld(t)
		_, _, reply := newCAKeys(t, cacmd.CustodyTPM)
		a.host.ScriptContaining(caMarker, reply)
		if err := a.hostCA(t, a.caArgs(t)); err != nil {
			t.Fatalf("the first HostCA: %v\n%s", err, a.out)
		}
		a.admin.In = strings.NewReader("y\n")
		a.out.Reset()
		if err := a.hostCA(t, a.caArgs(t)); err != nil || !strings.Contains(a.out.String(), "web1 is already your routine CA.") {
			t.Fatalf("the second HostCA = %v, want nil and a line that says that web1 is already the CA:\n%s", err, a.out)
		}
		first, second := readSpec(t, a.installs()[0]), readSpec(t, a.installs()[1])
		if second.Anchor.Version != first.Anchor.Version+1 || second.Anchor.Hash == first.Anchor.Hash {
			t.Errorf("the second run sent the anchor of version %d, want the head that it followed then, version %d", second.Anchor.Version, first.Anchor.Version+1)
		}
	})
}

func readSpec(t *testing.T, conn enroltest.Conn) cahost.Spec {
	t.Helper()
	spec, err := cahost.ReadSpec(bytes.NewReader(conn.Stdin))
	if err != nil {
		t.Fatalf("cahost refuses the spec that the host was sent: %v\n%s", err, conn.Stdin)
	}
	cfg := cacmd.Config{CoordinatorURL: spec.CoordinatorURL, CoordinatorPin: spec.CoordinatorPin, CoordinatorRoot: spec.CoordinatorRoot,
		Tenant: spec.Tenant, KeyCustody: spec.Custody, CAKeyFile: "/ca.key", RelayKeyFile: "/relay.key", StateDir: "/state"}
	if err := cfg.Validate(); err != nil {
		t.Errorf("cacmd refuses the config that the spec makes: %v", err)
	}
	if err := policydoc.CheckAnchor(spec.Anchor); err != nil {
		t.Errorf("the anchor of the spec is refused: %v", err)
	}
	return spec
}

func TestCAHostAfterTheInstallSaysSoAndARerunFinishesIt(t *testing.T) {
	t.Parallel()
	// The lead says "may run" for every row, because a sudo that needs a password fails after the install began and ran nothing.
	const lead = "web1 may run the routine CA, and your policy doesn't name it yet"
	tests := []struct {
		name    string
		first   *enroltest.Reply
		noTPM   bool
		prepare func(t *testing.T, a *addWorld) (repair func())
		wantErr error
		want    string
		look    bool
		refused bool
	}{
		{name: "a policy.yaml with a role that is not published", wantErr: ErrCAMoveDiffers, prepare: func(t *testing.T, a *addWorld) func() {
			good := a.policyBytes(t)
			a.writePolicy(t, string(good)+"roles:\n  deploy: {account: deploy}\n")
			return func() { a.writePolicy(t, string(good)) }
		}},
		{name: "a move that was signed and could not be sent", want: "The signed move is kept, and tilism publish sends it", prepare: func(t *testing.T, a *addWorld) func() {
			a.co.downPublish.Store(true)
			return func() {
				a.co.downPublish.Store(false)
				if err := a.publish(t); err != nil {
					t.Fatalf("tilism publish did not send the kept move: %v", err)
				}
			}
		}},
		{name: "a confirm that is declined", want: "not confirmed", prepare: func(t *testing.T, a *addWorld) func() {
			a.helper.withoutBatches(t)
			a.admin.In = strings.NewReader("n\n")
			return func() {}
		}},
		{name: "a lock that is busy when the host answers", look: true, want: "tilism ca host web1", prepare: func(t *testing.T, a *addWorld) func() {
			var mu sync.Mutex
			var held *localstate.ModeLock
			a.host.OnCommand(func(command string) {
				mu.Lock()
				defer mu.Unlock()
				if !strings.Contains(command, caMarker) || held != nil {
					return
				}
				var err error
				if held, err = localstate.LockMode(a.paths); err != nil {
					t.Error(err)
				}
			})
			return func() {
				mu.Lock()
				defer mu.Unlock()
				if err := held.Release(); err != nil {
					t.Error(err)
				}
			}
		}},
		{name: "an answer that is lost", wantErr: enrol.ErrCAAnswer, first: &enroltest.Reply{}},
		{name: "an answer that is lost, under --no-tpm", noTPM: true, wantErr: enrol.ErrCAAnswer, want: "Run tilism ca host web1 --no-tpm again", first: &enroltest.Reply{}},
		{name: "a sudo that needs a password", want: "a password is required", first: &enroltest.Reply{Status: 1, Stderr: "sudo: a password is required\n"}},
		{name: "a server that lost a key, which says so before it writes", wantErr: enrol.ErrCAKeyLost, want: "tilism ca uninstall web1 and then tilism ca host web1", refused: true,
			first: &enroltest.Reply{Status: 6, Stderr: "config in place\n"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := addedWorld(t)
			custody := cacmd.CustodyTPM
			if tc.noTPM {
				custody = cacmd.CustodyFile
			}
			ca, _, reply := newCAKeys(t, custody)
			if tc.first != nil {
				a.host.ScriptContaining(caMarker, *tc.first, reply)
			} else {
				a.host.ScriptContaining(caMarker, reply)
			}
			repair := func() {}
			if tc.prepare != nil {
				repair = tc.prepare(t, a)
			}
			policies := len(a.co.requests)
			args := a.caArgs(t)
			args.NoTPM = tc.noTPM
			err := a.hostCA(t, args)
			var look *LookError
			switch {
			case err == nil:
				t.Fatal("HostCA succeeded")
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr), !strings.Contains(err.Error(), tc.want), tc.look != errors.As(err, &look):
				t.Fatalf("HostCA = %v, want %v, text %q and look %v", err, tc.wantErr, tc.want, tc.look)
			case errors.Is(err, localstate.ErrBusy), strings.Contains(err.Error(), lead) == tc.refused:
				t.Fatalf("HostCA = %v, want no busy lock, and a text that holds %q: %v", err, lead, !tc.refused)
			}
			if len(a.co.requests) != policies {
				t.Errorf("the coordinator took %d policies of a run that failed", len(a.co.requests)-policies)
			}
			repair()
			a.admin.In = strings.NewReader("y\n")
			if err := a.hostCA(t, args); err != nil {
				t.Fatalf("the run again: %v\n%s", err, a.out)
			}
			if doc := a.headDoc(t); doc.RoutineCA != ca || doc.CAHost.Name != "web1" {
				t.Errorf("the head names the CA %q at %q after the run again, want the keys of the host's answer, %q at web1", doc.RoutineCA, doc.CAHost.Name, ca)
			}
		})
	}
}

func TestCAHostTellsWhatMovingTheCADoesToTheServerThatHasIt(t *testing.T) {
	t.Parallel()
	const line = "Your routine CA is on ca1 now."
	for _, held := range []bool{true, false} {
		t.Run(fmt.Sprintf("another machine is the CA: %v", held), func(t *testing.T) {
			t.Parallel()
			a := addedWorld(t)
			_, _, reply := newCAKeys(t, cacmd.CustodyTPM)
			a.host.ScriptContaining(caMarker, reply)
			if held {
				if err := a.moveCA(t, caMove(t)); err != nil {
					t.Fatalf("the first move: %v", err)
				}
				a.admin.In = strings.NewReader("y\n")
				a.out.Reset()
			}
			if err := a.hostCA(t, a.caArgs(t)); err != nil {
				t.Fatalf("HostCA: %v\n%s", err, a.out)
			}
			if got := strings.Contains(a.out.String(), line) && strings.Contains(a.out.String(), "tilism ca uninstall ca1"); got != held {
				t.Errorf("the output says that ca1 is the CA now and how to remove it: %v, want %v:\n%s", got, held, a.out)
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

func TestCAUninstallNeedsNoLockNoVouchingPinAndWritesNothing(t *testing.T) {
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
}
