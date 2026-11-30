package publish

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

const (
	joinURL        = "https://coordinator.example.test"
	joinInviteID   = "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f"
	joinAnchorHash = "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658"
)

var joinPin = "sha256:" + strings.Repeat("a", 64)

func deviceTokenText(secret, hash string) string {
	return strings.Join([]string{"tlmaccess-device-v1", "desktop", tenant, joinURL, joinPin, joinInviteID,
		strings.Repeat("b4", 32), strings.Repeat(secret, 32), "7", hash}, " ")
}

var (
	joinToken           = deviceTokenText("01", joinAnchorHash)
	joinTokenOtherHash  = deviceTokenText("01", "sha256:"+strings.Repeat("c", 64))
	joinTokenOtherWords = deviceTokenText("02", joinAnchorHash)
)

type joinRig struct {
	paths     localstate.Paths
	in        machine.SetupInput
	publisher Publisher
	file      string
	pubFile   string
	inCall    bool
	admin     *signerHelper
	read      *signerHelper
	stateDir  string
	app       *joinApp
}

func newJoinRig(t *testing.T, inCall bool) *joinRig {
	t.Helper()
	dir := t.TempDir()
	paths, err := localstate.Resolve(func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	lock, err := localstate.LockMode(paths)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Release() })
	r := &joinRig{paths: paths, file: filepath.Join(dir, "token"), inCall: inCall}
	r.writeFile(t, joinToken)
	admin := keys.New(func(string) string { return "" })
	admin.Out, admin.Err = &bytes.Buffer{}, &bytes.Buffer{}
	r.publisher = Publisher{Admin: admin}
	r.in = machine.SetupInput{Lock: lock, Paths: paths, JSON: true, DeviceJoin: &machine.DeviceJoinFlags{File: r.file, WaitS: machine.DefaultWaitS},
		Confirmed: machine.ConfirmedAccount{Tenant: tenant, URL: joinURL, Pin: joinPin}}
	if inCall {
		r.app = &joinApp{follow: unknownCommand("follow"), readToken: unknownCommand("read-token")}
		r.in.Owner = machine.OwnerKey{App: true}
		return r
	}
	r.admin = newSignerHelper(t, filepath.Join(dir, "admin"))
	r.stateDir = filepath.Join(dir, "admin-state")
	if err := os.Mkdir(r.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	r.admin.set(t, signertest.StateEnv, r.stateDir)
	r.admin.set(t, signertest.TokenEnv, joinToken)
	r.read = newSignerHelper(t, filepath.Join(dir, "read"))
	r.read.set(t, signertest.FaultEnv, signertest.FaultOtherPub)
	r.pubFile = filepath.Join(dir, "admin.pub")
	r.writePub(t, signertest.PublicKey())
	r.in.Owner = machine.OwnerKey{SignerCmd: strings.Join(r.admin.cmd(), " "), ReadSignerCmd: strings.Join(r.read.cmd(), " "), Pub: r.pubFile}
	return r
}

func (r *joinRig) writeFile(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(r.file, []byte(text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (r *joinRig) writePub(t *testing.T, pub ssh.PublicKey) {
	t.Helper()
	if err := os.WriteFile(r.pubFile, ssh.MarshalAuthorizedKey(pub), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (r *joinRig) start(t *testing.T) (deviceJoinStart, error) {
	t.Helper()
	ctx := t.Context()
	if r.inCall {
		ctx = signer.WithCallbacks(ctx, r.app.sign, signertest.Check)
	}
	start, err := r.publisher.startDeviceJoin(ctx, r.in)
	if err == nil {
		start.close()
	}
	return start, err
}

func (r *joinRig) signerCalls(t *testing.T) []string {
	t.Helper()
	if r.inCall {
		return r.app.asked
	}
	return (&world{helper: r.admin}).helperCalls(t)
}

func (r *joinRig) readCalls(t *testing.T) []string {
	t.Helper()
	return (&world{helper: r.read}).helperCalls(t)
}

func testKey(t *testing.T, label string) ssh.PublicKey {
	t.Helper()
	pub, err := ssh.NewPublicKey(&signertest.Key(label).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func (r *joinRig) writeRecord(t *testing.T, inviteID string) {
	t.Helper()
	rec := join.DeviceJoinRecord{Tenant: tenant, URL: joinURL, Pin: joinPin, InviteID: inviteID, Label: "desktop", AnchorVersion: 7, AnchorHash: joinAnchorHash, SignerFollows: true}
	if err := join.WriteDeviceJoin(r.paths.Owner, rec); err != nil {
		t.Fatal(err)
	}
}

type joinApp struct {
	follow, readToken helperAnswer
	sealPub           *helperAnswer
	asked             []string
}

type helperAnswer struct {
	stdout, stderr string
	status         int
}

func scriptedLine(stdout string) helperAnswer { return helperAnswer{stdout: stdout + "\n"} }
func unknownCommand(sub string) helperAnswer {
	return helperAnswer{stderr: "unknown command " + sub + "\n", status: 2}
}

func (a *joinApp) sign(argv []string, stdin []byte) (stdout, stderr []byte, status int, err error) {
	role, args := argv[1], argv[2:]
	a.asked = append(a.asked, role+" "+args[0])
	var scripted *helperAnswer
	switch {
	case role == "admin" && args[0] == "follow":
		scripted = &a.follow
	case role == "admin" && args[0] == "read-token":
		scripted = &a.readToken
	case role == "admin" && args[0] == "seal-pub" && a.sealPub != nil:
		scripted = a.sealPub
	}
	if scripted != nil {
		return []byte(scripted.stdout), []byte(scripted.stderr), scripted.status, nil
	}
	serve := signertest.Serve
	if role == "read" {
		serve = signertest.ServeOther
	}
	var out, errOut bytes.Buffer
	status = serve(args, bytes.NewReader(stdin), &out, &errOut)
	return out.Bytes(), errOut.Bytes(), status, nil
}

func TestTheJoinTakesThePathThatTheSignerAnswers(t *testing.T) {
	macPins, callPins := []string{"pub", "follow"}, []string{"admin pub", "read pub", "admin pub", "admin follow"}
	tests := []struct {
		name        string
		inCall      bool
		prepare     func(t *testing.T, r *joinRig)
		wantCalls   []string
		wantFollows bool
	}{
		{name: "the Mac, policy none, then read-token", wantCalls: append(macPins, "read-token"), wantFollows: true},
		{name: "the Mac, an anchor of this token", prepare: macRerun, wantCalls: macPins, wantFollows: true},
		{name: "the Mac, a baseline on a rerun of this join", prepare: func(t *testing.T, r *joinRig) {
			macRerun(t, r)
			if err := signertest.TakeAnchor(r.stateDir); err != nil {
				t.Fatal(err)
			}
			r.writeRecord(t, joinInviteID)
		}, wantCalls: macPins, wantFollows: true},
		{name: "the Mac, unknown command", prepare: func(t *testing.T, r *joinRig) {
			r.admin.set(t, signertest.FaultEnv, signertest.FaultSignOnly)
		}, wantCalls: macPins},
		{name: "a call, policy none, then read-token", inCall: true, prepare: func(_ *testing.T, r *joinRig) {
			r.app.follow, r.app.readToken = scriptedLine("policy none"), scriptedLine(joinToken)
		}, wantCalls: append(callPins, "admin read-token"), wantFollows: true},
		{name: "a call, an anchor of this token", inCall: true, prepare: func(_ *testing.T, r *joinRig) {
			r.app.follow = scriptedLine("anchor 7 " + joinAnchorHash)
		}, wantCalls: callPins, wantFollows: true},
		{name: "a call, a baseline on a rerun of this join", inCall: true, prepare: func(t *testing.T, r *joinRig) {
			r.app.follow = scriptedLine("policy 8 sha256:" + strings.Repeat("d", 64))
			r.writeRecord(t, joinInviteID)
		}, wantCalls: callPins, wantFollows: true},
		{name: "a call, policy none, then unknown command to read-token", inCall: true, prepare: func(_ *testing.T, r *joinRig) {
			r.app.follow = scriptedLine("policy none")
		}, wantCalls: append(callPins, "admin read-token")},
		{name: "a call, unknown command", inCall: true, wantCalls: callPins},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newJoinRig(t, tc.inCall)
			if tc.prepare != nil {
				tc.prepare(t, r)
			}
			before := len(r.signerCalls(t))
			start, err := r.start(t)
			if err != nil {
				t.Fatalf("steps 1 to 3 = %v, want them taken", err)
			}
			if got := r.signerCalls(t)[before:]; !slices.Equal(got, tc.wantCalls) || start.signerFollows() != tc.wantFollows {
				t.Errorf("the admin key's signer was asked %v and signer_follows is %t, want %v and %t", got, start.signerFollows(), tc.wantCalls, tc.wantFollows)
			}
		})
	}
}

func macRerun(t *testing.T, r *joinRig) {
	t.Helper()
	if _, err := r.start(t); err != nil {
		t.Fatalf("the first run = %v", err)
	}
}

func TestTheJoinRefusesATokenOfAnotherAccount(t *testing.T) {
	tests := []struct {
		name      string
		confirmed machine.ConfirmedAccount
	}{
		{"another tenant", machine.ConfirmedAccount{Tenant: otherTenant, URL: joinURL, Pin: joinPin}},
		{"another service", machine.ConfirmedAccount{Tenant: tenant, URL: "https://other.example.test", Pin: joinPin}},
		{"another pin", machine.ConfirmedAccount{Tenant: tenant, URL: joinURL, Pin: "sha256:" + strings.Repeat("b", 64)}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newJoinRig(t, false)
			r.in.Confirmed = tc.confirmed
			_, err := r.start(t)
			if err == nil || !strings.Contains(err.Error(), "another account than the one that was confirmed") {
				t.Fatalf("steps 1 to 3 = %v, want the account refused", err)
			}
			if !strings.HasSuffix(err.Error(), "run tilism init --device-token-file again with the account that the owner confirms") {
				t.Errorf("the refusal is %q, want it to end with this form's next step", err)
			}
			for _, path := range []string{r.paths.Owner, r.paths.Mode} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s = %v, want nothing written", path, err)
				}
			}
			if calls := r.signerCalls(t); len(calls) != 0 {
				t.Errorf("the admin key's signer was asked %v, want nothing", calls)
			}
		})
	}
}

func TestTheJoinRefusesAnOwnerStateOfAnotherSetup(t *testing.T) {
	saved := func(s keys.State) func(t *testing.T, r *joinRig) {
		return func(t *testing.T, r *joinRig) {
			t.Helper()
			if err := keys.Save(r.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
		}
	}
	tests := []struct {
		name    string
		inCall  bool
		pinned  bool
		prepare func(t *testing.T, r *joinRig)
		want    string
	}{
		{name: "another admin key", prepare: saved(keys.State{Keys: []keys.Key{{Label: "laptop", Pub: lineOf(testKey(t, "laptop")), Storage: "sk", Kind: "sk"}}}),
			want: "already has an owner key"},
		{name: "a sealed read key", prepare: saved(keys.State{ReadKey: lineOf(testKey(t, "sealed")), ReadKeyStore: "secret-service"}),
			want: "already has a read key"},
		{name: "another account", prepare: saved(keys.State{Tenant: otherTenant, CoordinatorURL: joinURL, CoordinatorPin: joinPin}),
			want: "already belongs to an account"},
		{name: "a published state", prepare: saved(keys.State{Published: true}), want: errPublishedOwner.Error()},
		{name: "a new account's setup", prepare: saved(keys.State{NewAccount: true}), want: errNewAccountOwner.Error()},
		{name: "another key of the app's read key", inCall: true, pinned: true,
			prepare: saved(keys.State{ReadKey: lineOf(testKey(t, "another")), ReadKeyStore: "app"}), want: "already has a read key"},
		{name: "an admin key that is the read key", pinned: true,
			prepare: func(t *testing.T, r *joinRig) { r.read.set(t, signertest.FaultEnv, "") }, want: "as its admin key and as its read key"},
		{name: "another invite's record", prepare: func(t *testing.T, r *joinRig) { r.writeRecord(t, strings.Repeat("4e", 16)) },
			want: errOtherDeviceInvite.Error()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newJoinRig(t, tc.inCall)
			tc.prepare(t, r)
			_, err := r.start(t)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("steps 1 to 3 = %v, want a refusal that says %q", err, tc.want)
			}
			if tc.pinned {
				if calls := r.signerCalls(t); slices.Contains(calls, "follow") || slices.Contains(calls, "admin follow") {
					t.Errorf("the admin key's signer was asked %v, want it never asked what it holds", calls)
				}
				return
			}
			if admin, read := r.signerCalls(t), r.readCalls(t); len(admin)+len(read) != 0 {
				t.Errorf("the helpers were asked %v and %v, want nothing", admin, read)
			}
		})
	}
}

func TestAHelperThatAnswersAnotherAdminKeyIsRefused(t *testing.T) {
	r := newJoinRig(t, false)
	r.writePub(t, testKey(t, "the app's admin key"))
	if _, err := r.start(t); !errors.Is(err, signer.ErrPinMismatch) {
		t.Fatalf("steps 1 to 3 = %v, want signer.ErrPinMismatch", err)
	}
	if calls := r.signerCalls(t); !slices.Equal(calls, []string{"pub"}) {
		t.Errorf("the admin key's signer was asked %v, want its pub alone", calls)
	}
}

func TestTheJoinRefusesASignerAnswerThatIsNotItsToken(t *testing.T) {
	heldAnchorOf := func(text string) func(t *testing.T, r *joinRig) {
		return func(t *testing.T, r *joinRig) {
			t.Helper()
			r.writeFile(t, text)
			r.admin.set(t, signertest.TokenEnv, text)
			macRerun(t, r)
			r.writeFile(t, joinToken)
		}
	}
	tests := []struct {
		name    string
		inCall  bool
		prepare func(t *testing.T, r *joinRig)
		want    error
	}{
		{name: "an anchor of another token", prepare: heldAnchorOf(joinTokenOtherHash), want: errAnchorOfAnother},
		{name: "a recovery baseline on a rerun of this join", inCall: true, prepare: func(t *testing.T, r *joinRig) {
			r.app.follow = scriptedLine("recovery 8 sha256:" + strings.Repeat("d", 64))
			r.writeRecord(t, joinInviteID)
		}, want: errSignerFollows},
		{name: "a baseline on a first run", prepare: func(t *testing.T, r *joinRig) {
			heldAnchorOf(joinToken)(t, r)
			if err := signertest.TakeAnchor(r.stateDir); err != nil {
				t.Fatal(err)
			}
		}, want: errSignerFollows},
		{name: "a read-token of another token", prepare: func(t *testing.T, r *joinRig) {
			r.admin.set(t, signertest.TokenEnv, joinTokenOtherWords)
		}, want: errReadTokenOther},
		{name: "refusing to read a token", prepare: func(t *testing.T, r *joinRig) {
			if err := signertest.Open(r.stateDir, "read-token"); err != nil {
				t.Fatal(err)
			}
		}, want: signer.ErrTokenRefused},
		{name: "a follow that fails", prepare: func(t *testing.T, r *joinRig) {
			r.admin.set(t, signertest.FaultEnv, signertest.FaultFollowGarbage)
		}, want: signer.ErrHelperOutput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newJoinRig(t, tc.inCall)
			tc.prepare(t, r)
			if _, err := r.start(t); !errors.Is(err, tc.want) {
				t.Errorf("steps 1 to 3 = %v, want %v", err, tc.want)
			}
		})
	}
}
