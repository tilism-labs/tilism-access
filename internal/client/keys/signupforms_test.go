package keys

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/handoff"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

const signUpFormsHeading = "`tilism init owner --begin --service URL --pin PIN --console ORIGIN --json` and `tilism init owner --finish --app-code-stdin --json`"

const exampleChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

func signUpExamples(t *testing.T) [5]string {
	t.Helper()
	var out [5]string
	examples := jsondoctest.Examples(t, signUpFormsHeading)
	if n := copy(out[:], examples); n != len(examples) || n != len(out) {
		t.Fatalf("the section holds %d json examples, want %d", len(examples), len(out))
	}
	return out
}

type formRun struct {
	err         error
	out, stderr string
}

func (w *world) appForm(t *testing.T, stdin string, args ...string) formRun {
	t.Helper()
	w.admin.Terminal, w.admin.StderrTerminal = false, false
	w.admin.In = strings.NewReader(stdin)
	w.out.Reset()
	w.prompt.Reset()
	m := machine.New(w.admin.Getenv)
	m.Out, m.SignUpNet = w.out, coordinator.SignUpNet(nil)
	m.Setups[machine.Owner] = w.admin.OwnerSetup
	err := m.Init(t.Context(), args)
	return formRun{err: err, out: w.out.String(), stderr: w.prompt.String()}
}

func beginArgs(f *signUpFake) []string {
	return []string{"owner", "--begin", "--service", f.service.URL(), "--pin", f.service.Pin().String(), "--console", signUpConsole, "--json"}
}

var finishArgs = []string{"owner", "--finish", "--app-code-stdin", "--json"}

func newCode(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (w *world) withMacKeys(t *testing.T) {
	t.Helper()
	if err := w.initAppKey(t, "mac", helperPubFile(t)); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the key step = %v, want it to wait for the account", err)
	}
}

func (w *world) runFile() string { return filepath.Join(w.paths.Owner, localstate.SignUpRunFile) }

func (w *world) hasRunFile(t *testing.T) bool {
	t.Helper()
	_, err := os.Lstat(w.runFile())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

func (w *world) keptVerifier(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(w.runFile())
	if err != nil {
		t.Fatal(err)
	}
	var k keptSignUpRun
	if err := json.Unmarshal(raw, &k); err != nil {
		t.Fatal(err)
	}
	return k.Verifier
}

func asExample(out string, f *signUpFake, challenge string) string {
	return strings.NewReplacer(f.service.URL(), exampleService, f.service.Pin().String(), examplePin, signUpTenant, exampleTenant, challenge, exampleChallenge).Replace(out)
}

func TestTheMacSignsUpThroughTheBeginAndTheFinish(t *testing.T) {
	examples := signUpExamples(t)
	w := newWorld(t, "", presence)
	w.withMacKeys(t)
	f := newSignUpFake(t, tenantOf(t))
	begin := w.appForm(t, "", beginArgs(f)...)
	if begin.err != nil {
		t.Fatalf("the begin = %v, %s", begin.err, begin.stderr)
	}
	challenge, err := readauth.S256(w.keptVerifier(t))
	if err != nil {
		t.Fatal(err)
	}
	page, err := handoff.AppURL(handoff.Input{Console: signUpConsole, Purpose: handoff.PurposeSignUp, Challenge: challenge}, handoff.ClientMac)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"v":1,"url":"` + page + `","stop":null}` + "\n"; begin.out != want || asExample(begin.out, f, challenge) != examples[0] {
		t.Errorf("the begin printed %q, want %q, the section's example", begin.out, want)
	}
	code, verifier := newCode(t), w.keptVerifier(t)
	finish := w.appForm(t, code+"\n", finishArgs...)
	if finish.err != nil || asExample(finish.out, f, challenge) != examples[3] {
		t.Fatalf("the finish = %v and printed\n%s\nwant\n%s", finish.err, finish.out, examples[3])
	}
	reqs, _ := f.seen()
	if len(reqs) != 1 || reqs[0].GetCode() != code || w.hasRunFile(t) || modeOf(t, w) != machine.Done {
		t.Errorf("%d sign-ups, run file kept %v, mode %q; want 1 with the code, no run file and done", len(reqs), w.hasRunFile(t), modeOf(t, w))
	}
	if s := w.ownerState(t); s.Tenant != signUpTenant || !s.NewAccount || s.ConsoleURL != signUpConsole {
		t.Errorf("the state records %q, NewAccount %v, console %q; want the tenant made with the begin's Console", s.Tenant, s.NewAccount, s.ConsoleURL)
	}
	for _, out := range []string{begin.stderr, finish.out, finish.stderr} {
		for _, secret := range append([]string{code, verifier, challenge}, signUpSecretsOf(&browser{}, reqs)...) {
			if strings.Contains(out, secret) {
				t.Errorf("an output holds a code, the challenge outside url, a verifier or a signature: %q", out)
			}
		}
	}
}

type formRow struct {
	name    string
	prepare func(t *testing.T, w *world, f *signUpFake)
	answer  func(n int, req *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error)
	drop    func(n int) bool
	offer   func() (*ownerv1.GetSignUpResponse, error)
	stdin   string
	begin   bool
	args    func(f *signUpFake) []string
	usage   bool
	failed  bool
	stop    string
	keeps   bool
	calls   int
}

func TestTheFormsHoldEachGuard(t *testing.T) {
	withRun := func(t *testing.T, w *world, f *signUpFake) {
		t.Helper()
		if r := w.appForm(t, "", beginArgs(f)...); r.err != nil {
			t.Fatalf("the begin = %v", r.err)
		}
	}
	terminalWithRun := func(t *testing.T, w *world, f *signUpFake) {
		t.Helper()
		w.withSetupKeys(t)
		if err := keepSignUpRun(w.paths.Owner, signUpRun{service: f.service, console: signUpConsole, verifier: strings.Repeat("v", 43)}); err != nil {
			t.Fatal(err)
		}
	}
	unavailable := func(int, *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, "the checker is down")
	}
	published := func(t *testing.T, w *world, _ *signUpFake) {
		t.Helper()
		w.withMacKeys(t)
		w.setState(t, func(s *State) { s.Published, s.Head = true, &Head{Version: 1, Hash: "sha256:00", Threshold: 1} })
	}
	code := newCode(t) + "\n"
	for _, tc := range []formRow{
		{name: "a begin on a published owner is refused and writes nothing", begin: true, failed: true, prepare: published},
		{name: "a finish on a published owner is refused and sends nothing", stdin: code, failed: true, prepare: published},
		{name: "a begin whose pin is no pin is a usage error and writes nothing", usage: true, prepare: func(t *testing.T, w *world, _ *signUpFake) { w.withMacKeys(t) },
			args: func(f *signUpFake) []string {
				return []string{"owner", "--begin", "--service", f.service.URL(), "--pin", "not a pin", "--console", signUpConsole, "--json"}
			}},
		{name: "a run record that doesn't read is start-again, and stays", stdin: code, stop: "start-again", keeps: true, prepare: func(t *testing.T, w *world, f *signUpFake) {
			w.withMacKeys(t)
			withRun(t, w, f)
			writeFile(t, w.runFile(), "not a record")
		}},
		{name: "a state with the owner key and no recovery key writes no run file", begin: true, failed: true, prepare: func(t *testing.T, w *world, _ *signUpFake) {
			w.withMacKeys(t)
			w.setState(t, func(s *State) {
				s.Keys = slices.DeleteFunc(s.Keys, func(k Key) bool { return k.Kind == kindRecovery })
			})
		}},
		{name: "an operator's service stops the begin at operator, with no run file", begin: true, stop: "operator", prepare: func(t *testing.T, w *world, _ *signUpFake) { w.withMacKeys(t) },
			offer: offering(ownerv1.SignUpOffer_SIGN_UP_OFFER_OPERATOR)},
		{name: "an offer that no answer gave is exit 1, with no run file", begin: true, failed: true, prepare: func(t *testing.T, w *world, _ *signUpFake) { w.withMacKeys(t) },
			offer: noOffer},
		{name: "a terminal's setup is no begin of the app's", begin: true, stop: "terminal-signer", prepare: func(t *testing.T, w *world, _ *signUpFake) { w.withSetupKeys(t) }},
		{name: "a terminal's setup is no finish of the app's, and its run is kept", stdin: code, stop: "terminal-signer", keeps: true, prepare: terminalWithRun},
		{name: "a line of stdin over 64 bytes uses up no run", stdin: strings.Repeat("A", 65) + "\n", usage: true, keeps: true, prepare: func(t *testing.T, w *world, f *signUpFake) {
			w.withMacKeys(t)
			withRun(t, w, f)
		}},
		{name: "a second finish finds no run and sends nothing", stdin: code, stop: "start-again", prepare: func(t *testing.T, w *world, f *signUpFake) {
			w.withMacKeys(t)
			withRun(t, w, f)
			if r := w.appForm(t, newCode(t)+"\n", finishArgs...); r.err == nil {
				t.Fatal("the first finish recorded an account, which the row needs it not to")
			}
		}, answer: func(n int, _ *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
			return nil, connect.NewError(connect.CodeUnauthenticated, "spent")
		}, calls: 1},
		{name: "a lost answer is its own stop and is never sent again", stdin: code, stop: "answer-lost", drop: func(int) bool { return true }, calls: 1,
			prepare: func(t *testing.T, w *world, f *signUpFake) {
				w.withMacKeys(t)
				withRun(t, w, f)
			}},
		{name: "an unavailable service is a document, never an empty stdout", stdin: code, stop: "unchecked", answer: unavailable, calls: 1,
			prepare: func(t *testing.T, w *world, f *signUpFake) {
				w.withMacKeys(t)
				withRun(t, w, f)
			}},
		{name: "the code's 60 seconds run from its read, so a limit 61 s later is start-again", stdin: code, stop: "start-again", calls: 1,
			prepare: func(t *testing.T, w *world, f *signUpFake) {
				w.withMacKeys(t)
				withRun(t, w, f)
				var late atomic.Bool
				read := time.Date(2026, 11, 26, 1, 0, 0, 0, time.UTC)
				w.admin.Now = func() time.Time {
					if late.Load() {
						return read.Add(codeLife + time.Second)
					}
					return read
				}
				f.answer = func(int, *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
					late.Store(true)
					return nil, connect.NewError(connect.CodeResourceExhausted, "limited")
				}
			}},
		{name: "a finish that ended before its document resumes with no code and sends nothing", stdin: "", prepare: func(t *testing.T, w *world, f *signUpFake) {
			w.withMacKeys(t)
			w.setState(t, func(s *State) {
				s.Tenant, s.CoordinatorURL, s.CoordinatorPin, s.NewAccount, s.ConsoleURL = signUpTenant, f.service.URL(), f.service.Pin().String(), true, signUpConsole
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			answer := tc.answer
			if answer == nil {
				answer = tenantOf(t)
			}
			f := newSignUpFake(t, answer)
			if tc.drop != nil {
				f.drop = tc.drop
			}
			if tc.offer != nil {
				f.offer = tc.offer
			}
			tc.prepare(t, w, f)
			args := finishArgs
			switch {
			case tc.args != nil:
				args = tc.args(f)
			case tc.begin:
				args = beginArgs(f)
			}
			r := w.appForm(t, tc.stdin, args...)
			var doc struct {
				Stop *string `json:"stop"`
			}
			_ = json.Unmarshal([]byte(r.out), &doc)
			switch {
			case tc.usage && !errors.Is(r.err, machine.ErrUsage), tc.usage && r.out != "":
				t.Errorf("= %v with %q, want exit 2 and nothing on stdout", r.err, r.out)
			case tc.failed && (r.err == nil || errors.Is(r.err, machine.ErrUsage) || errors.Is(r.err, machine.ErrSetupWaiting) || r.out != ""):
				t.Errorf("= %v with %q, want exit 1 and nothing on stdout", r.err, r.out)
			case tc.stop != "" && (!errors.Is(r.err, machine.ErrSetupWaiting) || doc.Stop == nil || *doc.Stop != tc.stop):
				t.Errorf("= %v with %q, want exit 3 at the stop %s", r.err, r.out, tc.stop)
			case !tc.usage && !tc.failed && tc.stop == "" && (r.err != nil || modeOf(t, w) != machine.Done || !strings.Contains(r.out, `"tenant":"`+signUpTenant+`"`)):
				t.Errorf("= %v with %q and mode %q, want the account at exit 0 and the setup done", r.err, r.out, modeOf(t, w))
			}
			if w.hasRunFile(t) != tc.keeps {
				t.Errorf("the run file is there: %v, want %v", w.hasRunFile(t), tc.keeps)
			}
			if reqs, _ := f.seen(); len(reqs) != tc.calls {
				t.Errorf("the service saw %d sign-ups, want %d", len(reqs), tc.calls)
			}
			if tc.begin && strings.Contains(r.out, "code_challenge") {
				t.Errorf("a begin that stopped printed a url: %q", r.out)
			}
		})
	}
}

func TestALostAnswerIsRepairedByANewBeginWithTheSameKeys(t *testing.T) {
	w := newWorld(t, "", presence)
	w.withMacKeys(t)
	f := newSignUpFake(t, tenantOf(t))
	f.drop = func(n int) bool { return n == 1 }
	for i, want := range []error{machine.ErrSetupWaiting, nil} {
		if r := w.appForm(t, "", beginArgs(f)...); r.err != nil {
			t.Fatal(r.err)
		}
		if r := w.appForm(t, newCode(t)+"\n", finishArgs...); !errors.Is(r.err, want) || (want == nil && r.err != nil) {
			t.Fatalf("finish %d = %v, want %v", i+1, r.err, want)
		}
	}
	reqs, _ := f.seen()
	if len(reqs) != 2 || !slices.Equal(reqs[0].GetAdminKeys(), reqs[1].GetAdminKeys()) || !slices.Equal(reqs[0].GetRecoveryKeys(), reqs[1].GetRecoveryKeys()) {
		t.Errorf("%d sign-ups, want 2 with the same anchor", len(reqs))
	}
	if s := w.ownerState(t); s.Tenant != signUpTenant || modeOf(t, w) != machine.Done {
		t.Errorf("tenant %q and mode %q, want the tenant and done", s.Tenant, modeOf(t, w))
	}
}

func TestTheExistingAccountExampleIsAFinishsDocument(t *testing.T) {
	examples := signUpExamples(t)
	created := time.Date(2026, 11, 3, 9, 12, 44, 0, time.UTC)
	w := newWorld(t, "", presence)
	w.withMacKeys(t)
	f := newSignUpFake(t, func(int, *ownerv1.SignUpRequest) (*ownerv1.SignUpResponse, error) {
		return &ownerv1.SignUpResponse{ExistingCreatedAt: uint64(created.Unix())}, nil //nolint:gosec // G115: a time in 2026
	})
	if r := w.appForm(t, "", beginArgs(f)...); r.err != nil {
		t.Fatal(r.err)
	}
	r := w.appForm(t, newCode(t)+"\n", finishArgs...)
	if !errors.Is(r.err, machine.ErrSetupWaiting) || r.out != examples[4] || !strings.Contains(r.stderr, "tilism: the account that you signed in with already holds") {
		t.Errorf("= %v, stdout %q and stderr %q; want exit 3 with the example and the stop's line", r.err, r.out, r.stderr)
	}
}

func TestTheStoppedBeginExamplesAreBeginsDocuments(t *testing.T) {
	examples := signUpExamples(t)
	for _, tc := range []struct {
		name    string
		keys    func(*testing.T, *world)
		offer   func() (*ownerv1.GetSignUpResponse, error)
		example int
	}{
		{"terminal-signer", func(t *testing.T, w *world) { w.withSetupKeys(t) }, nil, 1},
		{"operator", func(t *testing.T, w *world) { w.withMacKeys(t) }, offering(ownerv1.SignUpOffer_SIGN_UP_OFFER_OPERATOR), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			tc.keys(t, w)
			f := newSignUpFake(t, tenantOf(t))
			if tc.offer != nil {
				f.offer = tc.offer
			}
			r := w.appForm(t, "", beginArgs(f)...)
			if !errors.Is(r.err, machine.ErrSetupWaiting) || r.out != examples[tc.example] {
				t.Errorf("= %v and %q, want exit 3 and %q", r.err, r.out, examples[tc.example])
			}
		})
	}
}
