package keys

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const phonePassphrase = "a passphrase the owner chose\n"

func (w *world) phoneForm(t *testing.T, args ...string) (formRun, []string) {
	t.Helper()
	return w.phoneFormWith(t, nil, args...)
}

func (w *world) phoneFormWith(t *testing.T, keys appKeys, args ...string) (formRun, []string) {
	t.Helper()
	if keys == nil {
		keys = appKeys{appReadKeyRole: signertest.ServeOther}
	}
	w.admin.Terminal, w.admin.StderrTerminal = false, false
	w.out.Reset()
	w.prompt.Reset()
	m := machine.New(w.admin.Getenv)
	m.Out, m.SignUpNet = w.out, coordinator.SignUpNet(nil)
	m.Setups[machine.Owner] = w.admin.OwnerSetup
	var asked []string
	ctx := signer.WithCallbacks(t.Context(), appCallback(t, keys, &asked), nil)
	err := m.Init(ctx, args)
	return formRun{err: err, out: w.out.String(), stderr: w.prompt.String()}, asked
}

func (w *world) phoneDir() string { return filepath.Join(filepath.Dir(w.paths.Owner), "phone") }

func (w *world) passphraseFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(w.phoneDir(), "passphrase")
	writeFile(t, path, content)
	return path
}

const secondPassphraseName = "passphrase-2"

func (w *world) secondPassphraseFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(w.phoneDir(), secondPassphraseName)
	writeFile(t, path, phonePassphrase)
	return path
}

func (w *world) phoneBeginArgs(t *testing.T, f *signUpFake, out string) []string {
	t.Helper()
	return append(beginArgs(f), "--label", "phone", "--recovery-passphrase-file", w.passphraseFile(t, phonePassphrase), "--recovery-key-out", out)
}

func (w *world) phoneFinishArgs(t *testing.T, code, key string) []string {
	t.Helper()
	codeFile := filepath.Join(w.phoneDir(), "code")
	writeFile(t, codeFile, code+"\n")
	return []string{"owner", "--finish", "--app-code-file", codeFile, "--recovery-key", key, "--recovery-passphrase-file", w.passphraseFile(t, phonePassphrase), "--json"}
}

func TestTheIPhoneSignsUpWithTheRecoveryKeyThatTheBeginMade(t *testing.T) {
	w := newWorld(t, "", presence)
	f := newSignUpFake(t, tenantOf(t))
	out := filepath.Join(w.phoneDir(), "recovery-1")
	begin, asked := w.phoneForm(t, w.phoneBeginArgs(t, f, out)...)
	if begin.err != nil || !strings.Contains(begin.out, "client=iphone&purpose=signup") {
		t.Fatalf("the first begin = %v, %q, %s", begin.err, begin.out, begin.stderr)
	}
	if a := strings.Join(asked, ","); !strings.Contains(a, "admin pub") || !strings.Contains(a, "read pub") || strings.Contains(a, "recovery") {
		t.Errorf("the callback was asked %q, want the admin key and the read key and no recovery key", asked)
	}
	for _, p := range []string{out, out + ".pub"} {
		if fi, err := os.Lstat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, want a file of mode 0600", p, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(w.phoneDir(), "passphrase")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the passphrase file is still there: %v", err)
	}
	again, _ := w.phoneForm(t, beginArgs(f)...)
	if again.err != nil || again.out == begin.out || !strings.Contains(again.out, "client=iphone") {
		t.Fatalf("a begin again = %v, %q; want a fresh iphone URL", again.err, again.out)
	}
	moved := filepath.Join(w.phoneDir(), "moved")
	for _, ext := range []string{"", ".pub"} {
		if err := os.Rename(out+ext, moved+ext); err != nil {
			t.Fatal(err)
		}
	}
	code := newCode(t)
	finish, _ := w.phoneForm(t, w.phoneFinishArgs(t, code, moved)...)
	if finish.err != nil || !strings.Contains(finish.out, `"tenant":"`+signUpTenant+`"`) || modeOf(t, w) != machine.Done {
		t.Fatalf("the finish = %v and %q, stderr %q, mode %q; want the account and done", finish.err, finish.out, finish.stderr, modeOf(t, w))
	}
	if waits := w.ownerState(t).SetupWaits(); len(waits) != 0 {
		t.Errorf("the phone's setup waits for %q, want nothing, because a phone makes 1 recovery key", waits)
	}
	reqs, _ := f.seen()
	if len(reqs) != 1 {
		t.Fatalf("%d sign-ups, want 1", len(reqs))
	}
	verifyPhoneRequest(t, f, reqs[0], moved)
}

func verifyPhoneRequest(t *testing.T, f *signUpFake, req *ownerv1.SignUpRequest, file string) {
	t.Helper()
	found, err := ReadRecoveryFile(file, "")
	if err != nil {
		t.Fatal(err)
	}
	rec := keyLine(found.Pub)
	if len(req.GetAdminKeys()) != 2 || !sameKey(req.GetAdminKeys()[0], signertest.PublicKey()) || req.GetAdminKeys()[1] != rec ||
		len(req.GetRecoveryKeys()) != 1 || req.GetRecoveryKeys()[0] != rec || req.GetThreshold() != 1 {
		t.Fatalf("the anchor is %q with recovery keys %q, want the phone's key and its recovery key", req.GetAdminKeys(), req.GetRecoveryKeys())
	}
	aud, _ := readauth.SignUpAudience(f.service)
	hash, _ := readauth.SignUpCodeHash(req.GetCode())
	claims, err := readauth.SignUpPayload(aud, hash, req.GetAdminKeys(), req.GetReadKeys(), req.GetRecoveryKeys(), 1)
	if err != nil || len(req.GetSigs()) != 2 {
		t.Fatalf("claims %v and %d signatures, want 1 for each admin key", err, len(req.GetSigs()))
	}
	for i, pub := range []ssh.PublicKey{signertest.PublicKey(), found.Pub} {
		if _, err := sshsig.Verify([]ssh.PublicKey{pub}, readauth.SignUpNamespace, claims, req.GetSigs()[i]); err != nil {
			t.Errorf("signature %d is not its admin key's: %v", i, err)
		}
	}
}

func TestThePhonesFormsHoldEachGuard(t *testing.T) {
	code := newCode(t)
	firstBegin := func(t *testing.T, w *world, f *signUpFake) {
		t.Helper()
		if r, _ := w.phoneForm(t, w.phoneBeginArgs(t, f, filepath.Join(w.phoneDir(), "recovery-1"))...); r.err != nil {
			t.Fatalf("the first begin = %v", r.err)
		}
	}
	for _, tc := range []struct {
		name      string
		prepare   func(t *testing.T, w *world, f *signUpFake)
		args      func(t *testing.T, w *world, f *signUpFake) []string
		usage     bool
		failed    bool
		stop      string
		noKeys    bool
		keeps     bool
		app       func(w *world) appKeys
		noFiles   bool
		keepsPass bool
		is        error
	}{
		{name: "an app whose read key is its admin key is refused, with no recovery key file written", failed: true, noFiles: true, is: errAppKeysAreOne,
			app: func(*world) appKeys { return appKeys{appReadKeyRole: signertest.Serve} },
			args: func(t *testing.T, w *world, f *signUpFake) []string {
				return w.phoneBeginArgs(t, f, filepath.Join(w.phoneDir(), "recovery-1"))
			}},
		{name: "a first begin with none of the 3 key flags is a usage error", usage: true, noKeys: true, noFiles: true,
			args: func(_ *testing.T, _ *world, f *signUpFake) []string { return beginArgs(f) }},
		{name: "a passphrase file that is a link is refused and stays", usage: true, noKeys: true, noFiles: true, keepsPass: true,
			args: func(t *testing.T, w *world, f *signUpFake) []string {
				args := w.phoneBeginArgs(t, f, filepath.Join(w.phoneDir(), "recovery-1"))
				pass, target := filepath.Join(w.phoneDir(), "passphrase"), filepath.Join(w.phoneDir(), "target")
				if err := os.Rename(pass, target); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, pass); err != nil {
					t.Fatal(err)
				}
				return args
			}},
		{name: "a begin in a call with --recovery-passphrase-file twice removes both files and is refused", usage: true, noKeys: true, noFiles: true, is: errCallRecoveryPassFiles,
			args: func(t *testing.T, w *world, f *signUpFake) []string {
				args := w.phoneBeginArgs(t, f, filepath.Join(w.phoneDir(), "recovery-1"))
				return append(args, "--recovery-passphrase-file", w.secondPassphraseFile(t))
			}},
		{name: "a finish in a call with --recovery-passphrase-file twice removes both files and is refused", usage: true, noKeys: true, is: errCallRecoveryPassFiles,
			args: func(t *testing.T, w *world, _ *signUpFake) []string {
				args := w.phoneFinishArgs(t, code, filepath.Join(w.phoneDir(), "recovery-1"))
				return append(args, "--recovery-passphrase-file", w.secondPassphraseFile(t))
			}},
		{name: "a finish in a call with an empty code file resumes the account that it recorded", keeps: true,
			prepare: func(t *testing.T, w *world, f *signUpFake) {
				firstBegin(t, w, f)
				w.setState(t, func(s *State) {
					s.Tenant, s.CoordinatorURL, s.CoordinatorPin, s.NewAccount, s.ConsoleURL = signUpTenant, f.service.URL(), f.service.Pin().String(), true, signUpConsole
				})
			},
			args: func(t *testing.T, w *world, _ *signUpFake) []string {
				args := w.phoneFinishArgs(t, code, filepath.Join(w.phoneDir(), "recovery-1"))
				writeFile(t, filepath.Join(w.phoneDir(), "code"), "")
				return args
			}},
		{name: "a run file that can't be removed sends nothing", failed: true, prepare: firstBegin,
			app: func(w *world) appKeys {
				return appKeys{appReadKeyRole: signertest.ServeOther, appAdminKeyRole: func(args []string, in io.Reader, out, errw io.Writer) int {
					if len(args) > 0 && args[0] == "sign" {
						_ = os.Remove(w.runFile())
					}
					return signertest.Serve(args, in, out, errw)
				}}
			},
			args: func(t *testing.T, w *world, _ *signUpFake) []string {
				return w.phoneFinishArgs(t, code, filepath.Join(w.phoneDir(), "recovery-1"))
			}},
		{name: "an existing --recovery-key-out is refused before any key is made", failed: true, noKeys: true,
			prepare: func(t *testing.T, w *world, _ *signUpFake) {
				writeFile(t, filepath.Join(w.phoneDir(), "recovery-1"), "another key")
			},
			args: func(t *testing.T, w *world, f *signUpFake) []string {
				return w.phoneBeginArgs(t, f, filepath.Join(w.phoneDir(), "recovery-1"))
			}},
		{name: "an existing PATH.pub is refused before any key is made", failed: true, noKeys: true,
			prepare: func(t *testing.T, w *world, _ *signUpFake) {
				writeFile(t, filepath.Join(w.phoneDir(), "recovery-1.pub"), "another key")
			},
			args: func(t *testing.T, w *world, f *signUpFake) []string {
				return w.phoneBeginArgs(t, f, filepath.Join(w.phoneDir(), "recovery-1"))
			}},
		{name: "no browser opens when the recovery key can't be written", failed: true,
			args: func(t *testing.T, w *world, f *signUpFake) []string {
				return w.phoneBeginArgs(t, f, filepath.Join(w.phoneDir(), "no such directory", "recovery-1"))
			}},
		{name: "a passphrase with a NUL is a usage error", usage: true, noKeys: true,
			args: func(t *testing.T, w *world, f *signUpFake) []string {
				args := w.phoneBeginArgs(t, f, filepath.Join(w.phoneDir(), "recovery-1"))
				w.passphraseFile(t, "pass\x00phrase")
				return args
			}},
		{name: "a begin again takes no key flag", usage: true, keeps: true, prepare: firstBegin,
			args: func(t *testing.T, w *world, f *signUpFake) []string {
				return w.phoneBeginArgs(t, f, filepath.Join(w.phoneDir(), "recovery-2"))
			}},
		{name: "a recovery key file of another key is other-key, and nothing is signed", stop: "other-key", keeps: true, noKeys: true,
			prepare: firstBegin,
			args: func(t *testing.T, w *world, _ *signUpFake) []string {
				other := filepath.Join(w.phoneDir(), "other")
				writeFile(t, other, string(sealedRecoveryFile(t, "another phone's")))
				pub, _ := ssh.NewPublicKey(&signertest.Key("another phone's").PublicKey)
				writeFile(t, other+".pub", keyLine(pub)+" recovery-1\n")
				return w.phoneFinishArgs(t, code, other)
			}},
		{name: "a wrong passphrase is not-signed, and nothing is signed", stop: "not-signed", keeps: true, noKeys: true,
			prepare: firstBegin,
			args: func(t *testing.T, w *world, _ *signUpFake) []string {
				args := w.phoneFinishArgs(t, code, filepath.Join(w.phoneDir(), "recovery-1"))
				w.passphraseFile(t, "not the passphrase")
				return args
			}},
		{name: "a finish in a call with no run file is start-again", stop: "start-again", noKeys: true,
			prepare: func(t *testing.T, w *world, f *signUpFake) {
				firstBegin(t, w, f)
				if err := os.Remove(w.runFile()); err != nil {
					t.Fatal(err)
				}
			},
			args: func(t *testing.T, w *world, _ *signUpFake) []string {
				return w.phoneFinishArgs(t, code, filepath.Join(w.phoneDir(), "recovery-1"))
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			f := newSignUpFake(t, tenantOf(t))
			if tc.prepare != nil {
				tc.prepare(t, w, f)
			}
			var app appKeys
			if tc.app != nil {
				app = tc.app(w)
			}
			r, asked := w.phoneFormWith(t, app, tc.args(t, w, f)...)
			var doc struct {
				Stop *string `json:"stop"`
			}
			_ = json.Unmarshal([]byte(r.out), &doc)
			switch {
			case tc.usage && (!errors.Is(r.err, machine.ErrUsage) || r.out != ""):
				t.Errorf("= %v with %q, want exit 2 and nothing on stdout", r.err, r.out)
			case tc.failed && (r.err == nil || errors.Is(r.err, machine.ErrUsage) || errors.Is(r.err, machine.ErrSetupWaiting) || r.out != ""):
				t.Errorf("= %v with %q, want exit 1 and no URL", r.err, r.out)
			case tc.stop != "" && (!errors.Is(r.err, machine.ErrSetupWaiting) || doc.Stop == nil || *doc.Stop != tc.stop):
				t.Errorf("= %v with %q, want exit 3 at the stop %s", r.err, r.out, tc.stop)
			case !tc.usage && !tc.failed && tc.stop == "" && (r.err != nil || !strings.Contains(r.out, `"tenant":"`+signUpTenant+`"`)):
				t.Errorf("= %v with %q, want the account at exit 0", r.err, r.out)
			}
			if tc.is != nil && !errors.Is(r.err, tc.is) {
				t.Errorf("= %v, want %v", r.err, tc.is)
			}
			if tc.noKeys && len(asked) != 0 {
				t.Errorf("the callback was asked %q, want nothing", asked)
			}
			if w.hasRunFile(t) != tc.keeps {
				t.Errorf("the run file is there: %v, want %v", w.hasRunFile(t), tc.keeps)
			}
			if reqs, _ := f.seen(); len(reqs) != 0 {
				t.Errorf("the service saw %d sign-ups, want none", len(reqs))
			}
			if _, err := os.Lstat(filepath.Join(w.phoneDir(), "passphrase")); errors.Is(err, os.ErrNotExist) == tc.keepsPass {
				t.Errorf("the passphrase file after the run: %v, want it there: %v", err, tc.keepsPass)
			}
			if _, err := os.Lstat(filepath.Join(w.phoneDir(), secondPassphraseName)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the 2nd passphrase file after the run: %v, want it removed", err)
			}
			for _, p := range []string{"recovery-1", "recovery-1.pub"} {
				if _, err := os.Lstat(filepath.Join(w.phoneDir(), p)); tc.noFiles && !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s: %v, want no file written", p, err)
				}
			}
		})
	}
}
