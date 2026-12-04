package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/cmdtab"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/internal/signer/verifycode"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func noSigner(t *testing.T) func() signer.Callback {
	return func() signer.Callback {
		return func([]string, []byte) ([]byte, []byte, int, error) {
			t.Error("a call signed, and the test gave it no signer")
			return nil, nil, 1, nil
		}
	}
}

func fakeRun(do func(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int) runFunc {
	return func(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
		if n, err := io.Copy(io.Discard, stdin); n != 0 || err != nil {
			panic("a call's stdin is not empty")
		}
		return do(ctx, args, getenv, stdout, stderr)
	}
}

func ask(t *testing.T, e *entry, request string) callAnswer {
	t.Helper()
	raw := e.call(t.Context(), []byte(request))
	var a callAnswer
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		t.Fatalf("the answer %q is not the JSON of an answer: %v", raw, err)
	}
	return a
}

const pendingJSON = `{"args":["pending","--json"]}`

func TestACallRefusesWhatItWillNotRun(t *testing.T) {
	encode := func(req callRequest) string {
		b, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	manyEnv := map[string]string{}
	for i := range maxEnv + 1 {
		manyEnv[fmt.Sprintf("V%d", i)] = "x"
	}
	long := strings.Repeat("x", maxEnvBytes+1)
	rows := []struct {
		name, request, says string
	}{
		{"text that is not JSON", `{"args":`, "bad request"},
		{"no request at all", ``, "bad request"},
		{"a field that it does not know, such as a misspelt timeout", `{"args":["pending"],"timeout":120}`, "unknown field"},
		{"text after the request", pendingJSON + ` {}`, "text follows the JSON"},
		{"no args", `{"env":{}}`, "args is empty"},
		{"empty args", `{"args":[]}`, "args is empty"},
		{"a negative timeout", `{"args":["pending"],"timeout_s":-1}`, "timeout_s is -1"},
		{"a timeout over 300", `{"args":["pending"],"timeout_s":301}`, "timeout_s is 301"},
		{"a request over 1 MiB", encode(callRequest{Args: []string{"pending", strings.Repeat("x", maxRequest)}}), "a request is at most 1048576"},
		{"more than 256 args", encode(callRequest{Args: slices.Repeat([]string{"pending"}, maxArgs+1)}), "args has 257 entries"},
		{"more than 256 env entries", encode(callRequest{Args: []string{"pending"}, Env: manyEnv}), "env has 257 entries"},
		{"an env name over 64 KiB", encode(callRequest{Args: []string{"pending"}, Env: map[string]string{long: "x"}}), "env holds a name or value of 65537 bytes"},
		{"an env value over 64 KiB", encode(callRequest{Args: []string{"pending"}, Env: map[string]string{"HOME": long}}), "env holds a name or value of 65537 bytes"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			e := &entry{run: fakeRun(func(context.Context, []string, func(string) string, io.Writer, io.Writer) int {
				t.Error("the command ran")
				return 0
			}), sign: noSigner(t)}
			a := ask(t, e, r.request)
			if a.Exit != cmdtab.ExitUsage || a.Stdout != "" || !strings.Contains(a.Stderr, r.says) {
				t.Errorf("answer %+v, want exit %d, no stdout and stderr with %q", a, cmdtab.ExitUsage, r.says)
			}
		})
	}
}

// A call hands run the request's args as they are, under a context that is signer.InProcess, which makes cmdtab's Dispatch
// refuse a command that a call does not run.
func TestACallRunsTheRequestsArgsInACallsContext(t *testing.T) {
	args := []string{"deny", "r-x", "--note", "no"}
	var got []string
	var inProcess bool
	e := &entry{run: fakeRun(func(ctx context.Context, a []string, _ func(string) string, _, _ io.Writer) int {
		got, inProcess = a, signer.InProcess(ctx)
		return 0
	}), sign: noSigner(t)}
	request, err := json.Marshal(callRequest{Args: args})
	if err != nil {
		t.Fatal(err)
	}
	if a := ask(t, e, string(request)); a.Exit != 0 || !slices.Equal(got, args) || !inProcess {
		t.Errorf("%q ran %q in a context that is InProcess %v, and answered %+v", args, got, inProcess, a)
	}
}

func TestASecondCallWhileOneRunsIsBusy(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	e := &entry{run: fakeRun(func(context.Context, []string, func(string) string, io.Writer, io.Writer) int {
		close(started)
		<-release
		return 0
	}), sign: noSigner(t)}
	first := make(chan callAnswer, 1)
	go func() { first <- ask(t, e, pendingJSON) }()
	<-started
	if a := ask(t, e, pendingJSON); a.Exit != cmdtab.ExitBusy || !strings.Contains(a.Stderr, "another call is running") {
		t.Errorf("the second call answered %+v, want exit %d and a line that says another call is running", a, cmdtab.ExitBusy)
	}
	close(release)
	if a := <-first; a.Exit != 0 {
		t.Errorf("the first call answered %+v after the second was refused", a)
	}
}

func TestACallsOutputIsWholeOrTheCallFails(t *testing.T) {
	rows := []struct {
		name       string
		stdout     string
		stderr     string
		wantStdout string
		wantStderr string
		wantExit   int
		cut        bool
	}{
		{name: "what the command wrote", stdout: "{\"v\":1}\n", stderr: "note\n", wantStdout: "{\"v\":1}\n", wantStderr: "note\n", wantExit: 3},
		{name: "stderr over its cap is cut and flagged, and the exit stays", stdout: "ok", stderr: strings.Repeat("x", maxStderr+10), wantStdout: "ok", wantStderr: strings.Repeat("x", maxStderr), wantExit: 3, cut: true},
		{name: "stdout over 32 MiB fails the call and is not cut", stdout: strings.Repeat("y", maxStdout+1), wantStderr: "more than 33554432 bytes", wantExit: cmdtab.ExitFailed},
		{name: "stdout that is not UTF-8 fails the call", stdout: "a\xffb", wantStderr: "not UTF-8", wantExit: cmdtab.ExitFailed},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			e := &entry{run: fakeRun(func(_ context.Context, _ []string, _ func(string) string, stdout, stderr io.Writer) int {
				_, _ = io.WriteString(stdout, r.stdout)
				_, _ = io.WriteString(stderr, r.stderr)
				return 3
			}), sign: noSigner(t)}
			a := ask(t, e, pendingJSON)
			if a.Exit != r.wantExit || a.Stdout != r.wantStdout || !strings.Contains(a.Stderr, r.wantStderr) || a.StderrTruncated != r.cut {
				t.Errorf("answer: exit %d, %d bytes of stdout, %d of stderr, cut %v; want exit %d, %d, %q and cut %v", a.Exit, len(a.Stdout), len(a.Stderr), a.StderrTruncated, r.wantExit, len(r.wantStdout), r.wantStderr[:min(len(r.wantStderr), 30)], r.cut)
			}
		})
	}
}

func TestACallHandsItsCommandOnlyTheRequestsEnvironment(t *testing.T) {
	const name = "TILISM_CALL_TEST_ENV"
	t.Setenv("TILISM_CALL_TEST_OUTER", "outer")
	e := &entry{run: fakeRun(func(_ context.Context, _ []string, getenv func(string) string, stdout, _ io.Writer) int {
		_, _ = io.WriteString(stdout, getenv(name)+"|"+getenv("TILISM_CALL_TEST_OUTER"))
		return 0
	}), sign: noSigner(t)}
	if a := ask(t, e, `{"args":["pending"],"env":{"`+name+`":"inner"}}`); a.Stdout != "inner|" {
		t.Errorf("the first call saw %q, want its own variable and none of the process's", a.Stdout)
	}
	if a := ask(t, e, pendingJSON); a.Stdout != "|" {
		t.Errorf("the next call saw %q, want an empty environment", a.Stdout)
	}
}

func TestACallsTimeoutIsItsContextsDeadline(t *testing.T) {
	for _, r := range []struct {
		request string
		want    time.Duration
	}{{pendingJSON, 30 * time.Second}, {`{"args":["pending"],"timeout_s":120}`, 120 * time.Second}, {`{"args":["pending"],"timeout_s":300}`, 300 * time.Second}} {
		var left time.Duration
		e := &entry{run: fakeRun(func(ctx context.Context, _ []string, _ func(string) string, _, _ io.Writer) int {
			deadline, ok := ctx.Deadline()
			if !ok {
				t.Error("the command's context has no deadline")
			}
			left = time.Until(deadline)
			return 0
		}), sign: noSigner(t)}
		ask(t, e, r.request)
		if left > r.want || left < r.want-5*time.Second {
			t.Errorf("%s gave the command %v, want about %v", r.request, left, r.want)
		}
	}

	e := &entry{run: fakeRun(func(ctx context.Context, _ []string, _ func(string) string, _, _ io.Writer) int {
		<-ctx.Done()
		return cmdtab.ExitFailed
	}), sign: noSigner(t)}
	if a := ask(t, e, `{"args":["pending"],"timeout_s":1}`); a.Exit != cmdtab.ExitFailed || !strings.Contains(a.Stderr, "stopped after timeout_s, 1 seconds") {
		t.Errorf("a command that waits for its context answered %+v", a)
	}
}

func TestAPanicIsAnAnswerAndTheNextCallRuns(t *testing.T) {
	panics := true
	e := &entry{run: fakeRun(func(context.Context, []string, func(string) string, io.Writer, io.Writer) int {
		if panics {
			panic("boom")
		}
		return 0
	}), sign: noSigner(t)}
	if a := ask(t, e, pendingJSON); a.Exit != cmdtab.ExitFailed || !strings.Contains(a.Stderr, "internal error: boom") {
		t.Errorf("a command that panics answered %+v", a)
	}
	panics = false
	if a := ask(t, e, pendingJSON); a.Exit != 0 {
		t.Errorf("the call after a panic answered %+v", a)
	}
}

func TestTheHostSignerCarriesTheProtocolAsJSON(t *testing.T) {
	rows := []struct {
		name         string
		unregistered bool
		answer       string
		noAnswer     bool
		wantStdout   string
		wantStatus   int
		wantErr      string
	}{
		{name: "an answer", answer: `{"exit":0,"stdout":"line\n","stderr":""}`, wantStdout: "line\n"},
		{name: "a refusal of the helper", answer: `{"exit":1,"stdout":"","stderr":"no"}`, wantStatus: 1},
		{name: "an answer with a field it does not know", answer: `{"exit":0,"stdout":"","stderr":"","extra":1}`, wantErr: "not the JSON that a signer gives"},
		{name: "text after the answer", answer: `{"exit":0,"stdout":"","stderr":""} {}`, wantErr: "text follows the JSON"},
		{name: "text that is not JSON", answer: `sign`, wantErr: "not the JSON that a signer gives"},
		{name: "a NULL answer", noAnswer: true, wantErr: "the app's signer gave no answer"},
		{name: "an answer over the bound", answer: strings.Repeat(" ", maxSignerAnswer+1), wantErr: "answered more than"},
		{name: "no signer registered", unregistered: true, wantErr: "no signer is registered"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			var sent signerRequest
			invoke := appSigner(func(request []byte) ([]byte, bool) {
				if err := json.Unmarshal(request, &sent); err != nil {
					t.Fatalf("the request %q is not JSON: %v", request, err)
				}
				return []byte(r.answer), !r.noAnswer
			})
			if r.unregistered {
				invoke = nil
			}
			cb := hostSigner(invoke)
			stdout, _, status, err := cb([]string{"sign", "--presence"}, []byte{0, 1, 0xff})
			if r.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), r.wantErr) {
					t.Errorf("got %v, want an error with %q", err, r.wantErr)
				}
				return
			}
			if err != nil || string(stdout) != r.wantStdout || status != r.wantStatus {
				t.Errorf("got stdout %q, status %d, error %v; want %q and %d", stdout, status, err, r.wantStdout, r.wantStatus)
			}
			if strings.Join(sent.Argv, " ") != "sign --presence" || !bytes.Equal(sent.Stdin, []byte{0, 1, 0xff}) {
				t.Errorf("the app was sent %+v", sent)
			}
		})
	}
}

func TestTheHostVerifierCarriesTheCheckToTheApp(t *testing.T) {
	type input struct {
		armored, message   string
		namespace, keyLine string
	}
	rows := []struct {
		name         string
		unregistered bool
		in           input
		answer       int
		want         int
		handedOver   bool
	}{
		{name: "a refusal", in: input{"sig", "msg", "ns", "key"}, answer: verifycode.Refused, want: verifycode.Refused, handedOver: true},
		{name: "no check registered", unregistered: true, in: input{"sig", "msg", "ns", "key"}, want: verifycode.None},
		{name: "a signature over its bound", in: input{strings.Repeat("s", maxRequest+1), "msg", "ns", "key"}, answer: verifycode.Good, want: verifycode.None},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			var got *input
			invoke := appVerifier(func(armored, message []byte, namespace, keyLine string) int {
				got = &input{string(armored), string(message), namespace, keyLine}
				return r.answer
			})
			if r.unregistered {
				invoke = nil
			}
			code := verifycode.None
			if cb := hostVerifier(invoke); cb != nil {
				code = cb([]byte(r.in.armored), []byte(r.in.message), r.in.namespace, r.in.keyLine)
			}
			if code != r.want || (got != nil) != r.handedOver {
				t.Errorf("got code %d, handed over %v; want code %d, handed over %v", code, got != nil, r.want, r.handedOver)
			}
			if got != nil && *got != r.in {
				t.Errorf("the app was handed %q, want %q", *got, r.in)
			}
		})
	}
}

func TestACallAnswersOnlyAfterItsCallbacksHaveReturned(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	var returned atomic.Bool
	var made error
	e := &entry{run: fakeRun(func(ctx context.Context, _ []string, _ func(string) string, _, _ io.Writer) int {
		_, made = sshsig.NewVerifierWithSecondCheck(ctx, signer.CallbackCheck(ctx))
		return cmdtab.ExitFailed
	}), sign: noSigner(t), verify: func() signer.VerifyCallback {
		return func([]byte, []byte, string, string) int {
			<-ctx.Done()
			time.Sleep(50 * time.Millisecond)
			returned.Store(true)
			return verifycode.Good
		}
	}}
	e.call(ctx, []byte(pendingJSON))
	if !errors.Is(made, sshsig.ErrCannotVerify) || !returned.Load() {
		t.Errorf("the verifier gave %v, and the call answered with the app's check returned %v; want CannotVerify, and an answer after the check", made, returned.Load())
	}
}

func helperAnswering(t *testing.T, asked *[]string) appSigner {
	return func(request []byte) ([]byte, bool) {
		var req signerRequest
		if err := json.Unmarshal(request, &req); err != nil {
			t.Errorf("the signer was sent %q, which is not JSON: %v", request, err)
			return nil, false
		}
		*asked = append(*asked, req.Argv[0])
		var out, errOut bytes.Buffer
		exit := signertest.Serve(req.Argv, bytes.NewReader(req.Stdin), &out, &errOut)
		answer, err := json.Marshal(signerAnswer{Exit: exit, Stdout: out.String(), Stderr: errOut.String()})
		if err != nil {
			t.Errorf("the answer of the signer: %v", err)
			return nil, false
		}
		return answer, true
	}
}

func ownerState(t *testing.T, signerCfg signer.Config, ownReadKey bool) map[string]string {
	t.Helper()
	dir := t.TempDir()
	env := map[string]string{"XDG_CONFIG_HOME": dir}
	paths, err := localstate.Resolve(func(k string) string { return env[k] }, "", "")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signertest.PublicKey())))
	s := keys.State{
		Keys:          []keys.Key{{Label: "phone", Pub: line, Storage: signer.StorageSE, Kind: signer.StorageSE, Signer: signerCfg}},
		ReadKey:       line,
		ReadKeyStaged: !ownReadKey,
	}
	publishedAccount(&s)
	if err := os.MkdirAll(paths.Owner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keys.Save(paths.Owner, s); err != nil {
		t.Fatal(err)
	}
	return env
}

func publishedAccount(s *keys.State) {
	s.Published, s.Head = true, &keys.Head{Version: 1, Hash: "sha256:" + strings.Repeat("ab", 32), Threshold: 1}
	s.Tenant, s.CoordinatorURL = "123e4567-e89b-42d3-a456-426614174000", "https://127.0.0.1:1"
	s.CoordinatorPin = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
}

func markOwnerDone(t *testing.T, env map[string]string) {
	t.Helper()
	changeOwnerState(t, env, func(s *keys.State) {
		for i, label := range []string{"recovery-1", "recovery-2"} {
			if slices.ContainsFunc(s.Keys, func(k keys.Key) bool { return k.Label == label }) {
				continue
			}
			pub, err := ssh.NewPublicKey(ed25519.PublicKey(bytes.Repeat([]byte{byte(7 + i)}, ed25519.PublicKeySize)))
			if err != nil {
				t.Fatal(err)
			}
			s.Keys = append(s.Keys, keys.Key{Label: label, Pub: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), Storage: "software", Kind: "recovery"})
		}
	})
	paths, err := localstate.Resolve(func(k string) string { return env[k] }, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := machine.Write(paths.Mode, machine.Stored{machine.Owner: machine.Done}); err != nil {
		t.Fatal(err)
	}
}

func TestACallReadsNoStoredModeForItsHelp(t *testing.T) {
	env := ownerState(t, signer.Config{Kind: signer.KindExec, Pub: signertest.Pub()}, false)
	paths, err := localstate.Resolve(func(k string) string { return env[k] }, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := machine.Write(paths.Mode, machine.Stored{machine.Owner: machine.Done}); err != nil {
		t.Fatal(err)
	}
	ownerLast := func(help string) bool {
		other := strings.Index(help, "Other commands:")
		return other >= 0 && strings.Index(help, "\n  pending") > other
	}
	var cli bytes.Buffer
	run(t.Context(), []string{"frobnicate"}, func(k string) string { return env[k] }, bytes.NewReader(nil), io.Discard, &cli)
	if ownerLast(cli.String()) {
		t.Fatalf("the command line's help on an owner machine lists pending after the others, so this test can't tell:\n%s", cli.String())
	}
	request, err := json.Marshal(callRequest{Args: []string{"frobnicate"}, Env: env})
	if err != nil {
		t.Fatal(err)
	}
	if a := ask(t, &entry{run: run, sign: noSigner(t)}, string(request)); !ownerLast(a.Stderr) {
		t.Errorf("a call's help lists pending first, so it read the stored modes:\n%s", a.Stderr)
	}
}

func TestEachFirstCommandLoadsItsSignerThroughTheCallback(t *testing.T) {
	callbackCfg := signer.Config{Kind: signer.KindExec, Pub: signertest.Pub(), Presence: true}
	id := "r-" + strings.Repeat("ab", 16)
	const refused = "signs only through the host program's callback"
	const pastTheVerifier = "the coordination service could not be asked for policy version 1"
	rows := []struct {
		name          string
		args          []string
		cfg           signer.Config
		exit          int
		stdout        string
		stderr        string
		asksTheSigner bool
		probes        int
		ownReadKey    bool
		finishedOwner bool
		env           map[string]string
	}{
		{name: "key list --json", args: []string{"key", "list", "--json"}, cfg: callbackCfg, exit: 0, stdout: `"label":"phone"`},
		{name: "pending --json", args: []string{"pending", "--json"}, cfg: callbackCfg, exit: 1, stderr: pastTheVerifier, asksTheSigner: true, probes: 2},
		{name: "status --json on a finished owner setup, which reads the head as pending does", args: []string{"status", "--json"}, cfg: callbackCfg, finishedOwner: true, exit: 1, stderr: pastTheVerifier, asksTheSigner: true, probes: 2},
		{name: "approve", args: []string{"approve", id, "--yes"}, cfg: callbackCfg, exit: 1, stderr: pastTheVerifier, asksTheSigner: true, probes: 2},
		{name: "deny, which reads no head and stops at the unreachable service", args: []string{"deny", id}, cfg: callbackCfg, exit: 1, stderr: "the denial could not be sent", asksTheSigner: true},
		{name: "pending with a key file, which is not opened", args: []string{"pending", "--json"}, cfg: signer.Config{Kind: signer.KindFile, Path: "/no/such/key"}, exit: 1, stderr: refused},
		{name: "pending with a helper command", args: []string{"pending", "--json"}, cfg: signer.Config{Kind: signer.KindExec, Cmd: []string{"/no/such/helper"}, Pub: signertest.Pub()}, exit: 1, stderr: refused},
		{name: "pending with a read key of its own", args: []string{"pending", "--json"}, cfg: callbackCfg, ownReadKey: true, exit: 1, stderr: "this device's tokens are signed by its read key, which a call does not open"},
		{name: "a relative TILISM_STATE", args: []string{"key", "list", "--json"}, cfg: callbackCfg, env: map[string]string{"TILISM_STATE": "owner"}, exit: cmdtab.ExitUsage, stderr: "TILISM_STATE is relative"},
		{name: "deny of a change, which change cancel runs", args: []string{"deny", "c-" + strings.Repeat("ab", 16)}, cfg: callbackCfg, exit: 1, stderr: "no change waits on this device"},
		{name: "a command that a call does not run", args: []string{"scan", "host"}, cfg: callbackCfg, exit: cmdtab.ExitUsage, stderr: "a call into the app runs only init, status, pending, approve, deny, notifications register, notifications unregister, publish, signin add, signin remove, signin providers, host join, device add, device approve, device pending, signin block, key list, key review, key revoke, change cancel, restore dismiss, state remove-retired,"},
		{name: "notifications register on a staged read key, which asks no key", args: []string{"notifications", "register", "--apns-token", "0a1b", "--environment", "production"}, cfg: callbackCfg, exit: 1, stderr: "not in a published policy yet"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			var asked []string
			made, checkMade, checked := 0, 0, 0
			e := &entry{run: run, sign: func() signer.Callback {
				made++
				return hostSigner(helperAnswering(t, &asked))
			}, verify: func() signer.VerifyCallback {
				checkMade++
				return hostVerifier(func(armored, message []byte, namespace, keyLine string) int {
					checked++
					return signertest.Check(armored, message, namespace, keyLine)
				})
			}}
			env := ownerState(t, r.cfg, r.ownReadKey)
			if r.finishedOwner {
				markOwnerDone(t, env)
			}
			maps.Copy(env, r.env)
			request, err := json.Marshal(callRequest{Args: r.args, Env: env, TimeoutS: 20})
			if err != nil {
				t.Fatal(err)
			}
			a := ask(t, e, string(request))
			if a.Exit != r.exit || !strings.Contains(a.Stdout, r.stdout) || !strings.Contains(a.Stderr, r.stderr) {
				t.Errorf("answer %+v, want exit %d, stdout with %q and stderr with %q", a, r.exit, r.stdout, r.stderr)
			}
			if first := slices.Index(asked, "pub") == 0; r.asksTheSigner != first || !r.asksTheSigner && len(asked) != 0 {
				t.Errorf("the signer was asked %q, and the command should ask it for its key first: %v", asked, r.asksTheSigner)
			}
			if made != 1 || checkMade != 1 {
				t.Errorf("the call asked for its signer %d times and its check %d times, want once each", made, checkMade)
			}
			if checked != r.probes {
				t.Errorf("the app's check was asked %d times, want %d, the probe's when the command builds its verifier", checked, r.probes)
			}
		})
	}
}

func appRecoveryKey(role string) *ecdsa.PrivateKey { return signertest.Key("the app's " + role) }

func appHoldingItsKeys(t *testing.T, asked *[]string) appSigner {
	return func(request []byte) ([]byte, bool) {
		var req signerRequest
		if err := json.Unmarshal(request, &req); err != nil || len(req.Argv) < 3 || req.Argv[0] != "--key" {
			t.Errorf("the signer was sent %q, which names no key: %v", request, err)
			return nil, false
		}
		role, args := req.Argv[1], req.Argv[2:]
		logged := role + " " + args[0]
		if args[0] == "sign" && len(req.Stdin) >= 4 {
			if n := int64(binary.BigEndian.Uint32(req.Stdin)); n <= int64(len(req.Stdin)-4) {
				ns, _ := sshsig.PreimageNamespace(req.Stdin[4 : 4+n])
				logged += " " + ns
			}
		}
		*asked = append(*asked, logged)
		serve := signertest.Serve
		switch role {
		case "read":
			serve = signertest.ServeOther
		case "recovery-1", "recovery-2":
			serve = signertest.ServeKey(appRecoveryKey(role))
		}
		var out, errOut bytes.Buffer
		exit := serve(args, bytes.NewReader(req.Stdin), &out, &errOut)
		answer, err := json.Marshal(signerAnswer{Exit: exit, Stdout: out.String(), Stderr: errOut.String()})
		if err != nil {
			t.Errorf("the answer of the signer: %v", err)
			return nil, false
		}
		return answer, true
	}
}

func callWith(t *testing.T, e *entry, env map[string]string, args ...string) callAnswer {
	t.Helper()
	request, err := json.Marshal(callRequest{Args: args, Env: env, TimeoutS: 20})
	if err != nil {
		t.Fatal(err)
	}
	return ask(t, e, string(request))
}

func changeOwnerState(t *testing.T, env map[string]string, change func(*keys.State)) {
	t.Helper()
	paths, err := localstate.Resolve(func(k string) string { return env[k] }, "", "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := keys.Load(paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	change(&s)
	if err := keys.Save(paths.Owner, s); err != nil {
		t.Fatal(err)
	}
}

func TestACallSignsItsReadTokensWithTheReadKeyThatTheAppHolds(t *testing.T) {
	adminCfg := signer.Config{Kind: signer.KindExec, Cmd: []string{"--key", "admin"}, Pub: signertest.Pub(), Presence: true}
	const pastTheReadToken = "the coordination service could not be asked for policy version 1"
	readSign := "read sign " + readauth.Namespace
	rows := []struct {
		name   string
		args   []string
		byInit bool
	}{
		{name: "status --json", args: []string{"status", "--json"}},
		{name: "pending --json", args: []string{"pending", "--json"}},
		{name: "approve", args: []string{"approve", "r-" + strings.Repeat("ab", 16), "--yes"}},
		{name: "pending --json after init owner in a call", args: []string{"pending", "--json"}, byInit: true},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			var asked []string
			e := &entry{run: run, sign: func() signer.Callback { return hostSigner(appHoldingItsKeys(t, &asked)) },
				verify: func() signer.VerifyCallback { return hostVerifier(signertest.Check) }}
			var env map[string]string
			if r.byInit {
				env = map[string]string{"XDG_CONFIG_HOME": t.TempDir()}
				if a := callWith(t, e, env, "init", "owner", "--label", "phone", "--json"); a.Exit != cmdtab.ExitLook || !strings.Contains(a.Stdout, `"waiting_for":["account-token"]`) {
					t.Fatalf("init owner answered %+v, want exit 3 and the document of a setup that waits for the account token", a)
				}
				markOwnerDone(t, env)
				changeOwnerState(t, env, publishedAccount)
				asked = nil
			} else {
				env = ownerState(t, adminCfg, true)
				markOwnerDone(t, env)
				changeOwnerState(t, env, func(s *keys.State) {
					s.ReadKey, s.ReadKeyStore = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signertest.OtherPublicKey()))), "app"
				})
			}
			if a := callWith(t, e, env, r.args...); a.Exit != 1 || !strings.Contains(a.Stderr, pastTheReadToken) {
				t.Errorf("answer %+v, want exit 1 and stderr with %q", a, pastTheReadToken)
			}
			if !slices.Contains(asked, readSign) || slices.ContainsFunc(asked, func(l string) bool { return strings.HasPrefix(l, "admin sign") }) {
				t.Errorf("the app was asked %q, want %q and no signature of the admin key", asked, readSign)
			}
		})
	}
}

func TestARecoveryReadsTheFileThatTheExportSealsForTheRecoveryKeyThatACallDesignated(t *testing.T) {
	var asked []string
	e := &entry{run: run, sign: func() signer.Callback { return hostSigner(appHoldingItsKeys(t, &asked)) },
		verify: func() signer.VerifyCallback { return hostVerifier(signertest.Check) }}
	env := map[string]string{"XDG_CONFIG_HOME": t.TempDir()}
	if a := callWith(t, e, env, "init", "owner", "--label", "phone", "--json"); a.Exit != cmdtab.ExitLook || !strings.Contains(a.Stdout, `"waiting_for":["account-token"]`) {
		t.Fatalf("init owner answered %+v, want exit 3 and the document of a setup that waits for the account token", a)
	}
	paths, err := localstate.Resolve(func(k string) string { return env[k] }, "", "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := keys.Load(paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(s.Keys, func(k keys.Key) bool { return k.Label == "recovery-1" && k.Kind == "recovery" })
	if i < 0 {
		t.Fatalf("the call recorded the keys %+v, want recovery-1 of kind recovery", s.Keys)
	}
	recorded := s.Keys[i].Pub

	scalar, err := appRecoveryKey("recovery-1").Bytes()
	if err != nil {
		t.Fatal(err)
	}
	file, refusal := sealRecoveryKey(scalar, []byte(sealPassphrase), []byte("recovery-1"))
	if refusal != "" {
		t.Fatalf("the export refused with %q", refusal)
	}
	media := filepath.Join(t.TempDir(), "recovery-1")
	if err := os.WriteFile(media, file, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(media+".pub", []byte(recorded+" recovery-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	askpass := filepath.Join(t.TempDir(), "askpass")
	if err := os.WriteFile(askpass, []byte("#!/bin/sh\necho '"+sealPassphrase+"'\n"), 0o700); err != nil { //nolint:gosec // G306: a program that the signer runs, in the test's own directory
		t.Fatal(err)
	}
	t.Setenv("SSH_ASKPASS", askpass)
	t.Setenv("SSH_ASKPASS_REQUIRE", "force")
	fresh := map[string]string{"XDG_CONFIG_HOME": t.TempDir()}
	a := keys.New(func(k string) string { return fresh[k] })
	a.Terminal, a.In, a.Out, a.Err = true, strings.NewReader(""), io.Discard, io.Discard
	k, err := a.RecoveryKey(t.Context(), media)
	if err != nil {
		t.Fatalf("the recovery's read of the sealed file: %v", err)
	}
	if k.Pub != recorded || k.Signer.Kind != signer.KindFile || k.Signer.Path != media {
		t.Errorf("the recovery holds %+v, want the key %s that the call recorded, as the file %s", k, recorded, media)
	}
}
