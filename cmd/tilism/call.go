package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tilism-labs/tilism-access/internal/capped"
	"github.com/tilism-labs/tilism-access/internal/client/cmdtab"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/verifycode"
)

const (
	// maxStdout is the most that a call's standard output may hold. It is never cut: a command that writes more fails.
	maxStdout = 32 << 20
	// maxStderr is how much of a call's standard error is kept. It may be cut, and the answer says so.
	maxStderr       = 64 << 10
	defaultTimeoutS = 30
	maxTimeoutS     = 300
	// maxRequest, maxArgs, maxEnv and maxEnvBytes bound what a request may make this process hold, because on a phone a
	// request that exhausts memory ends the app.
	maxRequest  = 1 << 20
	maxArgs     = 256
	maxEnv      = 256
	maxEnvBytes = 64 << 10
	// maxSignerAnswer bounds the JSON of the app's signer's answer, which is copied out of C no further. The exec signer
	// reads at most 64 KiB of stdout and JSON escapes a byte in at most 6, so 1 MiB holds the largest answer with room
	// for stderr.
	maxSignerAnswer = 1 << 20
)

// callRequest is the JSON that a call takes. Env is the whole environment that the command sees, and the process's own is
// never read. A call has no stdin.
type callRequest struct {
	Args     []string          `json:"args"`
	Env      map[string]string `json:"env"`
	TimeoutS int               `json:"timeout_s"`
}

// callAnswer is the JSON that a call gives back. Stdout holds every byte that the command wrote, or nothing when the call
// failed for it; Stderr may be cut.
type callAnswer struct {
	Exit            int    `json:"exit"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StderrTruncated bool   `json:"stderr_truncated,omitempty"`
}

type runFunc func(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int

// entry runs 1 call at a time, behind busy, and asks sign and verify once each at the start of each call, so that 1
// call has 1 signer and 1 check. A nil verify gives a call a check that never gives a verdict.
type entry struct {
	busy   sync.Mutex
	run    runFunc
	sign   func() signer.Callback
	verify func() signer.VerifyCallback
}

func (e *entry) callbacks() (signer.Callback, signer.VerifyCallback) {
	if e.verify == nil {
		return e.sign(), nil
	}
	return e.sign(), e.verify()
}

// call answers 1 JSON request with the answer's JSON and never fails or panics: a malformed request gets the usage error's
// exit code, and a call that arrives while another runs gets the busy exit code at once. It answers only once the command
// and every callback of it have returned, because Go can cancel neither.
func (e *entry) call(ctx context.Context, request []byte) (answer []byte) {
	if !e.busy.TryLock() {
		return refusal(cmdtab.ExitBusy, "another call is running in this process")
	}
	defer e.busy.Unlock()
	if len(request) > maxRequest {
		return requestTooLong(len(request))
	}
	req, err := parseRequest(request)
	if err != nil {
		return refusal(cmdtab.ExitUsage, "bad request: "+err.Error())
	}
	defer func() {
		// A panic that reached C would end the app, with a signing perhaps in flight.
		if p := recover(); p != nil {
			answer = refusal(cmdtab.ExitFailed, fmt.Sprintf("internal error: %v", p))
		}
	}()
	var running inFlight
	defer running.end()
	sign, verify := e.callbacks()
	ctx, cancel := context.WithTimeout(signer.WithCallbacks(ctx, running.signer(sign), running.verifier(verify)), time.Duration(req.TimeoutS)*time.Second)
	defer cancel()
	stdout, stderr := capped.New(maxStdout), capped.New(maxStderr)
	getenv := func(name string) string { return req.Env[name] }
	code := e.run(ctx, req.Args, getenv, bytes.NewReader(nil), stdout, stderr)
	return finish(code, stdout, stderr, errors.Is(ctx.Err(), context.DeadlineExceeded) && code != 0, req.TimeoutS)
}

// inFlight counts the app's callbacks of 1 call that are running, so that the call answers only after each has
// returned, because a callback can outlive the command. A callback that would start after end is not made: the signer's
// fails and the check gives no verdict.
type inFlight struct {
	mu    sync.Mutex
	ended bool
	wg    sync.WaitGroup
}

// enter reports whether a callback may start, and counts it when it may. Each true is followed by 1 wg.Done.
func (f *inFlight) enter() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ended {
		return false
	}
	f.wg.Add(1)
	return true
}

// end refuses every later callback and waits for those that are running.
func (f *inFlight) end() {
	f.mu.Lock()
	f.ended = true
	f.mu.Unlock()
	f.wg.Wait()
}

var errCallEnded = errors.New("the call has ended, and its signer is not called again")

// signer is sign counted by f. A nil sign stays nil, which [signer.WithCallbacks] gives its own meaning.
func (f *inFlight) signer(sign signer.Callback) signer.Callback {
	if sign == nil {
		return nil
	}
	return func(argv []string, stdin []byte) ([]byte, []byte, int, error) {
		if !f.enter() {
			return nil, nil, 0, errCallEnded
		}
		defer f.wg.Done()
		return sign(argv, stdin)
	}
}

// verifier is verify counted by f. A nil verify stays nil, the check that never gives a verdict.
func (f *inFlight) verifier(verify signer.VerifyCallback) signer.VerifyCallback {
	if verify == nil {
		return nil
	}
	return func(armored, message []byte, namespace, keyLine string) int {
		if !f.enter() {
			return verifycode.None
		}
		defer f.wg.Done()
		return verify(armored, message, namespace, keyLine)
	}
}

func requestTooLong(n int) []byte {
	return refusal(cmdtab.ExitUsage, fmt.Sprintf("bad request: it is %d bytes, and a request is at most %d", n, maxRequest))
}

// parseRequest refuses everything that is not exactly 1 request: a field it does not know (a misspelt timeout_s would run
// with the default and cut an approval short), text after the request, no args, args or env over the caps, or a timeout
// out of range.
func parseRequest(raw []byte) (callRequest, error) {
	var req callRequest
	if err := decodeOne(raw, &req); err != nil {
		return callRequest{}, err
	}
	if err := checkSizes(req); err != nil {
		return callRequest{}, err
	}
	switch {
	case len(req.Args) == 0:
		return callRequest{}, errors.New("args is empty")
	case req.TimeoutS == 0:
		req.TimeoutS = defaultTimeoutS
	case req.TimeoutS < 0 || req.TimeoutS > maxTimeoutS:
		return callRequest{}, fmt.Errorf("timeout_s is %d, and it is at most %d", req.TimeoutS, maxTimeoutS)
	}
	return req, nil
}

func checkSizes(req callRequest) error {
	switch {
	case len(req.Args) > maxArgs:
		return fmt.Errorf("args has %d entries, and it has at most %d", len(req.Args), maxArgs)
	case len(req.Env) > maxEnv:
		return fmt.Errorf("env has %d entries, and it has at most %d", len(req.Env), maxEnv)
	}
	for k, v := range req.Env {
		if len(k) > maxEnvBytes || len(v) > maxEnvBytes {
			return fmt.Errorf("env holds a name or value of %d bytes, and each is at most %d", max(len(k), len(v)), maxEnvBytes)
		}
	}
	return nil
}

// finish is the answer of a command that exited with code. A command that wrote more than maxStdout, or bytes that JSON
// cannot carry as they are, fails the call, because a cut or changed stdout would look like the command's own.
func finish(code int, stdout, stderr *capped.Writer, timedOut bool, timeoutS int) []byte {
	a := callAnswer{Exit: code, Stderr: strings.ToValidUTF8(string(stderr.Bytes()), "�"), StderrTruncated: stderr.Truncated()}
	switch {
	case stdout.Truncated():
		return refusal(cmdtab.ExitFailed, fmt.Sprintf("the command wrote more than %d bytes to stdout, which a call does not cut", maxStdout))
	case !utf8.Valid(stdout.Bytes()):
		return refusal(cmdtab.ExitFailed, "the command wrote bytes to stdout that are not UTF-8, which a call cannot carry unchanged")
	}
	a.Stdout = string(stdout.Bytes())
	if timedOut {
		a.Stderr += fmt.Sprintf("tilism: stopped after timeout_s, %d seconds\n", timeoutS)
	}
	return encode(a)
}

func refusal(code int, why string) []byte {
	return encode(callAnswer{Exit: code, Stderr: "tilism: " + why + "\n"})
}

func encode(a callAnswer) []byte {
	b, err := json.Marshal(a)
	if err != nil {
		panic("tilism: a call's answer is plain strings and numbers, and json cannot fail to encode them: " + err.Error())
	}
	return b
}

// signerRequest and signerAnswer are the JSON between Go and the app's signer callback: the helper's argv and stdin in,
// its exit status and its text out. Stdin is binary and goes as base64.
type signerRequest struct {
	Argv  []string `json:"argv"`
	Stdin []byte   `json:"stdin"`
}

type signerAnswer struct {
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

// appSigner is the app's signer as hostSigner calls it, with answered false when the signer gave none (a NULL answer).
type appSigner func(request []byte) (answer []byte, answered bool)

// hostSigner is the [signer.Callback] that carries the exec signer protocol to the app as JSON through invoke. A nil
// invoke, an answer over maxSignerAnswer bytes, or one that is not exactly 1 answer fails the signature.
func hostSigner(invoke appSigner) signer.Callback {
	return func(argv []string, stdin []byte) (stdout, stderr []byte, status int, err error) {
		if invoke == nil {
			return nil, nil, 0, errors.New("no signer is registered, and the app registers one with TilismSetSigner")
		}
		req, err := json.Marshal(signerRequest{Argv: argv, Stdin: stdin})
		if err != nil {
			return nil, nil, 0, err
		}
		raw, answered := invoke(req)
		switch {
		case !answered:
			return nil, nil, 0, errors.New("the app's signer gave no answer")
		case len(raw) > maxSignerAnswer:
			return nil, nil, 0, fmt.Errorf("the app's signer answered more than %d bytes, which no answer of a signer needs", maxSignerAnswer)
		}
		var a signerAnswer
		if err := decodeOne(raw, &a); err != nil {
			return nil, nil, 0, fmt.Errorf("the signer's answer is not the JSON that a signer gives: %w", err)
		}
		return []byte(a.Stdout), []byte(a.Stderr), a.Exit, nil
	}
}

type appVerifier func(armored, message []byte, namespace, keyLine string) (code int)

// hostVerifier is the [signer.VerifyCallback] that carries a check of a signature to the app through invoke. A nil invoke,
// and every input over the bounds of TilismJudge ([judgeable]), gives no verdict without calling the app.
func hostVerifier(invoke appVerifier) signer.VerifyCallback {
	if invoke == nil {
		return nil
	}
	return func(armored, message []byte, namespace, keyLine string) int {
		if !judgeable(len(armored), len(message), len(namespace), len(keyLine)) {
			return verifycode.None
		}
		return invoke(armored, message, namespace, keyLine)
	}
}

// decodeOne decodes raw into v, which must be exactly 1 JSON value with no field that v does not have and no text after
// it.
func decodeOne(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("text follows the JSON")
	}
	return nil
}
