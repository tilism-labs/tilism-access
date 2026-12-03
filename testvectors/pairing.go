package testvectors

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

var ErrPairingCase = errors.New("testvectors: a pairing case breaks a rule of its family")

const (
	FunctionCommit  = "commit"
	FunctionCode    = "code"
	FunctionConfirm = "confirm"
	FunctionRead    = "read"
	FunctionPayload = "payload"
	FunctionScan    = "scan"
	FunctionProof   = "proof"
)

// ReasonTypo is the reason of a read case that refuses its input, matching pkg/agentdoc's ErrTypo.
const ReasonTypo = "Typo"

// ReasonPayload is the reason of a scan case that refuses its input, matching pkg/agentdoc's ErrPayload.
const ReasonPayload = "Payload"

const (
	firstScanStep = 1
	lastScanStep  = 3
)

// flowDeviceSignin is the 1 flow whose commitment has an extra.
const flowDeviceSignin = "device-signin"

const codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	codeText  = regexp.MustCompile("^[" + codeAlphabet + "]{8}$")
	bytesHex  = regexp.MustCompile(`^([0-9a-f]{2})+$`)
	secretHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// PairingEntry is 1 case of the pairing family, as its manifest writes it. A case holds its inputs inline and names no
// file.
type PairingEntry struct {
	// Code is the code that the case computes, or the code that a read or a scan case reads from its input. It is set on
	// code and confirm, and on a read or a scan that accepts.
	Code     string `bundle:"code,omitempty"`
	Function string `bundle:"function"`
	// Hash is the 64 lower-case hex digits of the SHA-256 that the case computes, the commitment for a commit, or of the
	// HMAC-SHA-256 proof for a proof. It is set on every commit and proof, and on a code or confirm only where the spec
	// prints it.
	Hash string `bundle:"hash,omitempty"`
	// ID is <function>-<what>, and <function>-<want>-<what> for a read or a scan, so that a copied case with a stale id
	// fails.
	ID string `bundle:"id"`
	// Inputs maps an input name to its value. A name that is absent is the empty string, which the formulas frame as
	// S("").
	Inputs   canon.Entries[string] `bundle:"inputs"`
	Payload  string                `bundle:"payload,omitempty"`
	Preimage string                `bundle:"preimage,omitempty"`
	Reason   string                `bundle:"reason,omitempty"`
	// Step is the step that refuses, set exactly on a scan that refuses.
	Step uint64 `bundle:"step,omitempty"`
	// Want is accept for every computation, and for a read or a scan accept or refuse.
	Want string `bundle:"want"`
}

// Input returns the value of the named input, which is the empty string when the case does not set it.
func (e PairingEntry) Input(name string) string {
	v, _ := e.Inputs.Get(name)
	return v
}

// LoadPairing returns the cases of the pairing family from the embedded corpus, in manifest order. It fails as [Load]
// does, and with [ErrPairingCase] when a case breaks a rule of the family.
func LoadPairing() ([]PairingEntry, error) { return loadPairingFS(corpus) }

func loadPairingFS(fsys fs.FS) ([]PairingEntry, error) {
	read, err := readFamily[PairingEntry](fsys, "pairing")
	if err != nil {
		return nil, err
	}
	entries := make([]PairingEntry, 0, len(read))
	for _, r := range read {
		entries = append(entries, r.entry)
	}
	return entries, nil
}

func (e PairingEntry) caseID() string                 { return e.ID }
func (PairingEntry) caseFiles() canon.Entries[string] { return canon.Entries[string]{} }

func (e PairingEntry) check() error {
	rule, ok := e.inputRule()
	if !ok {
		return fmt.Errorf("%w: the function %q is none of the family's", ErrPairingCase, e.Function)
	}
	if err := e.checkVerdict(); err != nil {
		return err
	}
	if err := e.checkID(); err != nil {
		return err
	}
	if err := e.checkInputs(rule); err != nil {
		return err
	}
	return e.checkResults()
}

func (e PairingEntry) reads() bool { return e.Function == FunctionRead || e.Function == FunctionScan }

func (e PairingEntry) hashes() bool { return !e.reads() && e.Function != FunctionPayload }

func (e PairingEntry) checkVerdict() error {
	if e.Want != Accept && e.Want != Refuse {
		return fmt.Errorf("%w: want is %q, which is not accept or refuse", ErrPairingCase, e.Want)
	}
	if !e.reads() && e.Want != Accept {
		return fmt.Errorf("%w: a %s that refuses, and every computation is an accept", ErrPairingCase, e.Function)
	}
	wantReason, scanRefusal := "", e.Function == FunctionScan && e.Want == Refuse
	switch {
	case e.Want == Refuse && e.Function == FunctionRead:
		wantReason = ReasonTypo
	case scanRefusal:
		wantReason = ReasonPayload
	}
	if e.Reason != wantReason {
		return fmt.Errorf("%w: a %s %s with the reason %q, and exactly a read that refuses has %s and a scan that refuses %s", ErrPairingCase, e.Function, e.Want, e.Reason, ReasonTypo, ReasonPayload)
	}
	if (e.Step != 0) != scanRefusal || scanRefusal && (e.Step < firstScanStep || e.Step > lastScanStep) {
		return fmt.Errorf("%w: a %s %s at the step %d, and exactly a scan that refuses has a step, from %d to %d", ErrPairingCase, e.Function, e.Want, e.Step, firstScanStep, lastScanStep)
	}
	return nil
}

func (e PairingEntry) checkID() error {
	prefix := e.Function + "-"
	if e.reads() {
		prefix += e.Want + "-"
	}
	if what, ok := strings.CutPrefix(e.ID, prefix); !ok || !caseWords.MatchString(what) {
		return fmt.Errorf("%w: the id is not %s and lower-case words joined by -", ErrPairingCase, prefix)
	}
	return nil
}

type inputRule struct{ required, optional []string }

func (e PairingEntry) inputRule() (inputRule, bool) {
	switch e.Function {
	case FunctionCommit:
		rule := inputRule{required: []string{"flow", "tenant", "run_id", "commit_nonce"}}
		if e.Input("flow") == flowDeviceSignin {
			rule.required = append(rule.required, "joiner_key", "head")
		}
		return rule, true
	case FunctionCode:
		return inputRule{
			required: []string{"flow", "tenant", "run_id", "joiner_key", "commit_nonce"},
			optional: []string{"device", "answer_nonce", "head"},
		}, true
	case FunctionConfirm:
		return inputRule{required: []string{"flow", "tenant", "run_id", "joiner_key", "commit_nonce", "answer_nonce", "head"}}, true
	case FunctionRead:
		return inputRule{required: []string{"typed"}}, true
	case FunctionPayload:
		return inputRule{required: []string{"flow", "run_id", "kind", "code"}, optional: []string{"device", "secret"}}, true
	case FunctionScan:
		return inputRule{required: []string{"payload", "flow", "run_id", "kind"}, optional: []string{"device", "swap"}}, true
	case FunctionProof:
		return inputRule{
			required: []string{"flow", "tenant", "run_id", "joiner_key", "commit_nonce", "head", "secret"},
			optional: []string{"device", "answer_nonce"},
		}, true
	}
	return inputRule{}, false
}

var payloadKinds = []string{"code", "confirm"}

var pairingFlows = []string{"agent-invite", "device-invite", flowDeviceSignin}

func inputForm(name, value string) bool {
	switch name {
	case "flow":
		return slices.Contains(pairingFlows, value)
	case "joiner_key", "commit_nonce", "answer_nonce", "typed", "payload":
		return bytesHex.MatchString(value)
	case "head":
		return sha256Hash.MatchString(value)
	case "secret":
		return secretHex.MatchString(value)
	case "kind":
		return slices.Contains(payloadKinds, value)
	case "code":
		return codeText.MatchString(value)
	case "swap":
		return value == "true"
	}
	return true
}

func (e PairingEntry) checkInputs(rule inputRule) error {
	for _, name := range rule.required {
		if _, ok := e.Inputs.Get(name); !ok {
			return fmt.Errorf("%w: a %s with no input %q", ErrPairingCase, e.Function, name)
		}
	}
	for in := range e.Inputs.All() {
		if !slices.Contains(rule.required, in.Name) && !slices.Contains(rule.optional, in.Name) {
			return fmt.Errorf("%w: a %s that sets the input %q, which it does not read here", ErrPairingCase, e.Function, in.Name)
		}
		if !inputForm(in.Name, in.Value) {
			return fmt.Errorf("%w: the input %q of a %s is not in its form", ErrPairingCase, in.Name, e.Function)
		}
	}
	return nil
}

func (e PairingEntry) checkResults() error {
	if e.Hash == "" && (e.Function == FunctionCommit || e.Function == FunctionProof) {
		return fmt.Errorf("%w: a %s with no hash, which is its value", ErrPairingCase, e.Function)
	}
	if e.Hash != "" && (!e.hashes() || !digestHex.MatchString(e.Hash)) {
		return fmt.Errorf("%w: the hash %q is not 64 lower-case hex digits on a case that computes one", ErrPairingCase, e.Hash)
	}
	hasCode := e.Function == FunctionCode || e.Function == FunctionConfirm || e.reads() && e.Want == Accept
	if (e.Code != "") != hasCode {
		return fmt.Errorf("%w: a %s %s with the code %q, and exactly a code, a confirm and a read or scan that accepts have one", ErrPairingCase, e.Function, e.Want, e.Code)
	}
	if e.Code != "" && !codeText.MatchString(e.Code) {
		return fmt.Errorf("%w: the code %q is not 8 characters of the alphabet", ErrPairingCase, e.Code)
	}
	if (e.Payload != "") != (e.Function == FunctionPayload) || e.Payload != "" && !bytesHex.MatchString(e.Payload) {
		return fmt.Errorf("%w: a %s with the payload %q, and exactly a payload case has one, as lower-case hex", ErrPairingCase, e.Function, e.Payload)
	}
	if e.Preimage != "" && (!e.hashes() || !bytesHex.MatchString(e.Preimage)) {
		return fmt.Errorf("%w: the preimage is not lower-case hex of bytes on a case that computes a hash", ErrPairingCase)
	}
	return nil
}
