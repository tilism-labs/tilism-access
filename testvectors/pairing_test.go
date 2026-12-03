package testvectors

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

var inputsOf = filesOf

const (
	pairingTenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	pairingHead   = "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658"
	swapRun       = "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f"
	swapSecret    = "66666666666666666666666666666666"
)

func validPairingCases(t *testing.T) map[string]PairingEntry {
	t.Helper()
	invite := map[string]string{"flow": "agent-invite", "tenant": pairingTenant, "run_id": "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f", "commit_nonce": "11"}
	signin := map[string]string{"flow": "device-signin", "tenant": pairingTenant, "run_id": "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f", "joiner_key": "00", "commit_nonce": "44", "head": pairingHead}
	hash := strings.Repeat("ab", 32)
	return map[string]PairingEntry{
		"commit": {Function: FunctionCommit, Hash: hash, ID: "commit-agent-invite-laptop", Inputs: inputsOf(t, invite), Want: Accept},
		"commit-signin": {
			Function: FunctionCommit, Hash: hash, ID: "commit-device-signin", Inputs: inputsOf(t, signin), Want: Accept,
		},
		"code": {
			Code: "65E6H7P0", Function: FunctionCode, Hash: hash, ID: "code-agent-invite-laptop", Preimage: "00ff", Want: Accept,
			Inputs: inputsOf(t, map[string]string{"flow": "agent-invite", "tenant": pairingTenant, "run_id": invite["run_id"], "device": "laptop", "joiner_key": "00", "commit_nonce": "11"}),
		},
		"confirm": {
			Code: "1FVDK9QF", Function: FunctionConfirm, ID: "confirm-device-signin", Want: Accept,
			Inputs: inputsOf(t, map[string]string{"answer_nonce": "55", "commit_nonce": "44", "flow": "device-signin", "head": pairingHead, "joiner_key": "00", "run_id": signin["run_id"], "tenant": pairingTenant}),
		},
		"read-accept": {Code: "65E6H7P0", Function: FunctionRead, ID: "read-accept-hyphen", Inputs: inputsOf(t, map[string]string{"typed": "363565362d48375030"}), Want: Accept},
		"read-refuse": {Function: FunctionRead, ID: "read-refuse-too-short", Inputs: inputsOf(t, map[string]string{"typed": "36356536483750"}), Reason: ReasonTypo, Want: Refuse},
		"payload": {
			Function: FunctionPayload, ID: "payload-role-swap-laptop", Payload: "746c", Want: Accept,
			Inputs: inputsOf(t, map[string]string{"code": "4143E0PF", "device": "laptop", "flow": "device-invite", "kind": "code", "run_id": swapRun, "secret": swapSecret}),
		},
		"scan-accept": {
			Code: "4143E0PF", Function: FunctionScan, ID: "scan-accept-role-swap-laptop", Want: Accept,
			Inputs: inputsOf(t, map[string]string{"device": "laptop", "flow": "device-invite", "kind": "code", "payload": "746c", "run_id": swapRun, "swap": "true"}),
		},
		"scan-refuse": {
			Function: FunctionScan, ID: "scan-refuse-other-run", Reason: ReasonPayload, Step: 3, Want: Refuse,
			Inputs: inputsOf(t, map[string]string{"flow": "device-invite", "kind": "code", "payload": "746c", "run_id": swapRun}),
		},
		"proof": {
			Function: FunctionProof, Hash: hash, ID: "proof-device-signin", Preimage: "00ff", Want: Accept,
			Inputs: inputsOf(t, map[string]string{"answer_nonce": "55", "commit_nonce": "44", "flow": "device-signin", "head": pairingHead, "joiner_key": "00", "run_id": signin["run_id"], "secret": swapSecret, "tenant": pairingTenant}),
		},
	}
}

func pairingFS(t *testing.T, cases ...PairingEntry) fstest.MapFS {
	t.Helper()
	raw, err := canon.Encode(manifestOf[PairingEntry]{Cases: canon.NewList(cases...)})
	if err != nil {
		t.Fatal(err)
	}
	return fstest.MapFS{"pairing/manifest.json": {Data: raw}}
}

func TestLoadPairingReadsTheEmbeddedFamily(t *testing.T) {
	if _, err := LoadPairing(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadPairingReadsACaseOfEachShape(t *testing.T) {
	codeWithoutHash := validPairingCases(t)["code"]
	codeWithoutHash.Hash, codeWithoutHash.Preimage = "", ""
	codeOfSignin := validPairingCases(t)["confirm"]
	codeOfSignin.Function, codeOfSignin.ID = FunctionCode, "code-device-signin"
	cases := validPairingCases(t)
	cases["code without a hash"] = codeWithoutHash
	cases["code with every optional input"] = codeOfSignin
	for name, e := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := loadPairingFS(pairingFS(t, e))
			if err != nil || len(got) != 1 {
				t.Fatalf("loadPairingFS = %d cases, %v", len(got), err)
			}
			if got[0].ID != e.ID || got[0].Input("flow") != e.Input("flow") {
				t.Errorf("loadPairingFS returned %s with the flow %q, want %s with %q", got[0].ID, got[0].Input("flow"), e.ID, e.Input("flow"))
			}
		})
	}
}

func TestPairingEntryInputIsEmptyForAnInputThatTheCaseDoesNotSet(t *testing.T) {
	if got := validPairingCases(t)["code"].Input("answer_nonce"); got != "" {
		t.Errorf("Input(answer_nonce) = %q, want the empty string", got)
	}
}

func TestLoadPairingRefusesACaseThatBreaksARuleOfTheFamily(t *testing.T) {
	with := func(e PairingEntry, name, value string) canon.Entries[string] {
		set := map[string]string{name: value}
		for in := range e.Inputs.All() {
			if in.Name != name {
				set[in.Name] = in.Value
			}
		}
		return inputsOf(t, set)
	}
	without := func(e PairingEntry, names ...string) canon.Entries[string] {
		kept := map[string]string{}
		for in := range e.Inputs.All() {
			if !slices.Contains(names, in.Name) {
				kept[in.Name] = in.Value
			}
		}
		return inputsOf(t, kept)
	}
	for _, row := range []struct {
		name string
		from string
		edit func(*PairingEntry)
	}{
		{"a function that the family lacks", "code", func(e *PairingEntry) { e.Function, e.ID = "seal", "seal-laptop" }},
		{"a want that is not accept or refuse", "read-accept", func(e *PairingEntry) { e.Want = "maybe" }},
		{"a computation that refuses", "code", func(e *PairingEntry) { e.Want, e.Reason = Refuse, ReasonTypo }},
		{"a refusal with a reason other than Typo", "read-refuse", func(e *PairingEntry) { e.Reason = "Shape" }},
		{"an id of another function", "code", func(e *PairingEntry) { e.ID = "commit-agent-invite-laptop" }},
		{"a read id of another verdict", "read-accept", func(e *PairingEntry) { e.ID = "read-refuse-hyphen" }},
		{"an id with an upper-case word", "code", func(e *PairingEntry) { e.ID = "code-agent-invite-Laptop" }},
		{"an input that the function does not read", "commit", func(e *PairingEntry) { e.Inputs = with(*e, "device", "laptop") }},
		{"a flow that pairing.md does not name", "code", func(e *PairingEntry) { e.Inputs = with(*e, "flow", "agent-invit") }},
		{"a nonce that is not hex", "code", func(e *PairingEntry) { e.Inputs = with(*e, "commit_nonce", "1g") }},
		{"a head that is not sha256 and 64 hex digits", "commit-signin", func(e *PairingEntry) { e.Inputs = with(*e, "head", pairingHead[:len(pairingHead)-2]) }},
		{"a code with no key", "code", func(e *PairingEntry) { e.Inputs = without(*e, "joiner_key") }},
		{"a commit of device-signin with no head", "commit-signin", func(e *PairingEntry) { e.Inputs = without(*e, "head") }},
		{"a commit of an invite flow with a head", "commit", func(e *PairingEntry) { e.Inputs = with(*e, "head", pairingHead) }},
		{"a commit with no hash", "commit", func(e *PairingEntry) { e.Hash = "" }},
		{"a hash in upper case", "commit", func(e *PairingEntry) { e.Hash = strings.Repeat("AB", 32) }},
		{"a hash on a read", "read-accept", func(e *PairingEntry) { e.Hash = strings.Repeat("ab", 32) }},
		{"a code with a letter outside the alphabet", "code", func(e *PairingEntry) { e.Code = "65E6H7PO" }},
		{"a code on a commit", "commit", func(e *PairingEntry) { e.Code = "65E6H7P0" }},
		{"a code case with no code", "code", func(e *PairingEntry) { e.Code = "" }},
		{"a read that accepts with no code", "read-accept", func(e *PairingEntry) { e.Code = "" }},
		{"a read that refuses with a code", "read-refuse", func(e *PairingEntry) { e.Code = "65E6H7P0" }},
		{"a preimage of odd length", "code", func(e *PairingEntry) { e.Preimage = "00f" }},
		{"a preimage on a read", "read-accept", func(e *PairingEntry) { e.Preimage = "00ff" }},
		{"a scan that refuses with the reason Typo", "scan-refuse", func(e *PairingEntry) { e.Reason = ReasonTypo }},
		{"a scan that refuses at no step", "scan-refuse", func(e *PairingEntry) { e.Step = 0 }},
		{"a scan that refuses at step 4, which compares", "scan-refuse", func(e *PairingEntry) { e.Step = 4 }},
		{"a payload case with no payload", "payload", func(e *PairingEntry) { e.Payload = "" }},
		{"a secret of 15 bytes", "payload", func(e *PairingEntry) { e.Inputs = with(*e, "secret", swapSecret[2:]) }},
		{"a proof with no hash", "proof", func(e *PairingEntry) { e.Hash = "" }},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := validPairingCases(t)[row.from]
			row.edit(&e)
			if _, err := loadPairingFS(pairingFS(t, e)); !errors.Is(err, ErrPairingCase) {
				t.Errorf("loadPairingFS error = %v; want %v", err, ErrPairingCase)
			}
		})
	}
	t.Run("a field that the schema lacks", func(t *testing.T) {
		raw := `{"cases":[{"code":"65E6H7P0","files":{},"function":"code","id":"code-agent-invite-laptop","inputs":{},"want":"accept"}]}`
		fsys := fstest.MapFS{"pairing/manifest.json": {Data: []byte(raw)}}
		if _, err := loadPairingFS(fsys); !errors.Is(err, canon.ErrUnknownField) {
			t.Errorf("loadPairingFS error = %v; want %v", err, canon.ErrUnknownField)
		}
	})
}
