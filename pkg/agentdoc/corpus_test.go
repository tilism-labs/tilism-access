package agentdoc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/testvectors"
)

func TestPairingCorpusCasesAreWhatAgentdocComputes(t *testing.T) {
	cases, err := testvectors.LoadPairing()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			in := pairingInputs{t, c}
			switch c.Function {
			case testvectors.FunctionCommit:
				in.commit()
			case testvectors.FunctionCode:
				in.code()
			case testvectors.FunctionRead:
				in.read()
			case testvectors.FunctionConfirm:
				if !pendingConfirms[c.ID] {
					t.Fatalf("the confirm case %q is not 1 of the 2 that wait for access#895", c.ID)
				}
				t.Skip("pkg/agentdoc has no function for the device sign-in confirmation until access#895")
			default:
				t.Fatalf("the function %q is not one that this test runs", c.Function)
			}
		})
	}
}

// pendingConfirms are the confirm cases that wait for the sign-in confirmation. Any other confirm case, new or renamed,
// fails the test until it is run or listed here.
var pendingConfirms = map[string]bool{"confirm-device-signin": true, "confirm-forked-head": true}

const framingCase = "code-framing"

const anotherFlowCase = "code-another-flow"

type pairingInputs struct {
	t *testing.T
	c testvectors.PairingEntry
}

func (p pairingInputs) bytes(name string) []byte {
	p.t.Helper()
	b, err := hex.DecodeString(p.c.Input(name))
	if err != nil {
		p.t.Fatalf("the input %s is not hex: %v", name, err)
	}
	return b
}

func (p pairingInputs) head() []byte {
	p.t.Helper()
	if p.c.Input("head") == "" {
		return nil
	}
	h, err := policydoc.ParseHash(p.c.Input("head"))
	if err != nil {
		p.t.Fatalf("the input head: %v", err)
	}
	return h[:]
}

func (p pairingInputs) run() string {
	p.t.Helper()
	run, err := runField(Flow(p.c.Input("flow")), p.c.Input("run_id"))
	if err != nil {
		p.t.Fatal(err)
	}
	return string(run)
}

func (p pairingInputs) commit() {
	p.t.Helper()
	var extra []byte
	if p.c.Input("flow") == string(FlowDeviceSignin) {
		extra = frame(p.bytes("joiner_key"), p.head())
	}
	got, err := Commitment(Flow(p.c.Input("flow")), p.c.Input("tenant"), p.c.Input("run_id"), p.bytes("commit_nonce"), extra)
	if err != nil || got != p.c.Hash {
		p.t.Errorf("got %q and %v, want %q", got, err, p.c.Hash)
	}
}

func (p pairingInputs) code() {
	p.t.Helper()
	flow, tenant, device, wire, nonce := Flow(p.c.Input("flow")), p.c.Input("tenant"), p.c.Input("device"), p.bytes("joiner_key"), p.bytes("commit_nonce")
	run, answer, head := p.run(), p.bytes("answer_nonce"), p.head()
	input := codeInput(flow, tenant, run, device, wire, nonce, answer, head)
	sum := sha256.Sum256(input)
	if got := hex.EncodeToString(input); p.c.Preimage != "" && got != p.c.Preimage {
		p.t.Errorf("the input is %s, want %s", got, p.c.Preimage)
	}
	if got := hex.EncodeToString(sum[:]); p.c.Hash != "" && got != p.c.Hash {
		p.t.Errorf("the hash is %s, want %s", got, p.c.Hash)
	}
	if got := codeOf(flow, tenant, run, device, wire, nonce, answer, head); got != p.c.Code {
		p.t.Errorf("codeOf is %q, want %q", got, p.c.Code)
	}
	if (flow != FlowAgentInvite && flow != FlowDeviceInvite) || p.c.ID == framingCase || p.c.ID == anotherFlowCase {
		return
	}
	key, err := ssh.ParsePublicKey(wire)
	if err != nil {
		p.t.Fatalf("the joiner_key of an invite is no key: %v", err)
	}
	got, err := InviteCode(tenant, p.c.Input("run_id"), device, key, nonce)
	if flow == FlowDeviceInvite {
		got, err = DeviceInviteCode(tenant, p.c.Input("run_id"), device, key, nonce, p.c.Input("head"))
	}
	if err != nil || got != p.c.Code {
		p.t.Errorf("the %s code is %q and %v, want %q", flow, got, err, p.c.Code)
	}
}

func (p pairingInputs) read() {
	p.t.Helper()
	got, err := ReadCode(p.bytes("typed"))
	if p.c.Want == testvectors.Refuse {
		if !errors.Is(err, ErrTypo) {
			p.t.Errorf("got %q and %v, want ErrTypo", got, err)
		}
		return
	}
	if err != nil || got != p.c.Code {
		p.t.Errorf("got %q and %v, want %q", got, err, p.c.Code)
	}
}
