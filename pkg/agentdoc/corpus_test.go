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
			case testvectors.FunctionConfirm:
				in.confirm()
			case testvectors.FunctionRead:
				in.read()
			case testvectors.FunctionPayload:
				in.payload()
			case testvectors.FunctionScan:
				in.scan()
			case testvectors.FunctionProof:
				in.proof()
			default:
				t.Fatalf("the function %q is not one that this test runs", c.Function)
			}
		})
	}
}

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

// args is the case's inputs as the code's fields, unchecked, so that a case that no caller reaches still runs.
func (p pairingInputs) args() codeArgs {
	p.t.Helper()
	flow := Flow(p.c.Input("flow"))
	run, err := runField(flow, p.c.Input("run_id"))
	if err != nil {
		p.t.Fatal(err)
	}
	return codeArgs{
		flow: flow, tenant: p.c.Input("tenant"), run: run, device: p.c.Input("device"), wire: p.bytes("joiner_key"),
		commitNonce: p.bytes("commit_nonce"), answerNonce: p.bytes("answer_nonce"), head: p.head(),
	}
}

func (p pairingInputs) key() ssh.PublicKey {
	p.t.Helper()
	key, err := ssh.ParsePublicKey(p.bytes("joiner_key"))
	if err != nil {
		p.t.Fatalf("the joiner_key is no key: %v", err)
	}
	return key
}

func (p pairingInputs) secret() *[SwapSecretSize]byte {
	p.t.Helper()
	if p.c.Input("secret") == "" {
		return nil
	}
	s, err := hex.DecodeString(p.c.Input("secret"))
	if err != nil || len(s) != SwapSecretSize {
		p.t.Fatalf("the secret is not %d bytes of hex: %v", SwapSecretSize, err)
	}
	return (*[SwapSecretSize]byte)(s)
}

func (p pairingInputs) holdHash(sum [sha256.Size]byte, input []byte) {
	p.t.Helper()
	if got := hex.EncodeToString(input); p.c.Preimage != "" && got != p.c.Preimage {
		p.t.Errorf("the input is %s, want %s", got, p.c.Preimage)
	}
	if got := hex.EncodeToString(sum[:]); p.c.Hash != "" && got != p.c.Hash {
		p.t.Errorf("the hash is %s, want %s", got, p.c.Hash)
	}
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
	a := p.args()
	input := a.input(codeLabel)
	p.holdHash(sha256.Sum256(input), input)
	if got := a.code(); got != p.c.Code {
		p.t.Errorf("the code of the fields is %q, want %q", got, p.c.Code)
	}
	if p.c.ID == framingCase || p.c.ID == anotherFlowCase {
		return
	}
	tenant, id, device, nonce, head := p.c.Input("tenant"), p.c.Input("run_id"), p.c.Input("device"), p.bytes("commit_nonce"), p.c.Input("head")
	var got string
	var err error
	switch a.flow {
	case FlowAgentInvite:
		got, err = InviteCode(tenant, id, device, p.key(), nonce)
	case FlowDeviceInvite:
		got, err = DeviceInviteCode(tenant, id, device, p.key(), nonce, head)
	case FlowDeviceSignin:
		got, err = SigninCode(tenant, id, p.key(), nonce, p.bytes("answer_nonce"), head)
	}
	if err != nil || got != p.c.Code {
		p.t.Errorf("the %s code is %q and %v, want %q", a.flow, got, err, p.c.Code)
	}
}

func (p pairingInputs) confirm() {
	p.t.Helper()
	a := p.args()
	if sum := a.confirmSum(); p.c.Hash != "" && hex.EncodeToString(sum[:]) != p.c.Hash {
		p.t.Errorf("the hash is %x, want %s", sum, p.c.Hash)
	}
	got, err := ConfirmCode(p.c.Input("tenant"), p.c.Input("run_id"), p.key(), p.bytes("commit_nonce"), p.bytes("answer_nonce"), p.c.Input("head"))
	if err != nil || got != p.c.Code {
		p.t.Errorf("ConfirmCode is %q and %v, want %q", got, err, p.c.Code)
	}
}

func (p pairingInputs) payload() {
	p.t.Helper()
	got, err := Payload(Flow(p.c.Input("flow")), p.c.Input("run_id"), p.c.Input("device"), Kind(p.c.Input("kind")), p.c.Input("code"), p.secret())
	if want, _ := hex.DecodeString(p.c.Payload); err != nil || got != string(want) {
		p.t.Errorf("Payload is %q and %v, want %q", got, err, want)
	}
}

func (p pairingInputs) scan() {
	p.t.Helper()
	want := PayloadWant{Flow(p.c.Input("flow")), p.c.Input("run_id"), p.c.Input("device"), Kind(p.c.Input("kind")), p.c.Input("swap") == "true"}
	got, _, err := ReadPayload(p.bytes("payload"), want)
	if p.c.Want == testvectors.Refuse {
		var refused *PayloadError
		if !errors.As(err, &refused) || !errors.Is(err, ErrPayload) || uint64(refused.Step) != p.c.Step { //nolint:gosec // G115: a step is 1 to 3
			p.t.Errorf("got %q and %v, want ErrPayload at step %d", got, err, p.c.Step)
		}
		return
	}
	if err != nil || got != p.c.Code {
		p.t.Errorf("got %q and %v, want %q", got, err, p.c.Code)
	}
}

func (p pairingInputs) proof() {
	p.t.Helper()
	a, s := p.args(), p.secret()
	if s == nil {
		p.t.Fatal("a proof case gives no secret")
		return
	}
	secret := *s
	p.holdHash(a.swapProof(secret), a.input(swapLabel))
	flow, tenant, id, device, key, nonce, answer, head := a.flow, p.c.Input("tenant"), p.c.Input("run_id"), p.c.Input("device"), p.key(), p.bytes("commit_nonce"), p.bytes("answer_nonce"), p.c.Input("head")
	got, err := SwapProof(secret, flow, tenant, id, device, key, nonce, answer, head)
	if err != nil || hex.EncodeToString(got[:]) != p.c.Hash {
		p.t.Errorf("SwapProof is %x and %v, want %s", got, err, p.c.Hash)
	}
	if ok, err := VerifySwapProof(got[:], secret, flow, tenant, id, device, key, nonce, answer, head); !ok || err != nil {
		p.t.Errorf("VerifySwapProof of its own proof is %v and %v, want true", ok, err)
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
