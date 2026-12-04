package agentdoc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func exampleAgentKey(t testing.TB) ssh.PublicKey {
	t.Helper()
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJBz8g7VLfCGYsRWPew5e59PHeU5aXZSom0cXvU6lR24"))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func nonceOf(b byte) []byte { return bytes.Repeat([]byte{b}, NonceSize) }

const signinExtra = "000000330000000b7373682d65643235353139000000208a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f1700000020ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658"

func TestCommitmentIsTheFormulaOfPairingMd(t *testing.T) {
	tenant, id := baseAsk().Tenant, strings.Repeat("1f", 16)
	bitOff := nonceOf(0x11)
	bitOff[0] = 0x10
	extra, err := hex.DecodeString(signinExtra)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name   string
		flow   Flow
		tenant string
		run    string
		nonce  []byte
		extra  []byte
		want   string
		err    error
	}{
		{"laptop's", FlowAgentInvite, tenant, id, nonceOf(0x11), nil, "730456d9225e77c25cfa995b15656a65376464cc23e42b054c17decef88820bb", nil},
		{"phone's", FlowAgentInvite, tenant, id, nonceOf(0x22), nil, "9d8604c83d6528dadb18d0a7fe116db6cbde5d3ef6a7c4966dda32872f81041e", nil},
		{"a reveal 1 bit off", FlowAgentInvite, tenant, id, bitOff, nil, "7fb120caf3563b4aa8d6ea77f50196a952d487858728c0b11c8a326c2b4ea48b", nil},
		{"another run", FlowAgentInvite, tenant, strings.Repeat("2f", 16), nonceOf(0x11), nil, "27e440d1fcf1c757a8111ac80640e8a946b2dd98bf11c57e48621ad102496c48", nil},
		{"a sign-in join, whose run id is 16 bytes", FlowDeviceSignin, tenant, strings.Repeat("2f", 16), nonceOf(0x44), extra, "17342b55596b0050f3e0d9b9bc4bf4dad59f61443721e0fe4a82a956283ddfbe", nil},
		{"a flow that is none of the 3", "agent-join", tenant, id, nonceOf(0x11), nil, "", bundle.ErrInvalid},
		{"a tenant in upper case", FlowAgentInvite, strings.ToUpper(tenant), id, nonceOf(0x11), nil, "", bundle.ErrName},
		{"a run id of 31 digits", FlowAgentInvite, tenant, id[1:], nonceOf(0x11), nil, "", bundle.ErrInvalid},
		{"a nonce of 31 bytes", FlowAgentInvite, tenant, id, nonceOf(0x11)[1:], nil, "", bundle.ErrInvalid},
		{"an extra in an invite flow", FlowAgentInvite, tenant, id, nonceOf(0x11), extra, "", bundle.ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := Commitment(row.flow, row.tenant, row.run, row.nonce, row.extra)
			if got != row.want || !errors.Is(err, row.err) {
				t.Errorf("got %q and %v, want %q and %v", got, err, row.want, row.err)
			}
		})
	}
}

func TestJoinCommitExtraIsTheExtraOfPairingMdsSigninJoin(t *testing.T) {
	key := parseKey(t, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqHX/8es4RRV3rNWv7kBUVlaN18ieCQhjoFV7x69J8X")
	const head = "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658"
	for _, row := range []struct {
		name string
		key  ssh.PublicKey
		head string
		want string
		err  error
	}{
		{"desktop's key and head", key, head, signinExtra, nil},
		{"no key", nil, head, "", bundle.ErrInvalid},
		{"a head with no sha256: prefix", key, strings.TrimPrefix(head, "sha256:"), "", bundle.ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := JoinCommitExtra(row.key, row.head)
			if hex.EncodeToString(got) != row.want || !errors.Is(err, row.err) {
				t.Errorf("got %x and %v, want %s and %v", got, err, row.want, row.err)
			}
		})
	}
}

func TestInviteCodeIsTheFormulaOfPairingMd(t *testing.T) {
	tenant, id := baseAsk().Tenant, strings.Repeat("1f", 16)
	agent, inviteKey := exampleAgentKey(t), seededSigner(t, seedInvite).PublicKey()
	laptop := func(device string, key ssh.PublicKey, nonce []byte) func() (string, error) {
		return func() (string, error) { return InviteCode(tenant, id, device, key, nonce) }
	}
	upper := func() (string, error) {
		return InviteCode(strings.ToUpper(tenant), id, "laptop", agent, nonceOf(0x11))
	}
	head := "sha256:" + strings.Repeat("ab", 32)
	proof := func(flow Flow, device string, answerNonce []byte, head string) func() (string, error) {
		return func() (string, error) {
			_, err := SwapProof([SwapSecretSize]byte{}, flow, tenant, id, device, agent, nonceOf(0x11), answerNonce, head)
			return "", err
		}
	}
	for _, row := range []struct {
		name string
		code func() (string, error)
		want string
		err  error
	}{
		{"laptop's", laptop("laptop", agent, nonceOf(0x11)), "65E6H7P0", nil},
		{"phone's", laptop("phone", agent, nonceOf(0x22)), "93DQS63G", nil},
		{"a swapped key", laptop("laptop", inviteKey, nonceOf(0x11)), "SSN0473E", nil},
		{"another flow", func() (string, error) {
			return codeArgs{flow: FlowDeviceInvite, tenant: tenant, run: []byte(id), device: "laptop", wire: agent.Marshal(), commitNonce: nonceOf(0x11)}.code(), nil
		}, "15QP76S2", nil},
		{"framing, where a plain concatenation would join to laptop's", func() (string, error) {
			return codeArgs{flow: FlowAgentInvite, tenant: tenant, run: []byte(id), device: "lapto", wire: append([]byte("p"), agent.Marshal()...), commitNonce: nonceOf(0x11)}.code(), nil
		}, "S3K0VPAT", nil},
		{"a tenant in upper case", upper, "", bundle.ErrName},
		{"a nonce of 31 bytes", laptop("laptop", agent, nonceOf(0x11)[1:]), "", bundle.ErrInvalid},
		{"a device that is no account name", laptop("Laptop", agent, nonceOf(0x11)), "", bundle.ErrName},
		{"no key", laptop("laptop", nil, nonceOf(0x11)), "", bundle.ErrInvalid},
		{"a device invite's head of 31 bytes", func() (string, error) {
			return DeviceInviteCode(tenant, id, "laptop", agent, nonceOf(0x11), "sha256:"+strings.Repeat("ab", 31))
		}, "", bundle.ErrInvalid},
		{"a device in device-signin's proof", proof(FlowDeviceSignin, "laptop", nonceOf(0x22), head), "", bundle.ErrInvalid},
		{"an answer nonce in a device invite's proof", proof(FlowDeviceInvite, "laptop", nonceOf(0x22), head), "", bundle.ErrInvalid},
		{"the proof of agent-invite, which has no role swap", proof(FlowAgentInvite, "laptop", nil, ""), "", bundle.ErrInvalid},
		{"an answer nonce of 31 bytes in device-signin", func() (string, error) {
			return SigninCode(tenant, id, agent, nonceOf(0x11), nonceOf(0x22)[1:], head)
		}, "", bundle.ErrInvalid},
		{"a head in agent-invite", func() (string, error) {
			_, err := checkCodeArgs(FlowAgentInvite, tenant, id, "laptop", agent, nonceOf(0x11), nil, head)
			return "", err
		}, "", bundle.ErrInvalid},
		{"a payload whose code is 7 characters", func() (string, error) {
			return Payload(FlowDeviceInvite, id, "laptop", KindCode, "4143E0P", nil)
		}, "", bundle.ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := row.code()
			if got != row.want || !errors.Is(err, row.err) {
				t.Errorf("got %q and %v, want %q and %v", got, err, row.want, row.err)
			}
		})
	}
}

func TestTheInputOfLaptopsCodeIsThe226BytesOfPairingMd(t *testing.T) {
	const input = "00000015746c6d6163636573732d7361732d636f64652d76310000000c6167656e742d696e766974650000002430623963376130652d356434312d346331652d396133622d326636643865316334613737000000203166316631663166316631663166316631663166316631663166316631663166000000066c6170746f70000000330000000b7373682d65643235353139000000209073f20ed52df08662c4563dec397b9f4f1de539697652a26d1c5ef53a951db80000002011111111111111111111111111111111111111111111111111111111111111110000000000000000"
	const hash = "315c689ec0c8591feb013827c7080bd88dafd46c0f7d3ce3816b8d19b0ed2a97"
	fields := [][]byte{[]byte(FlowAgentInvite), []byte(baseAsk().Tenant), []byte(strings.Repeat("1f", 16)), []byte("laptop"), exampleAgentKey(t).Marshal(), nonceOf(0x11), nil, nil}
	if got := hex.EncodeToString(sasInput(codeLabel, fields...)); got != input {
		t.Errorf("the input is %s, want %s", got, input)
	}
	if sum := sas(codeLabel, fields...); hex.EncodeToString(sum[:]) != hash {
		t.Errorf("the hash is %x, want %s", sum, hash)
	}
}

func TestReadCodeReadsATypedCodeByTheStepsOfPairingMd(t *testing.T) {
	for _, row := range []struct {
		name  string
		typed string
		want  string
	}{
		{"the code", "65E6H7P0", "65E6H7P0"},
		{"lower case with the hyphen", "65e6-h7p0", "65E6H7P0"},
		{"upper case with the hyphen", "65E6-H7P0", "65E6H7P0"},
		{"a leading space, which step 2 drops", " 65E6-H7P0", "65E6H7P0"},
		{"a trailing tab, which step 2 drops", "65E6-H7P0\t", "65E6H7P0"},
		{"a code that is well formed and differs", "65E6-H7P1", "65E6H7P1"},
		{"a non-breaking space after the code", "65E6-H7P0\u00a0", ""},
		{"a long s that upper-cases to S", "65E6H7Pſ", ""},
		{"7 characters", "65E6H7P", ""},
		{"9 characters with no hyphen", "65E6H7P00", ""},
		{"a hyphen after the 3rd character", "65E-6H7P0", ""},
		{"a space inside the code", "65E6 H7P0", ""},
		{"an en dash for the hyphen", "65E6–H7P0", ""},
		{"the letter O for the digit 0", "65E6H7PO", ""},
		{"2 hyphens", "65E6--H7P0", ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := ReadCode([]byte(row.typed))
			if got != row.want || (row.want == "") != errors.Is(err, ErrTypo) {
				t.Errorf("got %q and %v, want %q", got, err, row.want)
			}
		})
	}
}

const (
	laptopPayload     = "tlmaccess-pair:1:device-invite:3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f:laptop:code:4143E0PF"
	laptopSwapPayload = laptopPayload + ":66666666666666666666666666666666"
)

func TestReadPayloadSaysWhyItRefuses(t *testing.T) {
	laptop := PayloadWant{Flow: FlowDeviceInvite, RunID: strings.Repeat("3f", 16), Device: "laptop", Kind: KindCode}
	phone := laptop
	phone.Device = "phone"
	for _, row := range []struct {
		name    string
		payload string
		want    PayloadWant
		refusal PayloadError
	}{
		{"144 bytes of the separator, at step 1 and not split", strings.Repeat(":", MaxPayload+1), laptop, PayloadError{Step: 1}},
		{"laptop's role swap payload read by laptop", laptopSwapPayload, laptop, PayloadError{Step: 2, ForOtherReader: true}},
		{"laptop's code read by phone", laptopPayload, phone, PayloadError{Step: 3, Device: "laptop"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, _, err := ReadPayload([]byte(row.payload), row.want)
			var got *PayloadError
			if !errors.As(err, &got) || *got != row.refusal || !errors.Is(err, ErrPayload) {
				t.Fatalf("got %v, want %+v", err, row.refusal)
			}
			if msg := err.Error(); strings.Contains(msg, "4143E0PF") || strings.Contains(msg, "6666") {
				t.Errorf("the refusal %q repeats the code or the secret", msg)
			}
		})
	}
}

func TestReadPayloadGivesTheRoleSwapsSecret(t *testing.T) {
	want := PayloadWant{Flow: FlowDeviceInvite, RunID: strings.Repeat("3f", 16), Device: "laptop", Kind: KindCode, Swap: true}
	code, secret, err := ReadPayload([]byte(laptopSwapPayload), want)
	if err != nil || code != "4143E0PF" || secret == nil || *secret != [SwapSecretSize]byte(bytes.Repeat([]byte{0x66}, SwapSecretSize)) {
		t.Errorf("got %q, %x and %v, want 4143E0PF and 16 bytes of 66", code, secret, err)
	}
}

func TestVerifySwapProofRefusesAProofThatIsNotLaptopsOwn(t *testing.T) {
	key, err := ssh.ParsePublicKey(mustHex(t, "0000000b7373682d65643235353139000000208a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f17"))
	if err != nil {
		t.Fatal(err)
	}
	secret := [SwapSecretSize]byte(bytes.Repeat([]byte{0x66}, SwapSecretSize))
	lastByteOff := mustHex(t, "6a7206da5c712c713c2efc695cee9d0c42ec14b8c5d31687bed2e1b8e4e4efee")
	lastByteOff[sha256.Size-1] ^= 1
	for name, proof := range map[string][]byte{
		"the proof under another secret":            mustHex(t, "ed05e35aa6b01490a6a5c197a258bcb631f08b418deede3b33a1c7247e46c9c9"),
		"laptop's proof with its last byte changed": lastByteOff,
	} {
		t.Run(name, func(t *testing.T) {
			ok, err := VerifySwapProof(proof, secret, FlowDeviceInvite, baseAsk().Tenant, strings.Repeat("3f", 16), "laptop", key, nonceOf(0x11), nil, "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658")
			if ok || err != nil {
				t.Errorf("got %v and %v, want false", ok, err)
			}
		})
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCheckRevealHoldsARevealToTheCommitmentOfItsDevice(t *testing.T) {
	inv := exampleInvite(t)
	for name, holder := range map[string]interface {
		CheckReveal(device string, nonce []byte) error
	}{
		"a verified invite": VerifiedInvite{doc: inv},
		"a token invite":    tokenOf(t, TokenAgentInvite, encode(t, inv), inv.Tenant, inv.InviteID),
	} {
		t.Run(name, func(t *testing.T) { checkRevealRows(t, holder.CheckReveal) })
	}
}

func checkRevealRows(t *testing.T, check func(device string, nonce []byte) error) {
	for _, row := range []struct {
		name   string
		device string
		nonce  []byte
		want   error
	}{
		{"laptop's own", "laptop", nonceOf(0x11), nil},
		{"phone's own", "phone", nonceOf(0x22), nil},
		{"a device that the invite has no commit for", "tablet", nonceOf(0x11), bundle.ErrScope},
		{"phone's reveal under laptop's name", "laptop", nonceOf(0x22), ErrCommit},
		{"a reveal of 31 bytes", "laptop", nonceOf(0x11)[1:], ErrCommit},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := check(row.device, row.nonce); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}

func TestAnchorCheckIsTheWorkedExampleOfPairingMd(t *testing.T) {
	var inviteHash [sha256.Size]byte
	if _, err := hex.Decode(inviteHash[:], []byte("b4d83ef6babedd54bd584786f5929e62c4b6db3e691f54eb7271683eb46fd396")); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name, head, want string
		err              error
	}{
		{"the token's head", "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658", "0668b55b7b6def802a9fc267eb1304d3", nil},
		{"another head", "sha256:2f69e1c0473f581e3384a5fa3215f054c087816ec244cd93287be46a7c7e958e", "9da4207bef03aec9ac75a5506d553ce5", nil},
		{"a head with no sha256: prefix", "ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658", "", bundle.ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := AnchorCheck(inviteHash, row.head)
			if got != row.want || !errors.Is(err, row.err) {
				t.Errorf("got %q and %v, want %q and %v", got, err, row.want, row.err)
			}
		})
	}
}
