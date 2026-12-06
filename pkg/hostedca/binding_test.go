package hostedca

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
)

const tenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func lineOf(s ssh.Signer, pad bool) string {
	base := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " "
	if pad {
		return base + strings.Repeat(`\`, names.MaxKeyLine-len(base))
	}
	return base + "test"
}

type fixture struct {
	relay, ca ssh.Signer
	run       Run
	binding   Binding
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	f := fixture{relay: newSigner(t), ca: newSigner(t)}
	f.run = Run{Tenant: tenant, AdminKeys: []string{lineOf(newSigner(t), false), lineOf(newSigner(t), false)}, AdminThreshold: 1}
	f.run.Nonce[0] = 7
	f.binding = Binding{
		AdminKeys: canon.NewList(f.run.AdminKeys...), AdminThreshold: 1, Nonce: NonceText(f.run.Nonce),
		RelayKey: lineOf(f.relay, false), RoutineCA: lineOf(f.ca, false), Tenant: tenant,
	}
	return f
}

func (f fixture) signed(t *testing.T, b Binding) (payload []byte, sigs [][]byte) {
	t.Helper()
	payload, err := canon.Encode(&b)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []ssh.Signer{f.ca, f.relay} {
		sig, err := sshsigtest.Forge(s, Namespace, payload, sshsigtest.Forgery{})
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, sig)
	}
	return payload, sigs
}

func TestTheLargestBindingIsTheSizeThatTheSpecCounts(t *testing.T) {
	admins := make([]string, 16)
	for i := range admins {
		admins[i] = lineOf(newSigner(t), true)
	}
	b := Binding{
		AdminKeys: canon.NewList(admins...), AdminThreshold: 15, Nonce: strings.Repeat("f", 2*NonceLen),
		RelayKey: lineOf(newSigner(t), true), RoutineCA: lineOf(newSigner(t), true), Tenant: tenant,
	}
	raw, err := Encode(b)
	if err != nil {
		t.Fatalf("the largest legal binding is refused: %v", err)
	}
	const counted = 35_645
	if len(raw) != counted {
		t.Errorf("the largest legal binding is %d bytes, and hostedca.md counts %d", len(raw), counted)
	}
	if len(raw) > MaxBinding {
		t.Errorf("the largest legal binding is %d bytes, over MaxBinding %d", len(raw), MaxBinding)
	}
}

func TestDecodeBindingRefusesWhatTheRulesRefuse(t *testing.T) {
	more := func(n int) canon.List[string] {
		keys := make([]string, n)
		for i := range keys {
			keys[i] = lineOf(newSigner(t), false)
		}
		return canon.NewList(keys...)
	}
	tests := []struct {
		name string
		edit func(*Binding)
		want error
	}{
		{"the binding of the rules", func(*Binding) {}, nil},
		{"a tenant that is no tenant ID", func(b *Binding) { b.Tenant = "A1.example.test" }, ErrName},
		{"a threshold of 0", func(b *Binding) { b.AdminThreshold = 0 }, ErrInvalid},
		{"a threshold above the number of keys", func(b *Binding) { b.AdminThreshold = 3 }, ErrInvalid},
		{"a threshold of 16 with 16 keys", func(b *Binding) { b.AdminKeys, b.AdminThreshold = more(16), 16 }, ErrInvalid},
		{"no admin keys", func(b *Binding) { b.AdminKeys = canon.NewList[string]() }, ErrInvalid},
		{"17 admin keys", func(b *Binding) { b.AdminKeys = more(17) }, ErrLimit},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := newFixture(t).binding
			tc.edit(&b)
			raw, err := canon.Encode(&b)
			if err != nil {
				t.Fatal(err)
			}
			_, err = DecodeBinding(raw)
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestEncodeRefusesWhatDecodeBindingRefuses(t *testing.T) {
	b := newFixture(t).binding
	b.Tenant = "not-a-tenant"
	if _, err := Encode(b); !errors.Is(err, ErrName) {
		t.Errorf("got %v, want %v", err, ErrName)
	}
}

func TestCheckComparesTheWholeAnchor(t *testing.T) {
	verifier := newVerifier(t)
	tests := []struct {
		name string
		keys func(run Run) []string
		want error
	}{
		{"the run's own admin keys", func(r Run) []string { return r.AdminKeys }, nil},
		{"1 of the run's 2 admin keys", func(r Run) []string { return r.AdminKeys[:1] }, ErrAnchor},
		{"1 of the run's keys and a stranger's", func(r Run) []string { return []string{r.AdminKeys[0], lineOf(newSigner(t), false)} }, ErrAnchor},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.binding.AdminKeys = canon.NewList(tc.keys(f.run)...)
			payload, sigs := f.signed(t, f.binding)
			_, err := Check(t.Context(), verifier, f.relay.PublicKey(), f.run, payload, sigs)
			if !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestCheckRefusesANilRelayKey(t *testing.T) {
	f := newFixture(t)
	payload, sigs := f.signed(t, f.binding)
	if _, err := Check(t.Context(), newVerifier(t), nil, f.run, payload, sigs); !errors.Is(err, ErrUnpinned) {
		t.Errorf("got %v, want %v", err, ErrUnpinned)
	}
}
