package agentdoc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func baseJoinRequest(t testing.TB) JoinRequest {
	return JoinRequest{
		Commit: "17342b55596b0050f3e0d9b9bc4bf4dad59f61443721e0fe4a82a956283ddfbe",
		Head:   "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658",
		Key:    keyLine(seededSigner(t, seedDeviceKey), ""), Kind: "software", Label: "desktop",
		ReadKey: keyLine(seededSigner(t, seedDeviceRead), ""), RequestID: strings.Repeat("2f", 16),
		SealKey: sealKeyOf(sealScalar(t, seedDeviceSeal)), Tenant: baseAsk().Tenant, TS: 1_700_000_000, Version: 7,
	}
}

func p384Line(t testing.TB) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return keyLine(s, "")
}

func TestVerifyJoinRequestReadsARequestByTheStepsOfPairingMd(t *testing.T) {
	key, tenant, p384 := seededSigner(t, seedDeviceKey), baseAsk().Tenant, p384Line(t)
	const otherTenant = "1b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	for _, row := range []struct {
		name         string
		edit         func(*JoinRequest)
		sent, signed func([]byte) []byte
		unasked      bool
		want         error
	}{
		{name: "the sign-in join of pairing.md"},
		{name: "1 byte over the cap, before any decode", sent: pad(MaxJoinRequest + 1), unasked: true, want: bundle.ErrLimit},
		{
			name: "a request of another tenant whose key signed other bytes, refused by its signature and not its tenant",
			edit: func(r *JoinRequest) { r.Tenant = otherTenant }, signed: func(b []byte) []byte { return append(b[:len(b):len(b)], ' ') },
			want: sshsig.ErrBadSignature,
		},
		{name: "a request of another tenant", edit: func(r *JoinRequest) { r.Tenant = otherTenant }, want: bundle.ErrScope},
		{name: "the kind recovery", edit: func(r *JoinRequest) { r.Kind = "recovery" }, want: bundle.ErrInvalid},
		{name: "a label outside the account grammar", edit: func(r *JoinRequest) { r.Label = "Desktop" }, want: bundle.ErrName},
		{name: "a commit of 63 hex digits", edit: func(r *JoinRequest) { r.Commit = r.Commit[1:] }, want: bundle.ErrInvalid},
		{name: "a head that is no hash", edit: func(r *JoinRequest) { r.Head = strings.TrimPrefix(r.Head, "sha256:") }, want: bundle.ErrInvalid},
		{name: "the version 0", edit: func(r *JoinRequest) { r.Version = 0 }, want: bundle.ErrInvalid},
		{name: "an ecdsa-sha2-nistp384 read key", edit: func(r *JoinRequest) { r.ReadKey = p384 }, want: bundle.ErrKey},
		{name: "an empty seal_key", edit: func(r *JoinRequest) { r.SealKey = "" }, want: bundle.ErrKey},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := baseJoinRequest(t)
			if row.edit != nil {
				row.edit(&r)
			}
			sent := encode(t, r)
			if row.sent != nil {
				sent = row.sent(sent)
			}
			signed := sent
			if row.signed != nil {
				signed = row.signed(sent)
			}
			sig, err := sshsig.Sign(key, NamespaceJoinRequest, signed)
			if err != nil {
				t.Fatal(err)
			}
			var v sigdoc.Verifier = newVerifier(t)
			if row.unasked {
				v = refuseAll{t}
			}
			got, err := VerifyJoinRequest(t.Context(), v, sent, sig, tenant)
			if !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			if err == nil && got != r {
				t.Errorf("got %+v, want %+v", got, r)
			}
		})
	}
}

func TestCheckRevealHoldsTheRevealToTheRequestsCommit(t *testing.T) {
	r := baseJoinRequest(t)
	for _, row := range []struct {
		name  string
		nonce []byte
		want  error
	}{
		{"the N of pairing.md's sign-in join", nonceOf(0x44), nil},
		{"another N", nonceOf(0x45), ErrCommit},
		{"an N of 31 bytes", nonceOf(0x44)[:NonceSize-1], ErrCommit},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := r.CheckReveal(row.nonce); !errors.Is(err, row.want) || (row.want == nil) != (err == nil) {
				t.Errorf("CheckReveal = %v, want %v", err, row.want)
			}
		})
	}
}
