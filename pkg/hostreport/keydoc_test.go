package hostreport

import (
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const tenantA = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

func baseKeyDoc(t testing.TB) KeyDoc {
	return KeyDoc{Host: "s2", Key: keyLine(hostSigner(t, 9).PublicKey(), " s2"), Tenant: tenantA, TS: 1_700_000_000}
}

func largestKeyDoc(t testing.TB) KeyDoc {
	d := baseKeyDoc(t)
	line := keyLine(hostSigner(t, 9).PublicKey(), "")
	d.Key = line + " " + strings.Repeat(`\`, (2*MaxRejectedText-len(line)-1)/2)
	d.Host, d.Tenant, d.TS = longHost, tenantA, canon.MaxSafeInt
	return d
}

func TestDecodeRefusesAKeyDocumentThatBreaksARule(t *testing.T) {
	refusals(t, baseKeyDoc(t), func(b []byte) error { _, err := DecodeKeyDoc(b); return err }, []refusalRow[KeyDoc]{
		{name: "an unknown key", raw: unknownKey, want: canon.ErrUnknownField},
		{name: "1 byte over the cap", raw: pad(MaxKeyDoc + 1), want: bundle.ErrLimit},
		{name: "a tenant that is a host name", edit: func(d *KeyDoc) { d.Tenant = "a1.example.test" }, want: bundle.ErrName},
		{name: "a host that is no host name", edit: func(d *KeyDoc) { d.Host = "a/b" }, want: bundle.ErrName},
		{name: "a key that is no key", edit: func(d *KeyDoc) { d.Key = "ssh-ed25519 AAAA" }, want: bundle.ErrKey},
	})
}

func TestCheckReplacesHoldsTheFloorAndTheClockWindowOfAKeyDocument(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	at := func(ts uint64) KeyDoc { d := baseKeyDoc(t); d.TS = ts; return d }
	held := at(1_699_999_000)
	floor := held.TS
	other := at(1_699_999_000)
	other.Key = keyLine(hostSigner(t, 8).PublicKey(), " s2")
	for _, row := range []struct {
		name      string
		floor     *uint64
		held      *KeyDoc
		next      KeyDoc
		duplicate bool
		want      error
	}{
		{"a newer document", &floor, &held, at(floor + 1), false, nil},
		{"the same document again", &floor, &held, held, true, nil},
		{"the same ts with another key", &floor, &held, other, false, ErrNotNewer},
		{"an older document", &floor, &held, at(floor - 1), false, ErrNotNewer},
		{"a held document and no floor", nil, &held, at(floor - 1), false, ErrNotNewer},
		{"an invalidated document sent again", &floor, nil, held, false, ErrNotNewer},
		{"an older document under a floor above it", &floor, nil, at(floor - 1), false, ErrNotNewer},
		{"a newer document over an invalidated one", &floor, nil, at(floor + 1), false, nil},
		{"no document and a ts at the end of the window", nil, nil, at(1_700_000_600), false, nil},
		{"no document and a ts 1 second past the window", nil, nil, at(1_700_000_601), false, bundle.ErrInvalid},
		{"a ts at the cap", &floor, &held, at(canon.MaxSafeInt), false, bundle.ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			duplicate, err := CheckReplaces(row.floor, row.held, row.next, now)
			if !errors.Is(err, row.want) || duplicate != row.duplicate {
				t.Errorf("got duplicate %t and %v, want %t and %v", duplicate, err, row.duplicate, row.want)
			}
		})
	}
}

func TestVerifyKeyDocAcceptsOneSignatureByAnyAdminKeyAndNoOther(t *testing.T) {
	v := newVerifier(t)
	admins := []ssh.PublicKey{hostSigner(t, 1).PublicKey(), hostSigner(t, 2).PublicKey()}
	raw := encode(t, baseKeyDoc(t))
	for _, row := range []struct {
		name   string
		signer ssh.Signer
		want   error
	}{
		{"the second admin key", hostSigner(t, 2), nil},
		{"the host's own key", hostSigner(t, 9), sshsig.ErrUntrustedKey},
	} {
		t.Run(row.name, func(t *testing.T) {
			sig, err := sshsig.Sign(row.signer, NamespaceHostKey, raw)
			if err != nil {
				t.Fatal(err)
			}
			got, err := VerifyKeyDoc(t.Context(), v, admins, raw, sig)
			if !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			if err == nil && got != baseKeyDoc(t) {
				t.Errorf("got %+v, want %+v", got, baseKeyDoc(t))
			}
		})
	}
}
