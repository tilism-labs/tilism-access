package auditlog

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestVerifyHeadAcceptsOnlyAHeadThatTheKeyItNamesSignedInItsNamespace(t *testing.T) {
	v := newVerifier(t)
	audit, older, fresh := signer(t, 1), signer(t, 2), signer(t, 3)
	trusted := []ssh.PublicKey{audit.PublicKey(), older.PublicKey()}
	want := example1Row(t).Head(example1Hash)
	signed, sig, err := SignHead(audit, want)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(s ssh.Signer, namespace string, payload []byte) []byte {
		sig, err := sshsig.Sign(s, namespace, payload)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	unchecked := func(h Head) []byte {
		payload, err := canon.Encode(&h)
		if err != nil {
			t.Fatal(err)
		}
		return payload
	}
	outOfOrder := []byte(`{"seq":1,"hash":"` + example1Hash + `","tenant":"` + tenantA + `","ts":1700000000123456}`)
	tooLong := []byte(exampleHead + strings.Repeat(" ", MaxHeadPayload+1-len(exampleHead)))
	for _, row := range []struct {
		name    string
		payload []byte
		sig     []byte
		key     string
		want    error
	}{
		{"the example head signed by the key it names", signed, sig, keyLine(audit), nil},
		{"a head signed in tlmaccess-host-report", signed, sign(audit, "tlmaccess-host-report", signed), keyLine(audit), ErrHeadNamespace},
		{"a head that a key outside the set signed and names", signed, sign(fresh, Namespace, signed), keyLine(fresh), ErrHeadKey},
		{"a head that names 1 key of the set and that another signed", signed, sign(older, Namespace, signed), keyLine(audit), ErrHeadKey},
		{"a head whose key line is no key", signed, sig, "not a key", ErrHeadKey},
		{"a payload of 257 bytes", tooLong, sign(audit, Namespace, tooLong), keyLine(audit), ErrHeadPayload},
		{"the example payload with its keys out of order", outOfOrder, sign(audit, Namespace, outOfOrder), keyLine(audit), ErrHeadPayload},
		{"a head whose hash is in upper case", unchecked(Head{Hash: strings.ToUpper(example1Hash), Seq: 1, Tenant: tenantA}), nil, keyLine(audit), ErrHeadPayload},
		{"a head at seq 0", unchecked(Head{Hash: example1Hash, Tenant: tenantA}), nil, keyLine(audit), ErrHeadPayload},
		{"a head whose tenant is in upper case", unchecked(Head{Hash: example1Hash, Seq: 1, Tenant: strings.ToUpper(tenantA)}), nil, keyLine(audit), ErrHeadPayload},
		{"a head of another tenant that the key signed", unchecked(Head{Hash: example1Hash, Seq: 1, Tenant: tenantB}), nil, keyLine(audit), ErrTenant},
	} {
		t.Run(row.name, func(t *testing.T) {
			if row.sig == nil {
				row.sig = sign(audit, Namespace, row.payload)
			}
			got, err := VerifyHead(t.Context(), v, trusted, tenantA, row.payload, row.sig, row.key)
			if !errors.Is(err, row.want) {
				t.Fatalf("VerifyHead: %v, want %v", err, row.want)
			}
			wantHead := Head{}
			if row.want == nil {
				wantHead = want
			}
			if got != wantHead {
				t.Errorf("VerifyHead = %+v, want %+v", got, wantHead)
			}
		})
	}
}
