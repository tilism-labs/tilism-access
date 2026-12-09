package policydoc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func baseKeyList() KeyList {
	return NewKeyList(baseDoc(), Hash([]byte("a policy")))
}

func encodedList(t testing.TB, kl KeyList) []byte {
	t.Helper()
	raw, err := canon.Encode(&kl)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return raw
}

func largestKeyList() KeyList {
	padded := func(k string) string { return k + " " + strings.Repeat(`\`, names.MaxKeyLine-len(k)-1) }
	line := func(n int) string { return padded(keyN(n)) }
	readLine := func(n int) string { return padded(p384N(n)) }
	var admins []AdminKey
	var reads []ReadKey
	for i := range 16 {
		label := fmt.Sprintf("k%031d", i)
		kind := "recovery"
		if i >= bundle.MaxRecoveryKeys {
			kind = "software"
		}
		admins = append(admins, AdminKey{Key: line(i + 1), Label: label, Kind: kind})
		reads = append(reads, ReadKey{Key: readLine(i + 17), Device: label, SealKey: sealKeyN(i + 1)})
	}
	return KeyList{AdminKeys: NewList(admins...), Policy: Hash(nil), ReadKeys: NewList(reads...), Tenant: tenantA, Version: canon.MaxSafeInt}
}

func TestTheLargestKeyListFitsItsCap(t *testing.T) {
	raw := encodedList(t, largestKeyList())
	var kl KeyList
	charged, err := canon.Decode(raw, keyListLimits, &kl)
	if err != nil {
		t.Fatalf("decode of the largest legal key list: %v", err)
	}
	if err := kl.validate(); err != nil {
		t.Fatalf("the largest key list breaks a rule: %v", err)
	}
	t.Logf("the largest key list is %d bytes, its cap is %d, and it is charged %d of %d", len(raw), MaxKeyList, charged, keyListLimits.MaxHeld)
	if len(raw) > MaxKeyList || MaxKeyList >= 2*len(raw) || charged > keyListLimits.MaxHeld*3/4 {
		t.Errorf("the largest list is %d bytes and the cap is %d, which must be at least that and under twice that, and it is charged %d", len(raw), MaxKeyList, charged)
	}
}

func TestDecodeKeyListRefusesAListThatBreaksARule(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(*KeyList)
		want error
	}{
		{"a tenant that is a host name", func(kl *KeyList) { kl.Tenant = "a1.example.test" }, ErrName},
		{"version 0", func(kl *KeyList) { kl.Version = 0 }, ErrInvalid},
		{"a policy that is no hash", func(kl *KeyList) { kl.Policy = strings.ToUpper(kl.Policy) }, ErrInvalid},
		{"no admin keys", func(kl *KeyList) { kl.AdminKeys, kl.ReadKeys = List[AdminKey]{}, List[ReadKey]{} }, ErrInvalid},
		{"a read key that is an admin key", func(kl *KeyList) {
			kl.AdminKeys = NewList(AdminKey{Key: p384N(1), Label: "laptop", Kind: "software"}, kl.AdminKeys.At(1), kl.AdminKeys.At(2))
			kl.ReadKeys = NewList(ReadKey{Key: p384N(1), Device: "phone"})
		}, ErrKey},
		{"an admin key of no known kind", func(kl *KeyList) {
			kl.AdminKeys = NewList(AdminKey{Key: keyN(1), Label: "laptop", Kind: "usb"}, AdminKey{Key: keyN(2), Label: "phone", Kind: "se"})
		}, ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			kl := baseKeyList()
			row.edit(&kl)
			if _, err := DecodeKeyList(encodedList(t, kl)); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
	if _, err := DecodeKeyList(append(encodedList(t, baseKeyList()), strings.Repeat(" ", MaxKeyList)...)); !errors.Is(err, ErrLimit) {
		t.Errorf("a list over the cap: got %v, want ErrLimit", err)
	}
}

func TestEncodeKeyListRefusesAListThatBreaksARule(t *testing.T) {
	kl := baseKeyList()
	raw, err := EncodeKeyList(kl)
	if err != nil || !bytes.Equal(raw, encodedList(t, kl)) {
		t.Fatalf("a legal list: got %q and %v, want its canonical bytes", raw, err)
	}
	kl.Version = 0
	if _, err := EncodeKeyList(kl); !errors.Is(err, ErrInvalid) {
		t.Errorf("version 0: got %v, want ErrInvalid", err)
	}
}

type refusingVerifier struct{ calls int }

func (r *refusingVerifier) VerifyAll(context.Context, []ssh.PublicKey, string, []byte, [][]byte, int) (sshsig.Verified, error) {
	r.calls++
	return sshsig.Verified{}, errors.New("refused")
}

func TestVerifyKeyListAcceptsOneSignatureByAnyKeyOfTheListAndNoOther(t *testing.T) {
	v := newVerifier(t)
	admins := []ssh.PublicKey{signerN(1).PublicKey(), signerN(2).PublicKey()}
	want := baseKeyList()
	raw := encodedList(t, want)
	for _, row := range []struct {
		name      string
		signer    ssh.Signer
		namespace string
		want      error
	}{
		{"the second admin key", signerN(2), KeyListNamespace, nil},
		{"a key that is not an admin key", signerN(9), KeyListNamespace, sshsig.ErrUntrustedKey},
		{"an admin key in the policy namespace", signerN(1), Namespace, sshsig.ErrNamespace},
	} {
		t.Run(row.name, func(t *testing.T) {
			sig, err := sshsig.Sign(row.signer, row.namespace, raw)
			if err != nil {
				t.Fatal(err)
			}
			got, signer, err := VerifyKeyList(t.Context(), v, admins, raw, sig)
			if !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			if err == nil && (!bytes.Equal(encodedList(t, got), raw) || ssh.FingerprintSHA256(signer) != ssh.FingerprintSHA256(row.signer.PublicKey())) {
				t.Errorf("got the list %+v signed by %s, want %+v by %s", got, ssh.FingerprintSHA256(signer), want, ssh.FingerprintSHA256(row.signer.PublicKey()))
			}
		})
	}
	t.Run("a payload over the cap", func(t *testing.T) {
		gate := &refusingVerifier{}
		if _, _, err := VerifyKeyList(t.Context(), gate, admins, make([]byte, MaxKeyList+1), nil); !errors.Is(err, ErrLimit) || gate.calls != 0 {
			t.Errorf("got %v after %d calls of the verifier, want ErrLimit after none", err, gate.calls)
		}
	})
}

func TestCheckKeyListReplacesHoldsTheVersionFloorAndTheDuplicate(t *testing.T) {
	held := baseKeyList()
	held.Version = 3
	at := func(edit func(*KeyList)) KeyList { kl := held; edit(&kl); return kl }
	relabelled := at(func(kl *KeyList) {
		kl.AdminKeys = NewList(AdminKey{Key: keyN(1), Label: "mac", Kind: "se"}, AdminKey{Key: keyN(2), Label: "phone", Kind: "software"}, AdminKey{Key: keyN(3), Label: "backup-1", Kind: "sk"})
	})
	for _, row := range []struct {
		name      string
		held      *KeyList
		next      KeyList
		duplicate bool
		want      error
	}{
		{"no held list", nil, held, false, nil},
		{"a higher version", &held, at(func(kl *KeyList) { kl.Version++ }), false, nil},
		{"the same list again", &held, held, true, nil},
		{"a lower version", &held, at(func(kl *KeyList) { kl.Version-- }), false, ErrNotNewer},
		{"the same version beside another policy", &held, at(func(kl *KeyList) { kl.Policy = Hash(nil) }), false, ErrNotNewer},
		{"the same version and policy with another label", &held, relabelled, false, ErrNotNewer},
	} {
		t.Run(row.name, func(t *testing.T) {
			duplicate, err := CheckKeyListReplaces(row.held, row.next)
			if !errors.Is(err, row.want) || duplicate != row.duplicate {
				t.Errorf("got duplicate %t and %v, want %t and %v", duplicate, err, row.duplicate, row.want)
			}
		})
	}
}
