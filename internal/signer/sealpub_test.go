package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

func TestSealPubTellsTheCallerWhatTheHelperAnswered(t *testing.T) {
	point, err := signertest.Key("seal key").PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	sealKey := base64.StdEncoding.EncodeToString(point)
	helper := func(fault, answer string) func(t *testing.T) ssh.Signer {
		return func(t *testing.T) ssh.Signer {
			t.Setenv(signertest.SealPubEnv, answer)
			s, _ := loadHelper(t, fault)
			return s
		}
	}
	for _, row := range []struct {
		name   string
		signer func(t *testing.T) ssh.Signer
		want   error
	}{
		{"a helper that holds a seal key answers it", helper("", sealKey), nil},
		{"a helper with no seal key answers unknown command at exit 2", helper("", ""), ErrSealPubUnsupported},
		{"a helper that fails is no fallback", helper(signertest.FaultFail, sealKey), ErrHelper},
		{"an answer that is not a seal key is the helper's fault", helper("", sealKey[1:]+"A"), ErrHelperOutput},
		{"a signer that is not an exec helper holds no seal key", func(t *testing.T) ssh.Signer {
			_, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			s, err := ssh.NewSignerFromKey(priv)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}, ErrSealPubUnsupported},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := SealPub(row.signer(t))
			if !errors.Is(err, row.want) || (row.want != nil && got != "") {
				t.Fatalf("SealPub = %q, %v; want %v", got, err, row.want)
			}
			if row.want == nil && got != sealKey {
				t.Errorf("SealPub = %q, want the helper's answer %q", got, sealKey)
			}
			if !errors.Is(row.want, ErrSealPubUnsupported) && errors.Is(err, ErrSealPubUnsupported) {
				t.Errorf("SealPub = %v, which sends the caller to no seal key on a failure", err)
			}
		})
	}
}
