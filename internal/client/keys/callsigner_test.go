package keys

import (
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

func TestCallSignerSignsWithTheAdminKeyThatSignsForThisDevice(t *testing.T) {
	w := publishedWithBothKeys(t)
	aud := "123e4567-e89b-42d3-a456-426614174000 https://coordinator.example.com:8443 sha256:" + strings.Repeat("ab", 32)
	body := []byte(`{"blockId":"` + strings.Repeat("3c", 16) + `"}`)
	const proc = "/tilism.access.owner.v1.OwnerService/LiftJoinBlock"

	token, err := w.admin.CallSigner(t.Context(), w.ownerState(t))(aud, proc, body)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := readauth.ParseCall(token)
	if err != nil {
		t.Fatal(err)
	}
	claims := parsed.Claims()
	if want := ssh.FingerprintSHA256(w.sk.PublicKey()); claims.Key != want {
		t.Errorf("the token names the key %s, want the admin key of this device, %s", claims.Key, want)
	}
	if claims.Aud != aud || claims.Proc != proc || claims.Body != readauth.BodyHash(body) {
		t.Errorf("the token claims %+v, want the audience, procedure and body that it was asked for", claims)
	}

	noAdmin := w.ownerState(t)
	noAdmin.Keys = nil
	if token, err := w.admin.CallSigner(t.Context(), noAdmin)(aud, proc, body); err == nil || token != "" {
		t.Errorf("a state with no admin key made the token %q and the error %v, want a refusal and no token", token, err)
	}
}
