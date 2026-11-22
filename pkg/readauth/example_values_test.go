package readauth

import (
	"testing"

	"golang.org/x/crypto/ssh"
)

const (
	exampleKeyLine     = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM7MFQfcHd1ylZUcKQiI8JWtuQRNG3PWlubfBl1oO9T8"
	exampleFingerprint = "SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M"
	exampleAudience    = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:" +
		"abababababababababababababababababababababababababababababababab"
	exampleReadDoc = `{"aud":"` + exampleAudience + `","exp":1800000300,"iat":1800000000,"key":"` + exampleFingerprint +
		`","proc":"/tilism.access.owner.v1.OwnerService/ListHosts"}`
	exampleCallDoc = `{"aud":"` + exampleAudience + `","body":"sha256:ee172dd4119a11196f43bc4d0045f556ef48b498741c81a1fa5f3d523bf22a24"` +
		`,"exp":1800000300,"iat":1800000000,"key":"` + exampleFingerprint +
		`","proc":"/tilism.access.owner.v1.OwnerService/ListHosts"}`
	exampleSpendID     = "0091753df0403856186e266a064eda5741565b8c43b2d0b006e7c1837e89314c"
	exampleEmptyBody   = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	exampleRequestBody = `{"host":"web1.example.com"}`
)

func TestWorkedExampleOfTheSpecIsWhatTheCodeComputes(t *testing.T) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(exampleKeyLine))
	if err != nil {
		t.Fatal(err)
	}
	if got := ssh.FingerprintSHA256(key); got != exampleFingerprint {
		t.Errorf("fingerprint = %s; want %s", got, exampleFingerprint)
	}

	aud := audience(t, tenantA)
	if aud != exampleAudience || len(aud) != 145 {
		t.Errorf("audience = %q (%d bytes); want %q (145 bytes)", aud, len(aud), exampleAudience)
	}

	read, err := encode(&Claims{Aud: aud, Exp: issued.Add(Life).Unix(), Iat: issued.Unix(), Key: ssh.FingerprintSHA256(key), Proc: procA})
	if err != nil {
		t.Fatal(err)
	}
	if string(read) != exampleReadDoc || len(read) != 304 {
		t.Errorf("read document = %s (%d bytes); want %s (304 bytes)", read, len(read), exampleReadDoc)
	}

	body := []byte(exampleRequestBody)
	if len(body) != 27 {
		t.Fatalf("the request message is %d bytes; want 27", len(body))
	}
	if got := BodyHash(nil); got != exampleEmptyBody {
		t.Errorf("body hash of 0 bytes = %s; want %s", got, exampleEmptyBody)
	}
	call, err := CallPayload(key, aud, procA, body, issued)
	if err != nil {
		t.Fatal(err)
	}
	if string(call) != exampleCallDoc || len(call) != 385 {
		t.Errorf("call document = %s (%d bytes); want %s (385 bytes)", call, len(call), exampleCallDoc)
	}

	header, err := signDoc(signerN(t, 1), CallNamespace, call)
	if err != nil {
		t.Fatal(err)
	}
	token, err := ParseCall(header)
	if err != nil {
		t.Fatal(err)
	}
	if spend, err := token.CheckBody(body, key); err != nil || spend != exampleSpendID {
		t.Errorf("spend ID = %q, %v; want %q", spend, err, exampleSpendID)
	}
}
