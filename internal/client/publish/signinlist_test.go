package publish

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	listAud      = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab"
	otherListAud = "11111111-2222-4333-8444-555555555555 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab"
	addedAt      = 1_800_000_000
)

func listSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func listedMethod(sub string, at uint64, signUp bool) *ownerv1.SignInMethod {
	m := &ownerv1.SignInMethod{Id: strings.Repeat(sub[:1], 32), Kind: "google", Subject: proto.String(sub), Email: proto.String(sub + "@example.com"), AddedAt: at}
	if !signUp {
		m.AddedFrom = proto.String("mac")
	}
	return m
}

func addOf(t *testing.T, s ssh.Signer, aud, sub string, appliedAt uint64) *ownerv1.AppliedMethodChange {
	t.Helper()
	return changeOf(t, s, readauth.OpAdd, aud, sub, appliedAt)
}

func changeOf(t *testing.T, s ssh.Signer, op, aud, sub string, appliedAt uint64) *ownerv1.AppliedMethodChange {
	t.Helper()
	c := readauth.MethodChange{Aud: aud, Change: strings.Repeat("0", 31) + sub[:1], Op: op, Provider: "google", Subject: sub, Iat: addedAt, Exp: addedAt + 300}
	doc, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(s, readauth.SignInMethodNamespace, doc)
	if err != nil {
		t.Fatal(err)
	}
	return &ownerv1.AppliedMethodChange{Change: &commonv1.Signed{Payload: doc, Sig: sig}, AppliedAt: appliedAt}
}

func TestTheSignInListNamesAMethodThatNoSignatureAdded(t *testing.T) {
	admin, stranger := listSigner(t), listSigner(t)
	head := policydoc.Doc{AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(admin.PublicKey()))), Label: "mac"})}
	full := make([]*ownerv1.AppliedMethodChange, 0, maxListedChanges)
	for range maxListedChanges {
		full = append(full, addOf(t, admin, listAud, "9", addedAt+10))
	}
	for _, tt := range []struct {
		name     string
		methods  []*ownerv1.SignInMethod
		changes  []*ownerv1.AppliedMethodChange
		statuses []string
		warning  bool
	}{
		{"a signed add and the sign-up's method", []*ownerv1.SignInMethod{listedMethod("1", addedAt, true), listedMethod("2", addedAt, false)},
			[]*ownerv1.AppliedMethodChange{addOf(t, admin, listAud, "2", addedAt)}, []string{MethodSignUp, MethodSigned}, false},
		{"a second method with no signed add warns", []*ownerv1.SignInMethod{listedMethod("1", addedAt, true), listedMethod("2", addedAt, false), listedMethod("3", addedAt, true)},
			[]*ownerv1.AppliedMethodChange{addOf(t, admin, listAud, "2", addedAt)}, []string{MethodSignUp, MethodSigned, MethodUnsigned}, true},
		{"an add signed by a key that the head doesn't hold is no signed add", []*ownerv1.SignInMethod{listedMethod("1", addedAt, true), listedMethod("2", addedAt, false)},
			[]*ownerv1.AppliedMethodChange{addOf(t, stranger, listAud, "2", addedAt)}, []string{MethodSignUp, MethodUnsigned}, true},
		{"an add for another account is no signed add", []*ownerv1.SignInMethod{listedMethod("1", addedAt, true), listedMethod("2", addedAt, false)},
			[]*ownerv1.AppliedMethodChange{addOf(t, admin, otherListAud, "2", addedAt)}, []string{MethodSignUp, MethodUnsigned}, true},
		{"a signed remove newer than the add leaves the method that the service lists again with no signed add", []*ownerv1.SignInMethod{listedMethod("1", addedAt, true), listedMethod("2", addedAt, false)},
			[]*ownerv1.AppliedMethodChange{changeOf(t, admin, readauth.OpRemove, listAud, "2", addedAt+2), addOf(t, admin, listAud, "2", addedAt+1)}, []string{MethodSignUp, MethodUnsigned}, true},
		{"a full list raises no warning for a method older than its oldest change", []*ownerv1.SignInMethod{listedMethod("1", addedAt, true), listedMethod("2", addedAt, false)},
			full, []string{MethodSignUp, MethodBeforeListed}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := signInList(head, listAud, tt.methods, tt.changes)
			got := make([]string, 0, len(l.Methods))
			for _, m := range l.Methods {
				got = append(got, m.Status)
			}
			if strings.Join(got, " ") != strings.Join(tt.statuses, " ") || l.Warning != tt.warning || !l.Listed {
				t.Errorf("signInList = %v with warning %v, want %v with warning %v", got, l.Warning, tt.statuses, tt.warning)
			}
			for _, m := range l.Methods {
				if (m.Status == MethodSigned) != (m.SignedBy == "mac" && m.SignedByKey == ssh.FingerprintSHA256(admin.PublicKey())) {
					t.Errorf("method %s is %s, signed by %q %q", m.ID, m.Status, m.SignedBy, m.SignedByKey)
				}
			}
		})
	}
}
