package readauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func lineOf(s ssh.Signer, c string) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + c
}

// fidoTwinOf is the key line of the sk-ssh-ed25519 key on the point of the ed25519 key of s, which shares its secret and
// not its encoding.
func fidoTwinOf(t *testing.T, s ssh.Signer) string {
	t.Helper()
	var plain struct {
		Name  string
		Point []byte
	}
	if err := ssh.Unmarshal(s.PublicKey().Marshal(), &plain); err != nil {
		t.Fatal(err)
	}
	twin, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name        string
		Point       []byte
		Application string
	}{ssh.KeyAlgoSKED25519, plain.Point, "ssh:"}))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(twin)))
}

type signUp struct {
	aud, codeHash         string
	admin, read, recovery []string
	threshold             int
}

func validSignUp(t *testing.T) signUp {
	t.Helper()
	aud, err := SignUpAudience(service(t, "ab"))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := SignUpCodeHash(exampleChallenge)
	if err != nil {
		t.Fatal(err)
	}
	return signUp{
		aud: aud, codeHash: hash,
		admin:     []string{lineOf(signerN(t, 1), "device"), lineOf(signerN(t, 2), "backup")},
		read:      []string{lineOf(sshsigtest.P384("tlmaccess readauth test key 3"), "read")},
		recovery:  []string{lineOf(signerN(t, 2), "backup")},
		threshold: 1,
	}
}

func (s signUp) payload() ([]byte, error) {
	return SignUpPayload(s.aud, s.codeHash, s.admin, s.read, s.recovery, s.threshold)
}

func TestSignUpPayloadWritesEachArrayInTheCallersOrder(t *testing.T) {
	in := validSignUp(t)
	doc, err := in.payload()
	if err != nil {
		t.Fatal(err)
	}
	in.admin = []string{in.admin[1], in.admin[0]}
	swapped, err := in.payload()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"admin_keys":["` + in.admin[0] + `","` + in.admin[1] + `"]`
	if bytes.Equal(doc, swapped) || !bytes.HasPrefix(swapped, []byte(want)) {
		t.Errorf("the 2 admin keys swapped give %s, want other bytes than %s that start %s", swapped, doc, want)
	}
}

func TestSignUpPayloadRefusesWhatAReaderWouldRefuse(t *testing.T) {
	repeat := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = lineOf(signerN(t, byte(10+i)), "k")
		}
		return out
	}
	for _, c := range []struct {
		name string
		edit func(*signUp)
	}{
		{"a recovery key that is the FIDO twin of an admin key", func(s *signUp) { s.recovery = []string{fidoTwinOf(t, signerN(t, 1))} }},
		{"17 admin keys", func(s *signUp) { s.admin = repeat(17) }},
		{"0 read keys", func(s *signUp) { s.read = nil }},
		{"5 recovery keys", func(s *signUp) { s.recovery = repeat(5) }},
		{"a threshold of 0", func(s *signUp) { s.threshold = 0 }},
		{"a threshold above the admin keys", func(s *signUp) { s.threshold = 3 }},
		{"a code hash in upper-case hex", func(s *signUp) { s.codeHash = s.codeHash[:7] + strings.ToUpper(s.codeHash[7:]) }},
		{"a recovery key that is also the read key", func(s *signUp) { s.recovery = s.read }},
		{"an aud with no pin", func(s *signUp) { s.aud = strings.Fields(s.aud)[0] }},
		{"a read key line that is no key", func(s *signUp) { s.read = []string{"ssh-ed25519 junk"} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := validSignUp(t)
			c.edit(&in)
			doc, err := in.payload()
			if !errors.Is(err, ErrMalformed) || doc != nil {
				t.Errorf("got %d bytes and err = %v, want no bytes and ErrMalformed", len(doc), err)
			}
		})
	}
}

func TestSignUpAudienceRefusesAServiceOver187Bytes(t *testing.T) {
	long, err := svc.New("https://"+strings.Repeat("a", 63)+"."+strings.Repeat("b", 32)+".example.com", "sha256:"+strings.Repeat("ab", 32), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(long.URL()) + 1 + len(long.Pin().String()); n != maxSignUpAudience+1 {
		t.Fatalf("the test service's audience is %d bytes, want %d", n, maxSignUpAudience+1)
	}
	if _, err := SignUpAudience(long); !errors.Is(err, ErrAudience) {
		t.Errorf("err = %v, want ErrAudience", err)
	}
}

func TestTheIdentitysDisplayHoldsItsGrammar(t *testing.T) {
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"owner@example.com", true},
		{"a@b@c", false},
	} {
		if got := ValidEmail(c.name); got != c.ok {
			t.Errorf("ValidEmail(%q) = %v, want %v", c.name, got, c.ok)
		}
		want := ""
		if c.ok {
			want = c.name
		}
		if got, kept := MethodEmail(c.name); got != want || kept != c.ok {
			t.Errorf("MethodEmail(%q) = %q, %v, want %q, %v", c.name, got, kept, want, c.ok)
		}
	}
	for _, c := range []struct {
		login string
		ok    bool
	}{
		{"octo-cat" + strings.Repeat("a", 31), true},
		{"octo-cat" + strings.Repeat("a", 32), false},
	} {
		if got := ValidGitHubLogin(c.login); got != c.ok {
			t.Errorf("ValidGitHubLogin of %d characters = %v, want %v", len(c.login), got, c.ok)
		}
	}
}

func TestSignUpCodeHashIsTheHashOfTheCodesASCII(t *testing.T) {
	got, err := SignUpCodeHash(exampleChallenge)
	sum := sha256.Sum256([]byte(exampleChallenge))
	if want := "sha256:" + hex.EncodeToString(sum[:]); err != nil || got != want {
		t.Errorf("SignUpCodeHash = %q, %v; want %q", got, err, want)
	}
	if _, err := SignUpCodeHash(exampleChallenge[:42]); !errors.Is(err, ErrMalformed) {
		t.Errorf("a code of 42 characters: err = %v, want ErrMalformed", err)
	}
}

func TestS256IsTheChallengeOfSigninMdsVerifier(t *testing.T) {
	got, err := S256("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
	if err != nil || got != "6oZqdX5MOLq_qBJ8vppAnT4fk6AP8UiP9zX8-Rev_9A" {
		t.Errorf("S256 = %q, %v; want signin.md's challenge", got, err)
	}
	for _, v := range []string{strings.Repeat("v", MinVerifier-1), strings.Repeat("v", MinVerifier-1) + "+"} {
		if _, err := S256(v); !errors.Is(err, ErrMalformed) {
			t.Errorf("the verifier %q: err = %v, want ErrMalformed", v, err)
		}
	}
}

func TestNewVerifierDrawsAFreshVerifierAndFailsWithItsRandomSource(t *testing.T) {
	a, errA := NewVerifier()
	b, errB := NewVerifier()
	if errA != nil || errB != nil || a == b {
		t.Fatalf("2 verifiers %q and %q, errors %v and %v; want 2 that differ", a, b, errA, errB)
	}
	for _, v := range []string{a, b} {
		if _, err := S256(v); err != nil || len(v) != MinVerifier || !ValidChallenge(v) {
			t.Errorf("verifier %q is not 43 characters of the URL-safe alphabet: %v", v, err)
		}
	}
	if v, err := newVerifierFrom(iotest.ErrReader(io.ErrUnexpectedEOF)); err == nil || v != "" {
		t.Errorf("a failing random source gave %q and %v, want no verifier and an error", v, err)
	}
}
