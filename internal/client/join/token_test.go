package join

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

func goodWords() []string {
	return []string{
		"tlmaccess-join-v1", agentName, tenantID, serviceURL, servicePin, strings.Repeat("1f", 16), strings.Repeat("01", 32),
		"3", "sha256:" + strings.Repeat("ab", 32),
	}
}

func TestDecodeTokenRefusesATokenItDoesNotKnow(t *testing.T) {
	edit := func(i int, to string) func([]string) string {
		return func(w []string) string { w[i] = to; return strings.Join(w, " ") }
	}
	for _, row := range []struct {
		name string
		text func(w []string) string
		want error
	}{
		{"a token with a trailing newline", func(w []string) string { return strings.Join(w, " ") + "\n" }, nil},
		{"a token split by tabs and newlines", func(w []string) string { return strings.Join(w, "\t\n") }, nil},
		{"another version of the format", edit(0, "tlmaccess-join-v2"), ErrTokenVersion},
		{"another prefix", edit(0, "tlmaccess-join-v1x"), ErrTokenVersion},
		{"a prefix in upper case", edit(0, "TLMACCESS-JOIN-V1"), ErrMalformedToken},
		{"8 words", func(w []string) string { return strings.Join(w[:8], " ") }, ErrMalformedToken},
		{"10 words", func(w []string) string { return strings.Join(append(w, "extra"), " ") }, ErrMalformedToken},
		{"no words", func([]string) string { return " \n" }, ErrMalformedToken},
		{"an agent that is no account name", edit(1, "Agent_M"), ErrMalformedToken},
		{"a tenant in upper case", edit(2, strings.ToUpper(tenantID)), ErrMalformedToken},
		{"a URL with a trailing slash", edit(3, serviceURL+"/"), ErrMalformedToken},
		{"a CA pin", edit(4, "ca-sha256:"+strings.Repeat("0", 64)), ErrMalformedToken},
		{"an invite ID of 31 digits", edit(5, strings.Repeat("1", 31)), ErrMalformedToken},
		{"an invite ID in upper case", edit(5, strings.Repeat("1F", 16)), ErrMalformedToken},
		{"a secret of 63 digits", edit(6, strings.Repeat("0", 63)), ErrMalformedToken},
		{"a secret in upper case", edit(6, strings.Repeat("AB", 32)), ErrMalformedToken},
		{"version 0", edit(7, "0"), ErrMalformedToken},
		{"version 01", edit(7, "01"), ErrMalformedToken},
		{"a version over 2^53-1", edit(7, "9007199254740992"), ErrMalformedToken},
		{"a hash with no sha256 prefix", edit(8, strings.Repeat("ab", 32)), ErrMalformedToken},
		{"a hash of 63 digits", edit(8, "sha256:"+strings.Repeat("a", 63)), ErrMalformedToken},
		{"1,025 bytes", func([]string) string { return strings.Repeat("a", machine.MaxToken+1) }, ErrMalformedToken},
	} {
		t.Run(row.name, func(t *testing.T) {
			text := row.text(goodWords())
			tok, err := DecodeToken(text)
			if row.want == nil {
				if err != nil {
					t.Fatalf("got %v, want the token to decode", err)
				}
				tok.Forget()
				return
			}
			if !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			for _, word := range strings.Fields(text) {
				if len(word) >= 8 && strings.Contains(err.Error(), word) {
					t.Errorf("the refusal %q repeats the word %q of the token", err, word)
				}
			}
		})
	}
}

func TestATokenAndAnInvitePrintNoSecret(t *testing.T) {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = byte(0x40 + i)
	}
	v := newVerifier(t)
	admin := edSigner(t, 3)
	h := headOf(t, v, admin, tenantID)
	p, err := NewInvite(bytes.NewReader(append(bytes.Repeat([]byte{0x1f}, 16), seed[:]...)), frozen, tenantID, agentName, h)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := p.Token(testAccount)
	if err != nil {
		t.Fatal(err)
	}
	text, err := tok.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeToken(text)
	if err != nil {
		t.Fatal(err)
	}
	forms := map[string]string{
		"raw": string(seed[:]), "hex": hex.EncodeToString(seed[:]), "HEX": strings.ToUpper(hex.EncodeToString(seed[:])),
		"base64": base64.StdEncoding.EncodeToString(seed[:]), "base64url": base64.URLEncoding.EncodeToString(seed[:]),
		"base64raw": base64.RawStdEncoding.EncodeToString(seed[:]), "base64rawurl": base64.RawURLEncoding.EncodeToString(seed[:]),
		"bytes": fmt.Sprint(seed),
	}
	if !strings.Contains(text, forms["hex"]) {
		t.Fatalf("the encoded token %q lacks the hex of the seed, so this test would pass for a secret it can't see", text)
	}
	deviceWords := workedDeviceToken()
	deviceWords[7] = forms["hex"]
	device, err := DecodeDeviceToken(strings.Join(deviceWords, " "))
	if err != nil {
		t.Fatal(err)
	}
	joined, err := p.Verify(t.Context(), v, []ssh.PublicKey{admin.PublicKey()}, storedInvite(t, p, admin, joinEntry(t, tok, edSigner(t, 9))), frozen.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	code, err := agentdoc.PairingCode(seed[:], edSigner(t, 9).PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	matched, err := joined.Match(code, frozen.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	type field struct {
		tok    Token
		p      *Pending
		j      *Joined
		device DeviceToken
	}
	values := map[string]any{
		"a Token": tok, "a decoded Token": decoded, "a pointer to a Token": &tok, "a Pending": p,
		"a Joined": *joined, "a pointer to a Joined": joined, "a Matched": matched, "a DeviceToken": device,
		"a struct with a Token and a Pending": field{tok, p, joined, device}, "a pointer to it": &field{decoded, p, joined, device},
	}
	for name, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q", "%w"} {
			// The verb is a variable so that vet doesn't refuse the %w of a value that is no error, which is the case here.
			var shown string
			if verb == "%w" {
				shown = fmt.Errorf(verb, v).Error() //nolint:err113 // a %w of a value that is no error is the case under test
			} else {
				shown = fmt.Sprintf(verb, v)
			}
			for form, secret := range forms {
				if strings.Contains(shown, secret) {
					t.Errorf("%s printed with %s holds the seed as %s: %q", name, verb, form, shown)
				}
			}
		}
	}
	for _, row := range []struct {
		name string
		v    any
		want string
	}{
		{"a Token", tok, "tlmaccess-join-v1 agent-m " + tenantID + " (secret not shown)"},
		{"a Pending", p, "invite " + strings.Repeat("1f", 16) + " for agent-m (secret not shown)"},
		{"a DeviceToken", device, "tlmaccess-device-v1 desktop " + tenantID + " (secret not shown)"},
	} {
		if got := fmt.Sprintf("%#v", row.v); got != row.want {
			t.Errorf("%s printed with %%#v is %q, want %q", row.name, got, row.want)
		}
	}
}
