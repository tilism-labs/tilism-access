package join

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func goodWords() []string {
	return []string{
		"tlmaccess-join-v2", agentName, tenantID, serviceURL, servicePin, strings.Repeat("1f", 16), strings.Repeat("cd", 32),
		strings.Repeat("01", 32), "3", "sha256:" + strings.Repeat("ab", 32),
	}
}

func v1Token(w []string) string {
	return strings.Join(append([]string{"tlmaccess-join-v1"}, append(w[1:6:6], w[7:]...)...), " ")
}

const workedJoinToken = "tlmaccess-join-v2 agent-m 0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.test " +
	"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f " +
	"c1c1d219cf90f047584e73d64972ac013fa66d395950607ecc22efabe065bdfa " +
	"0101010101010101010101010101010101010101010101010101010101010101 7 " +
	"sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658"

func TestTheWorkedJoinTokenReadsAsAgentdocMdStatesIt(t *testing.T) {
	tok, err := DecodeToken(workedJoinToken)
	if err != nil {
		t.Fatalf("the worked join token: %v", err)
	}
	defer tok.Forget()
	wantAcct := keys.Account{Tenant: tenantID, URL: serviceURL, Pin: "sha256:" + strings.Repeat("a", 64)}
	if tok.Agent() != "agent-m" || tok.Account() != wantAcct || tok.InviteID() != strings.Repeat("1f", 16) {
		t.Errorf("read the agent %q, the account %+v and the invite %q", tok.Agent(), tok.Account(), tok.InviteID())
	}
	if h := tok.InviteHash(); hex.EncodeToString(h[:]) != "c1c1d219cf90f047584e73d64972ac013fa66d395950607ecc22efabe065bdfa" {
		t.Errorf("read the invite hash %x", h)
	}
	if v, h := tok.Anchor(); v != 7 || h != "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658" {
		t.Errorf("read the anchor %d %s", v, h)
	}
	if seed, err := tok.secret.get(); err != nil || !bytes.Equal(seed, bytes.Repeat([]byte{1}, ed25519.SeedSize)) {
		t.Errorf("read a secret that is not the example's: %v", err)
	}
	if enc, err := tok.Encode(); err != nil || enc != workedJoinToken {
		t.Errorf("the token encodes as another text (%d bytes), %v", len(enc), err)
	}
}

func TestTheLongestJoinTokenFitsTheTokenCap(t *testing.T) {
	pin := "sha256:" + strings.Repeat("a", 64)
	// The audience is the tenant, the URL and the pin, each after a space, so the URL has what is left of 224 bytes.
	host := strings.Repeat("a", 63) + "." + strings.Repeat("b", commonv1.MaxAudienceBytes-len(tenantID)-len(pin)-2-len("https://")-64)
	acct, err := keys.AccountOf(tenantID, "https://"+host, pin)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(tenantID) + len(acct.URL) + len(acct.Pin) + 2; n != commonv1.MaxAudienceBytes {
		t.Fatalf("the audience is %d bytes, so this test is not at the cap of %d", n, commonv1.MaxAudienceBytes)
	}
	w := goodWords()
	w[1], w[2], w[3], w[4], w[8] = strings.Repeat("a", 32), acct.Tenant, acct.URL, acct.Pin, strconv.FormatUint(canon.MaxSafeInt, 10)
	text := strings.Join(w, " ")
	if len(text) > machine.MaxToken {
		t.Fatalf("the longest token is %d bytes, over the cap of %d", len(text), machine.MaxToken)
	}
	tok, err := DecodeToken(text)
	if err != nil {
		t.Fatalf("the longest token: %v", err)
	}
	tok.Forget()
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
		{"a v1 token, which has no INVITE_HASH", v1Token, ErrTokenVersion},
		{"another version of the format", edit(0, "tlmaccess-join-v3"), ErrTokenVersion},
		{"another prefix", edit(0, "tlmaccess-join-v2x"), ErrTokenVersion},
		{"a prefix in upper case", edit(0, "TLMACCESS-JOIN-V2"), ErrMalformedToken},
		{"9 words", func(w []string) string { return strings.Join(w[:9], " ") }, ErrMalformedToken},
		{"11 words", func(w []string) string { return strings.Join(append(w, "extra"), " ") }, ErrMalformedToken},
		{"no words", func([]string) string { return " \n" }, ErrMalformedToken},
		{"an agent that is no account name", edit(1, "Agent_M"), ErrMalformedToken},
		{"a tenant in upper case", edit(2, strings.ToUpper(tenantID)), ErrMalformedToken},
		{"a URL with a trailing slash", edit(3, serviceURL+"/"), ErrMalformedToken},
		{"a CA pin, whose root the handshake gives", edit(4, "ca-sha256:"+strings.Repeat("0", 64)), nil},
		{"an invite ID of 31 digits", edit(5, strings.Repeat("1", 31)), ErrMalformedToken},
		{"an invite ID in upper case", edit(5, strings.Repeat("1F", 16)), ErrMalformedToken},
		{"an invite hash of 63 digits", edit(6, strings.Repeat("c", 63)), ErrMalformedToken},
		{"an invite hash in upper case", edit(6, strings.Repeat("CD", 32)), ErrMalformedToken},
		{"a secret of 63 digits", edit(7, strings.Repeat("0", 63)), ErrMalformedToken},
		{"a secret in upper case", edit(7, strings.Repeat("AB", 32)), ErrMalformedToken},
		{"version 0", edit(8, "0"), ErrMalformedToken},
		{"version 01", edit(8, "01"), ErrMalformedToken},
		{"a version over 2^53-1", edit(8, "9007199254740992"), ErrMalformedToken},
		{"a hash with no sha256 prefix", edit(9, strings.Repeat("ab", 32)), ErrMalformedToken},
		{"a hash of 63 digits", edit(9, "sha256:"+strings.Repeat("a", 63)), ErrMalformedToken},
		{"1,025 bytes", func([]string) string { return strings.Repeat("a", machine.MaxToken+1) }, ErrMalformedToken},
	} {
		t.Run(row.name, func(t *testing.T) {
			text := row.text(goodWords())
			tok, err := DecodeToken(text)
			if row.want == nil {
				if err != nil {
					t.Fatalf("got %v, want the token to decode", err)
				}
				defer tok.Forget()
				if enc, err := tok.Encode(); err != nil || enc != strings.Join(strings.Fields(text), " ") {
					t.Errorf("the token encodes as another text (%d bytes), %v", len(enc), err)
				}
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
	joined, err := p.Want().Verify(t.Context(), v, []ssh.PublicKey{admin.PublicKey()}, storedInvite(t, p, admin, joinEntry(t, tok, edSigner(t, 9))), frozen.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	matched := matchedBy(t, joined, "mac", edSigner(t, 9).PublicKey(), frozen.Add(time.Minute))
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
		{"a Token", tok, "tlmaccess-join-v2 agent-m " + tenantID + " (secret not shown)"},
		{"a Pending", p, "invite " + strings.Repeat("1f", 16) + " for agent-m (secret not shown)"},
		{"a DeviceToken", device, "tlmaccess-device-v1 desktop " + tenantID + " (secret not shown)"},
	} {
		if got := fmt.Sprintf("%#v", row.v); got != row.want {
			t.Errorf("%s printed with %%#v is %q, want %q", row.name, got, row.want)
		}
	}
}
