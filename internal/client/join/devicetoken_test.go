package join

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func workedDeviceToken() []string {
	return []string{
		"tlmaccess-device-v1", "desktop", tenantID, serviceURL, "sha256:" + strings.Repeat("a", 64), strings.Repeat("3f", 16),
		"b4d83ef6babedd54bd584786f5929e62c4b6db3e691f54eb7271683eb46fd396", strings.Repeat("01", 32), "7",
		"sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658",
	}
}

func TestTheWorkedDeviceTokenReadsAsPairingMdStatesIt(t *testing.T) {
	text := strings.Join(workedDeviceToken(), " ")
	tok, err := DecodeDeviceToken(text)
	if err != nil {
		t.Fatalf("the worked device token: %v", err)
	}
	defer tok.Forget()
	wantAcct := keys.Account{Tenant: tenantID, URL: serviceURL, Pin: "sha256:" + strings.Repeat("a", 64)}
	if tok.Label() != "desktop" || tok.Account() != wantAcct || tok.InviteID() != strings.Repeat("3f", 16) {
		t.Errorf("read the label %q, the account %+v and the invite %q", tok.Label(), tok.Account(), tok.InviteID())
	}
	if h := tok.InviteHash(); hex.EncodeToString(h[:]) != "b4d83ef6babedd54bd584786f5929e62c4b6db3e691f54eb7271683eb46fd396" {
		t.Errorf("read the invite hash %x", h)
	}
	if v, h := tok.Anchor(); v != 7 || h != "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658" {
		t.Errorf("read the anchor %d %s", v, h)
	}
	if check, err := tok.AnchorCheck(); err != nil || check != "0668b55b7b6def802a9fc267eb1304d3" {
		t.Errorf("the anchor check is %q, %v, and the example's is 0668b55b7b6def802a9fc267eb1304d3", check, err)
	}
	seed, err := tok.secret.get()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	if err != nil {
		t.Fatal(err)
	}
	if got := string(ssh.MarshalAuthorizedKey(pub)); got != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c\n" {
		t.Errorf("the secret's public key is %q, not the example's invite_key", got)
	}
	if enc, err := tok.Encode(); err != nil || enc != text {
		t.Errorf("the token encodes as another text (%d bytes), %v", len(enc), err)
	}
}

// No refusal repeats a word of the token, since it holds the invite secret.
func TestDecodeDeviceTokenHoldsEachRuleOfTheTokenLine(t *testing.T) {
	edit := func(i int, to string) func([]string) string {
		return func(w []string) string { w[i] = to; return strings.Join(w, " ") }
	}
	for _, row := range []struct {
		name string
		text func(w []string) string
		want error
	}{
		{"leading white space and a trailing newline", func(w []string) string { return " \t" + strings.Join(w, " ") + "\n" }, nil},
		{"words split by a tab, a newline and a no-break space", func(w []string) string {
			return strings.Join(w[:3], "\t") + "\n" + strings.Join(w[3:], "\u00a0")
		}, nil},
		{"a token padded with white space to 1,025 bytes", func(w []string) string {
			text := strings.Join(w, " ")
			return text + strings.Repeat(" ", machine.MaxToken+1-len(text))
		}, ErrMalformedDeviceToken},
		{"another version of the format", edit(0, "tlmaccess-device-v2"), ErrDeviceTokenVersion},
		{"a join token's first word", edit(0, "tlmaccess-join-v2"), ErrMalformedDeviceToken},
		{"9 words", func(w []string) string { return strings.Join(w[:9], " ") }, ErrMalformedDeviceToken},
		{"11 words", func(w []string) string { return strings.Join(append(w, "extra"), " ") }, ErrMalformedDeviceToken},
		{"a label that is no account name", edit(1, "Desk_Top"), ErrMalformedDeviceToken},
		{"a tenant in upper case", edit(2, strings.ToUpper(tenantID)), ErrMalformedDeviceToken},
		{"a URL with a trailing slash", edit(3, serviceURL+"/"), ErrMalformedDeviceToken},
		{"a CA pin, whose root the handshake gives", edit(4, "ca-sha256:"+strings.Repeat("0", 64)), nil},
		{"a pin of 63 digits", edit(4, "sha256:"+strings.Repeat("a", 63)), ErrMalformedDeviceToken},
		{"an invite ID of 31 digits", edit(5, strings.Repeat("3", 31)), ErrMalformedDeviceToken},
		{"an invite hash of 66 digits", edit(6, strings.Repeat("b4", 33)), ErrMalformedDeviceToken},
		{"a secret of 63 digits", edit(7, strings.Repeat("0", 63)), ErrMalformedDeviceToken},
		{"a secret in upper case", edit(7, strings.Repeat("AB", 32)), ErrMalformedDeviceToken},
		{"version 0", edit(8, "0"), ErrMalformedDeviceToken},
		{"version 07", edit(8, "07"), ErrMalformedDeviceToken},
		{"a version over 2^53-1", edit(8, "9007199254740992"), ErrMalformedDeviceToken},
		{"a hash with no sha256 prefix", edit(9, strings.Repeat("ab", 32)), ErrMalformedDeviceToken},
	} {
		t.Run(row.name, func(t *testing.T) {
			text := row.text(workedDeviceToken())
			tok, err := DecodeDeviceToken(text)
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

func TestAJoinTokenReaderRefusesADeviceTokenAndTheDeviceReaderRefusesAJoinToken(t *testing.T) {
	if _, err := DecodeToken(strings.Join(workedDeviceToken(), " ")); !errors.Is(err, ErrMalformedToken) {
		t.Errorf("DecodeToken of a device token: got %v, want %v", err, ErrMalformedToken)
	}
	if _, err := DecodeDeviceToken(workedJoinToken); !errors.Is(err, ErrMalformedDeviceToken) {
		t.Errorf("DecodeDeviceToken of a join token: got %v, want %v", err, ErrMalformedDeviceToken)
	}
}

func TestDeviceTokenNewJoinMakesTheWorkedJoinAndRefusesWhatTheServiceWould(t *testing.T) {
	tok, _ := workedToken(t)
	device := newDeviceOf(t)
	invite := edSigner(t, 1).PublicKey()
	worked := DeviceKeys{Key: device.admin.PublicKey(), ReadKey: readSigner(t, 7).PublicKey(), Kind: "software", SealKey: device.sealKey}
	workedAt := time.Unix(1_700_000_100, 0)
	for _, row := range []struct {
		name    string
		edit    func(*DeviceKeys)
		now     time.Time
		refused bool
		is      error
	}{
		{"the sign-in example's device", func(*DeviceKeys) {}, workedAt, false, nil},
		{"an admin key that is the invite key", func(k *DeviceKeys) { k.Key = invite }, workedAt, true, ErrDeviceKeyIsInviteKey},
		{"a read key that is the invite key", func(k *DeviceKeys) { k.ReadKey = invite }, workedAt, true, ErrDeviceKeyIsInviteKey},
		{"an admin key that is also the read key", func(k *DeviceKeys) { k.ReadKey = k.Key }, workedAt, true, ErrDeviceKeysAreOneKey},
		{"a recovery kind", func(k *DeviceKeys) { k.Kind = "recovery" }, workedAt, true, bundle.ErrInvalid},
		{"no read key", func(k *DeviceKeys) { k.ReadKey = nil }, workedAt, true, nil},
		{"a clock before 1970", func(*DeviceKeys) {}, time.Unix(0, 0), true, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			dk := worked
			row.edit(&dk)
			doc, err := tok.NewJoin(dk, row.now)
			switch {
			case !row.refused && (err != nil || string(doc) != workedDeviceJoin):
				t.Errorf("got %q and %v, want pairing.md's device join", doc, err)
			case row.refused && (err == nil || doc != nil || (row.is != nil && !errors.Is(err, row.is))):
				t.Errorf("got %d bytes and %v, want no join and %v", len(doc), err, row.is)
			}
		})
	}
	tok.Forget()
	if _, err := tok.NewJoin(worked, workedAt); !errors.Is(err, ErrForgotten) {
		t.Errorf("NewJoin after Forget gave %v, want %v", err, ErrForgotten)
	}
}

func TestDeviceTokenInviteSigIsTheInviteKeysSignatureInTheDeviceJoinNamespace(t *testing.T) {
	tok, _ := workedToken(t)
	doc := []byte(workedDeviceJoin)
	got, err := tok.InviteSig(doc)
	if err != nil {
		t.Fatal(err)
	}
	want, err := sshsig.Sign(edSigner(t, 1), agentdoc.NamespaceDeviceJoin, doc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the invite key's signature is %d bytes that differ from the SSHSIG of %s", len(got), agentdoc.NamespaceDeviceJoin)
	}
}
