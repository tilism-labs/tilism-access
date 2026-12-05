package changes

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func entryOf(object string) *commonv1.Entry {
	return &commonv1.Entry{Object: []byte(object), Sigs: [][]byte{[]byte("a signature")}}
}

func changeOf(servers ...string) Change {
	c := Change{Pair: &ownerv1.PublishPolicyRequest{Policy: entryOf("a policy"), Keylist: entryOf("its key list")}}
	for _, s := range servers {
		c.Grants = append(c.Grants, Grants{Server: s, Request: &ownerv1.PublishGrantsRequest{Grants: entryOf("the document of " + s)}})
	}
	return c
}

func wireJSON(t *testing.T, m proto.Message) string {
	t.Helper()
	var buf bytes.Buffer
	if err := wire.Codec().MarshalWrite(t.Context(), &buf, m); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func writeFile(t *testing.T, text string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), localstate.PendingPublishFile)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestAChangeIsKeptAndReadBack(t *testing.T) {
	want := changeOf("web1", "web2")
	raw, err := Encode(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Read(t.Context(), writeFile(t, string(raw)))
	if err != nil {
		t.Fatalf("Read of what Encode wrote: %v", err)
	}
	if !proto.Equal(got.Pair, want.Pair) || len(got.Grants) != 2 || got.Grants[0].Server != "web1" || got.Grants[1].Server != "web2" ||
		!proto.Equal(got.Grants[1].Request, want.Grants[1].Request) {
		t.Errorf("Read = %+v, want %+v", got, want)
	}
	legacy, err := Read(t.Context(), writeFile(t, wireJSON(t, want.Pair)))
	if err != nil || !proto.Equal(legacy.Pair, want.Pair) || len(legacy.Grants) != 0 {
		t.Errorf("Read of a bare pair = %+v, %v, want the pair and no grants document", legacy, err)
	}
	if got.Refused != NotRefused || strings.Contains(string(raw), "refused") || legacy.Refused != NotRefused {
		t.Errorf("a change that no refusal reached reads as refused %q, and its file says %s, want no refusal and no key for one, so that a file of an earlier build reads the same", got.Refused, raw)
	}
}

func TestARefusalIsKeptWithTheChangeItBelongsTo(t *testing.T) {
	for _, refused := range []Refusal{RefusedFinal, RefusedRetrying} {
		t.Run(string(refused), func(t *testing.T) {
			want := changeOf("web1")
			want.Refused = refused
			raw, err := Encode(t.Context(), want)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Read(t.Context(), writeFile(t, string(raw)))
			if err != nil || got.Refused != refused {
				t.Fatalf("Read = %q, %v, want the refusal %q", got.Refused, err, refused)
			}
		})
	}
}

// The entries of the too-many-entries row would each fail their validation, so the row holds that the count is refused before the first
// entry is validated.
func TestReadRefusesWhatItDoesNotRead(t *testing.T) {
	pair := wireJSON(t, changeOf().Pair)
	good := wireJSON(t, changeOf("web1").Grants[0].Request)
	empty := `{"server":"web1","request":{}}`
	file := func(layout, extra, grants string) string {
		return `{"v":` + layout + `,` + extra + `"pair":` + pair + `,"grants":` + grants + `}`
	}
	_, lines := newKeys(t, 1)
	owner, key := `"owner_change":"o-00112233445566778899aabbccddeeff",`, `"revoke_key":"`+lines[0]+`",`
	tests := []struct {
		name string
		text string
		want error
	}{
		{"another layout", file("2", "", "[]"), ErrFormat},
		{"a key that the layout does not name", file("1", `"extra":1,`, "[]"), ErrFormat},
		{"a key of the layout in another case", `{"v":1,"Pair":` + pair + `,"grants":[]}`, ErrFormat},
		{"a key of the layout twice", file("1", `"v":1,`, "[]"), ErrFormat},
		{"a word for a refusal that it does not write", file("1", `"refused":"maybe",`, "[]"), ErrFormat},
		{"an owner change that is no owner change's ID", file("1", `"owner_change":"r-00112233445566778899aabbccddeeff",`, "[]"), ErrFormat},
		{"a revocation owed for no agent's name", file("1", owner+key+`"revoke":"Deploy Bot",`, "[]"), ErrFormat},
		{"a revocation owed with no key line", file("1", owner+`"revoke":"deploy-bot","revoke_key":"deploy-bot",`, "[]"), ErrFormat},
		{"a revocation owed with no owner change", file("1", key+`"revoke":"deploy-bot",`, "[]"), ErrFormat},
		{"a key of an entry in another case", file("1", "", `[{"Server":"web1","request":`+good+`}]`), ErrFormat},
		{"no JSON", `{"v":1`, ErrFormat},
		{"no pair", `{"v":1,"grants":[]}`, ErrFormat},
		{"a server twice", file("1", "", `[{"server":"web1","request":`+good+`},{"server":"web1","request":`+good+`}]`), ErrFormat},
		{"a server that is no host name", file("1", "", `[{"server":"Web 1","request":`+good+`}]`), ErrFormat},
		{"an entry that fails its validation", file("1", "", "["+empty+"]"), ErrFormat},
		{"a record that fails its validation", file("1", `"records":[{"entry":{}}],`, "[]"), ErrFormat},
		{"more entries than a policy has servers", file("1", "", "["+strings.Repeat(empty+",", MaxGrants)+empty+"]"), ErrTooManyGrants},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Read(t.Context(), writeFile(t, tc.text))
			if !errors.Is(err, tc.want) {
				t.Fatalf("Read = %v, want an error wrapping %v", err, tc.want)
			}
			if errors.Is(tc.want, ErrTooManyGrants) && errors.Is(err, ErrFormat) {
				t.Errorf("Read = %v, want the count refused before any entry is validated", err)
			}
		})
	}
}

func TestEncodeRefusesWhatReadWouldRefuse(t *testing.T) {
	tests := []struct {
		name   string
		change func() Change
	}{
		{"a server twice", func() Change { return changeOf("web1", "web1") }},
		{"a server that is no host name", func() Change { return changeOf("Web 1") }},
		{"an entry that fails its validation", func() Change {
			c := changeOf("web1")
			c.Grants[0].Request = &ownerv1.PublishGrantsRequest{}
			return c
		}},
		{"a pair that fails its validation", func() Change {
			c := changeOf()
			c.Pair.Keylist = nil
			return c
		}},
		{"a record that fails its validation", func() Change {
			c := changeOf()
			c.Records = []Record{{Entry: &commonv1.Entry{}}}
			return c
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Encode(t.Context(), tc.change()); !errors.Is(err, ErrFormat) {
				t.Errorf("Encode = %v, want an error wrapping %v", err, ErrFormat)
			}
		})
	}
}

func TestTheCapsOfAChangeFileRefuseWhatIsOver(t *testing.T) {
	if _, err := read(t.Context(), writeFile(t, strings.Repeat(" ", 65)), 64); !errors.Is(err, localstate.ErrTooLarge) {
		t.Errorf("read of a file 1 byte over the cap = %v, want %v", err, localstate.ErrTooLarge)
	}
	if _, err := encode(t.Context(), changeOf("web1"), 64); !errors.Is(err, localstate.ErrTooLarge) {
		t.Errorf("encode of a change over the cap = %v, want %v", err, localstate.ErrTooLarge)
	}
}

func TestFitsCountsEachDocumentWithItsRoom(t *testing.T) {
	if err := Fits(100<<10, 1, 1); err != nil {
		t.Errorf("Fits of 2 documents = %v, want nil", err)
	}
	if err := Fits(100<<10, slices.Repeat([]int{1}, 7)...); !errors.Is(err, localstate.ErrTooLarge) {
		t.Errorf("Fits of 7 documents = %v, want %v", err, localstate.ErrTooLarge)
	}
}

func TestTheIDIsCAndTheFirst32DigitsOfThePolicyHash(t *testing.T) {
	sum := sha256.Sum256([]byte("a policy"))
	digits := hex.EncodeToString(sum[:])[:32]
	if got := ID([]byte("a policy")); got != "c-"+digits {
		t.Errorf("ID = %q, want %q", got, "c-"+digits)
	}
	tests := []struct {
		arg  string
		want string
	}{
		{"c-" + digits, digits},
		{"r-" + digits, ""},
		{digits, ""},
		{"c-" + digits[:31], ""},
		{"c-" + strings.ToUpper(digits), ""},
		{"c-" + digits + "0", ""},
	}
	for _, tc := range tests {
		if got, err := ParseID(tc.arg); got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("ParseID(%q) = %q, %v, want %q", tc.arg, got, err, tc.want)
		}
	}
}

func TestNeedAndMissingCountTheKeysOfTheHead(t *testing.T) {
	pubs, lines := newKeys(t, 4)
	head := func(threshold uint64) policydoc.Doc {
		return policydoc.Doc{AdminThreshold: threshold, AdminKeys: policydoc.NewList(
			policydoc.AdminKey{Key: lines[0], Label: "a"}, policydoc.AdminKey{Key: lines[1], Label: "b"}, policydoc.AdminKey{Key: lines[2], Label: "c"})}
	}
	lowered := head(1)
	tests := []struct {
		name        string
		head, doc   policydoc.Doc
		grants      int
		signers     []ssh.PublicKey
		need, miss  int
		unsignedFor []string
	}{
		{"a policy that changes no key, with no document", head(2), head(2), 0, pubs[:1], 1, 0, []string{"b", "c"}},
		{"the same with documents", head(2), head(2), 3, pubs[:1], 2, 1, []string{"b", "c"}},
		{"documents under a threshold of 1", head(1), head(1), 3, pubs[:1], 1, 0, []string{"b", "c"}},
		{"a change of the threshold, with no document", head(2), lowered, 0, pubs[:1], 2, 1, []string{"b", "c"}},
		{"the second key signs", head(2), head(2), 3, pubs[:2], 2, 0, []string{"c"}},
		{"a key that signed twice", head(2), head(2), 3, []ssh.PublicKey{pubs[0], pubs[0]}, 2, 1, []string{"b", "c"}},
		{"a signer outside the head", head(2), head(2), 3, []ssh.PublicKey{pubs[3]}, 2, 2, []string{"a", "b", "c"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Need(tc.head, tc.doc, tc.grants); got != tc.need {
				t.Errorf("Need = %d, want %d", got, tc.need)
			}
			if got := Missing(tc.head, tc.doc, tc.grants, tc.signers); got != tc.miss {
				t.Errorf("Missing = %d, want %d", got, tc.miss)
			}
			if got := Unsigned(tc.head, tc.signers); !slices.Equal(got, tc.unsignedFor) {
				t.Errorf("Unsigned = %v, want %v", got, tc.unsignedFor)
			}
		})
	}
}

func newKeys(t *testing.T, n int) ([]ssh.PublicKey, []string) {
	t.Helper()
	pubs, lines := make([]ssh.PublicKey, 0, n), make([]string, 0, n)
	for range n {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		pubs, lines = append(pubs, key), append(lines, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))))
	}
	return pubs, lines
}

func TestAwaitsNamesWhatEachCountOfCheck5StillNeeds(t *testing.T) {
	pubs, lines := newKeys(t, 3)
	device := policydoc.AdminKey{Key: lines[0], Label: "a"}
	backup := policydoc.AdminKey{Key: lines[1], Label: "backup", Kind: "recovery"}
	added := policydoc.AdminKey{Key: lines[2], Label: "c"}
	doc := func(threshold uint64, keys ...policydoc.AdminKey) policydoc.Doc {
		return policydoc.Doc{AdminThreshold: threshold, AdminKeys: policydoc.NewList(keys...)}
	}
	withConsole := func(d policydoc.Doc, url string) policydoc.Doc {
		d.Services.ConsoleURL = url
		return d
	}
	tests := []struct {
		name      string
		head, doc policydoc.Doc
		short     error
		want      string
	}{
		{"a change that has every signature", doc(1, device), doc(1, device), nil, ""},
		{"a raise under a head with a recovery key", doc(1, device, backup), doc(2, device, backup), nil, "needs your recovery key backup to sign it as well"},
		{"a console move under a head with a recovery key", withConsole(doc(1, device, backup), "https://a.example.test"), withConsole(doc(1, device, backup), "https://b.example.test"), nil,
			"needs your recovery key backup to sign it as well, because it changes your recovery keys, your admin threshold or your console"},
		{"a designation under a head with no recovery key", doc(1, device), doc(1, device, backup), nil, "your policy has no recovery key, so no key can sign it"},
		{"a raise to 2 that a key it adds has not signed", doc(1, device), doc(2, device, added), nil, "needs 2 of the admin keys that it names to sign it"},
		{"an error that is no count", doc(1, device), doc(1, device), errors.New("the store is down"), "waits, because the store is down"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			short := tc.short
			if short == nil {
				short = policydoc.Shortfall(tc.head, tc.doc, pubs[:1])
			}
			if got := Awaits(tc.head, tc.doc, short); got != tc.want && (tc.want == "" || !strings.Contains(got, tc.want)) {
				t.Errorf("Awaits(%v) = %q, want %q", short, got, tc.want)
			}
		})
	}
}

func TestAKeptPolicyMayCarry1MoreSignatureOnlyByARecoveryKeyOfTheHead(t *testing.T) {
	device, phone, backup := newSigner(t), newSigner(t), newSigner(t)
	line := func(s ssh.Signer) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) }
	doc := policydoc.Doc{Tenant: "123e4567-e89b-42d3-a456-426614174000", Version: 2, AdminThreshold: 1, AdminKeys: policydoc.NewList(
		policydoc.AdminKey{Key: line(device), Label: "mac", Kind: "software"},
		policydoc.AdminKey{Key: line(phone), Label: "phone", Kind: "software"},
		policydoc.AdminKey{Key: line(backup), Label: "backup-1", Kind: policydoc.KindRecovery})}
	policy := []byte("a policy")
	list, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(policy)))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(s ssh.Signer, namespace string, msg []byte) []byte {
		sig, err := sshsig.Sign(s, namespace, msg)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	recovery := RecoveryKeys(doc)
	tests := []struct {
		name      string
		signers   []ssh.Signer
		foreign   bool
		malformed bool
	}{
		{name: "the device's and the recovery key's", signers: []ssh.Signer{device, backup}},
		{name: "the device's and another admin key's", signers: []ssh.Signer{device, phone}, foreign: true},
		{name: "the recovery key's alone", signers: []ssh.Signer{backup}, malformed: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sigs := make([][]byte, 0, len(tc.signers))
			for _, s := range tc.signers {
				sigs = append(sigs, sign(s, policydoc.Namespace, policy))
			}
			c := Change{Pair: &ownerv1.PublishPolicyRequest{
				Policy:  &commonv1.Entry{Object: policy, Sigs: sigs},
				Keylist: &commonv1.Entry{Object: list, Sigs: [][]byte{sign(device, policydoc.KeyListNamespace, list)}},
			}}
			got, err := Classify(c, doc, []ssh.PublicKey{device.PublicKey()}, recovery)
			switch {
			case errors.Is(err, ErrForeign) != tc.foreign || (err != nil) != (tc.foreign || tc.malformed):
				t.Fatalf("Classify = %v, want foreign %v and malformed %v", err, tc.foreign, tc.malformed)
			case err == nil && len(got) != len(tc.signers):
				t.Errorf("Classify gave %d signers of the policy, want %d", len(got), len(tc.signers))
			}
		})
	}
}

func newSigner(t *testing.T) ssh.Signer {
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
