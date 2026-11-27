package policydoc

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

func TestParseTakesOnlyThePolicyNamespace(t *testing.T) {
	raw := encoded(t, baseDoc())
	trusted := []int{1, 2}
	t.Run("a signed document that breaks a rule", func(t *testing.T) {
		bad := baseDoc()
		bad.Version = 0
		v := verified(t, Namespace, encoded(t, bad), []ssh.PublicKey{signerN(1).PublicKey()}, signerN(1))
		if _, err := Parse(v); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse = %v; want ErrInvalid", err)
		}
	})
	t.Run("the policy namespace", func(t *testing.T) {
		p := parsed(t, baseDoc(), trusted, trusted)
		if !reflect.DeepEqual(p.Doc(), baseDoc()) || !bytes.Equal(p.Bytes(), raw) || p.Hash() != Hash(raw) || len(p.Keys()) != 2 {
			t.Errorf("Parsed lost what the verifier found: %d keys, hash %s", len(p.Keys()), p.Hash())
		}
	})
}

func TestParseHashReadsWhatHashWritesAndNothingElse(t *testing.T) {
	raw := encoded(t, baseDoc())
	got, err := ParseHash(Hash(raw))
	if want := sha256.Sum256(raw); err != nil || got != want {
		t.Errorf("ParseHash(Hash(raw)) = %x and %v, want %x", got, err, want)
	}
	digits := strings.Repeat("ab", 32)
	for name, s := range map[string]string{
		"no prefix":                    digits,
		"another algorithm":            "sha512:" + digits,
		"63 digits":                    "sha256:" + digits[1:],
		"65 digits":                    "sha256:" + digits + "a",
		"upper-case digits":            "sha256:" + strings.ToUpper(digits),
		"a character that is no digit": "sha256:" + digits[:63] + "g",
		"empty":                        "",
	} {
		if _, err := ParseHash(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
}

func TestTheZeroParsedAndDraftPanic(t *testing.T) {
	for name, use := range map[string]func(){
		"Parsed.Doc":   func() { Parsed{}.Doc() },
		"Parsed.Keys":  func() { Parsed{}.Keys() },
		"Parsed.Bytes": func() { Parsed{}.Bytes() },
		"Parsed.Hash":  func() { Parsed{}.Hash() },
		"Draft.Doc":    func() { Draft{}.DraftDoc() },

		"Parsed.CheckDeviceRoom": func() { _ = Parsed{}.CheckDeviceRoom("tablet") },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			use()
		})
	}
}

func TestDraftAndParsedShareNoMethod(t *testing.T) {
	parsed := map[string]bool{}
	for m := range reflect.TypeFor[Parsed]().Methods() {
		parsed[m.Name] = true
	}
	for m := range reflect.TypeFor[Draft]().Methods() {
		if parsed[m.Name] {
			t.Errorf("Draft and Parsed both have the method %s", m.Name)
		}
	}
}

func TestADocHoldsNothingThatACopyCanWriteThrough(t *testing.T) {
	for _, shared := range canon.Shared("Doc", reflect.TypeFor[Doc]()) {
		t.Errorf("%s, which a copy of the document shares with the original", shared)
	}
}

func TestEveryListAndObjectOfADocHasACap(t *testing.T) {
	for path, n := range canon.Caps(reflect.TypeFor[Doc]()) {
		if n == 0 {
			t.Errorf("Doc%s has no cap", path)
		}
	}
}

func FuzzParseDraft(f *testing.F) {
	doc := baseDoc()
	seed := encoded(f, doc)
	f.Add(seed)
	f.Add(append([]byte(" "), seed...))
	for _, sw := range [][2]string{
		{`"admin_threshold":2`, `"admin_threshold":4`},
		{`"as":"logs"`, `"as":"toor"`},
		{`"version":1`, `"version":0`},
		{`"tenant":"` + tenantA + `"`, `"tenant":".."`},
		{`"approval":"required"`, `"approval":"x"`},
		{`"kinds":["cert"]`, `"kinds":["policy","cert"]`},
		{`"port":2222`, `"port":70000`},
	} {
		f.Add(bytes.Replace(seed, []byte(sw[0]), []byte(sw[1]), 1))
	}
	f.Add([]byte(`{"expires":1,"expires":1}`))
	f.Add([]byte(`{"Expires":1}`))
	f.Add([]byte(`{"tenant":"\ud800"}`))
	sentinels := []error{ErrNotCanonical, ErrDuplicateKey, ErrUnknownField, ErrMissingField, ErrFieldType, ErrLimit, ErrName, ErrKey, ErrInvalid}
	f.Fuzz(func(t *testing.T, raw []byte) {
		d, err := ParseDraft(raw)
		if err != nil {
			for _, s := range sentinels {
				if errors.Is(err, s) {
					return
				}
			}
			t.Fatalf("a refusal that wraps no sentinel: %v", err)
		}
		got := d.DraftDoc()
		out, err := canon.Encode(&got)
		if err != nil || !bytes.Equal(out, raw) {
			t.Fatalf("accepted %q, which encodes back to %q, %v", raw, out, err)
		}
	})
}
