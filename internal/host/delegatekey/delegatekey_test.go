package delegatekey

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/internal/tpmkey/tpmtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

var testNow = time.Unix(1_900_000_000, 0)

type counting struct {
	*tpmtest.Chip
	creates atomic.Int32
}

func (c *counting) Create() (tpmkey.Blob, error) {
	c.creates.Add(1)
	return c.Chip.Create()
}

func newChip() *counting { return &counting{Chip: tpmtest.New()} }

func held(t *testing.T, chip tpmkey.Chip, n int) Set {
	t.Helper()
	var s Set
	for range n {
		var err error
		if s, _, _, err = Ensure(t.Context(), chip, Set{Keys: s.Keys}, testNow); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestEnsureMakesTheKeyOnceAndPrintsTheSameKeyAfter(t *testing.T) {
	chip := newChip()
	first, pub, replaced, err := Ensure(t.Context(), chip, Set{}, testNow)
	if err != nil || replaced || len(first.Keys) != 1 || first.Pending != first.Keys[0].Pub || first.Keys[0].Made != testNow.Unix() || line(pub) != first.Pending {
		t.Fatalf("Ensure of an empty set = %+v, %v; want 1 pending key made at %v", first, err, testNow)
	}
	raw, err := Encode(first)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	again, pub2, replaced, err := Ensure(t.Context(), chip, back, testNow.Add(time.Hour))
	if err != nil || replaced || line(pub2) != first.Pending || chip.creates.Load() != 1 || len(again.Keys) != 1 {
		t.Errorf("Ensure of the stored set = %+v, %v after %d Creates; want the same key and 1 Create", again, err, chip.creates.Load())
	}
}

func TestEnsureCountsTheKeyCapAfterItDropsAKeyThatTheChipRefuses(t *testing.T) {
	chip := newChip()
	full := held(t, chip, MaxKeys)
	foreign := held(t, newChip(), 1)
	refusedAmongFull := Set{Keys: append(slices.Clone(full.Keys[:MaxKeys-1]), foreign.Keys[0]), Pending: foreign.Pending}
	got, pub, replaced, err := Ensure(t.Context(), chip, refusedAmongFull, testNow)
	if err != nil || !replaced || len(got.Keys) != MaxKeys || got.Pending != line(pub) || got.Pending == foreign.Pending ||
		!slices.Equal(got.Keys[:MaxKeys-1], full.Keys[:MaxKeys-1]) {
		t.Errorf("Ensure of a full set whose pending key is refused = %d keys, replaced %v, %v; want the 2 own keys kept, and a new pending key in place of the refused one",
			len(got.Keys), replaced, err)
	}
	if _, _, replaced, err := Ensure(t.Context(), chip, Set{Keys: full.Keys}, testNow); err == nil || replaced || !strings.Contains(err.Error(), "holds 3 delegate keys") {
		t.Errorf("Ensure of a full set with no pending key = replaced %v, %v; want the error that it has no room", replaced, err)
	}
}

func TestDecodeRefusesWhatIsNotAKeySetTheHostWrote(t *testing.T) {
	chip := newChip()
	s := held(t, chip, 2)
	edit := func(f func(*Set)) Set {
		c := s
		c.Keys = append([]Kept(nil), s.Keys...)
		f(&c)
		return c
	}
	ed25519Line := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	for _, c := range []struct {
		name string
		set  Set
	}{
		{"4 keys", func() Set { f := held(t, chip, MaxKeys); f.Keys = append(f.Keys, held(t, chip, 1).Keys[0]); return f }()},
		{"a pending key that no entry holds", edit(func(c *Set) { c.Pending = held(t, newChip(), 1).Pending })},
		{"a key that is not ecdsa", edit(func(c *Set) { c.Keys[0].Pub = ed25519Line })},
		{"the same key twice", edit(func(c *Set) { c.Keys[1].Pub = c.Keys[0].Pub })},
		{"a blob that tpmkey refuses", edit(func(c *Set) { c.Keys[0].Blob = "AAAA" })},
		{"a blob with a line break in its base64", edit(func(c *Set) { c.Keys[0].Blob = c.Keys[0].Blob[:8] + "\n" + c.Keys[0].Blob[8:] })},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := Encode(c.set); !errors.Is(err, ErrSet) {
				t.Errorf("Encode = %v, want ErrSet", err)
			}
		})
	}
	if _, err := Encode(held(t, chip, MaxKeys)); err != nil {
		t.Errorf("Encode of %d keys = %v, want none", MaxKeys, err)
	}
	good, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"an unknown field":       strings.Replace(string(good), `{"keys"`, `{"extra":1,"keys"`, 1),
		"a file that is no JSON": "not json",
		"a key made before 1970": strings.Replace(string(good), `"made":1900000000`, `"made":-1`, 1),
	} {
		if _, err := Decode([]byte(raw)); !errors.Is(err, ErrSet) {
			t.Errorf("Decode of %s = %v, want ErrSet", name, err)
		}
	}
}

func keyLineOf(t *testing.T, seed byte, comment string) string {
	t.Helper()
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public())
	if err != nil {
		t.Fatal(err)
	}
	l := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		l += " " + comment
	}
	return l
}

func delegating(t *testing.T, key string, expires int64, kinds ...string) bundle.Grants {
	t.Helper()
	d := bundle.Delegation{Keys: bundle.NewList(key), Quorum: 1, Expires: expires,
		Scope: bundle.DelegationScope{Hosts: bundle.NewList("s1"), Kinds: bundle.NewList(kinds...)}}
	ents, err := bundle.NewEntries(bundle.Entry[bundle.Delegation]{Name: "ci", Value: d})
	if err != nil {
		t.Fatal(err)
	}
	return bundle.Grants{Delegations: ents}
}

func TestNamedMatchesTheHeldKeyByKeyInADelegationThatSignsCertificates(t *testing.T) {
	held := keyLineOf(t, 1, "")
	const long, lapsed = 2_000_000_000, 1
	for _, c := range []struct {
		name string
		in   []bundle.Grants
		want bool
	}{
		{"no document", nil, false},
		{"a document with no delegation", []bundle.Grants{{}}, false},
		{"a delegation that names the key", []bundle.Grants{delegating(t, held, long, "cert")}, true},
		{"a delegation that names another key", []bundle.Grants{delegating(t, keyLineOf(t, 2, ""), long, "cert")}, false},
		{"a key line with a comment", []bundle.Grants{delegating(t, held+" web1", long, "cert")}, true},
		{"a delegation that signs documents and no certificates", []bundle.Grants{delegating(t, held, long, "policy")}, false},
		{"a delegation that has lapsed", []bundle.Grants{delegating(t, held, lapsed, "cert")}, true},
		{"the second of 2 documents", []bundle.Grants{{}, delegating(t, held, long, "cert")}, true},
	} {
		if got := Named(held, c.in...); got != c.want {
			t.Errorf("%s: Named = %v, want %v", c.name, got, c.want)
		}
	}
}
