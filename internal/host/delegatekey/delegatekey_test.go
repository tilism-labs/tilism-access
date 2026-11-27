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
		if got, err := Named(held, c.in...); err != nil || got != c.want {
			t.Errorf("%s: Named = %v, %v, want %v and no error", c.name, got, err, c.want)
		}
	}
}

func TestNamedOfStopsAtALineThatDoesNotParseAndAnswersNothing(t *testing.T) {
	a, b := keyLineOf(t, 1, ""), keyLineOf(t, 2, "")
	doc := delegating(t, a, 2_000_000_000, "cert")
	if _, err := Named("not a key line", doc); err == nil {
		t.Error("Named of a line that is not a key = no error, want one")
	}
	if got, err := NamedOf([]string{b, "not a key line", a}, doc); err == nil || got != nil {
		t.Errorf("NamedOf with an unreadable line = %v, %v; want no lines and an error", got, err)
	}
	if got, err := NamedOf([]string{b, a}, doc); err != nil || !slices.Equal(got, []string{a}) {
		t.Errorf("NamedOf = %v, %v; want the 1 line that the document names", got, err)
	}
}

func TestKeepKeepsTheNamedKeysAndThePendingOne(t *testing.T) {
	chip := newChip()
	three, one := held(t, chip, 3), held(t, chip, 1)
	pub := func(s Set, i int) string { return s.Keys[i].Pub }
	for _, c := range []struct {
		name  string
		set   Set
		named []string
		want  []string
	}{
		{"1 pending key that no document names yet", one, nil, []string{pub(one, 0)}},
		{"nothing named", three, nil, []string{pub(three, 2)}},
		{"the keys that 2 documents name and the pending one", three, []string{pub(three, 0), pub(three, 1)}, []string{pub(three, 0), pub(three, 1), pub(three, 2)}},
		{"a named key that is also pending", three, []string{pub(three, 2)}, []string{pub(three, 2)}},
		{"a line that is not a key of the set", three, []string{keyLineOf(t, 9, "")}, []string{pub(three, 2)}},
	} {
		got := Keep(c.set, c.named)
		if gotPubs := got.Pubs(); !slices.Equal(gotPubs, c.want) || got.Pending != c.set.Pending {
			t.Errorf("%s: Keep holds %d keys %q with pending %q, want %q with pending %q", c.name, len(gotPubs), gotPubs, got.Pending, c.want, c.set.Pending)
		}
	}
}

type failing struct{ *counting }

func (failing) Create() (tpmkey.Blob, error) { return tpmkey.Blob{}, tpmkey.ErrNoTPM }

func TestRotateReplacesAnUnnamedPendingKeyAndKeepsTheNamedOnes(t *testing.T) {
	maker := newChip()
	two, full := held(t, maker, 2), held(t, maker, MaxKeys)
	for _, c := range []struct {
		name    string
		set     Set
		named   []string
		kept    []int
		creates int32
		wantErr string
	}{
		{"an unnamed pending key, and a named one", two, []string{two.Keys[0].Pub}, []int{0}, 1, ""},
		{"a pending key that a document names", two, []string{two.Keys[1].Pub}, []int{1}, 1, ""},
		{"no key held", Set{}, nil, nil, 1, ""},
		{"3 keys that are all named", full, full.Pubs(), nil, 0, "holds 3 delegate keys already"},
	} {
		t.Run(c.name, func(t *testing.T) {
			chip := newChip()
			got, pub, err := Rotate(t.Context(), chip, c.set, c.named, testNow)
			switch {
			case c.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), c.wantErr) || chip.creates.Load() != c.creates {
					t.Fatalf("Rotate = %v after %d Creates, want an error with %q and %d Creates", err, chip.creates.Load(), c.wantErr, c.creates)
				}
				return
			case err != nil:
				t.Fatalf("Rotate: %v", err)
			}
			var want []string
			for _, i := range c.kept {
				want = append(want, c.set.Keys[i].Pub)
			}
			want = append(want, line(pub))
			if gotPubs := got.Pubs(); !slices.Equal(gotPubs, want) || got.Pending != line(pub) || chip.creates.Load() != c.creates {
				t.Errorf("Rotate holds %q with pending %q after %d Creates, want %q with pending %q after %d", gotPubs, got.Pending, chip.creates.Load(), want, line(pub), c.creates)
			}
			if _, err := Encode(got); err != nil {
				t.Errorf("Encode of the rotated set: %v", err)
			}
		})
	}
	if got, pub, err := Rotate(t.Context(), failing{newChip()}, two, nil, testNow); !errors.Is(err, tpmkey.ErrNoTPM) || pub != nil || len(got.Keys) != 0 {
		t.Errorf("Rotate with no TPM = %d keys, %v, %v; want ErrNoTPM and no set", len(got.Keys), pub, err)
	}
}
