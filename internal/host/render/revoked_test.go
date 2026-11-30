package render

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestARevokedSetReadsBackAsWrittenAndAnyOtherFileIsAnError(t *testing.T) {
	key := func(seed byte) string {
		s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(seed), ed25519.SeedSize))))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	}
	targets := []bundle.Target{{Key: key(1)}, {Key: key(3)}, {CA: key(2), Serial: 1 << 60, NotAfter: 2_000_000_000}, {CA: key(2), ID: "alice"},
		{CA: key(2), Principal: "ops@s1"}, {CA: key(2), Principal: "ops@s1", Command: "/bin/true"}}
	var things []bundle.Thing
	var reader bundle.ThingReader
	for i, tg := range targets {
		th, err := reader.Thing(tg, i%2 == 1)
		if err != nil {
			t.Fatal(err)
		}
		things = append(things, th)
	}
	var file bytes.Buffer
	if err := WriteRevoked(&file, slices.Values(things)); err != nil {
		t.Fatal(err)
	}
	raw := file.Bytes()
	digestOf := func(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
	withOptions := bytes.Replace(raw, []byte(key(1)), []byte("no-pty "+key(1)), 1)
	for _, tc := range []struct {
		name   string
		raw    []byte
		digest string
		most   int
		reads  bool
	}{
		{"the file as it was written", raw, digestOf(raw), len(things), true},
		{"a file past the most things", raw, digestOf(raw), len(things) - 1, false},
		{"a key line that has options", withOptions, digestOf(withOptions), len(things), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []bundle.Thing
			var failed error
			for th, err := range readRevoked(bytes.NewReader(tc.raw), tc.digest, tc.most) {
				if err != nil {
					failed = err
					break
				}
				got = append(got, th)
			}
			if !tc.reads {
				if failed == nil {
					t.Fatalf("the set read %d things and no error; want an error", len(got))
				}
				return
			}
			if failed != nil || len(got) != len(things) {
				t.Fatalf("the set read %d things and %v; want %d and no error", len(got), failed, len(things))
			}
			for i, th := range got {
				if th.Target() != targets[i] || th.Marked() != things[i].Marked() {
					t.Errorf("thing %d reads back as %+v, %v; want %+v, %v", i, th.Target(), th.Marked(), targets[i], things[i].Marked())
				}
			}
		})
	}
}
