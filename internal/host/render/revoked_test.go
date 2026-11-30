package render

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestARevokedSetReadsBackAsWrittenAndAnyOtherFileIsAnError(t *testing.T) {
	spell := func(sum [sha256.Size]byte) string { return hex.EncodeToString(sum[:]) }
	digest := func(seed string) string { return spell(sha256.Sum256([]byte(seed))) }
	key, ca := digest("key"), digest("ca")
	lines := []bundle.ThingLine{{Key: key, Secret: digest("key secret")}, {Key: digest("twin"), Secret: digest("key secret"), Marked: true},
		{CA: ca, Secret: digest("ca secret"), Serial: 1 << 60, NotAfter: 2_000_000_000}, {CA: ca, Secret: digest("ca secret"), ID: "alice", Marked: true},
		{CA: ca, Secret: digest("ca secret"), Principal: spell(bundle.PrincipalDigest("ops@s1"))},
		{CA: ca, Secret: digest("ca secret"), Line: spell(bundle.LineDigest("ops@s1", "/bin/true"))}}
	var things []bundle.Thing
	for _, l := range lines {
		th, err := bundle.ThingOf(l)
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
	versionTwo := bytes.Replace(raw, []byte(`{"revoked_set":3}`), []byte(`{"revoked_set":2}`), 1)
	upper := bytes.Replace(raw, []byte(key), []byte(strings.ToUpper(key)), 1)
	for _, tc := range []struct {
		name  string
		raw   []byte
		most  int
		reads bool
	}{
		{"the file as it was written", raw, len(things), true},
		{"a file past the most things", raw, len(things) - 1, false},
		{"a file of version 2, whose lines are otherwise those of version 3", versionTwo, len(things), false},
		{"a fingerprint in upper-case hexadecimal", upper, len(things), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []bundle.Thing
			var failed error
			for th, err := range readRevoked(bytes.NewReader(tc.raw), digestOf(tc.raw), tc.most) {
				if err != nil {
					failed = err
					break
				}
				got = append(got, th)
			}
			if !tc.reads {
				if failed == nil || errors.Is(failed, bundle.ErrRevokedFull) {
					t.Fatalf("the set read %d things and %v; want an error that is not the full set's", len(got), failed)
				}
				return
			}
			if failed != nil || len(got) != len(things) {
				t.Fatalf("the set read %d things and %v; want %d and no error", len(got), failed, len(things))
			}
			for i, th := range got {
				if th.Line() != lines[i] {
					t.Errorf("thing %d reads back as %+v; want %+v", i, th.Line(), lines[i])
				}
			}
		})
	}
}
