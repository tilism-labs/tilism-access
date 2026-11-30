package krl

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func keygen(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("ssh-keygen")
	if err != nil {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("ssh-keygen is not in the build image")
		}
		t.Skip("no ssh-keygen")
	}
	return path
}

type probe struct {
	key     ssh.PublicKey
	revoked bool
}

func TestSSHKeygenReadsEveryShapeThatMarshalWrites(t *testing.T) {
	bin := keygen(t)
	ca, other := signer(1), ecdsaSigner(t)
	every := slices.Concat(alternating(101, 50), []Range{{1000, 1099}, {5000, 5000}, {900_000, 900_000}})
	for _, row := range []struct {
		name    string
		serials []Range
		kinds   []uint8
	}{
		{"a bitmap, a range and a list", every, []uint8{certSerialBitmap, certSerialRange, certSerialList, certKeyID, certSerialList}},
		{"8,000 alternating serials", alternating(1, 8000), []uint8{certSerialBitmap, certKeyID, certSerialList}},
		{"8,250 alternating serials", alternating(1, 8250), []uint8{certSerialBitmap, certSerialBitmap, certKeyID, certSerialList}},
		{"a bitmap that spans 16,383 serials", spanning(16_383), []uint8{certSerialBitmap, certKeyID, certSerialList}},
		{"a bitmap that spans 16,384 serials", spanning(16_384), []uint8{certSerialBitmap, certKeyID, certSerialList}},
		{"serials that 1 bitmap would span 16,385 of", spanning(16_385), []uint8{certSerialBitmap, certSerialList, certKeyID, certSerialList}},
	} {
		t.Run(row.name, func(t *testing.T) {
			revokedKey := pub(50)
			l := List{Version: 7, Generated: 1_800_000_000, KeyHashes: hashes(revokedKey, skKey(t)), CAs: []CA{
				{Key: ca.PublicKey(), Serials: row.serials, IDs: []string{"gone"}},
				{Key: other.PublicKey(), Serials: []Range{{7, 7}}},
			}}
			data, err := Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "revoked.krl")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			requireListing(t, bin, path, l)
			first := row.serials[0].Lo
			probes := []probe{
				{revokedKey, true}, {skKey(t), true}, {pub(51), false},
				{certificateOf(t, other, revokedKey, 8, "kept"), true},
				{certificate(t, ca, 0, "gone"), true}, {certificate(t, ca, 0, "kept"), false},
				{certificate(t, other, 7, "kept"), true}, {certificate(t, other, 8, "kept"), false},
				{certificate(t, other, first, "kept"), first == 7},
			}
			for _, s := range sample(row.serials) {
				probes = append(probes, probe{certificate(t, ca, s, "kept"), revokes(row.serials, s)})
			}
			requireVerdicts(t, bin, path, probes)
			top, subs := sections(t, data)
			if want := []uint8{sectionCertificates, sectionCertificates, sectionFingerprintSHA256}; !slices.Equal(top, want) {
				t.Errorf("the sections are %#x, want %#x", top, want)
			}
			if !slices.Equal(subs, row.kinds) {
				t.Errorf("the subsections are %#x, want %#x", subs, row.kinds)
			}
		})
	}
}

// perLoginBound is the most time that `ssh-keygen -Q` may take to load the largest list and judge 1 key. It sits far
// above the measured time so a slow, shared CI runner passes, while a list as slow to read as explicit RSA keys fails
// it.
const perLoginBound = time.Second

func TestSSHKeygenReadsTheLargestListOfV02sRoomsWithinPerLoginBound(t *testing.T) {
	const (
		keyHashes            = 2*(2_400+2_400+600) + bundle.MaxDocumentKeys
		narrowingSerials     = 2_400
		delegations          = 64
		serialsPerDelegation = 600
	)
	bin := keygen(t)
	rnd := &stream{seed: "access#1423"}
	revoked := pub(50)
	l := List{KeyHashes: hashes(revoked)}
	for len(l.KeyHashes) < keyHashes {
		l.KeyHashes = append(l.KeyHashes, sha256.Sum256(binary.BigEndian.AppendUint64(nil, rnd.next())))
	}
	l.CAs = append(l.CAs, CA{Key: pub(1), Serials: spread(rnd, narrowingSerials)})
	for i := range byte(delegations) {
		l.CAs = append(l.CAs, CA{Key: pub(2 + i), Serials: spread(rnd, serialsPerDelegation)})
	}
	entries := len(l.Canonical().KeyHashes)
	for _, ca := range l.Canonical().CAs {
		entries += len(ca.Serials)
	}
	if entries != bundle.MaxRevoked {
		t.Fatalf("the list holds %d entries, want bundle.MaxRevoked's %d", entries, bundle.MaxRevoked)
	}
	data, err := Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "revoked.krl")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fastest := time.Duration(math.MaxInt64)
	for range 3 {
		start := time.Now()
		requireVerdicts(t, bin, path, []probe{{revoked, true}})
		fastest = min(fastest, time.Since(start))
	}
	t.Logf("ssh-keygen -Q judged 1 key against %d entries in %d bytes in %v", entries, len(data), fastest)
	if fastest > perLoginBound {
		t.Errorf("ssh-keygen -Q took %v at best, past the %v that a login may spend on the list", fastest, perLoginBound)
	}
}

func spread(rnd *stream, n int) []Range {
	rs := make([]Range, n)
	for i := range rs {
		s := 1 + rnd.below(math.MaxUint64)
		rs[i] = Range{s, s}
	}
	return rs
}

func sample(rs []Range) []uint64 {
	last := rs[len(rs)-1].Hi
	set := map[uint64]bool{rs[0].Lo - 1: true, rs[0].Lo: true, last: true, last + 1: true}
	if len(rs) <= 64 {
		for _, r := range rs {
			set[r.Lo], set[r.Hi], set[r.Hi+1] = true, true, true
		}
	}
	for s := uint64(211); s <= min(last, 2*MaxBitmapSpan); s += 211 {
		set[s] = true
	}
	for _, edge := range []uint64{MaxBitmapSpan, 2 * MaxBitmapSpan} {
		for s := edge - 2; s <= edge+2; s++ {
			set[s] = true
		}
	}
	delete(set, 0)
	return slices.Sorted(func(yield func(uint64) bool) {
		for s := range set {
			if s <= last+1 && !yield(s) {
				return
			}
		}
	})
}

func revokes(rs []Range, serial uint64) bool {
	return slices.ContainsFunc(rs, func(r Range) bool { return r.Lo <= serial && serial <= r.Hi })
}

func requireListing(t *testing.T, bin, path string, l List) {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), bin, "-Q", "-l", "-f", path).CombinedOutput() //nolint:gosec // G204: the build image's ssh-keygen and a test path
	if err != nil {
		t.Fatalf("ssh-keygen -Q -l refuses the list: %v: %s", err, out)
	}
	var gotKeys, got []string
	for line := range strings.Lines(string(out)) {
		switch line = strings.TrimSpace(line); {
		case strings.HasPrefix(line, "hash: "):
			gotKeys = append(gotKeys, line)
		case line != "" && !strings.HasPrefix(line, "# KRL version") && !strings.HasPrefix(line, "# Generated at"):
			got = append(got, line)
		}
	}
	slices.Sort(gotKeys)
	got = append(gotKeys, got...)
	c := l.Canonical()
	var want []string
	for _, h := range c.KeyHashes {
		want = append(want, "hash: SHA256:"+hex.EncodeToString(h[:]))
	}
	slices.Sort(want)
	for _, ca := range c.CAs {
		want = append(want, "# CA key "+ca.Key.Type()+" "+ssh.FingerprintSHA256(ca.Key))
		for _, r := range ca.Serials {
			if r.Lo == r.Hi {
				want = append(want, fmt.Sprintf("serial: %d", r.Lo))
			} else {
				want = append(want, fmt.Sprintf("serial: %d-%d", r.Lo, r.Hi))
			}
		}
		for _, id := range ca.IDs {
			want = append(want, "id: "+id)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ssh-keygen -Q -l lists\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func requireVerdicts(t *testing.T, bin, path string, probes []probe) {
	t.Helper()
	dir := t.TempDir()
	args := []string{"-Q", "-f", path}
	for i, p := range probes {
		f := filepath.Join(dir, fmt.Sprintf("p%d.pub", i))
		if err := os.WriteFile(f, ssh.MarshalAuthorizedKey(p.key), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, f)
	}
	out, err := exec.CommandContext(t.Context(), bin, args...).Output() //nolint:gosec // G204: the build image's ssh-keygen and test paths
	if code := exitCode(err); code != 0 && code != 1 {
		t.Fatalf("ssh-keygen -Q exits %d: %v: %s", code, err, out)
	}
	said := map[string]string{}
	for line := range strings.Lines(string(out)) {
		head, verdict, _ := strings.Cut(strings.TrimSpace(line), "): ")
		file, _, _ := strings.Cut(head, " (")
		said[file] = verdict
	}
	for i, p := range probes {
		want := "ok"
		if p.revoked {
			want = "REVOKED"
		}
		if got := said[args[3+i]]; got != want {
			what := "a key"
			if c, ok := p.key.(*ssh.Certificate); ok {
				what = fmt.Sprintf("a certificate of serial %d and key ID %q", c.Serial, c.KeyId)
			}
			t.Errorf("ssh-keygen -Q says %q of probe %d, %s; want %q", got, i, what, want)
		}
	}
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok { //nolint:errorlint // exec returns the *ExitError itself
		return ee.ExitCode()
	}
	return -1
}
