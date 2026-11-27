//go:build unix

package spool

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

var testPolicyHash = "sha256:" + strings.Repeat("ab", 32)

func TestPolicyHeldRefusesWhatApplyNeverWrites(t *testing.T) {
	for _, c := range []struct{ name, raw string }{
		{"a version of 0", `{"v":1,"version":0}`},
		{"a version of 2^53", `{"v":1,"version":9007199254740992}`},
		{"a hash in upper case", `{"hash":"sha256:` + strings.Repeat("AB", 32) + `","v":1,"version":1}`},
		{"a hash of 63 digits", `{"hash":"sha256:` + strings.Repeat("a", 63) + `","v":1,"version":1}`},
		{"a hash of another algorithm", `{"hash":"sha512:` + strings.Repeat("ab", 32) + `","v":1,"version":1}`},
		{"gone beside a head", `{"gone":true,"head":1,"v":1,"version":1}`},
		{"a head above 2^53-1", `{"head":9007199254740992,"v":1,"version":1}`},
		{"a v of 2", `{"v":2,"version":1}`},
		{"an unknown field", `{"v":1,"version":1,"x":1}`},
		{"a forked of false written", `{"forked":false,"v":1,"version":1}`},
		{"more than 512 bytes", `{"v":1,"version":1}` + strings.Repeat(" ", 512)},
	} {
		t.Run(c.name, func(t *testing.T) {
			if h, err := DecodePolicyHeld([]byte(c.raw)); err == nil {
				t.Errorf("decoded a policy.json with %s as %+v", c.name, h)
			}
		})
	}
	for name, h := range map[string]PolicyHeld{
		"a version of 0":     {},
		"a hash in upper":    {Version: 1, Hash: strings.ToUpper(testPolicyHash)},
		"gone beside a head": {Version: 1, Gone: true, Head: 1},
		"a version of 2^53":  {Version: 1 << 53},
	} {
		if b, err := EncodePolicyHeld(h); err == nil {
			t.Errorf("encoded %s as %s", name, b)
		}
	}
}

func TestPolicyHeldIsWrittenByApplyAndReadBySync(t *testing.T) {
	f := newFixture(t).withSyncDir(t)
	apply, syncSide := f.open(t), f.openSync(t)
	for name, read := range map[string]func() (PolicyHeld, error){"apply": apply.PolicyHeld, "sync": syncSide.PolicyHeld} {
		if _, err := read(); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s read a missing policy.json as %v, want os.ErrNotExist", name, err)
		}
	}
	for _, want := range []PolicyHeld{{Version: 1}, {Version: 9, Hash: testPolicyHash, Head: 12, Forked: true}, {Version: 4, Hash: testPolicyHash, Gone: true}} {
		if err := apply.WritePolicyHeld(want); err != nil {
			t.Fatal(err)
		}
		for name, read := range map[string]func() (PolicyHeld, error){"apply": apply.PolicyHeld, "sync": syncSide.PolicyHeld} {
			if got, err := read(); got != want || err != nil {
				t.Errorf("%s read %+v, %v; want %+v", name, got, err, want)
			}
		}
	}
	var st unix.Stat_t
	if err := unix.Stat(f.path("outbox", PolicyName), &st); err != nil || st.Mode&0o7777 != 0o640 || int(st.Gid) != f.l.SyncGID {
		t.Errorf("policy.json is mode %#o, group %d, %v; want 0640 and group %d", st.Mode&0o7777, st.Gid, err, f.l.SyncGID)
	}
	write(t, f.path("outbox", PolicyName), []byte(`{"v":1,"version":1,"x":1}`))
	if got, err := syncSide.PolicyHeld(); err == nil {
		t.Errorf("sync read a malformed policy.json as %+v", got)
	}
	if err := apply.RemovePolicyHeld(); err != nil {
		t.Fatal(err)
	}
	if err := apply.RemovePolicyHeld(); err != nil {
		t.Errorf("removing a policy.json that is gone gave %v, want none", err)
	}
	if _, err := syncSide.PolicyHeld(); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("sync read a removed policy.json as %v, want os.ErrNotExist", err)
	}
}
