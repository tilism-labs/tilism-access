//go:build unix

package hostspool

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
)

func (f *fixture) putPolicy(t *testing.T, name string, v uint64) {
	t.Helper()
	raw, err := wire.Encode(wire.Envelope{Build: build, Kind: wire.KindPolicy, Object: []byte("policy"), Sigs: [][]byte{[]byte("sig")}, Version: v})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.base, "inbox", spool.PolicyPrefix+name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) inode(t *testing.T) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(f.base, "outbox", spool.PolicyName), &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

func TestPullRunsThePolicyPassAfterTheGrantsAndWritesPolicyJSONLast(t *testing.T) {
	held := spool.PolicyHeld{Version: 7, Head: 8}
	moved := spool.PolicyHeld{Version: 8, Head: 8}
	boom := errors.New("the follower store failed")
	for _, c := range []struct {
		name     string
		before   func(t *testing.T, f *fixture, tr *Transport)
		out      PolicyOut
		sinkErr  error
		wantErr  error
		wantFile *spool.PolicyHeld
		sameFile bool
		heldOK   bool
	}{
		{"a host with none gets the file", nil, PolicyOut{Held: held, Keep: true}, nil, nil, &held, false, false},
		{"a file that the sink changes is replaced", func(t *testing.T, _ *fixture, tr *Transport) {
			if err := tr.sp.WritePolicyHeld(held); err != nil {
				t.Fatal(err)
			}
		}, PolicyOut{Held: moved, Keep: true}, nil, nil, &moved, false, true},
		{"a file that the sink leaves is not written again", func(t *testing.T, _ *fixture, tr *Transport) {
			if err := tr.sp.WritePolicyHeld(held); err != nil {
				t.Fatal(err)
			}
		}, PolicyOut{Held: held, Keep: true}, nil, nil, &held, true, true},
		{"a file that does not decode is written again", func(t *testing.T, f *fixture, _ *Transport) {
			if err := os.WriteFile(filepath.Join(f.base, "outbox", spool.PolicyName), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, PolicyOut{Held: held, Keep: true}, nil, nil, &held, false, false},
		{"a host that follows nothing loses the file", func(t *testing.T, _ *fixture, tr *Transport) {
			if err := tr.sp.WritePolicyHeld(held); err != nil {
				t.Fatal(err)
			}
		}, PolicyOut{}, nil, nil, nil, false, true},
		{"a sink that fails leaves the file as it was", func(t *testing.T, _ *fixture, tr *Transport) {
			if err := tr.sp.WritePolicyHeld(held); err != nil {
				t.Fatal(err)
			}
		}, PolicyOut{Held: moved, Keep: true}, boom, boom, &held, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			chk := &fake{policyOut: c.out, policyErr: c.sinkErr}
			tr := f.open(t, chk)
			if c.before != nil {
				c.before(t, f, tr)
			}
			var before uint64
			if c.sameFile {
				before = f.inode(t)
			}
			f.put(t, wire.KindGrants, "g")
			f.putPolicy(t, "a", 8)
			p, err := tr.Pull(t.Context(), now, goodConfig, chk.Sink())
			if !errors.Is(err, c.wantErr) || (c.wantErr == nil && err != nil) {
				t.Errorf("Pull = %v, want %v", err, c.wantErr)
			}
			if len(chk.policyIn) != 1 || len(chk.policyIn[0].Items) != 1 || chk.policyIn[0].Items[0].Version != 8 || chk.policyIn[0].HeldOK != c.heldOK || chk.policyAt != 1 {
				t.Errorf("the sink was asked %d times, with %+v after %d documents applied; want once, with the policy file for 8, policy.json read: %v, after the 1 document", len(chk.policyIn), chk.policyIn, chk.policyAt, c.heldOK)
			}
			if p.Grants[verify.Accepted] != 1 {
				t.Errorf("the first pass counted %v, want 1 accepted", p.Grants)
			}
			got, err := tr.sp.PolicyHeld()
			switch {
			case c.wantFile == nil && !errors.Is(err, fs.ErrNotExist):
				t.Errorf("policy.json after the pull = %+v, %v; want none", got, err)
			case c.wantFile != nil && (err != nil || got != *c.wantFile):
				t.Errorf("policy.json after the pull = %+v, %v; want %+v", got, err, *c.wantFile)
			}
			if c.sameFile && f.inode(t) != before {
				t.Error("policy.json was written again though the sink changed nothing")
			}
			if left := f.inboxNames(t); len(left) != 0 {
				t.Errorf("the inbox still holds %v after the pull", left)
			}
		})
	}
}

func TestPullCountsWhatTheSecondPassRefusedWithTheFirstPassCounts(t *testing.T) {
	f := newFixture(t)
	f.putBuild(t, "another-build", wire.KindGrants, "g9")
	raw, err := wire.Encode(wire.Envelope{Build: "another-build", Kind: wire.KindPolicy, Object: []byte("policy"), Version: 3})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.base, "inbox", spool.PolicyPrefix+"x"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	chk := &fake{}
	p, err := f.open(t, chk).Pull(t.Context(), now, goodConfig, chk.Sink())
	if err != nil || p.Inbox.Refused[spool.RefusedBuild] != 2 {
		t.Errorf("Pull = %v with %v refused; want no error and 2 files of another build, 1 from each pass", err, p.Inbox.Refused)
	}
}

func (f *fixture) inboxNames(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.base, "inbox"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}
