package apply

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/lockout"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func (r *rig) after(f func(c runner.Cmd, out []byte, err error) ([]byte, error)) (restore func()) {
	script := r.fake.Script
	r.fake.Script = func(c runner.Cmd) ([]byte, error) {
		out, err := script(c)
		return f(c, out, err)
	}
	return func() { r.fake.Script = script }
}

func (r *rig) sshdSays(extra string) func() {
	return r.after(func(c runner.Cmd, out []byte, err error) ([]byte, error) {
		if c.Name == "sshd" && c.Args[0] == "-T" {
			out = append(out, extra...)
		}
		return out, err
	})
}

func (r *rig) sshdFails(flag string, err error) func() {
	return r.after(func(c runner.Cmd, out []byte, was error) ([]byte, error) {
		if c.Name == "sshd" && c.Args[0] == flag {
			return []byte("sshd: no"), err
		}
		return out, was
	})
}

func (r *rig) rolledBackHost() docs {
	d := r.armed(time.Hour)
	r.clock = r.clock.Add(2 * time.Hour)
	_, _, err := r.apply(Options{})
	must(r.t, err)
	r.last = lastIs(&hostreport.AppliedReport{Hash: hash(d.wider), Version: 2})
	return d
}

func TestARolledBackHostNeverAppliesADocumentItNamedAgain(t *testing.T) {
	ahead := func(r *rig, d docs) verify.Signed { return r.doc(2, hash(d.first), nil, "ops", "dev", "ci") }
	otherServer := func(version uint64, previous func(d docs) string) func(r *rig, d docs) verify.Signed {
		return func(r *rig, d docs) verify.Signed {
			return r.doc(version, previous(d), func(g *bundle.Grants) { g.Server = "other.example.test" }, "ops")
		}
	}
	notRolledBack := func(d docs) func() (hostreport.AppliedReport, bool, error) {
		return lastIs(&hostreport.AppliedReport{Hash: hash(d.first), Version: 1})
	}
	noReport := func(docs) func() (hostreport.AppliedReport, bool, error) { return lastIs(nil) }
	for _, c := range []struct {
		name            string
		last            func(d docs) func() (hostreport.AppliedReport, bool, error)
		fail            func(r *rig) (restore func())
		doc             func(r *rig, d docs) verify.Signed
		why             error
		named, rejected bool
		version         uint64
		resend          verify.Outcome
	}{
		{"sshd refuses an account", nil, func(r *rig) func() { return r.sshdSays("allowusers someone-else\n") }, ahead, lockout.ErrRefused, true, true, 2, verify.Stale},
		{"a login that ends at once", nil, func(r *rig) func() { return r.sshdSays("chrootdirectory /srv/jail\n") }, ahead, lockout.ErrTrapped, true, true, 2, verify.Stale},
		{"a setting that another line wins", nil, func(r *rig) func() { return r.sshdSays("authorizedkeysfile /elsewhere/%u\n") }, ahead, lockout.ErrOverridden, true, true, 2, verify.Stale},
		{"sshd -t exits 1", nil, func(r *rig) func() { return r.sshdFails("-t", runnertest.Exit{Code: 1}) }, ahead, generation.ErrSshdRefused, true, true, 2, verify.Stale},

		{"a host that is not rolled back", notRolledBack, func(r *rig) func() { return r.sshdSays("allowusers someone-else\n") }, ahead, nil, false, false, 0, verify.Accepted},
		{"a host with no last report", noReport, func(r *rig) func() { return r.sshdSays("allowusers someone-else\n") }, ahead, nil, false, false, 0, verify.Accepted},
		{"a check that could not run", nil, func(r *rig) func() { return r.sshdFails("-T", errFailed) }, ahead, nil, false, false, 0, verify.Accepted},
		{"an sshd -t that a timeout killed", nil, func(r *rig) func() { return r.sshdFails("-t", runnertest.Exit{Code: -1}) }, ahead, nil, false, false, 0, verify.Accepted},
		{"a document that no one signed", nil, nil, func(r *rig, d docs) verify.Signed {
			s := ahead(r, d)
			s.Sigs = [][]byte{[]byte("no signature")}
			return s
		}, nil, false, true, 0, verify.Refused},
		{"a verified document for another server that is not newer than the applied one", nil, nil,
			otherServer(1, func(docs) string { return "" }), nil, false, true, 0, verify.Refused},
		{"a verified document for another server that is newer than the applied one", nil, nil,
			otherServer(2, func(d docs) string { return hash(d.first) }), nil, false, true, 0, verify.Refused},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			d := r.rolledBackHost()
			if c.last != nil {
				r.last = c.last(d)
			}
			doc, restore := c.doc(r, d), func() {}
			if c.fail != nil {
				restore = c.fail(r)
			}
			_, rep, _ := r.apply(Options{}, doc)
			if r.appliedHash() != hash(d.first) {
				t.Fatalf("applied %s; want %s, which the failing run left", r.appliedHash(), hash(d.first))
			}
			if j := rep.Rejected; c.rejected != (j != nil) || (j != nil && (j.Hash != hash(doc) || j.Version != c.version)) {
				t.Errorf("Rejected %+v; want %v at version %d", j, c.rejected, c.version)
			} else if c.why != nil && !errors.Is(j.Why, c.why) {
				t.Errorf("Rejected because %v; want %v", j.Why, c.why)
			}
			want, wantVersion := hash(d.wider), uint64(2)
			if c.named {
				want, wantVersion = hash(doc), c.version
			}
			if kept, version, ok, err := r.store().KeptRejected(t.Context()); err != nil || !ok || kept != want || version != wantVersion {
				t.Errorf("kept %s at %d, %v, %v; want %s at %d", kept, version, ok, err, want, wantVersion)
			}
			if listed := slices.Contains(r.held().replaced, hash(doc)); listed != c.named {
				t.Errorf("replaced.json lists the document: %v; want %v", listed, c.named)
			}
			restore()
			out, _, err := r.apply(Options{}, doc)
			wantApplied := hash(d.first)
			if c.resend == verify.Accepted {
				wantApplied = hash(doc)
			}
			if err != nil || out.Verdict.Outcome != c.resend || r.appliedHash() != wantApplied {
				t.Errorf("a resend after the failure clears: %v, %v, applied %s; want %v, with %s applied", out.Verdict.Outcome, err, r.appliedHash(), c.resend, wantApplied)
			}
		})
	}
}

// After a crash between the keep and the listing, the next run lists the rejection that replaced.json lacks before it
// walks anything.
func TestACrashBetweenTheKeepAndTheListingIsRepairedBeforeTheNextRunApplies(t *testing.T) {
	r := newRig(t)
	d := r.rolledBackHost()
	doc := r.doc(2, hash(d.first), nil, "ops", "dev", "ci")
	restore := r.sshdSays("allowusers someone-else\n")
	r.crash = "rejection-kept"
	var k errKilled
	if _, _, err := r.apply(Options{}, doc); !errors.As(err, &k) || k.point != r.crash {
		t.Fatalf("the run: %v; want it killed after the keep", err)
	}
	if kept, _, _, err := r.store().KeptRejected(t.Context()); err != nil || kept != hash(doc) || slices.Contains(r.held().replaced, hash(doc)) {
		t.Fatalf("after the crash kept %s, %v, replaced %v; want the document kept and not listed", kept, err, r.held().replaced)
	}
	restore()
	r.crash = ""
	out, _, err := r.apply(Options{}, doc)
	if err != nil || out.Verdict.Outcome != verify.Stale || r.appliedHash() != hash(d.first) {
		t.Errorf("the resend: %v, %v, applied %s; want it stale, with %s applied", out.Verdict.Outcome, err, r.appliedHash(), hash(d.first))
	}
}
