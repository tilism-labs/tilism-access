package apply

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestARollbackIsDoneOnlyOnceSshdHasReloaded(t *testing.T) {
	for _, c := range []struct {
		name  string
		sshdT error
	}{
		{"a rollback that sshd reloads is done", nil},
		{"a rollback whose reload sshd -t refuses is pending until a run reloads", errSshd},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			_, _, err := r.apply(Options{}, r.docs().first)
			must(t, err)
			r.sshdT = c.sshdT
			for i, want := range []bool{c.sshdT != nil, false} {
				rep, err := r.pipeline().Run(t.Context(), Trigger{RollBack: i == 0}, nil)
				pending, perr := r.store().RollBackPending(t.Context())
				if err != nil || perr != nil || rep.RollBackPending != want || rep.RolledBack == want || pending != want || r.linked() {
					t.Errorf("run %d: %v, %v, pending %v in the report and %v in the mark, done %v, linked %v; want pending %v and no link",
						i, err, perr, rep.RollBackPending, pending, rep.RolledBack, r.linked(), want)
				}
				r.sshdT = nil
			}
		})
	}
}

func TestARollbackTakesTheAccountsBackOnceItsWithdrawLandedAndOnlyOnce(t *testing.T) {
	for _, c := range []struct {
		name    string
		sshdT   error
		fails   bool
		takes   bool
		retakes bool
	}{
		{"a rollback whose takeaway works takes them back once, and a drop-in put back later stays", nil, false, true, false},
		{"a rollback whose reload sshd -t refuses keeps the root account's sudo until the reload lands", errSshd, false, false, true},
		{"a rollback whose takeaway fails after the withdraw landed is done, and the next run takes them back", nil, true, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			_, _, err := r.apply(Options{}, r.docs().first)
			must(t, err)
			r.accts.wants, r.sshdT = nil, c.sshdT
			if c.fails {
				r.accts.script = func(accounts.Want) ([]error, error) { return nil, errors.New("rm: device busy") }
			}
			pending := c.sshdT != nil
			for i, takes := range []bool{c.takes, c.retakes} {
				rep, err := r.pipeline().Run(t.Context(), Trigger{RollBack: i == 0}, nil)
				listed := slices.ContainsFunc(r.accts.wants, func(w accounts.Want) bool { return len(w.Accounts) > 0 || w.RootAccount != "" })
				named := slices.ContainsFunc(rep.Dangers, func(d string) bool { return strings.Contains(d, "tlmaccess-*") })
				if err != nil || listed || (len(r.accts.wants) > 0) != takes || rep.RollBackPending != pending || rep.RolledBack == pending || named != (c.fails && i == 0) {
					t.Errorf("run %d: %v, pending %v, done %v, %d Wants of which one lists an account: %v, drop-ins named %v (%q); "+
						"want no error, only empty Wants, a takeaway %v, pending %v, and the drop-ins named %v",
						i, err, rep.RollBackPending, rep.RolledBack, len(r.accts.wants), listed, named, rep.Dangers, takes, pending, c.fails && i == 0)
				}
				r.accts.wants, r.accts.script, r.sshdT, pending = nil, nil, nil, false
			}
		})
	}
}

func (r *rig) foreignDropIn() {
	r.t.Helper()
	if r.linked() {
		must(r.t, os.Remove(r.dropIn()))
	}
	must(r.t, os.WriteFile(r.dropIn(), []byte("PasswordAuthentication no\n"), 0o600))
}

func TestAForeignDropInHoldsTheRollbackPendingUntilARunReloadsSshd(t *testing.T) {
	for _, c := range []struct {
		name     string
		done     bool
		timer    bool
		vanishes bool
	}{
		{"a rollback over a foreign file", false, false, false},
		{"a done rollback whose drop-in path a foreign file takes later", true, false, false},
		{"a timer run after the owner removed the foreign file", false, true, false},
		{"a foreign file that the owner removes while the run's Revoke publishes", false, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			_, _, err := r.apply(Options{}, r.docs().first)
			must(t, err)
			if c.done {
				_, err = r.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
				must(t, err)
			}
			r.foreignDropIn()
			if c.vanishes {
				r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(signer(t, "revoked").PublicKey())})}, r.admin)
				r.onPoint = func(point string) {
					if point == "after-swap" {
						must(t, os.Remove(r.dropIn()))
					}
				}
			}
			rep, err := r.pipeline().Run(t.Context(), Trigger{RollBack: !c.done}, nil)
			r.onPoint = nil
			pending, perr := r.store().RollBackPending(t.Context())
			held, herr := r.store().RollBackForeign(t.Context())
			named := slices.ContainsFunc(rep.Dangers, func(d string) bool { return strings.Contains(d, r.dropIn()) })
			if !errors.Is(err, generation.ErrForeignDropIn) || perr != nil || herr != nil || !rep.RollBackPending || !pending || held != r.dropIn() || !named || r.linked() == c.vanishes {
				t.Fatalf("the run: %v, %v, %v, pending %v in the report and %v in the mark, held by %q, path named %v (%q), file there %v; "+
					"want ErrForeignDropIn, pending, the path named and the file there unless the owner removed it", err, perr, herr, rep.RollBackPending, pending, held, named, rep.Dangers, r.linked())
			}
			if !c.vanishes {
				must(t, os.Remove(r.dropIn()))
			}
			r.reload = errSshd
			rep, err = r.pipeline().Run(t.Context(), Trigger{RollBack: !c.timer}, nil)
			if !errors.Is(err, errSshd) || !rep.RollBackPending || rep.RolledBack {
				t.Errorf("the run after the removal: %v, pending %v, done %v; want sshd's reload tried, and so pending", err, rep.RollBackPending, rep.RolledBack)
			}
		})
	}
}

func TestARolledBackHostStillEndsRevokedSessions(t *testing.T) {
	for _, c := range []struct {
		name    string
		inbox   bool
		pending bool
	}{
		{"a record that the host kept", false, false},
		{"a record that the inbox delivers after the rollback", true, false},
		{"a record that the inbox delivers while a foreign file holds the rollback pending", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			_, _, err := r.apply(Options{}, r.docs().first)
			must(t, err)
			if c.pending {
				r.foreignDropIn()
			}
			_, err = r.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
			if c.pending == (err == nil) {
				t.Fatalf("the rollback: %v; want it to fail on a foreign file, and only then", err)
			}
			r.login = signer(t, "revoked").PublicKey()
			rev := bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(r.login)})}
			var rep Report
			if c.inbox {
				b := newInbox(t)
				b.put(wire.KindRevocation, r.record(bundle.KindRevokeOwner, rev, r.admin))
				_, rep, err = r.walk(b)
			} else {
				r.keep(rev, r.admin)
				rep, err = r.pipeline().Run(t.Context(), Trigger{}, nil)
			}
			if rep.Ended != 1 || r.listed(r.login) != c.pending || r.linked() != c.pending || errors.Is(err, generation.ErrForeignDropIn) != c.pending {
				t.Errorf("the run: %v, %d sessions ended, listed %v, linked %v; want the revoked one ended, and rendered only while pending (%v)",
					err, rep.Ended, r.listed(r.login), r.linked(), c.pending)
			}
		})
	}
}

func TestASessionEndsAtTheLaterOfTheTimeMarkAndTheClock(t *testing.T) {
	const hour = int64(3600)
	for _, c := range []struct {
		name                     string
		rolledBack               bool
		authGone                 bool
		mark, clock, validBefore int64
		ended                    int
	}{
		{"a rolled-back host whose mark is frozen", true, false, 0, 2 * hour, hour, 1},
		{"a host whose sync is down", false, false, 0, 2 * hour, hour, 1},
		{"a host whose clock was set back below its mark", false, false, 2 * hour, 0, hour, 1},
		{"a certificate that is still valid at the later time", false, false, 0, 2 * hour, 3 * hour, 0},
		{"a session that started after the frozen mark, whose auth file is gone", false, true, -hour, 0, hour, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			_, _, err := r.apply(Options{}, r.doc(1, "", func(g *bundle.Grants) { g.SyncKeys = bundle.NewList(line(p384Signer("sync").PublicKey())) }, "ops"))
			must(t, err)
			must(t, r.store().SetTimeMark(t.Context(), uint64(max(nowUnix+c.mark, 0))))
			if c.rolledBack {
				_, err = r.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
				must(t, err)
			}
			cert := &ssh.Certificate{Key: signer(t, "ops").PublicKey(), Serial: 5, CertType: ssh.UserCert, ValidPrincipals: []string{"deploy"},
				ValidBefore: uint64(max(nowUnix+c.validBefore, 0))}
			must(t, cert.SignCert(rand.Reader, r.admin))
			r.login, r.authFile, r.authGone = cert, true, c.authGone
			r.clock = time.Unix(nowUnix+c.clock, 0)
			rep, err := r.pipeline().Run(t.Context(), Trigger{}, nil)
			if rep.Ended != c.ended {
				t.Errorf("the run: %v, %d sessions ended, dangers %q; want %d", err, rep.Ended, rep.Dangers, c.ended)
			}
		})
	}
}

func TestARevokeThatReloadsSshdLandsAPendingRollbackInItsRun(t *testing.T) {
	for _, c := range []struct {
		name      string
		keepFails bool
	}{
		{"a reload that fails, which the reload of Revoke's publish does not", false},
		{"a reload that sshd -t refuses until the inbox's record fails to be kept", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			_, _, err := r.apply(Options{}, r.docs().first)
			must(t, err)
			r.reloads = []error{errSshd}
			rep, err := r.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
			if !errors.Is(err, errSshd) || !rep.RollBackPending {
				t.Fatalf("the rollback: %v, pending %v; want its reload to fail and the rollback pending", err, rep.RollBackPending)
			}
			r.login = signer(t, "revoked").PublicKey()
			r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(r.login)})}, r.admin)
			want := error(nil)
			if c.keepFails {
				want = errFailed
				r.sshdT = errSshd
				r.writeFail = func(path string) error {
					if filepath.Base(filepath.Dir(path)) != "records" {
						return nil
					}
					r.sshdT = nil
					return errFailed
				}
				b := newInbox(t)
				b.put(wire.KindRevocation, r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 2, Add: bundle.NewList(bundle.Target{Key: line(signer(t, "other").PublicKey())})}, r.admin))
				_, rep, err = r.walk(b)
			} else {
				r.reloads = []error{errSshd}
				rep, err = r.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
			}
			pending, perr := r.store().RollBackPending(t.Context())
			stale := slices.ContainsFunc(rep.Dangers, func(d string) bool { return strings.HasPrefix(d, generation.DangerNotReloaded) })
			if !errors.Is(err, want) || perr != nil || rep.RollBackPending || !rep.RolledBack || pending || !r.listed(r.login) || stale {
				t.Errorf("the run: %v, %v, pending %v in the report and %v in the mark, done %v, listed %v, dangers %q; want error %v, it done, the key listed and no line that sshd was not reloaded",
					err, perr, rep.RollBackPending, pending, rep.RolledBack, r.listed(r.login), rep.Dangers, want)
			}
		})
	}
}

func TestARolledBackHostWhoseTimeMarkFailsLeavesItsInbox(t *testing.T) {
	r := newRig(t)
	r.enrol()
	_, _, err := r.apply(Options{}, r.docs().first)
	must(t, err)
	_, err = r.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
	must(t, err)
	b := newInbox(t)
	b.put(wire.KindRevocation, r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(signer(t, "revoked").PublicKey())})}, r.admin))
	r.clock = r.clock.Add(time.Hour)
	r.failMarkWrites()
	if _, _, err := r.walk(b); !errors.Is(err, errFailed) || len(b.left()) != 1 {
		t.Errorf("the run: %v, inbox %v; want the mark's failure and the record left in the inbox", err, b.left())
	}
}

func TestARolledBackHostWhoseTimeMarkCannotBeWrittenStillEndsARevokedSession(t *testing.T) {
	r := newRig(t)
	r.enrol()
	_, _, err := r.apply(Options{}, r.docs().first)
	must(t, err)
	_, err = r.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
	must(t, err)
	r.login = signer(t, "revoked").PublicKey()
	r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(r.login)})}, r.admin)
	r.clock = r.clock.Add(time.Hour)
	r.failMarkWrites()
	rep, err := r.pipeline().Run(t.Context(), Trigger{}, nil)
	if !errors.Is(err, errFailed) || rep.Ended != 1 || !slices.ContainsFunc(rep.Dangers, func(d string) bool { return strings.Contains(d, "time mark could not be set") }) {
		t.Errorf("the run: %v, %d sessions ended, dangers %q; want the mark's failure, the revoked session ended and a line that the run went no further",
			err, rep.Ended, rep.Dangers)
	}
}

func TestAHostWhoseRollbackMarkerIsDamagedStillEndsARevokedSession(t *testing.T) {
	r := newRig(t)
	r.enrol()
	_, _, err := r.apply(Options{}, r.docs().first)
	must(t, err)
	_, err = r.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
	must(t, err)
	must(t, os.Chmod(filepath.Join(r.stateDir, "rolled-back.json"), 0o666)) //nolint:gosec // G302: damage, a file that anyone can replace
	r.login = signer(t, "revoked").PublicKey()
	r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(r.login)})}, r.admin)
	rep, err := r.pipeline().Run(t.Context(), Trigger{}, nil)
	if !errors.Is(err, state.ErrDamaged) || rep.Ended != 1 || !slices.ContainsFunc(rep.Dangers, func(d string) bool { return strings.Contains(d, "rollback marker cannot be read") }) {
		t.Errorf("the run: %v, %d sessions ended, dangers %q; want the marker's damage, the revoked session ended and a line that the run went no further",
			err, rep.Ended, rep.Dangers)
	}
}
