package publish

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
)

var endAt = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

const endedStamp = "20261124T120000Z"

type endCase struct {
	tenant   string
	want     func(error) bool
	noReport bool
	ended    bool
	removed  []string
	kept     []string
	failed   []string
	stays    []string
	unlocked []string
	forgets  []string
	endsMode bool
	check    func(t *testing.T)
}

func TestEndAccountEndsOnlyTheConfirmedAccountAndKeepsWhatItMayNotJudge(t *testing.T) {
	t.Parallel()
	asIs := func(*keys.State) {}
	isNil := func(err error) bool { return err == nil }
	leftover := func(w *world) string { return w.paths.Owner + "-ended-20261124T080000Z" }
	ended := func(w *world) string { return w.paths.Owner + "-ended-" + endedStamp }
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world) endCase
	}{
		{"a full run", func(t *testing.T, w *world) endCase {
			retired := w.retiredCopy(t, retiredStamp, asIs)
			recovering, err := localstate.MakeRecoveringDir(w.paths.Owner, endAt.Add(-time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			sshInclude := filepath.Join(filepath.Dir(filepath.Dir(w.paths.Owner)), "home", ".ssh", "config")
			for _, f := range []string{filepath.Join(recovering, "head.json"), filepath.Join(w.paths.Owner, "ssh", "config"),
				filepath.Join(w.paths.Agent, "agent-key.sealed"), sshInclude} {
				writePrivate(t, f)
			}
			return endCase{want: isNil, ended: true, removed: []string{retired, recovering, ended(w)},
				stays: []string{w.paths.Agent, sshInclude}, forgets: []string{readKeyID(t, retired), readKeyID(t, w.paths.Owner)}, endsMode: true}
		}},
		{"a tenant that is not the state's", func(t *testing.T, w *world) endCase {
			retired := w.retiredCopy(t, retiredStamp, asIs)
			return endCase{tenant: otherTenant, want: isUsage, noReport: true, stays: []string{w.paths.Owner, retired}}
		}},
		{"a held lock of the login certificate", func(t *testing.T, w *world) endCase {
			holdEnsureLock(t, w.paths.Owner)
			return endCase{want: isBusy, noReport: true, stays: []string{w.paths.Owner}}
		}},
		{"a device with no owner state", func(t *testing.T, w *world) endCase {
			retired := w.retiredCopy(t, retiredStamp, asIs)
			if err := os.RemoveAll(w.paths.Owner); err != nil {
				t.Fatal(err)
			}
			return endCase{want: isNil, ended: true, stays: []string{retired}}
		}},
		{"a rerun after a crash between the rename and the deletion", func(t *testing.T, w *world) endCase {
			forgets := []string{readKeyID(t, w.paths.Owner)}
			if err := os.Rename(w.paths.Owner, leftover(w)); err != nil {
				t.Fatal(err)
			}
			return endCase{want: isNil, ended: true, removed: []string{leftover(w)}, forgets: forgets, endsMode: true}
		}},
		{"a link at the name of an ended directory", func(t *testing.T, w *world) endCase {
			real := filepath.Join(filepath.Dir(w.paths.Owner), "elsewhere")
			if err := keys.Save(real, w.state(t)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, leftover(w)); err != nil {
				t.Fatal(err)
			}
			return endCase{want: notBusyOrUsage, ended: true, removed: []string{ended(w)}, failed: []string{leftover(w)},
				stays: []string{leftover(w), real}, unlocked: []string{real}, forgets: []string{readKeyID(t, w.paths.Owner)}, endsMode: true}
		}},
		{"an ended directory that the group can reach", func(t *testing.T, w *world) endCase {
			if err := keys.Save(leftover(w), w.state(t)); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(leftover(w), 0o750); err != nil { //nolint:gosec // G302: a directory that the group can reach, which the command must refuse
				t.Fatal(err)
			}
			return endCase{want: notBusyOrUsage, ended: true, removed: []string{ended(w)}, failed: []string{leftover(w)},
				stays: []string{leftover(w)}, unlocked: []string{leftover(w)}, forgets: []string{readKeyID(t, w.paths.Owner)}, endsMode: true}
		}},
		{"a retired directory of another account", func(t *testing.T, w *world) endCase {
			other := w.retiredCopy(t, retiredStamp, func(s *keys.State) { s.Tenant = otherTenant })
			return endCase{want: isNil, ended: true, removed: []string{ended(w)}, kept: []string{other}, stays: []string{other},
				forgets: []string{readKeyID(t, w.paths.Owner)}, endsMode: true}
		}},
		{"a directory that a person named like one where a recovery began", func(t *testing.T, w *world) endCase {
			notes := w.paths.Owner + "-recovering-notes"
			writePrivate(t, filepath.Join(notes, "todo.txt"))
			return endCase{want: isNil, ended: true, removed: []string{ended(w)}, stays: []string{notes},
				forgets: []string{readKeyID(t, w.paths.Owner)}, endsMode: true}
		}},
		{"an ended directory of another account that a crash left", func(t *testing.T, w *world) endCase {
			other := w.retiredCopy(t, "20261123T100000Z", func(s *keys.State) { s.Tenant = otherTenant })
			if err := os.Rename(other, leftover(w)); err != nil {
				t.Fatal(err)
			}
			retired := w.retiredCopy(t, retiredStamp, asIs)
			return endCase{want: isNil, ended: true, removed: []string{retired, leftover(w), ended(w)},
				forgets: []string{readKeyID(t, retired), readKeyID(t, leftover(w)), readKeyID(t, w.paths.Owner)}, endsMode: true}
		}},
		{"a retired directory that can't be read to the end", func(t *testing.T, w *world) endCase {
			if os.Geteuid() == 0 {
				t.Skip("root reads a directory of mode 000")
			}
			retired := w.retiredCopy(t, retiredStamp, asIs)
			if err := os.Mkdir(filepath.Join(retired, "sealed"), 0o000); err != nil {
				t.Fatal(err)
			}
			return endCase{want: notBusyOrUsage, ended: true, failed: []string{retired, ended(w)}, stays: []string{retired},
				endsMode: true, check: holdsState(ended(w))}
		}},
		{"a device whose keys can't all be ended", func(t *testing.T, w *world) endCase {
			w.fakeStore(t).ForgetErr = errors.New("the keyring went away")
			return endCase{want: notBusyOrUsage, ended: true, failed: []string{ended(w)}, endsMode: true, check: holdsState(ended(w))}
		}},
		{"an owner state directory that is a link", func(t *testing.T, w *world) endCase {
			real := filepath.Join(filepath.Dir(w.paths.Owner), "elsewhere")
			if err := os.Rename(w.paths.Owner, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, w.paths.Owner); err != nil {
				t.Fatal(err)
			}
			return endCase{want: notBusyOrUsage, failed: []string{w.paths.Owner}, stays: []string{real}, check: func(t *testing.T) {
				if fi, err := os.Lstat(w.paths.Owner); err != nil || fi.Mode().Type() != fs.ModeSymlink {
					t.Errorf("the owner state directory's path after the run: %v, want the link still there", err)
				}
			}}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", nil)
			w.admin.Now = func() time.Time { return endAt }
			if err := machine.SetState(w.paths.Mode, machine.Owner, machine.Done); err != nil {
				t.Fatal(err)
			}
			want := tc.prepare(t, w)
			before := map[string]string{}
			for _, path := range want.stays {
				before[path] = footprint(t, path)
			}
			rep, err := w.publisher().EndAccount(t.Context(), cmp.Or(want.tenant, tenant))
			if !want.want(err) {
				t.Fatalf("EndAccount = %v", err)
			}
			switch {
			case want.noReport && rep != nil:
				t.Errorf("the report is %+v, want none", rep)
			case !want.noReport && rep == nil:
				t.Fatal("no report, want one")
			case rep != nil && (rep.Ended != want.ended || !slices.Equal(rep.Removed, want.removed) || !slices.Equal(rep.Kept, want.kept) || !slices.Equal(rep.Failed, want.failed)):
				t.Errorf("the report is %+v, want ended %v, removed %v, kept %v and failed %v", rep, want.ended, want.removed, want.kept, want.failed)
			}
			for _, dir := range want.removed {
				if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s after the run: %v, want it removed", dir, err)
				}
			}
			for path, was := range before {
				if got := footprint(t, path); got != was {
					t.Errorf("%s after the run is %s, want %s as before it", path, got, was)
				}
			}
			for _, dir := range want.unlocked {
				if _, err := os.Lstat(filepath.Join(dir, localstate.OwnerLockFile)); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("the lock file in %s after the run: %v, want none made", dir, err)
				}
			}
			if got := w.fakeStore(t).Forgotten(); !slices.Equal(got, want.forgets) {
				t.Errorf("the store forgot %v, want %v", got, want.forgets)
			}
			stored, err := machine.Read(w.paths.Mode)
			if _, kept := stored[machine.Owner]; err != nil || kept == want.endsMode {
				t.Errorf("the mode file after the run holds %v, %v, want the owner mode dropped only when the run ended a state", stored, err)
			}
			if want.check != nil {
				want.check(t)
			}
		})
	}
}

func TestEndAccountEndsTheLoginHolderBeforeItReports(t *testing.T) {
	t.Parallel()
	w := newWorld(t, "", nil)
	sock, err := readagent.LoginSocketPath(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- readagent.Serve(t.Context(), l, signer, sock) }()
	t.Cleanup(func() {
		if err := <-served; err != nil {
			t.Errorf("the holder ended with %v, want it to stop at its socket's end", err)
		}
	})
	if _, err := readagent.Holds(t.Context(), sock); err != nil {
		t.Fatalf("the holder before the run: %v", err)
	}
	rep, err := w.publisher().EndAccount(t.Context(), tenant)
	if err != nil || rep == nil || len(rep.Removed) != 1 {
		t.Fatalf("EndAccount = %+v, %v, want the owner state directory removed", rep, err)
	}
	if err := l.SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the holder's listener when the run returned: %v, want it closed", err)
	}
}

func writePrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := localstate.WriteFile(path, []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
}

func holdsState(dir string) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		if held, err := localstate.OwnerStatePresent(dir); err != nil || !held {
			t.Errorf("%s after the run holds a state %v, %v, want it kept with its state", dir, held, err)
		}
	}
}

func footprint(t *testing.T, path string) string {
	t.Helper()
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "missing"
	case err != nil:
		t.Fatal(err)
	}
	kind := fi.Mode().Type().String()
	if st, err := os.Stat(path); err != nil || !st.IsDir() {
		return kind
	}
	held, err := localstate.OwnerStatePresent(path)
	if err != nil {
		t.Fatal(err)
	}
	if held {
		return kind + " with a state"
	}
	return kind + " with no state"
}

func TestALockHeldOnADirectoryAfterTheRenameIsAFailureAndNotBusy(t *testing.T) {
	t.Parallel()
	var r endRun
	r.fail("/o-retired-20261123T110800Z", localstate.ErrBusy)
	err := errors.Join(r.errs...)
	if errors.Is(err, localstate.ErrBusy) || err == nil || err.Error() != localstate.ErrBusy.Error() {
		t.Errorf("the run's error is %v, which is busy: %t; want ErrBusy's words without its identity", err, errors.Is(err, localstate.ErrBusy))
	}
}
