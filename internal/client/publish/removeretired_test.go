package publish

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
)

const retiredStamp = "20261123T110800Z"

func (w *world) retiredCopy(t *testing.T, stamp string, edit func(*keys.State)) string {
	t.Helper()
	dir := w.paths.Owner + "-retired-" + stamp
	s := w.state(t)
	for i := range s.Keys {
		if s.Keys[i].Label == "mac" {
			s.Keys[i].Pub = lineOf(p256Key(t))
		}
	}
	s.ReadKey = lineOf(p256Key(t))
	edit(&s)
	if err := keys.Save(dir, s); err != nil {
		t.Fatal(err)
	}
	return dir
}

func (w *world) fakeStore(t *testing.T) *secretstoretest.Fake {
	t.Helper()
	store, ok := w.admin.Stores.(*secretstoretest.Fake)
	if !ok {
		t.Fatalf("the world's store is a %T, want the fake", w.admin.Stores)
	}
	return store
}

func TestRemoveRetiredRemovesOnlyARetiredDirectoryThatHoldsNoKeyOfTheHead(t *testing.T) {
	t.Parallel()
	asIs := func(*keys.State) {}
	tests := []struct {
		name           string
		published      bool
		prepare        func(t *testing.T, w *world) (dir string)
		want           func(error) bool
		says           string
		kept           bool
		linkAfterCheck bool
		forgets        bool
	}{
		{name: "a DIR that is gone", prepare: func(_ *testing.T, w *world) string { return w.paths.Owner + "-retired-" + retiredStamp },
			want: func(err error) bool { return err == nil }, says: "is removed already"},
		{name: "a relative DIR", prepare: func(*testing.T, *world) string { return "owner-retired-" + retiredStamp },
			want: isUsage, says: "is not absolute"},
		{name: "a DIR that is no retired directory beside the state directory", prepare: func(t *testing.T, w *world) string {
			return filepath.Join(filepath.Dir(w.paths.Owner), "owner-old")
		}, want: isUsage, says: "is not a directory that a recovery with --fresh-state retired"},
		{name: "a DIR that state end-account renamed, which only that command deletes", prepare: func(t *testing.T, w *world) string {
			dir := w.paths.Owner + "-ended-" + retiredStamp
			if err := keys.Save(dir, w.state(t)); err != nil {
				t.Fatal(err)
			}
			return dir
		}, want: isUsage, says: "is not a directory that a recovery with --fresh-state retired", kept: true},
		{name: "a DIR that is a link", prepare: func(t *testing.T, w *world) string {
			real := w.retiredCopy(t, retiredStamp, asIs)
			dir := w.paths.Owner + "-retired-20261124T090000Z"
			if err := os.Symlink(real, dir); err != nil {
				t.Fatal(err)
			}
			return dir
		}, want: notBusyOrUsage, says: "is not private to you", kept: true},
		{name: "a DIR that a link takes the place of after its checks", published: true, prepare: func(t *testing.T, w *world) string {
			return w.retiredCopy(t, retiredStamp, asIs)
		}, linkAfterCheck: true, want: notBusyOrUsage, says: "is not private to you", kept: true},
		{name: "a DIR that the group can reach", prepare: func(t *testing.T, w *world) string {
			dir := w.retiredCopy(t, retiredStamp, asIs)
			if err := os.Chmod(dir, 0o750); err != nil { //nolint:gosec // G302: a directory that the group can reach, which the command must refuse
				t.Fatal(err)
			}
			return dir
		}, want: notBusyOrUsage, says: "is not private to you", kept: true},
		{name: "a DIR whose owner lock is held", prepare: func(t *testing.T, w *world) string {
			dir := w.retiredCopy(t, retiredStamp, asIs)
			holdOwnerLock(t, dir)
			return dir
		}, want: isBusy, kept: true},
		{name: "a DIR whose certificate lock is held", prepare: func(t *testing.T, w *world) string {
			dir := w.retiredCopy(t, retiredStamp, asIs)
			holdEnsureLock(t, dir)
			return dir
		}, want: isBusy, kept: true},
		{name: "a DIR that holds a recovery key that the head still holds", published: true, prepare: func(t *testing.T, w *world) string {
			dir := w.retiredCopy(t, retiredStamp, asIs)
			copyBackupFile(t, filepath.Join(dir, "keys", "backup-1"))
			return dir
		}, want: notBusyOrUsage, says: "keys/backup-1", kept: true},
		{name: "a DIR whose device's keys can't all be ended", published: true, prepare: func(t *testing.T, w *world) string {
			w.fakeStore(t).ForgetErr = errors.New("the keyring went away")
			return w.retiredCopy(t, retiredStamp, asIs)
		}, want: notBusyOrUsage, says: "the keyring went away", kept: true},
		{name: "a DIR that holds no key of the head", published: true, prepare: func(t *testing.T, w *world) string {
			dir := w.retiredCopy(t, retiredStamp, asIs)
			login := []byte(lineOf(p256Key(t)) + "\n")
			for _, d := range []string{w.paths.Owner, dir} {
				if err := localstate.WriteFile(filepath.Join(d, keys.LoginPubFile), login); err != nil {
					t.Fatal(err)
				}
			}
			return dir
		}, want: func(err error) bool { return err == nil }, says: "Removed ", forgets: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", nil)
			if tc.published {
				if err := w.publish(t); err != nil {
					t.Fatal(err)
				}
				w.out.Reset()
			}
			dir := tc.prepare(t, w)
			p := w.publisher()
			var elsewhere string
			if tc.linkAfterCheck {
				elsewhere = w.retiredCopy(t, "20261124T090000Z", asIs)
				p.afterRetiredCheckOverride = func(dir string) {
					if err := os.Rename(dir, dir+".checked"); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(elsewhere, dir); err != nil {
						t.Fatal(err)
					}
				}
			}
			var forgets []string
			if tc.forgets {
				forgets = []string{readKeyID(t, dir)}
			}
			err := p.RemoveRetired(t.Context(), dir)
			if !tc.want(err) || !strings.Contains(w.out.String()+errText(err), tc.says) {
				t.Fatalf("RemoveRetired = %v with output %q, want %q", err, w.out, tc.says)
			}
			if _, err := os.Stat(filepath.Join(elsewhere, localstate.StateFile)); elsewhere != "" && err != nil {
				t.Errorf("the state that the link names after the run: %v, want it kept", err)
			}
			if _, err := os.Lstat(dir); filepath.IsAbs(dir) && errors.Is(err, fs.ErrNotExist) == tc.kept {
				t.Errorf("DIR after the run: %v, want it there only when it is kept", err)
			}
			if got := w.fakeStore(t).Forgotten(); !slices.Equal(got, forgets) {
				t.Errorf("the store forgot %v, want %v, and none of the keys of the state in the state directory", got, forgets)
			}
		})
	}
}

func readKeyID(t *testing.T, dir string) string {
	t.Helper()
	s, err := keys.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.ReadKey))
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(pub)
}

func isUsage(err error) bool {
	var usage *UsageError
	return errors.As(err, &usage)
}

func isBusy(err error) bool { return errors.Is(err, localstate.ErrBusy) }

func notBusyOrUsage(err error) bool { return err != nil && !isBusy(err) && !isUsage(err) }

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func holdOwnerLock(t *testing.T, dir string) {
	t.Helper()
	mode, err := localstate.LockMode(localstate.Paths{ModeLock: filepath.Join(t.TempDir(), "mode.lock")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mode.Release() })
	owner, err := mode.LockOwner(localstate.Paths{Owner: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Release() })
}

func holdEnsureLock(t *testing.T, dir string) {
	t.Helper()
	l, err := localstate.TryEnsure(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Release() })
}

func TestStatusListsTheRetiredDirectoriesInTheOrderOfTheirTimes(t *testing.T) {
	t.Parallel()
	w := newWorld(t, "", nil)
	if err := w.publish(t); err != nil {
		t.Fatal(err)
	}
	asIs := func(*keys.State) {}
	later := w.retiredCopy(t, "20261124T090000Z", asIs)
	copyBackupFile(t, filepath.Join(later, "keys", "backup-1"))
	earlier := w.retiredCopy(t, retiredStamp, asIs)
	reachable := w.retiredCopy(t, "20261125T090000Z", asIs)
	if err := os.Chmod(reachable, 0o750); err != nil { //nolint:gosec // G302: a directory that the group can reach, which status must not offer to remove
		t.Fatal(err)
	}
	w.retiredCopy(t, "old", asIs)
	want := []RetiredDir{
		{Dir: earlier, Since: time.Date(2026, 11, 23, 11, 8, 0, 0, time.UTC), Removable: true},
		{Dir: later, Since: time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)},
		{Dir: reachable, Since: time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)},
	}
	st, err := w.publisher().Status(t.Context(), StatusAsk{Retired: true})
	if err != nil || !slices.Equal(st.Retired, want) {
		t.Errorf("Status = %+v, %v, want the retired directories %+v", st.Retired, err, want)
	}
	if st, err := w.publisher().Status(t.Context(), StatusAsk{}); err != nil || st.Retired != nil {
		t.Errorf("Status of a caller that did not ask for them = %+v, %v, want none", st.Retired, err)
	}
}
