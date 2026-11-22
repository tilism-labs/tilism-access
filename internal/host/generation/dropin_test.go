package generation

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
)

type denyLinks struct{ fs.FS }

func (denyLinks) ReadLink(name string) (string, error) {
	return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrPermission}
}

func (d denyLinks) Lstat(name string) (fs.FileInfo, error) { return fs.Lstat(d.FS, name) }

func rootFS(deny bool) fs.FS {
	if deny {
		return denyLinks{os.DirFS("/")}
	}
	return os.DirFS("/")
}

func TestWithdrawRemovesTheDropInLinkAndReloadsAndLeavesAMarkerWhenTheReloadFails(t *testing.T) {
	const own, none, file, elsewhere, denied = "own", "none", "file", "elsewhere", "denied"
	for _, tc := range []struct {
		name       string
		at         string
		dirMode    os.FileMode
		failReload int
		sshdRefuse bool
		wantErr    error
		wantDanger bool
		wantLeft   bool
		wantMarker bool
		wantCalls  int
	}{
		{"the link is there", own, 0o755, 0, false, nil, false, false, false, 1},
		{"the link is already gone", none, 0o755, 0, false, nil, false, false, false, 1},
		{"the reload fails", own, 0o755, 1, false, errReload, false, false, true, 1},
		{"sshd -t refuses the config the link leaves", own, 0o755, 0, true, nil, true, false, true, 0},
		{"the link's directory can be written by anyone", own, 0o777, 0, false, runner.ErrUnsafeDir, false, true, true, 0},
		{"a regular file is there", file, 0o755, 0, false, ErrForeignDropIn, false, true, false, 0},
		{"a link to somewhere else is there", elsewhere, 0o755, 0, false, ErrForeignDropIn, false, true, false, 0},
		{"the link cannot be read", denied, 0o755, 0, false, fs.ErrPermission, false, true, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			dir := t.TempDir()
			must(t, os.Chmod(dir, tc.dirMode))
			link := filepath.Join(dir, "10-tlmaccess.conf")
			switch tc.at {
			case own, denied:
				must(t, os.Symlink(filepath.Join(s.dir, liveLink, render.DropInFile), link))
			case file:
				must(t, os.WriteFile(link, []byte("X11Forwarding no\n"), 0o644)) //nolint:gosec // G306: a test fixture
			case elsewhere:
				must(t, os.Symlink(filepath.Join(dir, "other.conf"), link))
			}
			r := &reloads{fail: tc.failReload}
			w := working()
			w.worsen = func(c runner.Cmd, out []byte, err error) ([]byte, error) {
				if tc.sshdRefuse && c.Name == "sshd" && slices.Equal(c.Args, []string{"-t"}) {
					return []byte("/etc/ssh/sshd_config line 3: Bad configuration option"), runnertest.Exit{Code: 255}
				}
				return out, err
			}
			p, err := NewPublisher(s, w.fake(), r.reload, rootFS(tc.at == denied), platform.Profile{SSHDConfig: sshdConfig, DropIn: link})
			must(t, err)
			danger, err := p.Withdraw(t.Context())
			_, lerr := os.Lstat(link)
			pending, _ := s.ReloadPending()
			if (tc.wantErr == nil) != (err == nil) || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) || (lerr == nil) != tc.wantLeft || pending != tc.wantMarker || r.calls != tc.wantCalls {
				t.Errorf("Withdraw = %v, link left %v, marker %v, reloads %d; want %v, left %v, marker %v, reloads %d", err, lerr == nil, pending, r.calls, tc.wantErr, tc.wantLeft, tc.wantMarker, tc.wantCalls)
			}
			if tc.wantDanger != (danger != "") {
				t.Errorf("Withdraw danger = %q, want one: %v", danger, tc.wantDanger)
			}
		})
	}
}

func TestLinkMakesTheDropInLinkOnceAGenerationIsLive(t *testing.T) {
	const own, marked, none, file = "own", "marked", "none", "file"
	for _, tc := range []struct {
		name       string
		live       bool
		at         string
		failReload int
		wantErr    error
		wantLinked bool
		wantMarker bool
		wantCalls  int
	}{
		{"nothing is there", true, none, 0, nil, true, false, 1},
		{"the link is there", true, own, 0, nil, true, false, 0},
		{"the link is there and an earlier reload failed", true, marked, 0, nil, true, false, 1},
		{"the reload fails", true, none, 1, errReload, true, true, 1},
		{"no generation is live", false, none, 0, ErrNoneLive, false, false, 0},
		{"a regular file is there", true, file, 0, ErrForeignDropIn, false, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			if tc.live {
				if _, err := newPublisher(t, s, working(), &reloads{}).Publish(t.Context(), "g1", "", input(t)); err != nil {
					t.Fatal(err)
				}
			}
			link, target := filepath.Join(t.TempDir(), "10-tlmaccess.conf"), filepath.Join(s.dir, liveLink, render.DropInFile)
			switch tc.at {
			case own, marked:
				must(t, os.Symlink(target, link))
			case file:
				must(t, os.WriteFile(link, []byte("X11Forwarding no\n"), 0o644)) //nolint:gosec // G306: a test fixture
			}
			if tc.at == marked {
				must(t, s.markReload())
			}
			r := &reloads{fail: tc.failReload}
			p, err := NewPublisher(s, working().fake(), r.reload, rootFS(false), platform.Profile{SSHDConfig: sshdConfig, DropIn: link})
			must(t, err)
			_, err = p.Link(t.Context())
			got, _ := os.Readlink(link)
			pending, _ := s.ReloadPending()
			if !errors.Is(err, tc.wantErr) || (got == target) != tc.wantLinked || pending != tc.wantMarker || r.calls != tc.wantCalls {
				t.Errorf("Link = %v, linked %v, marker %v, reloads %d; want %v, linked %v, marker %v, reloads %d", err, got == target, pending, r.calls, tc.wantErr, tc.wantLinked, tc.wantMarker, tc.wantCalls)
			}
		})
	}
}
