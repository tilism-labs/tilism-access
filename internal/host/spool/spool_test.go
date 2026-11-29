//go:build unix

package spool

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		fmt.Fprintln(os.Stderr, "spool tests:", err)
		os.Exit(1)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

const build = "v1-test"

type fixture struct {
	base string
	l    Layout
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{base: t.TempDir(), l: Layout{RootUID: os.Getuid(), SyncUID: os.Getuid(), SyncGID: os.Getgid()}}
	chmod(t, f.base, BaseMode)
	for name, mode := range map[string]uint32{"inbox": InboxMode, "outbox": OutboxMode, "state": StateMode, "outside": 0o700} {
		if err := os.Mkdir(f.path(name), 0o700); err != nil {
			t.Fatal(err)
		}
		chmod(t, f.path(name), mode)
	}
	return f
}

func umask077(t *testing.T) {
	t.Helper()
	old := unix.Umask(0o077)
	t.Cleanup(func() { unix.Umask(old) })
}

func chmod(t *testing.T, p string, mode uint32) {
	t.Helper()
	if err := unix.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) path(rel ...string) string {
	return filepath.Join(append([]string{f.base}, rel...)...)
}

func (f *fixture) open(t *testing.T) *Spool {
	t.Helper()
	s, err := Open(f.base, f.l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func write(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func envelope(t *testing.T, build string) []byte {
	t.Helper()
	raw, err := wire.Encode(wire.Envelope{Build: build, Kind: wire.KindGrants, Object: []byte("a grants document"), Sigs: [][]byte{[]byte("sig")}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func encoded(t *testing.T, e wire.Envelope) []byte {
	t.Helper()
	raw, err := wire.Encode(e)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func policyFile(t *testing.T, version uint64) []byte {
	t.Helper()
	return encoded(t, wire.Envelope{Build: build, Kind: wire.KindPolicy, Object: []byte("a policy document"), Sigs: [][]byte{[]byte("sig")}, Version: version})
}

func markerFile(t *testing.T, head uint64) []byte {
	t.Helper()
	return encoded(t, wire.Envelope{Build: build, Kind: wire.KindMarker, Head: head})
}

func requestFile(t *testing.T) []byte {
	t.Helper()
	return encoded(t, wire.Envelope{Build: build, Kind: wire.KindRequest, Object: []byte("a request document"), Sigs: [][]byte{[]byte("sig")}})
}

func (f *fixture) puts(t *testing.T, n int) {
	t.Helper()
	for i := range n {
		write(t, f.path("inbox", fmt.Sprintf("f%d", i)), envelope(t, build))
	}
}

func (f *fixture) names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(f.path(dir))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func TestDrainRefusesAndRemovesEachBadEntry(t *testing.T) {
	for _, c := range []struct {
		name  string
		owner int
		setup func(t *testing.T, f *fixture)
		want  Reason
	}{
		{"a file from sync", 0, func(t *testing.T, f *fixture) { f.puts(t, 1) }, ""},
		{"a symbolic link to an envelope", 0, func(t *testing.T, f *fixture) {
			if err := os.Symlink(f.path("outside", "valid"), f.path("inbox", "x")); err != nil {
				t.Fatal(err)
			}
		}, RefusedSymlink},
		{"a second hard link to an envelope", 0, func(t *testing.T, f *fixture) {
			if err := os.Link(f.path("outside", "valid"), f.path("inbox", "x")); err != nil {
				t.Fatal(err)
			}
		}, RefusedLinks},
		{"a file owned by another uid", 1, func(t *testing.T, f *fixture) { f.puts(t, 1) }, RefusedOwner},
		{"a file over the largest cap", 0, func(t *testing.T, f *fixture) {
			write(t, f.path("inbox", "x"), nil)
			if err := os.Truncate(f.path("inbox", "x"), int64(wire.GrantsCap)+1); err != nil {
				t.Fatal(err)
			}
		}, RefusedSize},
		{"a directory with a link out of it", 0, func(t *testing.T, f *fixture) {
			if err := os.MkdirAll(f.path("inbox", "d", "sub"), 0o700); err != nil {
				t.Fatal(err)
			}
			write(t, f.path("inbox", "d", "sub", "f"), envelope(t, build))
			if err := os.Symlink(f.path("outside"), f.path("inbox", "d", "out")); err != nil {
				t.Fatal(err)
			}
		}, RefusedType},
		{"a FIFO", 0, func(t *testing.T, f *fixture) {
			if err := unix.Mkfifo(f.path("inbox", "x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, RefusedType},
		{"a file of another build", 0, func(t *testing.T, f *fixture) {
			write(t, f.path("inbox", "x"), envelope(t, "v2-other"))
		}, RefusedBuild},
		{"a file that is not an envelope", 0, func(t *testing.T, f *fixture) {
			write(t, f.path("inbox", "x"), []byte(`{"v":1}`))
		}, RefusedEnvelope},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			write(t, f.path("outside", "valid"), envelope(t, build))
			f.l.SyncUID += c.owner
			c.setup(t, f)
			r, err := f.open(t).Drain(build)
			if err != nil {
				t.Fatal(err)
			}
			wantRefused, wantItems := map[Reason]int{}, 1
			if c.want != "" {
				wantRefused[c.want], wantItems = 1, 0
			}
			if !maps.Equal(r.Refused, wantRefused) || len(r.Items) != wantItems || r.Left != 0 || r.Unread != 0 {
				t.Errorf("refused %v, %d items, %d left, %d unread; want %v, %d, 0, 0", r.Refused, len(r.Items), r.Left, r.Unread, wantRefused, wantItems)
			}
			if got := f.names(t, "inbox"); len(got) != 0 {
				t.Errorf("the inbox still holds %v", got)
			}
			if _, err := os.Stat(f.path("outside", "valid")); err != nil {
				t.Errorf("a file outside the inbox is gone: %v", err)
			}
		})
	}
}

func TestDrainHoldsAnInboxToItsRunLimits(t *testing.T) {
	big := limits{files: 100, bytes: 1 << 30, entries: 100, walk: 100}
	for _, c := range []struct {
		name                           string
		setup                          func(t *testing.T, f *fixture) limits
		items, unread, left, remaining int
		more                           bool
	}{
		{"files past the file cap are removed unread", func(t *testing.T, f *fixture) limits {
			f.puts(t, 3)
			return limits{2, big.bytes, big.entries, big.walk}
		}, 2, 1, 0, 0, false},
		{"a file that does not fit the byte budget is removed unread", func(t *testing.T, f *fixture) limits {
			f.puts(t, 2)
			return limits{big.files, len(envelope(t, build)) + 1, big.entries, big.walk}
		}, 1, 1, 0, 0, false},
		{"a refused entry takes no file slot", func(t *testing.T, f *fixture) limits {
			f.puts(t, 1)
			for i := range 5 {
				if err := os.Symlink(f.path("outside"), f.path("inbox", fmt.Sprint("link", i))); err != nil {
					t.Fatal(err)
				}
			}
			return limits{1, big.bytes, big.entries, big.walk}
		}, 1, 0, 0, 0, false},
		{"entries past the listing bound wait for the next run", func(t *testing.T, f *fixture) limits {
			f.puts(t, 3)
			return limits{big.files, big.bytes, 2, big.walk}
		}, 2, 0, 0, 1, true},
		{"a walk past its budget leaves the directory for the next run", func(t *testing.T, f *fixture) limits {
			if err := os.Mkdir(f.path("inbox", "d"), 0o700); err != nil {
				t.Fatal(err)
			}
			for i := range 3 {
				write(t, f.path("inbox", "d", fmt.Sprint(i)), nil)
			}
			return limits{big.files, big.bytes, big.entries, 1}
		}, 0, 0, 1, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			lim := c.setup(t, f)
			r, err := f.open(t).drain(firstPass, build, lim)
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Items) != c.items || r.Unread != c.unread || r.Left != c.left || r.More != c.more || len(f.names(t, "inbox")) != c.remaining {
				t.Errorf("%d items, %d unread, %d left, more %v, %d entries remain; want %d, %d, %d, %v, %d",
					len(r.Items), r.Unread, r.Left, r.More, len(f.names(t, "inbox")), c.items, c.unread, c.left, c.more, c.remaining)
			}
		})
	}
}

func TestDrainLeavesAnEntryOnAnotherFilesystem(t *testing.T) {
	f := newFixture(t)
	f.puts(t, 1)
	s := f.open(t)
	s.inboxDev++
	r, err := s.Drain(build)
	if err != nil || r.Refused[RefusedMount] != 1 || r.Left != 1 || len(r.Items) != 0 || len(f.names(t, "inbox")) != 1 {
		t.Errorf("%+v, %v, %d entries remain", r, err, len(f.names(t, "inbox")))
	}
}

func TestDrainSkipsTheReadmeOnlyByItsNameOwnerAndInode(t *testing.T) {
	for _, c := range []struct {
		name   string
		record func(st unix.Stat_t) string
		link   bool
		want   []string
	}{
		{"the recorded README stays and a hard link to it goes", func(st unix.Stat_t) string { return fmt.Sprintf("%d %d\n", st.Dev, st.Ino) }, true, []string{"README"}},
		{"a README with no record stays", func(unix.Stat_t) string { return "" }, false, []string{"README"}},
		{"a README that is not the recorded inode goes", func(st unix.Stat_t) string { return fmt.Sprintf("%d %d\n", st.Dev, st.Ino+1) }, false, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			write(t, f.path("inbox", "README"), []byte("written at install"))
			var st unix.Stat_t
			if err := unix.Stat(f.path("inbox", "README"), &st); err != nil {
				t.Fatal(err)
			}
			if rec := c.record(st); rec != "" {
				write(t, f.path("state", readmeInodeName), []byte(rec))
			}
			if c.link {
				if err := os.Link(f.path("inbox", "README"), f.path("inbox", "README-alias")); err != nil {
					t.Fatal(err)
				}
			}
			f.puts(t, 1)
			r, err := f.open(t).Drain(build)
			if err != nil || len(r.Items) != 1 || !slices.Equal(f.names(t, "inbox"), c.want) {
				t.Errorf("%d items, %v, %v remain; want 1 item and %v", len(r.Items), err, f.names(t, "inbox"), c.want)
			}
		})
	}
}

func TestDrainDoesNotParseAFileItCouldNotRemove(t *testing.T) {
	f := newFixture(t)
	f.puts(t, 1)
	s := f.open(t)
	chmod(t, f.path("inbox"), 0o1530)
	t.Cleanup(func() { chmod(t, f.path("inbox"), InboxMode) })
	r, err := s.Drain(build)
	if err != nil || len(r.Items) != 0 || r.Left != 1 || len(f.names(t, "inbox")) != 1 {
		t.Errorf("%d items, %d left, %v, %d entries remain; want 0, 1 and the file left", len(r.Items), r.Left, err, len(f.names(t, "inbox")))
	}
}

func TestDrainRefusesAFileOverItsCapWhateverTheByteBudgetHas(t *testing.T) {
	f := newFixture(t)
	write(t, f.path("inbox", "x"), nil)
	if err := os.Truncate(f.path("inbox", "x"), int64(wire.GrantsCap)+1); err != nil {
		t.Fatal(err)
	}
	r, err := f.open(t).drain(firstPass, build, limits{files: 1, bytes: 10, entries: 10, walk: 10})
	if err != nil || r.Refused[RefusedSize] != 1 || r.Unread != 0 {
		t.Errorf("refused %v, %d unread, %v; want 1 refused as size and none unread", r.Refused, r.Unread, err)
	}
}

func TestDrainChargesAWalkForEveryNameItLists(t *testing.T) {
	f := newFixture(t)
	for _, p := range []string{"T/A", "T/f1", "T/f2", "T/f3", "T/f4", "T/f5"} {
		if p == "T/A" {
			if err := os.MkdirAll(f.path("inbox", p), 0o700); err != nil {
				t.Fatal(err)
			}
			for i := range 30 {
				write(t, f.path("inbox", p, fmt.Sprint(i)), nil)
			}
			continue
		}
		write(t, f.path("inbox", p), nil)
	}
	r, err := f.open(t).drain(firstPass, build, limits{files: 1, bytes: 1 << 20, entries: 10, walk: 20})
	if err != nil || r.Left != 1 || len(f.names(t, "inbox/T")) != 1 || len(f.names(t, "inbox/T/A")) != 16 {
		t.Errorf("%v, %d left, T holds %v and A %d files; want 1 left, only A, with 16 files", err, r.Left, f.names(t, "inbox/T"), len(f.names(t, "inbox/T/A")))
	}
}

func TestDrainLeavesADirectoryChainDeeperThanTheWalkMayGo(t *testing.T) {
	f := newFixture(t)
	chain := f.path("inbox", "d0")
	for i := 1; i <= maxWalkDepth+2; i++ {
		chain = filepath.Join(chain, fmt.Sprint("d", i))
	}
	if err := os.MkdirAll(chain, 0o700); err != nil {
		t.Fatal(err)
	}
	r, err := f.open(t).Drain(build)
	if err != nil || r.Left != 1 || !slices.Equal(f.names(t, "inbox"), []string{"d0"}) {
		t.Errorf("%v, %d left, %v remain; want the chain left", err, r.Left, f.names(t, "inbox"))
	}
}

func TestDrainRefusesAnEmptyOrOverlongBuildID(t *testing.T) {
	s := newFixture(t).open(t)
	for _, b := range []string{"", string(bytes.Repeat([]byte("b"), wire.MaxBuild+1))} {
		if _, err := s.Drain(b); err == nil {
			t.Errorf("a build ID of %d bytes was accepted", len(b))
		}
	}
}

func TestOpenRefusesASpoolThatIsNotAsInstalled(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(t *testing.T, f *fixture)
	}{
		{"an inbox without the sticky bit", func(t *testing.T, f *fixture) { chmod(t, f.path("inbox"), 0o730) }},
		{"an outbox sync may write", func(t *testing.T, f *fixture) { chmod(t, f.path("outbox"), 0o770) }},
		{"a state directory others may read", func(t *testing.T, f *fixture) { chmod(t, f.path("state"), 0o750) }},
		{"a base that is not 0755", func(t *testing.T, f *fixture) { chmod(t, f.base, 0o700) }},
		{"a base under a directory that others may write", func(t *testing.T, f *fixture) { chmod(t, filepath.Dir(f.base), 0o777) }},
		{"a root that is another uid", func(t *testing.T, f *fixture) { f.l.RootUID++ }},
		{"an inbox in another group", func(t *testing.T, f *fixture) { f.l.SyncGID++ }},
		{"an inbox that is a link", func(t *testing.T, f *fixture) {
			if err := os.Rename(f.path("inbox"), f.path("real")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(f.path("real"), f.path("inbox")); err != nil {
				t.Fatal(err)
			}
		}},
		{"a missing outbox", func(t *testing.T, f *fixture) {
			if err := os.Remove(f.path("outbox")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			c.mutate(t, f)
			if s, err := Open(f.base, f.l); !errors.Is(err, ErrLayout) {
				if err == nil {
					s.Close()
				}
				t.Errorf("Open gave %v, want ErrLayout", err)
			}
		})
	}
}
