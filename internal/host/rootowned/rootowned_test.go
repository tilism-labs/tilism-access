package rootowned

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
)

func asRoot(t *testing.T) {
	t.Helper()
	rootownedtest.Trust(t, map[int]bool{0: true, os.Getuid(): true})
}

type problemCase struct {
	name  string
	build func(t *testing.T, d string) (path, want string)
}

func file(t *testing.T, d string, mode os.FileMode) string {
	t.Helper()
	f := filepath.Join(d, "f")
	if err := os.WriteFile(f, nil, 0o644); err != nil { //nolint:gosec // G306: the mode is what the tests vary
		t.Fatal(err)
	}
	if err := os.Chmod(f, mode); err != nil {
		t.Fatal(err)
	}
	return f
}

func chmod(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func TestProblem(t *testing.T) {
	cases := []problemCase{
		{"an owned file nobody else can write passes", func(t *testing.T, d string) (string, string) {
			return file(t, d, 0o644), ""
		}},
		{"a missing leaf under a safe directory passes", func(t *testing.T, d string) (string, string) {
			return filepath.Join(d, "missing"), ""
		}},
		{"a name below a regular file is a missing leaf under a safe file", func(t *testing.T, d string) (string, string) {
			return filepath.Join(file(t, d, 0o644), "below"), ""
		}},
		{"a file below a directory of removable mounts, which root owns", func(t *testing.T, d string) (string, string) {
			mounts := removableMounts
			removableMounts = []string{d + "/"}
			t.Cleanup(func() { removableMounts = mounts })
			return file(t, d, 0o644), "udisks"
		}},
		{"a file owned by anyone but root", func(t *testing.T, d string) (string, string) {
			f := file(t, d, 0o644)
			rootownedtest.Trust(t, map[int]bool{os.Getuid() + 4242: true})
			return f, "not root"
		}},
		{"a world-writable file", func(t *testing.T, d string) (string, string) {
			f := file(t, d, 0o646)
			return f, f + " is world-writable"
		}},
		{"a group-writable directory above names the directory", func(t *testing.T, d string) (string, string) {
			f := file(t, d, 0o644)
			chmod(t, d, 0o775)
			return f, d + " is group-writable"
		}},
		{"a sticky world-writable directory has no allowance", func(t *testing.T, d string) (string, string) {
			f := file(t, d, 0o644)
			chmod(t, d, 0o777|os.ModeSticky)
			return f, d + " is world-writable"
		}},
		{"a symlink hop is followed to a world-writable target", func(t *testing.T, d string) (string, string) {
			target := filepath.Join(d, "target")
			if err := os.Mkdir(target, 0o777); err != nil { //nolint:gosec // G301: a world-writable target is the case under test
				t.Fatal(err)
			}
			chmod(t, target, 0o777)
			link := filepath.Join(d, "link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return link, target + " is world-writable"
		}},
		{"a symlink in a group-writable directory can be replaced", func(t *testing.T, d string) (string, string) {
			other := t.TempDir()
			chmod(t, other, 0o755)
			link := filepath.Join(d, "link")
			if err := os.Symlink(file(t, other, 0o644), link); err != nil {
				t.Fatal(err)
			}
			chmod(t, d, 0o775)
			return link, d + " is group-writable"
		}},
		{"a symbolic link loop", func(t *testing.T, d string) (string, string) {
			a, b := filepath.Join(d, "a"), filepath.Join(d, "b")
			if err := os.Symlink(b, a); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(a, b); err != nil {
				t.Fatal(err)
			}
			return a, "symbolic link loop"
		}},
		{"a directory that cannot be searched cannot be examined, so it is refused", func(t *testing.T, d string) (string, string) {
			f := file(t, d, 0o644)
			chmod(t, d, 0o000)
			t.Cleanup(func() { chmod(t, d, 0o755) })
			return f, "cannot be examined"
		}},
		{"a relative link target with dot-dot is resolved from the physical directory, not lexically", func(t *testing.T, d string) (string, string) {
			// d/hop -> real/deep, and d/hop/link -> ../bad/f. The kernel opens d/real/bad/f, while cleaning
			// d/hop/../bad/f lexically gives d/bad/f, which does not exist and so looks safe.
			deep, bad := filepath.Join(d, "real", "deep"), filepath.Join(d, "real", "bad")
			for _, p := range []string{filepath.Join(d, "real"), deep, bad} {
				if err := os.Mkdir(p, 0o755); err != nil { //nolint:gosec // G301: the tree is root's in the real world
					t.Fatal(err)
				}
			}
			chmod(t, bad, 0o777)
			if err := os.Symlink("real/deep", filepath.Join(d, "hop")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../bad/f", filepath.Join(deep, "link")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(d, "hop", "link"), bad + " is world-writable"
		}},
		{"a path on a remote filesystem", func(t *testing.T, d string) (string, string) {
			old := fsProblem
			t.Cleanup(func() { fsProblem = old })
			fsProblem = func(p string) string {
				if p == d {
					return "is on a fuse filesystem"
				}
				return old(p)
			}
			return file(t, d, 0o644), d + " is on a fuse filesystem"
		}},
		{"a directory whose ACL lets someone other than root write it", func(t *testing.T, d string) (string, string) {
			old := aclProblem
			t.Cleanup(func() { aclProblem = old })
			aclProblem = func(p string) string {
				if p == d {
					return "writable by uid 1001 through its ACL"
				}
				return old(p)
			}
			return file(t, d, 0o644), d + " is writable by uid 1001 through its ACL"
		}},
		{"a relative path", func(t *testing.T, d string) (string, string) {
			return "etc/passwd", "not an absolute, clean path"
		}},
		{"a path with a dot-dot element", func(t *testing.T, d string) (string, string) {
			return d + "/sub/../f", "not an absolute, clean path"
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			asRoot(t)
			d := t.TempDir()
			chmod(t, d, 0o755)
			path, want := c.build(t, d)
			got := Problem(path)
			if want == "" && got != "" || !strings.Contains(got, want) {
				t.Fatalf("Problem(%q) = %q, want %q", path, got, want)
			}
		})
	}
}

func TestAccountProblemJudgesOneAccount(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	other := Account{UID: uid + 1, GIDs: []int{gid + 1}}
	inGroup := Account{UID: uid + 1, GIDs: []int{gid}}
	mkdir := func(t *testing.T, p string, mode os.FileMode) {
		t.Helper()
		if err := os.Mkdir(p, 0o755); err != nil { //nolint:gosec // G301: the fixture's modes are what the test varies
			t.Fatal(err)
		}
		chmod(t, p, mode)
	}
	acl := func(t *testing.T, read func(p string) ([]aclEntry, error)) {
		old := aclOf
		t.Cleanup(func() { aclOf = old })
		aclOf = func(p string, _ func(string) ([]byte, error)) ([]aclEntry, error) { return read(p) }
	}
	for _, c := range []struct {
		name   string
		build  func(t *testing.T, d string) (Account, string)
		want   string
		unread bool
	}{
		{"a tree that only its owner can write is out of another account's reach", func(t *testing.T, d string) (Account, string) {
			mkdir(t, d+"/opt", 0o755)
			return other, "/opt/missing"
		}, "", false},
		{"an entry the account owns counts whatever its mode", func(t *testing.T, d string) (Account, string) {
			mkdir(t, d+"/opt", 0o555)
			return Account{UID: uid}, "/opt"
		}, "owned by the account", false},
		{"a directory that a group of the account can write counts", func(t *testing.T, d string) (Account, string) {
			mkdir(t, d+"/opt", 0o775)
			return inGroup, "/opt/run"
		}, "writable by a group of the account", false},
		{"an ACL that grants the account write counts", func(t *testing.T, d string) (Account, string) {
			acl(t, func(p string) ([]aclEntry, error) {
				if p == d {
					return []aclEntry{{who: aclUser, id: uid + 1, write: true}}, nil
				}
				return nil, nil
			})
			return Account{UID: uid + 1}, "/run"
		}, "through its ACL", false},
		{"an ACL that cannot be read counts, as an entry that cannot be examined", func(t *testing.T, d string) (Account, string) {
			acl(t, func(string) ([]aclEntry, error) { return nil, errors.New("no getfacl") })
			return Account{UID: uid + 1}, "/run"
		}, "no getfacl", true},
		{"a directory that cannot be searched counts, as an entry that cannot be examined", func(t *testing.T, d string) (Account, string) {
			mkdir(t, d+"/opt", 0o000)
			t.Cleanup(func() { chmod(t, d+"/opt", 0o755) })
			return other, "/opt/run"
		}, "cannot be examined", true},
		{"a name after dot-dot is judged by the directory that dot-dot reaches", func(t *testing.T, d string) (Account, string) {
			mkdir(t, d+"/tmp", 0o777|os.ModeSticky)
			mkdir(t, d+"/tmp/safe", 0o755)
			return other, "/tmp/safe/../job.sh"
		}, "/tmp is world-writable", false},
		{"a sticky directory keeps another owner's entry from the account", func(t *testing.T, d string) (Account, string) {
			mkdir(t, d+"/tmp", 0o777|os.ModeSticky)
			return other, file(t, d+"/tmp", 0o644)[len(d):]
		}, "", false},
		{"a name not there yet in a sticky directory counts", func(t *testing.T, d string) (Account, string) {
			mkdir(t, d+"/tmp", 0o777|os.ModeSticky)
			return other, "/tmp/job.sh"
		}, "/tmp is world-writable", false},
		{"an absolute link target is read below root", func(t *testing.T, d string) (Account, string) {
			mkdir(t, d+"/srv", 0o777)
			if err := os.Symlink("/srv/app", d+"/app"); err != nil {
				t.Fatal(err)
			}
			return other, "/app"
		}, "/srv is world-writable", false},
		{"a link target's dot-dot stays below root", func(t *testing.T, d string) (Account, string) {
			mkdir(t, d+"/srv", 0o777)
			if err := os.Symlink("../../srv/app", d+"/app"); err != nil {
				t.Fatal(err)
			}
			return other, "/app"
		}, "/srv is world-writable", false},
		{"a sticky directory at the end of the path counts, since a name can be added to it", func(t *testing.T, d string) (Account, string) {
			mkdir(t, d+"/tmp", 0o777|os.ModeSticky)
			return other, "/tmp"
		}, "/tmp is world-writable", false},
		{"a link in a sticky directory counts, since it may be the account's", func(t *testing.T, d string) (Account, string) {
			mkdir(t, d+"/tmp", 0o777|os.ModeSticky)
			file(t, d, 0o644)
			if err := os.Symlink("../f", d+"/tmp/link"); err != nil {
				t.Fatal(err)
			}
			return other, "/tmp/link"
		}, "/tmp is world-writable", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := t.TempDir()
			chmod(t, d, 0o755)
			a, start := c.build(t, d)
			got, unread := a.Problem(d, "", start)
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) || unread != c.unread {
				t.Fatalf("Problem(%q) = %q, unread %v; want %q, unread %v", start, got, unread, c.want, c.unread)
			}
		})
	}
	if got, _ := other.Problem("fixture", "", "/opt"); !strings.Contains(got, "not an absolute, clean path") {
		t.Errorf("Problem under a relative root = %q, want a refusal", got)
	}
}

func TestArgProblemLeavesOutAFileOfTheKernelsOwnFilesystems(t *testing.T) {
	d := t.TempDir()
	chmod(t, d, 0o755)
	if err := os.Mkdir(d+"/proc", 0o777); err != nil { //nolint:gosec // G301: an open directory is what the row needs
		t.Fatal(err)
	}
	chmod(t, d+"/proc", 0o777)
	f := file(t, d+"/proc", 0o666)
	old := kernelFS
	t.Cleanup(func() { kernelFS = old })
	kernelFS = func(p string) bool { return p == f }
	if got, _ := (Account{UID: os.Getuid() + 1}).ArgProblem(d, "", "/proc/f"); got != "" {
		t.Errorf("ArgProblem = %q, want a kernel file left out", got)
	}
}

type noOwner struct{ os.FileInfo }

func (noOwner) Sys() any { return nil }

func TestAnEntryWithoutOwnerInformationIsRefused(t *testing.T) {
	if why := unsafeEntry(noOwner{}); why == "" {
		t.Fatal("an entry with no owner information was accepted")
	}
	if v := (Account{UID: 1001}).judge("/x", noOwner{}); v.why == "" {
		t.Fatal("an entry with no owner information was out of an account's reach")
	}
}

func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}
