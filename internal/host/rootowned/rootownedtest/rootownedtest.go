// Package rootownedtest lets a test stand its own uid in for root's. It must never be linked into a shipped binary,
// so only _test.go files import it.
package rootownedtest

import (
	"fmt"
	"os"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned/internal/seam"
)

type T interface {
	Helper()
	Cleanup(func())
}

// Trust makes exactly these uids count as root's for the test, and restores them after. No group is ever trusted.
func Trust(t T, uids map[int]bool) {
	t.Helper()
	old := seam.UIDs
	seam.UIDs = uids
	t.Cleanup(func() { seam.UIDs = old })
}

func TrustMain(uids map[int]bool) { seam.UIDs = uids }

// OtherUID is a uid for a made-up account: it is neither root's nor the test user's, and OtherUID()+1 is not either. A
// fixed uid such as 1001 could equal the test user's, which a test that trusts it as root's would treat as root.
func OtherUID() int { return os.Getuid() + 1000 }

func OtherGID() int { return os.Getgid() + 1000 }

// UseFixtureRoot makes the test user's uid count as root's and points TMPDIR at the first place whose whole chain
// passes problem, for a TestMain whose fixtures go through rootowned, which refuses /tmp. It returns the cleanup to
// defer, and an error when no place is trusted, which the caller should treat as fatal rather than skip.
func UseFixtureRoot(problem func(string) string) (cleanup func(), err error) {
	TrustMain(map[int]bool{0: true, os.Getuid(): true})
	var tried []string
	// The package dir comes before the user cache, because as root the cache is under /root, a home directory that
	// an unprivileged user's fixtures should not share.
	cands := []string{os.Getenv("TLMACCESS_TEST_SCRATCH"), os.Getenv("TMPDIR")}
	if w, e := os.Getwd(); e == nil {
		cands = append(cands, w)
	}
	if c, e := os.UserCacheDir(); e == nil && os.MkdirAll(c, 0o700) == nil {
		cands = append(cands, c)
	}
	for _, base := range cands {
		if base == "" {
			continue
		}
		if why := problem(base); why != "" {
			tried = append(tried, why)
			continue
		}
		dir, e := os.MkdirTemp(base, "tilism-fixtures-")
		if e != nil {
			tried = append(tried, e.Error())
			continue
		}
		old, had := os.LookupEnv("TMPDIR")
		if e := os.Setenv("TMPDIR", dir); e != nil {
			_ = os.RemoveAll(dir) //nolint:gosec // G703: dir was made by MkdirTemp just above
			tried = append(tried, e.Error())
			continue
		}
		return func() {
			_ = os.RemoveAll(dir) //nolint:gosec // G703: dir was made by MkdirTemp just above
			if had {
				_ = os.Setenv("TMPDIR", old)
			} else {
				_ = os.Unsetenv("TMPDIR")
			}
		}, nil
	}
	return func() {}, fmt.Errorf("no trusted place for test fixtures (rootowned refuses /tmp): %s", strings.Join(tried, "; "))
}
