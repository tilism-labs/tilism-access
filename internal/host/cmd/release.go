//go:build unix

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/release"
)

// errNoState is a verify-release on a host that was never installed. The verb looks for state first because
// Env.Verifier would make state/ for its scratch directory.
var errNoState = errors.New("this server has no Tilism Access state, so there is nothing to upgrade; a first install is checked by tilism host add before upload")

type verified struct {
	Files  []string `bundle:"files"`
	Target string   `bundle:"target"`
	V      uint64   `bundle:"v"`
}

// verifyRelease checks the directory args names as a release against Env.ReleaseKey and no other key, so that a
// tampered release cannot vouch for itself: the release.pub it may carry is never opened.
func verifyRelease(ctx context.Context, e Env, args []string) error {
	if len(args) != 1 {
		return errUsage
	}
	keys, err := release.Keys(e.ReleaseKey)
	if err != nil {
		return fmt.Errorf("the release key in this binary: %w", err)
	}
	if _, err := os.Lstat(e.Paths.State()); errors.Is(err, fs.ErrNotExist) {
		return errNoState
	}
	v, done, err := e.Verifier(ctx)
	if err != nil {
		return err
	}
	defer done()
	target := release.Target{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}
	rel, err := release.Verify(ctx, v, keys, args[0], target, rootAlone)
	if err != nil {
		return err
	}
	names := make([]string, len(rel.Files))
	for i, f := range rel.Files {
		names[i] = f.Name
	}
	return answer(e, &verified{Files: names, Target: target.String(), V: outputVersion})
}

// rootAlone refuses the directory and each file that someone other than root could replace. It is [rootowned.Replaceable]
// and not [rootowned.Problem], which also walks the ancestors and refuses a sticky /tmp, where `mktemp -d` makes the
// directory.
func rootAlone(fi fs.FileInfo) string {
	if rootowned.Replaceable(fi) {
		return "is not root-owned, or is writable by its group or others"
	}
	return ""
}
