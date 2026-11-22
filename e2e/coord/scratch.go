package coord

import (
	"fmt"
	"os"
	"testing"
)

const scratchPattern = "coord-scratch-*"

// scratchDir is Options.Scratch, or else a new 0700 directory that t.Cleanup removes. The test's own temporary directory
// is no choice, because /tmp is writable by others and the coordinator refuses a scratch directory under such an
// ancestor.
func scratchDir(t testing.TB, o Options) (string, error) {
	if o.Scratch != "" {
		return o.Scratch, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("the working directory, which holds the default scratch directory: %w", err)
	}
	dir, err := os.MkdirTemp(wd, scratchPattern) //nolint:usetesting // t.TempDir is under TMPDIR, which is /tmp in CI and which the coordinator refuses
	if err != nil {
		return "", fmt.Errorf("make the default scratch directory in %s (Options.Scratch names another): %w", wd, err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("coord: remove the scratch directory: %v", err)
		}
	})
	return dir, nil
}
