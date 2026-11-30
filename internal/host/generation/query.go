package generation

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
)

// QueryLiveKRL asks the live generation's key revocation list, with 1 `ssh-keygen -Q`, whether it revokes each of keys,
// and returns the answers in the order of keys. scratch must be outside the store, since a query writes nowhere in the
// live generation. A key is never reported as not revoked unless ssh-keygen said so.
func (s *Store) QueryLiveKRL(ctx context.Context, run Runner, scratch string, keys [][]byte) ([]bool, error) {
	if len(keys) == 0 || len(keys) > runner.MaxKRLQuery {
		return nil, fmt.Errorf("generation: a KRL query takes 1 to %d keys, not %d", runner.MaxKRLQuery, len(keys))
	}
	live, err := s.Live()
	if err != nil {
		return nil, err
	}
	if live == "" {
		return nil, fmt.Errorf("%w: no KRL to query", ErrNoneLive)
	}
	args := []string{"-Q", "-f", filepath.Join(s.dir, genDir, live, render.KRLFile)}
	paths := make([]string, len(keys))
	for i, k := range keys {
		paths[i] = filepath.Join(scratch, strconv.Itoa(i))
		if err := run.WriteFile(paths[i], k, 0o600); err != nil {
			return nil, fmt.Errorf("generation: %w", err)
		}
	}
	out, err := combined(ctx, run, "ssh-keygen", append(args, paths...)...)
	said, err := verdicts(out, err)
	if err != nil {
		return nil, err
	}
	revoked := make([]bool, len(keys))
	for i, p := range paths {
		verdict, ok := said[p]
		if !ok {
			return nil, fmt.Errorf("%w: the list gave no verdict for key %d of %d", ErrKRL, i+1, len(keys))
		}
		revoked[i] = verdict == "REVOKED"
	}
	return revoked, nil
}

// verdicts maps each file's path to what `ssh-keygen -Q` said of it, `ok` or `REVOKED`, and an exit other than 0 or 1 is a
// list it could not read. The paths hold no space, since the store's path is 1 word of a config line, so the first " ("
// ends the file's name.
func verdicts(out []byte, err error) (map[string]string, error) {
	if code, exited := runner.ExitCode(err); err != nil && (!exited || code != 1) {
		return nil, failure(ErrKRL, "ask the list about its keys", out, err)
	}
	said := map[string]string{}
	for line := range strings.SplitSeq(string(out), "\n") {
		for _, verdict := range []string{"ok", "REVOKED"} {
			if head, found := strings.CutSuffix(line, ": "+verdict); found {
				file, _, _ := strings.Cut(head, " (")
				said[file] = verdict
			}
		}
	}
	return said, nil
}
