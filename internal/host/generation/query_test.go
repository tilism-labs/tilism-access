package generation

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
)

func TestQueryLiveKRLAnswersEachKey(t *testing.T) {
	keys := [][]byte{line(1), line(2), line(3)}
	for _, row := range []struct {
		name    string
		live    bool
		exit    int
		skip    int
		want    []bool
		wantErr error
	}{
		{"every key ok and the exit 0", true, 0, 0, []bool{false, false, false}, nil},
		{"ok and REVOKED mixed", true, 1, 0, []bool{false, true, false}, nil},
		{"an exit that is neither 0 nor 1", true, 2, 0, nil, ErrKRL},
		{"an answer that omits a key", true, 1, 3, nil, ErrKRL},
		{"no generation is live", false, 1, 0, nil, ErrNoneLive},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newStore(t)
			if row.live {
				putLive(t, s, "g1")
			}
			scratch := t.TempDir()
			wantKRL := filepath.Join(s.dir, "gen", "g1", "revoked.krl")
			f := &runnertest.Fake{Script: func(c runner.Cmd) ([]byte, error) {
				if c.Name != "ssh-keygen" || c.Args[0] != "-Q" || c.Args[1] != "-f" || c.Args[2] != wantKRL {
					t.Errorf("ran %s %v; want ssh-keygen -Q -f %s", c.Name, c.Args, wantKRL)
				}
				var out []byte
				for i, p := range c.Args[3:] {
					if i+1 == row.skip {
						continue
					}
					got, err := os.ReadFile(p) //nolint:gosec // G304: a key file that the query under test wrote
					if err != nil {
						return nil, err
					}
					verdict := "ok"
					if row.exit == 1 && slices.Equal(got, keys[1]) {
						verdict = "REVOKED"
					}
					out = append(out, p+" ("+p+"): "+verdict+"\n"...)
				}
				if row.exit == 0 {
					return out, nil
				}
				return out, runnertest.Exit{Code: row.exit}
			}}
			got, err := s.QueryLiveKRL(t.Context(), f, scratch, keys)
			if !errors.Is(err, row.wantErr) || !slices.Equal(got, row.want) {
				t.Errorf("QueryLiveKRL = %v, %v; want %v, %v", got, err, row.want, row.wantErr)
			}
		})
	}
}
