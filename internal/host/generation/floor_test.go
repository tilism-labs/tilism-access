package generation

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
)

func TestAHostWhoseSSHKeygenCannotListAListIsRefusedAsUnsupported(t *testing.T) {
	says := func(flag, out string, err error) func(runner.Cmd, []byte, error) ([]byte, error) {
		return func(c runner.Cmd, o []byte, e error) ([]byte, error) {
			if c.Name == "ssh-keygen" && slices.Contains(c.Args[:2], flag) {
				return []byte(out), err
			}
			return o, e
		}
	}
	for _, tc := range []struct {
		name    string
		worsen  func(runner.Cmd, []byte, error) ([]byte, error)
		gone    bool
		refused bool
		tool    bool
	}{
		{"a tool that lists the list", nil, false, false, false},
		{"a tool that cannot list", says("-l", "unknown option", runnertest.Exit{Code: 255}), false, true, true},
		{"OpenSSH 8.2, which exits 0 and lists nothing", says("-l", "", nil), false, true, true},
		{"a tool that cannot build the empty list", says("-k", "no spec", runnertest.Exit{Code: 255}), false, true, true},
		{"a scratch directory that is not there", nil, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			w := working()
			w.worsen = tc.worsen
			dir := s.dir
			if tc.gone {
				dir = filepath.Join(s.dir, "gone")
			}
			before := names(t, s.dir)
			err := RequireKRLListing(t.Context(), w.fake(), dir)
			if (err != nil) != tc.refused || errors.Is(err, ErrNoKRLListing) != tc.tool || errors.Is(err, ErrKRL) {
				t.Errorf("RequireKRLListing = %v, want refused %v, as an unsupported host %v, and not as a bad document", err, tc.refused, tc.tool)
			}
			if after := names(t, s.dir); !slices.Equal(before, after) {
				t.Errorf("the directory held %v and holds %v: the check must leave no file of its own", before, after)
			}
		})
	}
}
