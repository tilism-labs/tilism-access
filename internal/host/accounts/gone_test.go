package accounts

import (
	"slices"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
)

func TestGoneNamesTheCreatedAccountsThatALocalHostLacksAndKeepsThoseThatADirectorySourceMayHold(t *testing.T) {
	apiOnly := answers(map[string]string{"getent passwd api": "api:x:1002:1002::/home/api:/bin/bash\n"}) //nolint:gosec // G101: the fake's answer, whose passwd entry holds no password
	for _, row := range []struct {
		name       string
		nsswitch   string
		answer     func(runner.Cmd) ([]byte, error)
		gone       []string
		unread     []string
		wantErr    bool
		wantNoLook bool
	}{
		{name: "1 of 2 accounts is gone", nsswitch: "passwd: files\n", answer: apiOnly, gone: []string{"web"}},
		{name: "an account that a directory source may hold is unread and not gone", nsswitch: "passwd: files sss\n", answer: apiOnly, unread: []string{"web"}},
		{name: "a lookup that fails", nsswitch: "passwd: files\n", answer: func(runner.Cmd) ([]byte, error) { return nil, runnertest.Exit{Code: 1} }, wantErr: true, wantNoLook: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed()
			f.Script = row.answer
			env := newEnv(t, f, f, t.TempDir())
			env.Host = fstest.MapFS{"etc/nsswitch.conf": {Data: []byte(row.nsswitch)}}
			gone, unread, err := env.Gone(t.Context(), Record{Created: []string{"web", "api"}})
			if (err != nil) != row.wantErr || !row.wantNoLook && (!slices.Equal(gone, row.gone) || !slices.Equal(unread, row.unread)) {
				t.Errorf("Gone = %v, %v, %v; want gone %v, unread %v and an error: %v", gone, unread, err, row.gone, row.unread, row.wantErr)
			}
		})
	}
}
