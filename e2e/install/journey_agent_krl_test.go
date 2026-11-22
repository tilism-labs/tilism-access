//go:build unix

package install

import (
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/e2e/lab"
)

func TestKRLVerdictAcceptsOnlyTheAnswersOfAKRLCheck(t *testing.T) {
	for name, row := range map[string]struct {
		res         lab.Result
		revoked     bool
		wantErrWith string
	}{
		"exit 1 and REVOKED, a key that the KRL holds": {res: lab.Result{Exit: 1, Stdout: []byte("/root/k.pub: REVOKED\n")}, revoked: true},
		"exit 0, a key that the KRL does not hold":     {res: lab.Result{Exit: 0, Stdout: []byte("/root/k.pub: ok\n")}},
		"exit 255, a key file that could not be loaded": {
			res:         lab.Result{Exit: 255, Stderr: []byte("Cannot load public key /tmp/k.pub: No such file or directory\n")},
			wantErrWith: "exited 255 and said \"Cannot load public key /tmp/k.pub",
		},
		"exit 1 without REVOKED": {res: lab.Result{Exit: 1, Stderr: []byte("usage: ssh-keygen\n")}, wantErrWith: "exited 1 and said"},
	} {
		revoked, err := krlVerdict(row.res)
		switch {
		case row.wantErrWith == "" && err != nil:
			t.Errorf("%s: got the error %v", name, err)
		case row.wantErrWith != "" && (err == nil || !strings.Contains(err.Error(), row.wantErrWith)):
			t.Errorf("%s: got %v, want an error with %q", name, err, row.wantErrWith)
		case revoked != row.revoked:
			t.Errorf("%s: revoked = %v, want %v", name, revoked, row.revoked)
		}
	}
}
