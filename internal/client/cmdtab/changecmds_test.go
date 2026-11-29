package cmdtab

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func TestChangeCancelTakesOnlyItsOwnID(t *testing.T) {
	entry := func(object string) *commonv1.Entry {
		return &commonv1.Entry{Object: []byte(object), Sigs: [][]byte{[]byte("a signature")}}
	}
	kept := changes.Change{Pair: &ownerv1.PublishPolicyRequest{Policy: entry("a policy"), Keylist: entry("its key list")}, Refused: changes.RefusedFinal}
	id := kept.ID()
	other := "c-" + strings.Repeat("ab", 16)
	tests := []struct {
		name string
		args []string
		keep bool
		code int
		says string
		gone bool
	}{
		{"change cancel of the kept pair of a device that has published no head", []string{"change", "cancel", id}, true, ExitDone, "Cancelled change " + id, true},
		{"deny of the kept change", []string{"deny", id}, true, ExitDone, "Cancelled change " + id, true},
		{"change cancel of another change's ID", []string{"change", "cancel", other}, true, ExitFailed, "another change waits on this device, and its ID is " + id, false},
		{"deny of another change's ID", []string{"deny", other}, true, ExitFailed, "another change waits on this device", false},
		{"change cancel with nothing kept", []string{"change", "cancel", id}, false, ExitFailed, "no change waits on this device", true},
		{"change cancel of a request's ID", []string{"change", "cancel", "r-" + id[2:]}, true, ExitUsage, "a change's ID is c-", false},
		{"change cancel with no ID", []string{"change", "cancel"}, true, ExitUsage, "change cancel takes 1 change ID", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			owner := filepath.Join(dir, "tilism", "owner")
			if err := keys.Save(owner, keys.State{Keys: []keys.Key{{Label: "laptop", Pub: publicKeyLine(t), Storage: "device", Kind: "device"}}}); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(owner, localstate.PendingPublishFile)
			if tc.keep {
				raw, err := changes.Encode(t.Context(), kept)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			code := Dispatch(t.Context(), Commands(), env, tc.args)
			if _, statErr := os.Stat(file); code != tc.code || !strings.Contains(out.String()+errOut.String(), tc.says) || errors.Is(statErr, os.ErrNotExist) != tc.gone {
				t.Errorf("%q = %d with stdout %q and stderr %q, and the file is gone = %v, want %d, %q and gone = %v", tc.args, code, out.String(), errOut.String(), errors.Is(statErr, os.ErrNotExist), tc.code, tc.says, tc.gone)
			}
		})
	}
}

func TestChangeImportTakesOneFile(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
		says string
	}{
		{"no file", []string{"change", "import"}, ExitUsage, "change import takes 1 file"},
		{"2 files", []string{"change", "import", "a.json", "b.json"}, ExitUsage, "change import takes 1 file"},
		{"1 file", []string{"change", "import", "a.json"}, ExitFailed, "this machine has no admin keys"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != tc.code || !strings.Contains(errOut.String(), tc.says) || out.Len() != 0 {
				t.Errorf("%q = %d, stdout %q and stderr %q, want %d, no stdout and %q", tc.args, code, out.String(), errOut.String(), tc.code, tc.says)
			}
		})
	}
}

func TestAPublishThatKeptAChangeExits4(t *testing.T) {
	other := errors.New("the coordination service is down")
	tests := []struct {
		name string
		err  error
		code int
	}{
		{"a change that waits", fmt.Errorf("c-0123456789abcdef0123456789abcdef: %w", publish.ErrChangeWaits), ExitWaiting},
		{"another error", other, ExitFailed},
		{"no error", nil, ExitDone},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := waitingExit(tc.err)
			if code := exitCode(err, false); code != tc.code || (tc.code == ExitWaiting && errText(err) != "") {
				t.Errorf("waitingExit(%v) exits %d with the message %q, want %d and no message for exit 4", tc.err, code, errText(err), tc.code)
			}
		})
	}
}
