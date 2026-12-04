package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

func TestStatusEndsAtTheNotKnownStopAndErasesNothing(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism status --json`")
	if len(examples) < 2 {
		t.Fatal("the status --json section holds no not-known example before its last")
	}
	notKnownDoc := examples[len(examples)-2]
	readErr := fmt.Errorf("the head policy could not be followed: %w", coordinator.ErrNotKnown)
	for _, json := range []bool{false, true} {
		t.Run(fmt.Sprintf("json %v", json), func(t *testing.T) {
			var out bytes.Buffer
			c := statusCall(t, machine.Stored{machine.Owner: machine.Done}, &out, &out)
			c.Admin.Now = func() time.Time { return clockAt }
			wantOut := ""
			if json {
				c.flags = map[string][]string{"json": nil}
				wantOut = notKnownDoc
			}
			paths, err := localstate.Resolve(c.Machine.Getenv, "", "")
			if err != nil {
				t.Fatal(err)
			}
			before := treeOf(t, paths.Owner)
			if len(before) == 0 {
				t.Fatal("the test's owner state directory holds no file, so the row could not see an erase")
			}
			err = statusWith(t.Context(), c, func(context.Context, *Call) (publish.Status, error) { return publish.Status{}, readErr })
			line := "--confirm-tenant " + testAccount.Tenant
			if code := exitCode(err, false); code != ExitFailed || out.String() != wantOut || !coordinator.NotKnown(err) || !strings.Contains(errText(err), line) {
				t.Errorf("status = %d (%v), stdout %q, want exit 1, stdout %q and the not-known line with %q", code, err, out.String(), wantOut, line)
			}
			if after := treeOf(t, paths.Owner); !maps.Equal(before, after) {
				t.Errorf("the owner state directory changed at the not-known stop: %d files before, %d after", len(before), len(after))
			}
		})
	}
}

// treeOf treats a dir that is gone as an empty tree, so that a run that erased the whole state fails on its row's comparison
// and not on the walk.
func treeOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return files
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test's own owner state
		files[path] = string(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
