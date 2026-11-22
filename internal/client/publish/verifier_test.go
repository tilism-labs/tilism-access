package publish

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

func TestTheVerifierOfACallChecksThroughTheAppsCallback(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	asked := 0
	check := func(armored, message []byte, namespace, keyLine string) int {
		asked++
		return signertest.Check(armored, message, namespace, keyLine)
	}
	paths := localstate.Paths{Owner: t.TempDir()}
	if _, err := (Publisher{}).verifier(signer.WithCallbacks(t.Context(), nil, check), paths); err != nil || asked != 2 {
		t.Errorf("verifier: got %v after %d checks, want a verifier after 2, the probe's", err, asked)
	}
	if _, err := os.Lstat(filepath.Join(paths.Owner, scratchDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a call made the scratch directory of ssh-keygen: %v", err)
	}
}
