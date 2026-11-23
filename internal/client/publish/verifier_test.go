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

func TestFollowHeadInACallProbesTheAppsCheckOnce(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	s := w.state(t)
	read, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, s)
	if err != nil {
		t.Fatal(err)
	}
	probes := 0
	check := func(armored, message []byte, namespace, keyLine string) int {
		if namespace == "tilism-probe" {
			probes++
		}
		return signertest.Check(armored, message, namespace, keyLine)
	}
	ctx := signer.WithCallbacks(t.Context(), nil, check)
	if _, v, err := (Publisher{Admin: w.admin}).FollowHead(ctx, w.paths, w.co.service, &s, read.Read); err != nil || v == nil || probes != 2 {
		t.Errorf("FollowHead: verifier %v, error %v, after %d probe questions; want a verifier after 2, 1 probe's", v, err, probes)
	}
}
