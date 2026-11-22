package agentdir

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

const aliasWeb = "deploy.web1"

func askDoc(t *testing.T) KeptAsk {
	t.Helper()
	raw, err := canon.Encode(&agentdoc.Ask{
		Account: "deploy", Agent: "bot", Host: "web1", ID: idA, Tenant: requestTenant, TS: uint64(requestNow.Unix()), TTL: 900, //nolint:gosec // G115: a test clock after 1970
	})
	if err != nil {
		t.Fatal(err)
	}
	return KeptAsk{Payload: raw, Sig: []byte("-----BEGIN SSH SIGNATURE-----\nsig\n-----END SSH SIGNATURE-----\n")}
}

func TestAKeptAskLoadsAsItWasKept(t *testing.T) {
	dir := t.TempDir()
	want := askDoc(t)
	if err := KeepAsk(dir, aliasWeb, want); err != nil {
		t.Fatal(err)
	}
	got, ask, err := LoadAsk(dir, aliasWeb)
	if err != nil || !bytes.Equal(got.Payload, want.Payload) || !bytes.Equal(got.Sig, want.Sig) || ask.ID != idA {
		t.Errorf("LoadAsk = %q, %q, %+v, %v, want the bytes that were kept", got.Payload, got.Sig, ask, err)
	}
	for range 2 {
		if err := DropAsk(dir, aliasWeb); err != nil {
			t.Errorf("DropAsk = %v, want none, whether or not an ask was kept", err)
		}
	}
	if _, _, err := LoadAsk(dir, aliasWeb); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("LoadAsk of a dropped ask = %v, want fs.ErrNotExist", err)
	}
}

func TestADocumentThatIsNoAskIsNeverKeptNorLoaded(t *testing.T) {
	dir := t.TempDir()
	if err := KeepAsk(dir, aliasWeb, KeptAsk{Payload: []byte(`{"a":1}`), Sig: []byte("sig")}); err == nil {
		t.Error("KeepAsk kept a document that is no ask")
	}
	path, err := localstate.RoutineAskFile(dir, aliasWeb)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the refusal left %s (%v)", path, err)
	}
	request := requestDoc(t, idA, requestNow.Unix())
	if err := localstate.WriteFile(path, []byte(`{"payload":"`+base64Of(request.Payload)+`","sig":"c2ln","version":1}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadAsk(dir, aliasWeb); err == nil {
		t.Error("LoadAsk accepted a request as an ask")
	}
}
