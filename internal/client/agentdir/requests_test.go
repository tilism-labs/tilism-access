package agentdir

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

const (
	requestTenant = "123e4567-e89b-42d3-a456-426614174000"
	idA           = "0123456789abcdef0123456789abcdef"
	idB           = "fedcba9876543210fedcba9876543210"
)

var requestNow = time.Unix(1_800_000_000, 0)

func requestDoc(t *testing.T, id string, ts int64) KeptRequest {
	t.Helper()
	raw, err := canon.Encode(&agentdoc.Request{
		Account: "root", Agent: "bot", Host: "web1", ID: id, Reason: "the nightly migration", Tenant: requestTenant, TS: uint64(ts), TTL: 900, //nolint:gosec // G115: a test clock after 1970
	})
	if err != nil {
		t.Fatal(err)
	}
	return KeptRequest{Payload: raw, Sig: []byte("-----BEGIN SSH SIGNATURE-----\nsig\n-----END SSH SIGNATURE-----\n")}
}

func base64Of(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func keep(dir, id string, k KeptRequest) error {
	return KeepRequest(dir, id, requestNow, func() (KeptRequest, error) { return k, nil })
}

func TestAKeptRequestLoadsAsItWasKept(t *testing.T) {
	dir := t.TempDir()
	want := requestDoc(t, idA, requestNow.Unix())
	if err := keep(dir, idA, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadRequest(dir, idA)
	if err != nil || !bytes.Equal(got.Payload, want.Payload) || !bytes.Equal(got.Sig, want.Sig) {
		t.Errorf("LoadRequest = %q, %q, %v, want the bytes that were kept", got.Payload, got.Sig, err)
	}
	if _, err := LoadRequest(dir, idB); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("LoadRequest of a request that is not kept = %v, want fs.ErrNotExist", err)
	}
}

func TestARecordThatCannotBeBelievedIsNeverLoadedNorSkipped(t *testing.T) {
	good := requestDoc(t, idA, requestNow.Unix())
	other := requestDoc(t, idB, requestNow.Unix())
	record := func(payload []byte, version string) string {
		return `{"payload":"` + base64Of(payload) + `","sig":"c2ln","version":` + version + `}`
	}
	tests := []struct {
		name string
		file string
	}{
		{"over its cap", strings.Repeat(" ", maxKeptFile+1)},
		{"not JSON", "not json"},
		{"a field that this version does not know", strings.Replace(record(good.Payload, "1"), `"version"`, `"extra":1,"version"`, 1)},
		{"data after the record", record(good.Payload, "1") + " {}"},
		{"another version", record(good.Payload, "2")},
		{"a document that is not a request", record([]byte(`{"a":1}`), "1")},
		{"the document of another ID", record(other.Payload, "1")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path, err := localstate.RequestFile(dir, idA)
			if err != nil {
				t.Fatal(err)
			}
			if err := localstate.WriteFile(path, []byte(tc.file)); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadRequest(dir, idA); err == nil {
				t.Error("LoadRequest accepted the record")
			}
			signed := false
			err = KeepRequest(dir, idB, requestNow, func() (KeptRequest, error) { signed = true; return other, nil })
			if err == nil || signed {
				t.Errorf("KeepRequest = %v after a call to sign: %v, want a refusal before sign", err, signed)
			}
		})
	}
}

func TestAnInvalidRequestIsNeverKept(t *testing.T) {
	tests := []struct {
		name string
		k    KeptRequest
	}{
		{"a document the format refuses", KeptRequest{Payload: []byte(`{"a":1}`), Sig: []byte("sig")}},
		{"the document of another ID", requestDoc(t, idB, requestNow.Unix())},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := keep(dir, idA, tc.k); err == nil {
				t.Error("KeepRequest kept it")
			}
			if entries, _ := os.ReadDir(filepath.Join(dir, "requests")); len(entries) != 0 {
				t.Errorf("the requests directory holds %d entries, want 0", len(entries))
			}
		})
	}
}
