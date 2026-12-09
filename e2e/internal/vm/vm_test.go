package vm

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFetchRefusesACachedImageWhoseHashDiffers(t *testing.T) {
	sum := sha256.Sum256(make([]byte, 1024))
	for _, c := range []struct {
		name    string
		content byte
		wantErr error
	}{
		{"a file that has the pinned hash", 0, nil},
		{"a file under the pinned name with another hash", 1, ErrImageHash},
	} {
		t.Run(c.name, func(t *testing.T) {
			img := Image{SHA256: hex.EncodeToString(sum[:])}
			cache := t.TempDir()
			path := filepath.Join(cache, img.SHA256+".qcow2")
			content := make([]byte, 1024)
			content[0] = c.content
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := img.Fetch(t.Context(), cache, t.TempDir())
			if !errors.Is(err, c.wantErr) || (err == nil && got != path) {
				t.Errorf("Fetch = %q, %v; want the cached path and error %v", got, err, c.wantErr)
			}
		})
	}
}

func TestFetchRefusesADownloadWhoseHashDiffers(t *testing.T) {
	served := make([]byte, 1024)
	sum := sha256.Sum256(served)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(served) }))
	t.Cleanup(srv.Close)
	old := http.DefaultClient
	http.DefaultClient = srv.Client()
	t.Cleanup(func() { http.DefaultClient = old })

	for _, c := range []struct {
		name    string
		pin     string
		wantErr error
	}{
		{"a download that has the pinned hash", hex.EncodeToString(sum[:]), nil},
		{"a download with another hash", strings.Repeat("0", 64), ErrImageHash},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			path, err := Image{URL: srv.URL + "/image.qcow2", SHA256: c.pin}.Fetch(t.Context(), t.TempDir(), dir)
			_, statErr := os.Stat(filepath.Join(dir, c.pin+".qcow2"))
			if !errors.Is(err, c.wantErr) || (c.wantErr == nil) != (statErr == nil) || (err == nil && path != filepath.Join(dir, c.pin+".qcow2")) {
				t.Errorf("Fetch = %q, %v and the file is present: %t; want error %v and a file only for the pinned hash", path, err, statErr == nil, c.wantErr)
			}
		})
	}
}
