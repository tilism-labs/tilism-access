package vm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrImageHash means that a guest image is not the file that the harness pins, so no guest boots from it.
var ErrImageHash = errors.New("vm: the guest image is not the pinned one")

const (
	// maxImage is the most bytes a download is read for; a server that sends more is not sending the pinned file.
	maxImage        = 2 << 30
	downloadTimeout = 15 * time.Minute
)

// Image is a guest's disk image: a qcow2 file that a cloud-init guest boots from, pinned by the SHA-256 of the file.
type Image struct {
	URL string
	// SHA256 is the lower-case hex SHA-256 of the file, which is checked against it before anything boots from it.
	SHA256 string
}

// ImageFor is the pinned image of the guest OS that make e2e-vm names, and an error for an OS the harness has none for.
// Ubuntu prunes old release directories, so a nightly that can't fetch the image is the sign to pin a newer one.
func ImageFor(name string) (Image, error) {
	switch name {
	case "debian-13":
		return Image{
			URL:    "https://cloud.debian.org/images/cloud/trixie/20261116-2664/debian-13-genericcloud-amd64-20261116-2664.qcow2",
			SHA256: "edd2b3fb9de8bc51b29ff8425716180c8f631f23f6b07f9e288a57bd18701116",
		}, nil
	case "ubuntu-24.04":
		return Image{
			URL:    "https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img",
			SHA256: "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94",
		}, nil
	}
	return Image{}, fmt.Errorf("vm: no guest image is pinned for the OS %q (make e2e-vm OS=debian-13 or OS=ubuntu-24.04)", name)
}

// CheckHash returns [ErrImageHash] unless the SHA-256 of the file at path is want, in lower-case hex. It stands between a
// cached or downloaded file and a boot, so a swapped or damaged file is refused whatever its source.
func CheckHash(path, want string) error {
	f, err := os.Open(path) //nolint:gosec // G304: the path is the caller's image path, which this function exists to check
	if err != nil {
		return fmt.Errorf("vm: %w", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("vm: hash %s: %w", path, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%w: %s has SHA-256 %s, and the pin is %s", ErrImageHash, path, got, want)
	}
	return nil
}

// Fetch returns the path of the image, checked against its pin. It looks for <sha256>.qcow2 in cacheDir first, then in dir,
// and downloads into dir only when neither has it. A file that is there with another hash is an error and is never
// replaced, so that a bad cache is noticed.
func (i Image) Fetch(ctx context.Context, cacheDir, dir string) (string, error) {
	name := i.SHA256 + ".qcow2"
	for _, d := range []string{cacheDir, dir} {
		path := filepath.Join(d, name)
		switch _, err := os.Stat(path); {
		case err == nil:
			return path, CheckHash(path, i.SHA256)
		case !errors.Is(err, os.ErrNotExist):
			return "", fmt.Errorf("vm: %w", err)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: the container that boots from the image runs as another account
		return "", fmt.Errorf("vm: %w", err)
	}
	path := filepath.Join(dir, name)
	if err := i.download(ctx, path); err != nil {
		return "", err
	}
	return path, nil
}

// download writes the image to path through a temporary file, and checks the hash before the rename, so a path that exists
// is always a whole, checked image.
func (i Image) download(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	if !strings.HasPrefix(i.URL, "https://") {
		return fmt.Errorf("vm: the image URL %q is not https", i.URL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, i.URL, http.NoBody)
	if err != nil {
		return fmt.Errorf("vm: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("vm: download %s: %w", i.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vm: download %s: %s", i.URL, resp.Status)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".download-*")
	if err != nil {
		return fmt.Errorf("vm: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := io.Copy(tmp, io.LimitReader(resp.Body, maxImage)); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("vm: download %s: %w", i.URL, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("vm: %w", err)
	}
	if err := CheckHash(tmp.Name(), i.SHA256); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("vm: %w", err)
	}
	return nil
}
