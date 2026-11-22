// Package testrelease builds a signed linux-amd64 release directory for the tests that install it on a host, with the
// signer's key pinned in place of the release key through the go tool's overlay. It is test support, and no shipped file
// may import it.
package testrelease

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/release"
	"github.com/tilism-labs/tilism-access/packaging"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func Target() release.Target { return release.Target{GOOS: "linux", GOARCH: "amd64"} }

type Options struct {
	// Signer signs SHA256SUMS. Its public key is the one that the binaries pin and release.pub holds.
	Signer ssh.Signer
	// BuildNote is stored in the binaries' ELF build note, so 2 builds with different notes differ in bytes and in
	// nothing else. It is empty for a build that needs no twin.
	BuildNote string
}

const (
	buildTimeout   = 10 * time.Minute
	maxChildOutput = 8 << 10
	maxNote        = 32

	pubName = "release.pub"
)

type file struct {
	body []byte
	mode os.FileMode
}

var packagingFiles = []struct {
	dir, name string
	mode      os.FileMode
}{
	{"", "install.sh", 0o755},
	{"", "uninstall.sh", 0o755},
	{"linux", "tlmaccess-syncd.sysvinit", 0o755},
	{"cron", "tilism-access.cron", 0o644},
}

// Build writes a release to dir, which must be empty or not yet exist. The binaries are built for [Target] with
// CGO_ENABLED=0 from the module that the working directory is in.
func Build(ctx context.Context, dir string, o Options) error {
	if o.Signer == nil {
		return errors.New("testrelease: no signer")
	}
	if len(o.BuildNote) > maxNote {
		return fmt.Errorf("testrelease: the build note is over %d bytes", maxNote)
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("testrelease: %w", err)
	}
	if err := makeEmptyDir(dir); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, buildTimeout)
	defer cancel()
	root, err := moduleRoot(ctx)
	if err != nil {
		return err
	}
	pub := ssh.MarshalAuthorizedKey(o.Signer.PublicKey())
	overlay, err := writeOverlay(root, pub)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(filepath.Dir(overlay)) }()

	files := map[string]file{}
	if err := buildBinaries(ctx, root, dir, overlay, o.BuildNote, files); err != nil {
		return err
	}
	for _, src := range packagingFiles {
		body, err := os.ReadFile(filepath.Join(root, "packaging", src.dir, src.name)) //nolint:gosec // G304: both are literals
		if err != nil {
			return fmt.Errorf("testrelease: %w", err)
		}
		files[src.name] = file{body, src.mode}
	}
	units, err := fs.ReadDir(packaging.Units(), ".")
	if err != nil {
		return fmt.Errorf("testrelease: %w", err)
	}
	for _, u := range units {
		body, err := fs.ReadFile(packaging.Units(), u.Name())
		if err != nil {
			return fmt.Errorf("testrelease: %w", err)
		}
		files[u.Name()] = file{body, 0o644}
	}
	return write(dir, files, pub, o.Signer)
}

// BuildTilism writes the tilism CLI to out, which must not exist yet, built for [Target] from the working directory's
// module with signer's public key pinned in place of the release key.
func BuildTilism(ctx context.Context, out string, signer ssh.Signer) error {
	if signer == nil {
		return errors.New("testrelease: no signer")
	}
	out, err := filepath.Abs(out)
	if err != nil {
		return fmt.Errorf("testrelease: %w", err)
	}
	switch _, err := os.Lstat(out); {
	case err == nil:
		return fmt.Errorf("testrelease: %s exists, and the tilism binary goes only where nothing is", out)
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("testrelease: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, buildTimeout)
	defer cancel()
	root, err := moduleRoot(ctx)
	if err != nil {
		return err
	}
	overlay, err := writeOverlay(root, ssh.MarshalAuthorizedKey(signer.PublicKey()))
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(filepath.Dir(overlay)) }()
	_, err = goTool(ctx, root, "build", "-overlay", overlay, "-buildvcs=false", "-o", out, "./cmd/tilism")
	return err
}

func buildBinaries(ctx context.Context, root, dir, overlay, note string, files map[string]file) error {
	for _, cmd := range []string{"tlmaccess-apply", "tlmaccess-syncd", "tlmaccess-ca"} {
		name := cmd + "-" + Target().String()
		// -s -w make a binary smaller, which a scratch VM receives inside its first-boot data.
		ldflags := "-ldflags=-s -w"
		if note != "" {
			ldflags += " -B=0x" + hex.EncodeToString([]byte(note))
		}
		args := []string{"build", "-overlay", overlay, "-buildvcs=false", ldflags, "-o", filepath.Join(dir, name), "./cmd/" + cmd}
		if _, err := goTool(ctx, root, args...); err != nil {
			return err
		}
		body, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: dir is the caller's and name is built from literals
		if err != nil {
			return fmt.Errorf("testrelease: %w", err)
		}
		files[name] = file{body, 0o755}
	}
	return nil
}

// makeEmptyDir makes dir if it is missing, and refuses a dir that holds anything, so that no stray file is listed in a
// release.
func makeEmptyDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: another account reads a release directory
		return fmt.Errorf("testrelease: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("testrelease: %w", err)
	}
	if len(entries) != 0 {
		return fmt.Errorf("testrelease: %s is not empty", dir)
	}
	return nil
}

func write(dir string, files map[string]file, pub []byte, signer ssh.Signer) error {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	var sums strings.Builder
	for _, name := range names {
		f := files[name]
		if err := os.WriteFile(filepath.Join(dir, name), f.body, f.mode); err != nil {
			return fmt.Errorf("testrelease: %w", err)
		}
		sum := sha256.Sum256(f.body)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	}
	sig, err := sshsig.Sign(signer, release.Namespace, []byte(sums.String()))
	if err != nil {
		return fmt.Errorf("testrelease: %w", err)
	}
	for name, body := range map[string][]byte{release.SumsName: []byte(sums.String()), release.SigName: sig, pubName: pub} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil { //nolint:gosec // G306: a release's own files are readable
			return fmt.Errorf("testrelease: %w", err)
		}
	}
	return nil
}

func moduleRoot(ctx context.Context) (string, error) {
	out, err := goTool(ctx, "", "list", "-m", "-f", "{{.Dir}}")
	if err != nil {
		return "", err
	}
	root := strings.TrimSpace(out)
	if root == "" || strings.Contains(root, "\n") {
		return "", fmt.Errorf("testrelease: go list -m named no single module directory: %q", root)
	}
	return root, nil
}

// writeOverlay writes pub and a go overlay file that replaces the module's packaging/release.pub with it, in a new
// directory, and returns the overlay's path. The caller removes the overlay's directory.
func writeOverlay(root string, pub []byte) (string, error) {
	tmp, err := os.MkdirTemp("", "testrelease-")
	if err != nil {
		return "", fmt.Errorf("testrelease: %w", err)
	}
	keyFile := filepath.Join(tmp, pubName)
	doc, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(root, "packaging", pubName): keyFile}})
	if err != nil {
		_ = os.RemoveAll(tmp)
		return "", fmt.Errorf("testrelease: %w", err)
	}
	overlay := filepath.Join(tmp, "overlay.json")
	for path, body := range map[string][]byte{keyFile: pub, overlay: doc} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			_ = os.RemoveAll(tmp)
			return "", fmt.Errorf("testrelease: %w", err)
		}
	}
	return overlay, nil
}

// goEnv is the environment of a go tool run: the few variables that the tool and the build image's caches need, and the
// target. Nothing else of the caller's reaches the child.
func goEnv() []string {
	t := Target()
	env := []string{"CGO_ENABLED=0", "GOOS=" + t.GOOS, "GOARCH=" + t.GOARCH}
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "GOCACHE", "GOMODCACHE", "GOPATH", "GOFLAGS", "GOPROXY", "GOTOOLCHAIN", "GOENV"} {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	return env
}

// goTool runs the go tool in dir with the environment of [goEnv] until ctx ends, and returns its standard output. A
// failure carries the first [maxChildOutput] bytes of stderr.
func goTool(ctx context.Context, dir string, args ...string) (string, error) {
	var stdout, stderr limited
	cmd := exec.CommandContext(ctx, "go", args...) //nolint:gosec // G204: the arguments are literals and paths that this package made
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, goEnv(), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("testrelease: go %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(stderr.b))
	}
	return string(stdout.b), nil
}

type limited struct{ b []byte }

func (l *limited) Write(p []byte) (int, error) {
	if room := maxChildOutput - len(l.b); room > 0 {
		l.b = append(l.b, p[:min(room, len(p))]...)
	}
	return len(p), nil
}
