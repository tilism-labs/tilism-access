package e2evm

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/e2e/drive"
	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/internal/testrelease"
	"github.com/tilism-labs/tilism-access/e2e/internal/vm"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/packaging"
)

var (
	guestOS    = flag.String("e2e-vm.os", "", "the guest OS to boot, as make e2e-vm passes it: debian-13 or ubuntu-24.04")
	fixtureDir = flag.String("e2e-vm.fixture", "", "directory that e2e/install/mkfixture wrote, with the release to install")
	imageDir   = flag.String("e2e-vm.images", "/var/lib/tla-ci/os-images", "directory that holds the pinned guest images, named <sha256>.qcow2")
)

const (
	applyBin   = packaging.LinuxSbin + "/tlmaccess-apply"
	releaseDir = "/var/tmp/tilism-release"

	bootBudget     = 15 * time.Minute
	commandTimeout = 3 * time.Minute
)

var sharedLab = sync.OnceValues(func() (*lab.Lab, error) {
	l, err := vm.NewLab()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	return l, l.Sweep(ctx)
})

// sharedImage is the pinned guest OS image, checked against its SHA-256 once. A guest never boots from a file that this
// has not checked.
var sharedImage = sync.OnceValues(func() (string, error) {
	img, err := vm.ImageFor(*guestOS)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), bootBudget)
	defer cancel()
	return img.Fetch(ctx, *imageDir, filepath.Join(os.TempDir(), "e2e-vm-images"))
})

func startGuest(t *testing.T) *vm.Guest {
	t.Helper()
	l, err := sharedLab()
	if err != nil {
		t.Fatal(err)
	}
	image, err := sharedImage()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), bootBudget)
	defer cancel()
	g, err := vm.Boot(ctx, l, l.Name(t.Name()), vm.Config{Image: image, WorkDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), commandTimeout)
		defer cancel()
		if err := g.Close(ctx); err != nil {
			t.Errorf("close the guest: %v", err)
		}
	})
	t.Cleanup(func() { dumpIfFailed(t, g) })
	t.Cleanup(func() { t.Logf("the job VM has %s of its memory in use, with the guest running", memoryInUse()) })
	t.Logf("the guest booted in %s", g.BootTime.Round(time.Second))
	return g
}

func memoryInUse() string {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return "an unknown amount"
	}
	var total, avail uint64
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total, _ = strconv.ParseUint(f[1], 10, 64)
		case "MemAvailable:":
			avail, _ = strconv.ParseUint(f[1], 10, 64)
		}
	}
	if total == 0 || avail > total {
		return "an unknown amount"
	}
	return strconv.FormatUint((total-avail)>>10, 10) + " MiB"
}

func dumpIfFailed(t *testing.T, g *vm.Guest) {
	t.Helper()
	if !t.Failed() {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), commandTimeout)
	defer cancel()
	t.Logf("the guest's console:\n%s", g.Console(ctx))
	for _, argv := range [][]string{{"systemctl", "--failed", "--no-pager"}, {"journalctl", "-b", "--no-pager", "-n", "150"}} {
		res, _ := g.Exec(ctx, lab.Cmd{Argv: argv})
		t.Logf("%v:\n%s", argv, res.Combined())
	}
}

func step(t *testing.T, what string, f func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), commandTimeout)
	defer cancel()
	if err := f(ctx); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// requireApplied has the guest apply the document with hash, asking again while the path unit's own run holds the state
// lock, and fails with the last answer once the step's time is up.
func requireApplied(t *testing.T, h drive.Host, hash string) {
	t.Helper()
	step(t, "apply the first document", func(ctx context.Context) error {
		for {
			err := h.RequireApplied(ctx, hash)
			if err == nil || ctx.Err() != nil {
				return err
			}
			time.Sleep(2 * time.Second)
		}
	})
}

func installBuild(t *testing.T, g *vm.Guest) drive.Host {
	t.Helper()
	if *fixtureDir == "" {
		t.Fatal("no -e2e-vm.fixture: pass the directory that e2e/install/mkfixture wrote, as make e2e-vm does")
	}
	fx, err := testrelease.OpenFixture(*fixtureDir)
	if err != nil {
		t.Fatal(err)
	}
	files := releaseFiles(t, fx.V1)
	step(t, "copy the release into the guest", func(ctx context.Context) error { return g.Put(ctx, files...) })
	step(t, "install.sh", func(ctx context.Context) error {
		res, err := g.Exec(ctx, lab.Cmd{Argv: []string{releaseDir + "/install.sh"}})
		if err == nil && res.Exit != 0 {
			err = fmt.Errorf("exited %d:\n%s", res.Exit, res.Combined())
		}
		return err
	})
	return drive.Host{Runner: g, Apply: applyBin}
}

// releaseFiles reads each file of dir with the mode that the release gave it, because the scripts and binaries run and
// install.sh refuses a release that others can write.
func releaseFiles(t *testing.T, dir string) []lab.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []lab.File
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			t.Fatalf("%s in the release directory is not a regular file that can be read (%v)", e.Name(), err)
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // G304: a file of the release that mkfixture wrote, named by listing its directory
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, lab.File{Path: releaseDir + "/" + e.Name(), Data: data, Mode: int64(info.Mode().Perm())})
	}
	return files
}

func serverName() string {
	return "e2e-vm-" + strings.ReplaceAll(*guestOS, ".", "-")
}

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	s, err := fixture.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	return s
}
