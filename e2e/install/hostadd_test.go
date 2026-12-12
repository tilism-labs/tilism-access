//go:build unix

package install

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/e2e/internal/testrelease"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	imageHostAdd = "install-hostadd"
	ownerHost    = "host"
	ownerTarget  = "deploy@" + ownerHost
)

func TestIntegrationSshdHostAddInstallsOverSsh(t *testing.T) {
	citier.Require(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fx, err := testrelease.OpenFixture(filepath.Dir(exe))
	if err != nil {
		t.Fatal(err)
	}
	buildContext, err := fs.Sub(imageFiles, "images")
	if err != nil {
		t.Fatal(err)
	}
	l, err := lab.New(buildContext)
	if err != nil {
		t.Fatal(err)
	}
	if err := sweep(t, l); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Image(imageSysvinit, "sysvinit.Dockerfile"); err != nil {
		t.Fatal(err)
	}
	tag, err := l.Image(imageHostAdd, "hostadd.Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	c, err := l.Start(t.Context(), l.Name(t.Name()), tag, lab.Sysvinit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), cmdTimeout)
		defer cancel()
		if err := c.Remove(ctx); err != nil {
			t.Errorf("remove %s: %v", c.Name, err)
		}
	})
	h := &sysvHost{t: t, c: c}
	h.waitFor("syslogd and cron are running", "sh", "-c", "ps -C syslogd >/dev/null && ps -C cron >/dev/null")
	// sshd -i needs its privilege separation directory, and sudo wants the host's own name to resolve, which the container's
	// missing network leaves out of /etc/hosts.
	h.must("sh", "-c", `mkdir -p /run/sshd && echo "127.0.0.1 $(hostname)" >>/etc/hosts`)

	// The owner's scratch is beside the test binary because the verifier needs a directory whose ancestors only root and the
	// user can write, which /tmp is not.
	scratch, err := os.MkdirTemp(filepath.Dir(exe), "hostadd-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) })
	cfg, hostKey := h.giveOwnerAccess(scratch)
	session, err := enrol.OpenSession(cfg, ownerTarget, hostKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := session.Close(); err != nil {
			t.Error(err)
		}
	})
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		t.Fatal(err)
	}
	verifier, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, mkdir(t, scratch, "verifier"))
	if err != nil {
		t.Fatal(err)
	}
	release := func(dir string) enrol.Release {
		return enrol.Release{Dir: dir, Keys: []ssh.PublicKey{fx.Release.PublicKey()}, Verifier: verifier, Scratch: mkdir(t, scratch, "copy")}
	}
	fresh := enrol.Installed{Target: testrelease.Target(), Fresh: true}
	kept := enrol.Installed{Target: testrelease.Target()}

	rows := []struct {
		name string
		run  func(*testing.T)
	}{
		{"a host with no tlmaccess-apply gets the release that this device verified, as root's files", func(t *testing.T) {
			h := h.at(t)
			got, err := enrol.Install(t.Context(), session, release(fx.V1))
			if err != nil || got != fresh {
				t.Fatalf("Install = %+v, %v, want %+v\nthe host:\n%s", got, err, fresh, h.exec("sh", "-c", syncState).Combined())
			}
			for path, shipped := range map[string]string{applyBin: applyRelease, syncBin: syncRelease, caBin: caRelease} {
				if sha256Of(t, filepath.Join(fx.V1, shipped)) != strings.Fields(h.must("sha256sum", path))[0] {
					t.Errorf("%s is not the release's %s", path, shipped)
				}
				if got := strings.TrimSpace(h.must("stat", "-c", "%U:%G %a", path)); got != "root:root 755" {
					t.Errorf("%s is %s, want root:root 755", path, got)
				}
			}
			if out := h.must(applyBin, "version"); !strings.Contains(out, `"version"`) {
				t.Errorf("tlmaccess-apply version printed %q", out)
			}
			if left := strings.TrimSpace(h.must("sh", "-c", "ls -d /tmp/tmp.* 2>/dev/null; true")); left != "" {
				t.Errorf("the directory that the install unpacked into is still there: %s", left)
			}
			h.requireSyncRunsAsItsAccount()
		}},
		{"a host that has it and is given no release is left as it is", func(t *testing.T) {
			h := h.at(t)
			before := h.snapshot()
			got, err := enrol.Install(t.Context(), session, enrol.Release{})
			if err != nil || got != kept {
				t.Fatalf("Install = %+v, %v, want %+v", got, err, kept)
			}
			if after := h.snapshot(); after != before {
				t.Errorf("an install with no release changed what it owns:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		}},
		{"a host that has it and is given a release judges it with its own verify-release, and the same release changes nothing", func(t *testing.T) {
			h := h.at(t)
			before := h.snapshot()
			got, err := enrol.Install(t.Context(), session, release(fx.V1))
			if err != nil || got != kept {
				t.Fatalf("Install = %+v, %v, want %+v", got, err, kept)
			}
			if after := h.snapshot(); after != before {
				t.Errorf("an upgrade to the same release changed what it owns:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		}},
	}
	for _, r := range rows {
		if !t.Run(r.name, r.run) {
			t.Fatalf("stopping after %q, because the rows after it need what it checks", r.name)
		}
	}
}

func mkdir(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func (h *sysvHost) giveOwnerAccess(dir string) (enrol.ProbeConfig, ssh.PublicKey) {
	h.t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		h.t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		h.t.Fatal(err)
	}
	identity := filepath.Join(dir, "id")
	if err := os.WriteFile(identity, pem.EncodeToMemory(block), 0o600); err != nil {
		h.t.Fatal(err)
	}
	owner, err := ssh.NewPublicKey(pub)
	if err != nil {
		h.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(h.t.Context(), cmdTimeout)
	defer cancel()
	if err := h.c.Put(ctx, lab.File{Path: "/home/deploy/.ssh/authorized_keys", Data: ssh.MarshalAuthorizedKey(owner), Mode: 0o644}); err != nil {
		h.t.Fatal(err)
	}
	config := filepath.Join(dir, "config")
	lines := []string{
		"Host " + ownerHost, "User deploy", "IdentityFile " + identity, "IdentitiesOnly yes", "IdentityAgent none",
		"ProxyCommand docker exec -i " + h.c.Name + " /usr/sbin/sshd -i -e -o UsePAM=no",
	}
	if err := os.WriteFile(config, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		h.t.Fatal(err)
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(h.must("cat", "/etc/ssh/ssh_host_ed25519_key.pub")))
	if err != nil {
		h.t.Fatal(err)
	}
	return enrol.ProbeConfig{Environ: os.Environ(), Config: config, Scratch: mkdir(h.t, dir, "session")}, hostKey
}
