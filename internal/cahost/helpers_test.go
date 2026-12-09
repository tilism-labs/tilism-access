package cahost

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/tpmkey/tpmtest"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const tenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"

const tssGID = 4300

var errBoom = errors.New("injected failure")

func exitError(t *testing.T, code int) error {
	t.Helper()
	err := exec.CommandContext(t.Context(), "sh", "-c", "exit "+strconv.Itoa(code)).Run() //nolint:gosec // G204: a shell that exits with a number
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("sh -c exit %d: %v", code, err)
	}
	return fmt.Errorf("cahost: tlmaccess-ca: %w", err)
}

type world struct {
	t        *testing.T
	l        Layout
	uid, gid int
	chip     *tpmtest.Chip
	anchor   policydoc.Anchor

	calls   []string
	seen    map[string]string
	fail    map[string]error
	silent  bool
	pair    hostreport.CAKeys
	initial func(c Command) ([]byte, error)
}

func newWorld(t *testing.T, root string, uid, gid int, withTSS bool) *world {
	t.Helper()
	w := &world{
		t: t, uid: uid, gid: gid, chip: tpmtest.New(), seen: map[string]string{}, fail: map[string]error{},
		l: Layout{
			StateDir: filepath.Join(root, "var", "lib", User), ConfigDir: filepath.Join(root, "etc", User),
			LegacyStateDir: filepath.Join(root, "var", "lib", "legacy-"+User),
			Binary:         filepath.Join(root, "usr", "sbin", calayout.BinaryName), UnitDir: filepath.Join(root, "etc", "systemd", "system"),
			SystemdRun: filepath.Join(root, "run", "systemd", "system"), TPMDevice: filepath.Join(root, "dev", "tpmrm0"),
			StatusFile: filepath.Join(root, "run", User, "status.json"), Record: filepath.Join(root, "var", "lib", "state", "ca-keys.json"),
			Passwd: filepath.Join(root, "etc", "passwd"), Group: filepath.Join(root, "etc", "group"),
			LoginDefs: filepath.Join(root, "etc", "login.defs"),
		},
	}
	for _, d := range []string{"var/lib", "usr/sbin", "etc/systemd/system", "run/systemd/system", "dev"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	groups := "root:x:0:\n"
	if withTSS {
		groups += fmt.Sprintf("tss:x:%d:\n", tssGID)
	}
	w.write(w.l.Binary, "a binary", 0o755)
	w.write(w.l.UnitFile(), "the unit that the release installs", 0o644)
	w.write(w.l.TPMDevice, "", 0o600)
	w.write(w.l.Passwd, "root:x:0:0:root:/root:/bin/bash\n", 0o644)
	w.write(w.l.Group, groups, 0o644)
	w.write(w.l.LoginDefs, fmt.Sprintf("UID_MIN %d\nUID_MAX %d\n", uid+1, uid+100), 0o644)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	w.anchor = policydoc.Anchor{Keys: []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))}, Threshold: 1}
	return w
}

func (w *world) write(path, text string, mode os.FileMode) {
	w.t.Helper()
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		w.t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) read(path string) string {
	w.t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test world
	if err != nil {
		w.t.Fatal(err)
	}
	return string(raw)
}

func (w *world) spec() Spec {
	custody, ca, relay := w.pair.Lines()
	return Spec{
		Custody: custody, CA: ca, Relay: relay, CoordinatorURL: "https://127.0.0.1:1",
		CoordinatorPin: svc.LeafPin([]byte("a certificate")).String(), Tenant: tenant, Anchor: w.anchor, Expires: 1_800_000_000, Server: "ca1", Target: w.target(),
	}
}

func (w *world) keygen() (hostreport.CAKeys, error) {
	k, err := Keygen(w.t.Context(), w.target())
	if err == nil {
		w.pair = k
	}
	return k, err
}

func (w *world) start() error { return Start(w.t.Context(), w.spec()) }

func (w *world) running() {
	w.t.Helper()
	if _, err := w.keygen(); err != nil {
		w.t.Fatal(err)
	}
	if err := w.start(); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) target() Target { return Target{Layout: w.l, Exec: w} }

func (w *world) presence() string {
	var found []string
	for _, p := range []struct{ name, path string }{
		{"state", w.l.StateDir}, {"staged", tempName(w.l.ConfigFile())}, {"config", w.l.ConfigFile()},
	} {
		if _, err := os.Lstat(p.path); err == nil {
			found = append(found, p.name)
		}
	}
	return strings.Join(found, " ")
}

func (w *world) label(c Command) string {
	switch base := filepath.Base(c.Program); base {
	case calayout.BinaryName:
		return strings.TrimPrefix(c.Args[0], "--")
	case "systemctl":
		return base + " " + c.Args[0]
	default:
		return base
	}
}

func (w *world) Run(ctx context.Context, c Command) ([]byte, error) {
	label := w.label(c)
	w.calls = append(w.calls, label)
	w.seen[label] = w.presence()
	if err := w.fail[label]; err != nil {
		return nil, err
	}
	switch label {
	case "useradd":
		w.append(w.l.Passwd, fmtAccount(w.uid, w.gid, "/usr/sbin/nologin"))
		w.append(w.l.Group, fmt.Sprintf("%s:x:%d:\n", User, w.gid))
	case "usermod":
		w.write(w.l.Group, strings.Replace(w.read(w.l.Group), fmt.Sprintf("tss:x:%d:", tssGID), fmt.Sprintf("tss:x:%d:%s", tssGID, User), 1), 0o644)
	case "userdel":
		for _, f := range []string{w.l.Passwd, w.l.Group} {
			var kept []string
			for _, line := range strings.SplitAfter(w.read(f), "\n") {
				if !strings.HasPrefix(line, User+":") {
					kept = append(kept, line)
				}
			}
			w.write(f, strings.Join(kept, ""), 0o644)
		}
	case "keys", "init":
		return w.asCA(ctx, c)
	}
	return nil, nil
}

func (w *world) append(path, text string) {
	w.t.Helper()
	w.write(path, w.read(path)+text, 0o644)
}

func (w *world) asCA(ctx context.Context, c Command) ([]byte, error) {
	if w.initial != nil {
		return w.initial(c)
	}
	opts := cacmd.Options{Chip: w.chip}
	var keys cacmd.Keys
	if c.Args[0] == "--keys" {
		files, err := cacmd.ReadKeyFiles(bytes.NewReader(c.Stdin))
		if err != nil {
			return nil, err
		}
		if keys, err = cacmd.MakeKeys(ctx, files, opts); err != nil {
			return nil, err
		}
	} else {
		cfg, err := cacmd.LoadConfig(c.Args[2], w.uid)
		if err != nil {
			return nil, err
		}
		seed, err := cacmd.ReadSeed(bytes.NewReader(c.Stdin))
		if err != nil {
			return nil, err
		}
		if keys, err = cacmd.Init(ctx, cfg, seed, opts); err != nil {
			return nil, err
		}
	}
	if w.silent {
		return nil, nil
	}
	return []byte(keys.String()), nil
}

func (w *world) keyBytes() map[string]string {
	out := map[string]string{}
	for _, p := range []string{w.l.CAKeyFile(), w.l.RelayKeyFile()} {
		if raw, err := os.ReadFile(p); err == nil { //nolint:gosec // G304: a key file of the test world
			out[filepath.Base(p)] = string(raw)
		}
	}
	return out
}

func (w *world) checkCAAccepts(custody string) {
	w.t.Helper()
	if _, err := cacmd.LoadConfig(w.l.ConfigFile(), w.uid); err != nil {
		w.t.Errorf("the CA refuses the config: %v", err)
	}
	if d, err := cakey.OpenDir(w.l.StateDir, w.uid); err != nil {
		w.t.Errorf("the CA refuses its state directory: %v", err)
	} else {
		_ = d.Close()
	}
	if _, err := cakey.OpenDir(w.l.ConfigDir, w.uid); err != nil {
		w.t.Errorf("the CA refuses the directory of its config: %v", err)
	}
	if custody == cacmd.CustodyTPM {
		if k, err := cakey.LoadTPM(w.t.Context(), w.chip, w.l.CAKeyFile(), w.uid); err != nil {
			w.t.Errorf("the CA refuses its TPM key: %v", err)
		} else {
			_ = k.Close()
		}
	} else if _, err := cakey.LoadFile(w.l.CAKeyFile(), w.uid, names.FileCAKey); err != nil {
		w.t.Errorf("the CA refuses its key: %v", err)
	}
	if _, err := cakey.LoadFile(w.l.RelayKeyFile(), w.uid, names.RelayKey); err != nil {
		w.t.Errorf("the CA refuses its relay key: %v", err)
	}
	for _, m := range []struct {
		path string
		mode os.FileMode
		uid  int
	}{
		{w.l.StateDir, os.ModeDir | 0o700, w.uid}, {w.l.ConfigDir, os.ModeDir | 0o755, os.Geteuid()},
		{w.l.ConfigFile(), 0o600, w.uid}, {w.l.UnitFile(), 0o644, os.Geteuid()},
	} {
		fi, err := os.Lstat(m.path)
		if err != nil {
			w.t.Errorf("%v", err)
			continue
		}
		if got := fi.Mode(); got != m.mode || ownerOf(fi) != m.uid {
			w.t.Errorf("%s is %v of uid %d, want %v of uid %d", filepath.Base(m.path), got, ownerOf(fi), m.mode, m.uid)
		}
	}
}

func ownerOf(fi os.FileInfo) int {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}
	return int(st.Uid)
}

func fmtAccount(uid, gid int, shell string) string {
	return fmt.Sprintf("%s:x:%d:%d::/nonexistent:%s\n", User, uid, gid, shell)
}
