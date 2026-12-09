package sshconfig

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const testTenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

type fixture struct {
	t       *testing.T
	state   string
	exe     string
	hosts   map[string]policydoc.Host
	pins    hosts.Hosts
	admin   []policydoc.AdminKey
	grants  []policydoc.Grant
	hops    string
	revoked []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	return &fixture{
		t:     t,
		state: filepath.Join(root, "state"),
		exe:   script(t, filepath.Join(root, "tilism"), "exit 0"),
		hosts: map[string]policydoc.Host{},
		pins:  hosts.Hosts{},
		admin: []policydoc.AdminKey{{Key: edLine(t), Label: "laptop", Kind: "software"}},
	}
}

func script(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { //nolint:gosec // G306: a script that the test runs, in its own temporary directory
		t.Fatal(err)
	}
	return path
}

func edLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return lineOf(t, mustPublic(t, pub))
}

func mustPublic(t *testing.T, key any) ssh.PublicKey {
	t.Helper()
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func lineOf(t *testing.T, k ssh.PublicKey) string {
	t.Helper()
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
}

var rsa2048 = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })

func adminKeyLines(t *testing.T) map[string]string {
	t.Helper()
	lines := map[string]string{}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lines[ssh.KeyAlgoED25519] = lineOf(t, mustPublic(t, edPub))
	for _, c := range []struct {
		name  string
		curve elliptic.Curve
	}{{ssh.KeyAlgoECDSA256, elliptic.P256()}, {ssh.KeyAlgoECDSA384, elliptic.P384()}, {ssh.KeyAlgoECDSA521, elliptic.P521()}} {
		k, err := ecdsa.GenerateKey(c.curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		lines[c.name] = lineOf(t, mustPublic(t, &k.PublicKey))
	}
	rk, err := rsa2048()
	if err != nil {
		t.Fatal(err)
	}
	lines[ssh.KeyAlgoRSA] = lineOf(t, mustPublic(t, &rk.PublicKey))
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lines[ssh.KeyAlgoSKED25519] = fidoLine(t, struct {
		Name        string
		Point       []byte
		Application string
	}{ssh.KeyAlgoSKED25519, edPub, "ssh:"})
	lines[ssh.KeyAlgoSKECDSA256] = fidoLine(t, struct {
		Name, Curve string
		Point       []byte
		Application string
	}{ssh.KeyAlgoSKECDSA256, "nistp256", p256.PublicKey().Bytes(), "ssh:"})
	return lines
}

func fidoLine(t *testing.T, wire any) string {
	t.Helper()
	k, err := ssh.ParsePublicKey(ssh.Marshal(wire))
	if err != nil {
		t.Fatal(err)
	}
	return lineOf(t, k)
}

func (f *fixture) add(name string, h policydoc.Host) {
	f.t.Helper()
	f.hosts[name] = h
	f.pins[name] = hosts.Host{Key: edLine(f.t), Pin: hosts.PinKnownHosts}
}

func ownerGrant(account, on string) policydoc.Grant {
	return policydoc.Grant{Who: policydoc.OwnerWho, As: account, On: on}
}

func (f *fixture) head() policydoc.Doc {
	f.t.Helper()
	pairs := make([]policydoc.Entry[policydoc.Host], 0, len(f.hosts))
	for name, h := range f.hosts {
		pairs = append(pairs, policydoc.Entry[policydoc.Host]{Name: name, Value: h})
	}
	entries, err := policydoc.NewEntries(pairs...)
	if err != nil {
		f.t.Fatal(err)
	}
	return policydoc.Doc{Tenant: testTenant, Version: 1, AdminKeys: policydoc.NewList(f.admin...), AdminThreshold: 1, Hosts: entries, Grants: policydoc.NewList(f.grants...), RevokedHostKeys: policydoc.NewList(f.revoked...)}
}

func (f *fixture) write() ([]Skipped, error) {
	f.t.Helper()
	res, err := f.writeAll()
	return res.Skipped, err
}

func (f *fixture) writeAll() (Written, error) {
	f.t.Helper()
	if f.hops != "" {
		f.put(filepath.Join(f.state, HopsFile), f.hops)
	}
	return Write(Input{State: f.state, Exe: f.exe, Head: f.head(), Hosts: f.pins})
}

func (f *fixture) put(path, text string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) config() string     { return f.read(ConfigPath(f.state)) }
func (f *fixture) knownHosts() string { return f.read(filepath.Join(f.state, "ssh", "known_hosts")) }

func (f *fixture) read(path string) string {
	f.t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a file in the test's own temporary directory
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

func (f *fixture) match(patterns string) string {
	return `Match originalhost ` + patterns + ` exec "'` + f.exe + `' --state '` + f.state + `' ensure %n"`
}

func blocksOf(config string) map[string][]string {
	blocks := map[string][]string{}
	current := ""
	for line := range strings.SplitSeq(config, "\n") {
		switch {
		case strings.HasPrefix(line, "Host "):
			current = strings.Fields(line)[1]
			blocks[current] = []string{}
		case line == "" || strings.HasPrefix(line, "Match ") || strings.HasPrefix(line, "#"):
			current = ""
		case current != "":
			blocks[current] = append(blocks[current], strings.TrimSpace(line))
		}
	}
	return blocks
}

func option(block []string, key string) (string, bool) {
	for _, line := range block {
		if value, ok := strings.CutPrefix(line, key+" "); ok {
			return value, true
		}
	}
	return "", false
}

// sshG is what `ssh -G` prints for host under the config file cfg. It connects to nothing but runs the Match lines'
// commands, as any ssh does.
func sshG(t *testing.T, cfg, host string) (string, error) {
	t.Helper()
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), sshPath, "-G", "-F", cfg, host) //nolint:gosec // G204: the test's own ssh line, on files in its temporary directory
	cmd.Env = []string{"HOME=" + t.TempDir()}
	out, err := cmd.CombinedOutput()
	return string(out), err
}
