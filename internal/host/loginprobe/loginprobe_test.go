package loginprobe

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/nonettest"
)

func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

// The package is imported by root-run tlmaccess-apply, whose dependency guard bans every network client package; net
// and x/crypto/ssh are the exceptions it names for this probe.
func TestImportsNoNetworkClientPackage(t *testing.T) {
	nonettest.NoNetworkClientImports(t, "golang.org/x/crypto/ssh")
}

type sshd struct {
	refuseUnderKRL, refuseAlways, silent, otherHostKey bool
	dropUnderKRL                                       bool
	noPAM                                              bool
	starts, withKRL                                    int
}

func (s *sshd) script(t *testing.T) func(runner.Cmd) ([]byte, error) {
	return func(c runner.Cmd) ([]byte, error) {
		if c.Args[0] == "-T" {
			if s.noPAM {
				return []byte("authorizedkeysfile .ssh/authorized_keys\n"), nil
			}
			return []byte("authorizedkeysfile .ssh/authorized_keys\nusepam yes\n"), nil
		}
		s.starts++
		opts := map[string]string{}
		for i := 4; i+1 < len(c.Args); i += 2 {
			k, v, _ := strings.Cut(c.Args[i+1], "=")
			opts[k] = v
		}
		_, krl := opts["RevokedKeys"]
		if krl {
			s.withKRL++
		}
		end, ok := c.Stdin.(*os.File)
		if !ok {
			t.Fatalf("sshd was given %T for its connection", c.Stdin)
		}
		if (opts["UsePAM"] == "no") == s.noPAM {
			t.Errorf("an sshd with noPAM=%v was given UsePAM=%q, which only an sshd with PAM may be given", s.noPAM, opts["UsePAM"])
		}
		conn, err := net.FileConn(end)
		if err != nil || s.silent {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, err
		}
		hostPEM, err := os.ReadFile(opts["HostKey"])
		must(t, err)
		host, err := ssh.ParsePrivateKey(hostPEM)
		must(t, err)
		authorized, err := os.ReadFile(opts["AuthorizedKeysFile"])
		must(t, err)
		want, _, _, _, err := ssh.ParseAuthorizedKey(authorized)
		must(t, err)
		cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if krl && s.dropUnderKRL {
				_ = conn.Close()
				return nil, errors.New("dropped")
			}
			if s.refuseAlways || (krl && s.refuseUnderKRL) || meta.User() != opts["AllowUsers"] || !bytes.Equal(key.Marshal(), want.Marshal()) {
				return nil, errors.New("refused")
			}
			return nil, nil
		}}
		if s.otherHostKey {
			host = anotherKey(t)
		}
		cfg.AddHostKey(host)
		go func() {
			defer func() { _ = conn.Close() }()
			if sc, _, reqs, err := ssh.NewServerConn(conn, cfg); err == nil {
				go ssh.DiscardRequests(reqs)
				_ = sc.Wait()
			}
		}()
		return nil, nil
	}
}

func anotherKey(t *testing.T) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)))
	must(t, err)
	return s
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestProbeLogsInUnderTheKRLAndTellsALockoutFromAProbeThatCouldNotRun(t *testing.T) {
	for _, c := range []struct {
		name   string
		sshd   sshd
		want   error
		starts int
	}{
		{"sshd accepts the login", sshd{}, nil, 1},
		{"sshd accepts the login, and is built without PAM", sshd{noPAM: true}, nil, 1},
		{"sshd refuses it under the KRL and accepts it without", sshd{refuseUnderKRL: true}, ErrRefused, 2},
		{"sshd refuses it without the KRL as well", sshd{refuseAlways: true}, ErrInconclusive, 2},
		{"sshd never answers", sshd{silent: true}, ErrInconclusive, 1},
		{"the server's host key is not the probe's", sshd{otherHostKey: true}, ErrInconclusive, 1},
		// A fault after the key exchange is no answer to the key: a retry that succeeds would otherwise read as a refusal.
		{"the connection breaks during the authentication under the KRL", sshd{dropUnderKRL: true}, ErrInconclusive, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			store := t.TempDir()
			must(t, os.Chmod(store, 0o755)) //nolint:gosec // G302: the fixture must be traversable
			s := &c.sshd
			err := Probe(t.Context(), &runnertest.Fake{Script: s.script(t)}, store, filepath.Join(store, "current", "revoked.krl"), "/etc/ssh/sshd_config")
			left, _ := os.ReadDir(filepath.Join(store, "probe"))
			if !errors.Is(err, c.want) || (c.want == nil) != (err == nil) || s.starts != c.starts || s.withKRL != 1 || len(left) != 0 {
				t.Errorf("Probe = %v, %d sshd starts (%d with the KRL), %d directories left; want %v, %d starts, 1 with the KRL and none left", err, s.starts, s.withKRL, len(left), c.want, c.starts)
			}
		})
	}
}
