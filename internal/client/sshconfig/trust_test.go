package sshconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os/exec"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// execServer is an SSH server on 127.0.0.1 that is x/crypto's server and not sshd, so that a test chooses what host key the
// host presents.
type execServer struct {
	port int

	mu    sync.Mutex
	execs int
}

const sessionLimit = 30 * time.Second

func newExecServer(t *testing.T, hostKey ssh.Signer) *execServer {
	t.Helper()
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(hostKey)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("the listener is on %T", ln.Addr())
	}
	s := &execServer{port: addr.Port}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { s.serve(c, cfg) })
		}
	})
	return s
}

func (s *execServer) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	defer func() { _ = nc.Close() }()
	_ = nc.SetDeadline(time.Now().Add(sessionLimit))
	sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sc.Close() }()
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			return
		}
		go s.session(ch, requests)
	}
}

func (s *execServer) session(ch ssh.Channel, requests <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	for req := range requests {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		s.mu.Lock()
		s.execs++
		s.mu.Unlock()
		_ = req.Reply(true, nil)
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		return
	}
}

func (s *execServer) commands() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.execs
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func hostCert(t *testing.T, ca, host ssh.Signer, principals ...string) ssh.Signer {
	t.Helper()
	cert := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, KeyId: "web1", ValidPrincipals: principals, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewCertSigner(cert, host)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOwnerSSHTrustsOnlyThePinAndTheHeadsAdminKeys(t *testing.T) {
	rows := []struct {
		name      string
		presented func(t *testing.T, pinned, rotated, admin, outsider ssh.Signer) ssh.Signer
		certified bool
		connects  bool
	}{
		{"the pinned key", func(_ *testing.T, pinned, _, _, _ ssh.Signer) ssh.Signer { return pinned }, false, true},
		{"another key", func(_ *testing.T, _, rotated, _, _ ssh.Signer) ssh.Signer { return rotated }, false, false},
		{"a certificate of an admin key for the host", func(t *testing.T, _, rotated, admin, _ ssh.Signer) ssh.Signer {
			return hostCert(t, admin, rotated, "web1")
		}, true, true},
		{"a certificate of a key that is not in the head", func(t *testing.T, _, rotated, _, outsider ssh.Signer) ssh.Signer {
			return hostCert(t, outsider, rotated, "web1")
		}, true, false},
		{"a certificate of an admin key for another host", func(t *testing.T, _, rotated, admin, _ ssh.Signer) ssh.Signer {
			return hostCert(t, admin, rotated, "web2")
		}, true, false},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			host, rotated, admin, outsider := newSigner(t), newSigner(t), newSigner(t), newSigner(t)
			server := newExecServer(t, tc.presented(t, host, rotated, admin, outsider))
			f := newFixture(t)
			f.admin = []policydoc.AdminKey{{Key: lineOf(t, admin.PublicKey()), Label: "laptop", Kind: "software"}}
			f.hosts["web1"] = policydoc.Host{Target: "ops@127.0.0.1", Port: uint64(server.port)} //nolint:gosec // G115: a port is not negative
			f.pins["web1"] = hosts.Host{Key: lineOf(t, host.PublicKey()), Pin: hosts.PinKnownHosts}
			if tc.certified {
				f.pins["web1"] = hosts.Host{Key: lineOf(t, host.PublicKey()), Pin: hosts.PinKnownHosts, HostCert: "ssh-ed25519-cert-v01@openssh.com AAAA"}
			}
			if _, err := f.write(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*sessionLimit)
			defer cancel()
			cmd := exec.CommandContext(ctx, "ssh", "-F", ConfigPath(f.state), "-o", "BatchMode=yes", "web1", "true") //nolint:gosec // G204: the test's own ssh line, on files in its temporary directory
			cmd.Env = []string{"HOME=" + t.TempDir()}
			out, err := cmd.CombinedOutput()
			if connected := err == nil && server.commands() == 1; connected != tc.connects {
				t.Errorf("ssh connected = %v (err %v, %d commands run), want %v. It printed\n%s", connected, err, server.commands(), tc.connects, out)
			}
		})
	}
}
