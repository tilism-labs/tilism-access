package login

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type sshServer struct {
	name    string
	ca      ssh.PublicKey
	hostKey ssh.Signer
	port    uint64

	mu     sync.Mutex
	logins []string
}

func newSSHServer(t *testing.T, name string, ca ssh.PublicKey) *sshServer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portText, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	s := &sshServer{name: name, ca: ca, hostKey: hostKey, port: port}
	var serving sync.WaitGroup
	t.Cleanup(func() { _ = l.Close(); serving.Wait() })
	serving.Go(func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(nc)
		}
	})
	return s
}

func (s *sshServer) serve(nc net.Conn) {
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		cert, ok := key.(*ssh.Certificate)
		if !ok {
			return nil, errors.New("only a certificate logs in")
		}
		checker := ssh.CertChecker{
			IsUserAuthority: func(a ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), s.ca.Marshal()) },
			Clock:           func() time.Time { return epoch },
		}
		return &ssh.Permissions{}, checker.CheckCert(conn.User()+"@"+s.name, cert)
	}}
	cfg.AddHostKey(s.hostKey)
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
		go func() {
			defer func() { _ = ch.Close() }()
			for req := range requests {
				_ = req.Reply(req.Type == "exec", nil)
				if req.Type == "exec" {
					s.mu.Lock()
					s.logins = append(s.logins, sc.User())
					s.mu.Unlock()
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					return
				}
			}
		}()
	}
}

func (s *sshServer) loggedIn() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.logins)
}

func sshAs(t *testing.T, cfg string, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", append([]string{"-F", cfg, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"}, args...)...) //nolint:gosec // G204: the test's own ssh line
	cmd.Env = signer.OpenSSHEnv(os.Environ(), "HOME="+filepath.Dir(cfg))
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		return exit.ExitCode(), string(out)
	case err != nil:
		t.Fatal(err)
	}
	return 0, string(out)
}

func (w *world) pin(servers map[string]*sshServer) {
	w.t.Helper()
	pins := hosts.Hosts{}
	for name, server := range servers {
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			w.t.Fatal(err)
		}
		report, err := ssh.NewPublicKey(&priv.PublicKey)
		if err != nil {
			w.t.Fatal(err)
		}
		pins[name] = hosts.Host{Key: keyLine(server.hostKey.PublicKey()), ReportKey: keyLine(report), Pin: hosts.PinKnownHosts, EnrolledAt: 1}
	}
	if err := hosts.Save(w.paths.Owner, pins); err != nil {
		w.t.Fatal(err)
	}
}

func TestOwnerSSHLogsInAsTheOnlyAccountTheGrantsGiveWhenTheTargetsUserIsNotOne(t *testing.T) {
	ca := signertest.PublicKey()
	web := newSSHServer(t, "web1", ca)
	w := newWorld(t, func(d *policydoc.Doc) {
		d.Hosts = entries(hostEntry("web1", policydoc.Host{Target: "root@127.0.0.1", Port: web.port}))
		d.Grants = policydoc.NewList(owner("aarajh", "*"))
	})
	w.pin(map[string]*sshServer{"web1": web})
	if err := w.run(MaxLife); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.out.String(), "needs a user") {
		t.Errorf("login said %q, want no note for a host with 1 account", w.out.String())
	}
	if code, out := sshAs(t, sshconfig.ConfigPath(w.paths.Owner), "web1", "true"); code != 0 {
		t.Fatalf("ssh web1 exited %d: %s", code, out)
	}
	if got, want := web.loggedIn(), []string{"aarajh"}; !slices.Equal(got, want) {
		t.Errorf("the server has logged in %v, want %v", got, want)
	}

	w = newWorld(t, func(d *policydoc.Doc) {
		d.Hosts = entries(hostEntry("web1", policydoc.Host{Target: "root@127.0.0.1", Port: web.port}))
		d.Grants = policydoc.NewList(owner("aarajh", "*"), owner("deploy", "web1"))
	})
	w.pin(map[string]*sshServer{"web1": web})
	if err := w.run(MaxLife); err != nil {
		t.Fatal(err)
	}
	if want := "web1: your access covers aarajh and deploy there, so ssh web1 needs a user, such as ssh aarajh@web1.\n"; !strings.Contains(w.out.String(), want) {
		t.Errorf("login said %q, want it to hold %q", w.out.String(), want)
	}
	if config, err := os.ReadFile(sshconfig.ConfigPath(w.paths.Owner)); err != nil || strings.Contains(string(config), "    User ") {
		t.Errorf("the config has a User line, or can't be read (%v):\n%s", err, config)
	}
}

func TestOwnerSSHLogsInAsTheRootAccountThroughRootAlias(t *testing.T) {
	ca := signertest.PublicKey()
	web, db := newSSHServer(t, "web1", ca), newSSHServer(t, "db1", ca)
	w := newWorld(t, func(d *policydoc.Doc) {
		d.Hosts = entries(
			hostEntry("web1", policydoc.Host{Target: "ops@127.0.0.1", Port: web.port}),
			hostEntry("db1", policydoc.Host{Target: "ops@127.0.0.1", Port: db.port, RootAccount: "rescue"}),
		)
		d.Grants = policydoc.NewList(owner("ops", "*"), owner("rescue", "db1"))
	})
	w.pin(map[string]*sshServer{"web1": web, "db1": db})
	if err := w.run(MaxLife); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(w.out.String(), "Signed in to 2 servers until ") || strings.Contains(w.out.String(), "Left out") {
		t.Errorf("login said %q, want its line and no host left out of the config", w.out.String())
	}
	cfg := sshconfig.ConfigPath(w.paths.Owner)
	for _, tc := range []struct {
		host   string
		server *sshServer
		want   []string
	}{
		{"web1", web, []string{"ops"}},
		{"db1", db, []string{"ops"}},
		{"root.db1", db, []string{"ops", "rescue"}},
	} {
		if code, out := sshAs(t, cfg, tc.host, "true"); code != 0 {
			t.Fatalf("ssh %s exited %d: %s", tc.host, code, out)
		}
		if got := tc.server.loggedIn(); !slices.Equal(got, tc.want) {
			t.Errorf("after ssh %s the server has logged in %v, want %v", tc.host, got, tc.want)
		}
	}
	if _, err := os.Stat(filepath.Join(w.paths.Owner, "login", "id")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a plain login key file exists: %v", err)
	}
}

func TestALoginWhoseConfigCannotBeWrittenKeepsTheCertificateAndFails(t *testing.T) {
	w := newWorld(t)
	if err := localstate.WriteFile(filepath.Join(sshconfig.ConfigPath(w.paths.Owner), "occupied"), []byte("x")); err != nil {
		t.Fatal(err)
	}
	err := w.run(MaxLife)
	until := time.Unix(w.head.Expires, 0).Local().Format("2006-01-02 15:04 MST")
	if err == nil || !strings.Contains(err.Error(), "you are signed in until "+until+", but the ssh config wasn't written") {
		t.Fatalf("login = %v, want an error that says that the owner is signed in until %s and the config wasn't written", err, until)
	}
	cert := w.storedCert()
	loginKey, kerr := w.admin.LoginKey(t.Context(), w.paths.Owner, w.state, false)
	if kerr != nil {
		t.Fatal(kerr)
	}
	if cerr := Check(w.head, loginKey, cert, epoch); cerr != nil {
		t.Errorf("Check refuses the certificate that login kept: %v", cerr)
	}
}

func TestRenewKeepsTheCertificateAndItsRecordAndWritesNoConfig(t *testing.T) {
	w := newWorld(t)
	if err := w.run(MaxLife); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{sshconfig.ConfigPath(w.paths.Owner), filepath.Join(w.paths.Owner, localstate.LoginHeadFile)} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := (Login{Admin: w.admin, Life: MaxLife, Verifier: w.verifier}).Renew(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(w.paths.Owner, localstate.LoginHeadFile)); !bytes.Equal(got, localstate.LoginHeadRecord(w.state.Head.Version, w.state.Head.Hash)) {
		t.Errorf("the record of the head is %q, want the one for the head that was signed for", got)
	}
	if _, err := os.Lstat(sshconfig.ConfigPath(w.paths.Owner)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a renewal wrote the ssh config: %v", err)
	}
}
