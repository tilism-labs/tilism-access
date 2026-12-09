package keys

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// runTestLoginAgent is what `tilism login-agent --socket PATH` does, for the test binary that [readagent.StartAt] runs in its
// place. It refuses to serve unless it was started as StartAt promises: under the name tilism, with the socket as its only
// argument and with an empty environment.
func runTestLoginAgent(args []string) int {
	if len(args) != 4 || args[0] != "tilism" || args[2] != "--socket" || len(os.Environ()) != 0 {
		return 3
	}
	key, l, err := readagent.Inherited()
	if err != nil {
		return 4
	}
	defer func() { _ = key.Close() }()
	if ServeLoginKey(context.Background(), key, l, args[3]) != nil {
		return 5
	}
	return 0
}

func TestLoginKeyStartsARealHolderProcess(t *testing.T) {
	r := newLoginRig(t, tierSecretService)
	r.admin.StartLoginAgent = nil
	t.Cleanup(func() { _ = readagent.Retire(r.sock) })
	got, err := r.call(t, true)
	if err != nil {
		t.Fatalf("LoginKey = %v", err)
	}
	r.checkHeld(t, tierSecretService, got, nil)
}

func wire(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // G115: a test's own small field
	return append(b, s...)
}

type loginRequest struct {
	session []byte
	user    string
	service string
	method  string
	noSig   bool
	blob    []byte
	hostKey []byte
	after   []byte
}

func newLoginRequest(session string, blob []byte) loginRequest {
	return loginRequest{session: []byte(session), user: "owner", service: "ssh-connection", method: "publickey", blob: blob}
}

func (l loginRequest) bytes() []byte {
	algorithm := ssh.KeyAlgoED25519
	if pk, err := ssh.ParsePublicKey(l.blob); err == nil {
		algorithm = pk.Type()
	}
	b := wire(nil, l.session)
	b = append(b, 50)
	b = wire(b, []byte(l.user))
	b = wire(b, []byte(l.service))
	b = wire(b, []byte(l.method))
	if l.noSig {
		b = append(b, 0)
	} else {
		b = append(b, 1)
	}
	b = wire(b, []byte(algorithm))
	b = wire(b, l.blob)
	if l.hostKey != nil {
		b = wire(b, l.hostKey)
	}
	return append(b, l.after...)
}

func bindRequest(session string, forwarding bool) []byte {
	return ssh.Marshal(struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}{[]byte("host key"), []byte(session), []byte("signature"), forwarding})
}

const bindExtension = "session-bind@openssh.com"

func certBlob(t *testing.T, key ssh.PublicKey, ca ssh.Signer, typ uint32) []byte {
	t.Helper()
	cert := &ssh.Certificate{Key: key, KeyId: "owner-login", CertType: typ, ValidPrincipals: []string{"owner"},
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(time.Hour).Unix())} //nolint:gosec // G115: times after 1970
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return cert.Marshal()
}

type loginHolder struct {
	sock                                  string
	s                                     ssh.Signer
	pub, other                            ssh.PublicKey
	cert, hostCert, otherCert, otherPlain []byte
}

func newLoginHolder(t *testing.T) *loginHolder {
	t.Helper()
	r := newLoginRig(t, tierSecretService)
	priv, pub := newLoginKeyPair(t)
	if err := r.start(t.Context(), r.sock, pub, privateKeyFile(t, priv)); err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	_, other := newLoginKeyPair(t)
	ca := softSigner(t)
	return &loginHolder{sock: r.sock, s: s, pub: pub, other: other,
		cert: certBlob(t, pub, ca, ssh.UserCert), hostCert: certBlob(t, pub, ca, ssh.HostCert),
		otherCert: certBlob(t, other, ca, ssh.UserCert), otherPlain: other.Marshal()}
}

func (h *loginHolder) connect(t *testing.T) agent.ExtendedAgent {
	t.Helper()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "unix", h.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return agent.NewClient(c)
}

type bindStep struct {
	session    string
	forwarding bool
}

func (h *loginHolder) bound(t *testing.T, steps ...bindStep) agent.ExtendedAgent {
	t.Helper()
	a := h.connect(t)
	for _, s := range steps {
		if _, err := a.Extension(bindExtension, bindRequest(s.session, s.forwarding)); err != nil {
			t.Fatalf("bind %+v: %v", s, err)
		}
	}
	return a
}

func TestLoginHolderSignsOnlyABoundLocalLogin(t *testing.T) {
	h := newLoginHolder(t)
	one, two := bindStep{"session-one", false}, bindStep{"session-two", false}
	forwarded := bindStep{"session-one", true}
	padded := func(extra int) []byte {
		req := newLoginRequest("session-one", h.cert)
		req.user = ""
		req.user = strings.Repeat("u", maxLoginAuthData-len(req.bytes())+extra)
		return req.bytes()
	}
	request := func(mod func(*loginRequest)) func() []byte {
		return func() []byte {
			req := newLoginRequest("session-one", h.cert)
			mod(&req)
			return req.bytes()
		}
	}
	tests := []struct {
		name  string
		binds []bindStep
		data  func() []byte
		signs bool
	}{
		{"a bound login with the certificate", []bindStep{one}, request(func(*loginRequest) {}), true},
		{"the same with the host-bound method", []bindStep{one}, request(func(l *loginRequest) {
			l.method, l.hostKey = methodHostBound, []byte("the server's host key")
		}), true},
		{"the same with the plain key as the blob", []bindStep{one}, request(func(l *loginRequest) { l.blob = h.pub.Marshal() }), true},
		{"a request of exactly the cap", []bindStep{one}, func() []byte { return padded(0) }, true},
		{"a request 1 byte over the cap", []bindStep{one}, func() []byte { return padded(1) }, false},
		{"no bind before the request", nil, request(func(*loginRequest) {}), false},
		{"a forwarded bind, then a bind that says it is not", []bindStep{forwarded, {"session-one", false}}, request(func(*loginRequest) {}), false},
		{"a request for a session that is not the last bind's", []bindStep{one, two}, request(func(*loginRequest) {}), false},
		{"an SSHSIG preimage", []bindStep{one}, func() []byte { return sshsig.Preimage("file", []byte("a message")) }, false},
		{"the plain key of another holder", []bindStep{one}, request(func(l *loginRequest) { l.blob = h.otherPlain }), false},
		{"a certificate of another key", []bindStep{one}, request(func(l *loginRequest) { l.blob = h.otherCert }), false},
		{"a host certificate of its own key", []bindStep{one}, request(func(l *loginRequest) { l.blob = h.hostCert }), false},
		{"the service ssh-userauth", []bindStep{one}, request(func(l *loginRequest) { l.service = "ssh-userauth" }), false},
		{"a query with no signature", []bindStep{one}, request(func(l *loginRequest) { l.noSig = true }), false},
		{"another method", []bindStep{one}, request(func(l *loginRequest) { l.method = "keyboard-interactive" }), false},
		{"a byte after the blob", []bindStep{one}, request(func(l *loginRequest) { l.after = []byte{0} }), false},
		{"the host-bound method with no host key", []bindStep{one}, request(func(l *loginRequest) { l.method = methodHostBound; l.hostKey = nil }), false},
	}
	forbidden := []string{base64.StdEncoding.EncodeToString(h.pub.Marshal()), base64.StdEncoding.EncodeToString(h.cert), "session-one", "session-two"}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.data()
			sig, err := h.bound(t, tc.binds...).Sign(h.pub, data)
			if (err == nil) != tc.signs {
				t.Fatalf("Sign over the socket = %v, want signed = %v", err, tc.signs)
			}
			if tc.signs {
				if err := h.pub.Verify(data, sig); err != nil {
					t.Errorf("the signature does not verify: %v", err)
				}
			}
			var binds []readagent.Bind
			for _, b := range tc.binds {
				binds = append(binds, readagent.Bind{SessionID: []byte(b.session), Forwarding: b.forwarding})
			}
			_, refused := loginSigner{h.s}.SignBound(binds, data)
			if (refused == nil) != tc.signs {
				t.Fatalf("SignBound = %v, want signed = %v", refused, tc.signs)
			}
			if refused == nil {
				return
			}
			if !errors.Is(refused, readagent.ErrRefused) {
				t.Errorf("SignBound = %v, want %v", refused, readagent.ErrRefused)
			}
			for _, secret := range append(forbidden, string(h.cert), string(h.pub.Marshal())) {
				if strings.Contains(refused.Error(), secret) {
					t.Errorf("the refusal holds %.20q of the key, the certificate or the session", secret)
				}
			}
		})
	}
	t.Run("a bound login that asks for an RSA hash", func(t *testing.T) {
		a := h.bound(t, one)
		data := newLoginRequest("session-one", h.cert).bytes()
		if _, err := a.SignWithFlags(h.pub, data, 0); err != nil {
			t.Fatalf("the same request with no flags: %v", err)
		}
		if _, err := a.SignWithFlags(h.pub, data, agent.SignatureFlagRsaSha256); err == nil {
			t.Error("the holder signed with a flag that picks an RSA hash")
		}
	})
	t.Run("the 17th bind of a connection", func(t *testing.T) {
		var steps []bindStep
		for i := range 16 {
			steps = append(steps, bindStep{fmt.Sprintf("session-%d", i), false})
		}
		a := h.bound(t, steps...)
		if _, err := a.Extension(bindExtension, bindRequest("session-16", false)); err == nil {
			t.Fatal("the holder took a 17th bind")
		}
		if _, err := a.Sign(h.pub, newLoginRequest("session-16", h.cert).bytes()); err == nil {
			t.Error("the holder signed for the session of the bind that it refused")
		}
		if _, err := a.Sign(h.pub, newLoginRequest("session-15", h.cert).bytes()); err == nil {
			t.Error("the holder signed on a connection that it had refused a bind of")
		}
	})
	t.Run("every other request of the agent protocol", func(t *testing.T) {
		_, priv := newLoginKeyPair(t)
		for _, tc := range []struct {
			name string
			do   func(agent.ExtendedAgent) error
		}{
			{"add a key", func(a agent.ExtendedAgent) error { return a.Add(agent.AddedKey{PrivateKey: priv}) }},
			{"remove its key", func(a agent.ExtendedAgent) error { return a.Remove(h.pub) }},
			{"a signature by another key, for a bound login", func(a agent.ExtendedAgent) error {
				_, err := a.Extension(bindExtension, bindRequest("session-one", false))
				if err != nil {
					t.Fatal(err)
				}
				_, err = a.Sign(h.other, newLoginRequest("session-one", h.cert).bytes())
				return err
			}},
			{"remove every key", func(a agent.ExtendedAgent) error { return a.RemoveAll() }},
			{"lock", func(a agent.ExtendedAgent) error { return a.Lock([]byte("x")) }},
			{"unlock", func(a agent.ExtendedAgent) error { return a.Unlock([]byte("x")) }},
			{"an extension that is not a bind", func(a agent.ExtendedAgent) error { _, err := a.Extension("query", nil); return err }},
		} {
			a := h.connect(t)
			if err := tc.do(a); err == nil {
				t.Errorf("%s: the holder answered a request that it must refuse", tc.name)
			}
		}
		listed, err := h.connect(t).List()
		if err != nil || len(listed) != 1 || !bytes.Equal(listed[0].Blob, h.pub.Marshal()) {
			t.Fatalf("List = %v, %v, want the holder's 1 key", listed, err)
		}
	})
}

// loginServer is an SSH server on 127.0.0.1 that logs in a user certificate signed by its CA. It is x/crypto's server and not
// sshd, so that a test chooses what the host does with an agent that it is given.
type loginServer struct {
	port    int
	hostKey ssh.Signer
	checker *ssh.CertChecker

	mu        sync.Mutex
	logins    []string
	forwarded struct {
		asked, listed bool
		signed        map[string]bool
	}
}

func newLoginServer(t *testing.T, ca ssh.PublicKey) *loginServer {
	t.Helper()
	s := &loginServer{hostKey: softSigner(t), checker: &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool { return equalKeys(auth, ca) },
	}}
	s.forwarded.signed = map[string]bool{}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("the listener is on %T", ln.Addr())
	}
	s.port = addr.Port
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
			wg.Go(func() { s.serve(c) })
		}
	})
	return s
}

func (s *loginServer) serve(nc net.Conn) {
	defer func() { _ = nc.Close() }()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if _, ok := key.(*ssh.Certificate); !ok {
			return nil, errors.New("only a certificate logs in here")
		}
		return s.checker.Authenticate(meta, key)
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
		go s.session(sc, ch, requests)
	}
}

func (s *loginServer) session(sc *ssh.ServerConn, ch ssh.Channel, requests <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	var probed chan struct{}
	for req := range requests {
		switch req.Type {
		case "auth-agent-req@openssh.com":
			_ = req.Reply(true, nil)
			probed = make(chan struct{})
			go func() {
				defer close(probed)
				s.useForwardedAgent(sc)
			}()
		case "exec":
			_ = req.Reply(true, nil)
			if probed != nil {
				<-probed
			}
			s.mu.Lock()
			s.logins = append(s.logins, sc.User())
			s.mu.Unlock()
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func (s *loginServer) useForwardedAgent(sc *ssh.ServerConn) {
	ch, reqs, err := sc.OpenChannel("auth-agent@openssh.com", nil)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	defer func() { _ = ch.Close() }()
	a := agent.NewClient(ch)
	keys, err := a.List()
	s.mu.Lock()
	s.forwarded.asked, s.forwarded.listed = true, err == nil && len(keys) == 1
	s.mu.Unlock()
	if err != nil || len(keys) != 1 {
		return
	}
	tries := map[string]func() error{
		"with the session that the agent was forwarded from": func() error {
			_, err := a.Sign(keys[0], newLoginRequest(string(sc.SessionID()), keys[0].Blob).bytes())
			return err
		},
		"after a bind of its own that says the connection is not forwarded": func() error {
			_, _ = a.Extension(bindExtension, bindRequest("the server's own session", false))
			_, err := a.Sign(keys[0], newLoginRequest("the server's own session", keys[0].Blob).bytes())
			return err
		},
	}
	for name, try := range tries {
		signed := try() == nil
		s.mu.Lock()
		s.forwarded.signed[name] = signed
		s.mu.Unlock()
	}
}

type sshRig struct {
	login  *loginRig
	server *loginServer
	config string
}

func newSSHRig(t *testing.T) *sshRig {
	t.Helper()
	r := newLoginRig(t, tierSecretService)
	pub, err := r.call(t, true)
	if err != nil {
		t.Fatal(err)
	}
	ca := softSigner(t)
	writeFile(t, r.path("login/id-cert.pub"), string(certLine(t, pub, ca)))
	server := newLoginServer(t, ca.PublicKey())
	dir := t.TempDir()
	known := filepath.Join(dir, "known_hosts")
	writeFile(t, known, "web1 "+keyLine(server.hostKey.PublicKey())+"\n")
	config := filepath.Join(dir, "config")
	writeFile(t, config, strings.Join([]string{
		"Host web1", "HostName 127.0.0.1", fmt.Sprintf("Port %d", server.port), "User owner", "HostKeyAlias web1",
		"IdentityFile " + r.path(LoginPubFile), "CertificateFile " + r.path("login/id-cert.pub"),
		"IdentityAgent " + r.sock, "IdentitiesOnly yes", "ForwardAgent no",
		"UserKnownHostsFile " + known, "GlobalKnownHostsFile /dev/null", "StrictHostKeyChecking yes",
	}, "\n")+"\n")
	return &sshRig{login: r, server: server, config: config}
}

func certLine(t *testing.T, key ssh.PublicKey, ca ssh.Signer) []byte {
	t.Helper()
	blob := certBlob(t, key, ca, ssh.UserCert)
	cert, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(cert)
}

func (r *sshRig) ssh(t *testing.T, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", append([]string{"-F", r.config, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"}, args...)...) //nolint:gosec // G204: the test's own ssh line
	cmd.Env = signer.OpenSSHEnv(os.Environ(), "HOME="+filepath.Dir(r.config))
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

func TestOwnerSSHLogsInThroughTheLoginHolder(t *testing.T) {
	r := newSSHRig(t)
	if code, out := r.ssh(t, "web1", "true"); code != 0 {
		t.Fatalf("ssh through the holder exited %d: %s", code, out)
	}
	r.server.mu.Lock()
	logins := r.server.logins
	r.server.mu.Unlock()
	if len(logins) != 1 || logins[0] != "owner" {
		t.Errorf("the server logged in %v, want 1 login as owner", logins)
	}
	if err := readagent.Retire(r.login.sock); err != nil {
		t.Fatal(err)
	}
	if code, _ := r.ssh(t, "web1", "true"); code == 0 {
		t.Error("ssh logged in with no holder, so something else holds the key")
	}
	r.login.noPlainPrivateKey(t)
}

// TestTheLoginHolderSignsNothingThroughAForwardedAgent first asserts that OpenSSH forwards the holder at all, so that the test
// fails, and does not pass empty, when it stops doing so.
func TestTheLoginHolderSignsNothingThroughAForwardedAgent(t *testing.T) {
	r := newSSHRig(t)
	if code, out := r.ssh(t, "-A", "web1", "true"); code != 0 {
		t.Fatalf("ssh -A through the holder exited %d: %s", code, out)
	}
	r.server.mu.Lock()
	defer r.server.mu.Unlock()
	if !r.server.forwarded.asked || !r.server.forwarded.listed {
		t.Fatalf("OpenSSH did not forward the holder to the server (asked %v, listed %v)", r.server.forwarded.asked, r.server.forwarded.listed)
	}
	if len(r.server.forwarded.signed) != 2 {
		t.Fatalf("the server tried %d logins through the forwarded agent, want 2", len(r.server.forwarded.signed))
	}
	for name, signed := range r.server.forwarded.signed {
		if signed {
			t.Errorf("the forwarded holder signed a login %s", name)
		}
	}
}
