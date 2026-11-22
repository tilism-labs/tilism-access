package push

import (
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/enroltest"
)

const maxStdin = 16 << 20

const sessionLimit = 60 * time.Second

type reply struct {
	out    []byte
	stderr string
	status uint32
}

func answerOf(status uint32, text string) reply {
	return reply{out: []byte(text + "\n"), status: status}
}

type receiveServer struct {
	port int
	key  ssh.Signer

	mu       sync.Mutex
	conns    int
	commands []string
	stdins   [][]byte
	script   []reply
	hook     func()
}

func newReceiveServer(t *testing.T, script ...reply) *receiveServer {
	t.Helper()
	s := &receiveServer{key: enroltest.NewSigner(t), script: script}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(s.key)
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
			wg.Go(func() { s.serve(c, cfg) })
		}
	})
	return s
}

func (s *receiveServer) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	defer func() { _ = nc.Close() }()
	_ = nc.SetDeadline(time.Now().Add(sessionLimit))
	s.mu.Lock()
	s.conns++
	s.mu.Unlock()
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

func (s *receiveServer) session(ch ssh.Channel, requests <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	for req := range requests {
		var run struct{ Command string }
		if req.Type != "exec" || ssh.Unmarshal(req.Payload, &run) != nil {
			_ = req.Reply(false, nil)
			continue
		}
		_ = req.Reply(true, nil)
		s.mu.Lock()
		hook := s.hook
		s.mu.Unlock()
		if hook != nil {
			hook()
		}
		in, _ := io.ReadAll(io.LimitReader(ch, maxStdin))
		s.mu.Lock()
		s.commands = append(s.commands, run.Command)
		s.stdins = append(s.stdins, in)
		r := reply{}
		if len(s.script) > 0 {
			r = s.script[min(len(s.stdins)-1, len(s.script)-1)]
		}
		s.mu.Unlock()
		_, _ = ch.Stderr().Write([]byte(r.stderr))
		_, _ = ch.Write(r.out)
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{r.status}))
		return
	}
}

func (s *receiveServer) connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

func (s *receiveServer) pushes() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.stdins)
}

func (s *receiveServer) ran() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.commands)
}
