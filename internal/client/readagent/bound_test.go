package readagent

import (
	"bytes"
	"crypto/rand"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

type recordingSigner struct {
	ssh.Signer
	mu    sync.Mutex
	binds []Bind
}

func (r *recordingSigner) SignBound(binds []Bind, data []byte) (*ssh.Signature, error) {
	r.mu.Lock()
	r.binds = slices.Clone(binds)
	r.mu.Unlock()
	return r.Sign(rand.Reader, data)
}

func (r *recordingSigner) seen() []Bind {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.binds)
}

func serveBoundIn(t *testing.T, s BoundSigner) string {
	t.Helper()
	sock := filepath.Join(shortDir(t), "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	var running sync.WaitGroup
	running.Go(func() {
		if err := ServeBound(t.Context(), l, s, sock); err != nil {
			t.Errorf("ServeBound: %v", err)
		}
	})
	t.Cleanup(running.Wait)
	return sock
}

const bindFraming = 4*3 + 1 + 2 + 3

func bindBody(session string, forwarding bool, hostKeyLen int) []byte {
	return ssh.Marshal(struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}{make([]byte, hostKeyLen), []byte(session), []byte("sig"), forwarding})
}

func TestBoundHolderTakesOnlyWellFormedBinds(t *testing.T) {
	whole := bindBody("s1", false, 0)
	var seventeen [][]byte
	for i := range maxBinds + 1 {
		seventeen = append(seventeen, bindBody(string(rune('a'+i)), false, 0))
	}
	tests := []struct {
		name   string
		bodies [][]byte
		taken  []bool
		want   []Bind
	}{
		{"a bind, and a bind for a forwarded connection", [][]byte{whole, bindBody("s2", true, 0)}, []bool{true, true},
			[]Bind{{[]byte("s1"), false}, {[]byte("s2"), true}}},
		{"a body of exactly the cap", [][]byte{bindBody("s1", false, maxBindBody-bindFraming)}, []bool{true}, []Bind{{[]byte("s1"), false}}},
		{"a body 1 byte over the cap", [][]byte{bindBody("s1", false, maxBindBody-bindFraming+1)}, []bool{false}, nil},
		{"a body that is cut short", [][]byte{whole[:len(whole)-1]}, []bool{false}, nil},
		{"a body with a byte after the flag", [][]byte{append(slices.Clone(whole), 0)}, []bool{false}, nil},
		{"the 17th bind of a connection", seventeen, append(slices.Repeat([]bool{true}, maxBinds), false), nil},
		{"a bind that is refused, then a bind for the local login", [][]byte{whole[:len(whole)-1], whole}, []bool{false, true}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newKey(t)
			rec := &recordingSigner{Signer: s}
			a := connect(t, serveBoundIn(t, rec))
			for i, body := range tc.bodies {
				if _, err := a.Extension(bindExtension, body); (err == nil) != tc.taken[i] {
					t.Fatalf("bind %d: %v, want taken %v", i, err, tc.taken[i])
				}
			}
			_, err := a.Sign(s.PublicKey(), []byte("data"))
			if signs := !slices.Contains(tc.taken, false); (err == nil) != signs {
				t.Fatalf("Sign: %v, want a signature = %v", err, signs)
			}
			got := rec.seen()
			if len(got) != len(tc.want) {
				t.Fatalf("the signer saw %d binds, want %d", len(got), len(tc.want))
			}
			for i := range got {
				if !bytes.Equal(got[i].SessionID, tc.want[i].SessionID) || got[i].Forwarding != tc.want[i].Forwarding {
					t.Errorf("bind %d = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestBindsBelongToTheirConnection(t *testing.T) {
	s, _ := newKey(t)
	rec := &recordingSigner{Signer: s}
	sock := serveBoundIn(t, rec)
	if _, err := connect(t, sock).Extension(bindExtension, bindBody("s1", false, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := connect(t, sock).Sign(s.PublicKey(), []byte("data")); err != nil {
		t.Fatal(err)
	}
	if got := rec.seen(); len(got) != 0 {
		t.Errorf("a new connection was given %d binds of another, want none", len(got))
	}
}
