package unixpeer

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// The kernel reports the uid of whoever connected, which in a test is this process, so the refusal rows ask for a uid
// that is not ours.
func TestUnixPeerCheckRefusesAnotherUID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		t.Fatalf("dialing a unix socket gave a %T", conn)
	}

	me := os.Geteuid()
	for _, tc := range []struct {
		name string
		uid  int
		want error
	}{
		{"the peer is this user", me, nil},
		{"the peer is another user", me + 1, ErrWrongPeer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Check(uc, tc.uid); !errors.Is(err, tc.want) {
				t.Fatalf("Check(uid %d) = %v, want %v", tc.uid, err, tc.want)
			}
		})
	}
}
