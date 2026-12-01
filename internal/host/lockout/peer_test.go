package lockout

import (
	"errors"
	"testing"
)

func TestParseSSHConnectionTakesOnlyTwoAddressesAndTwoPorts(t *testing.T) {
	for _, tc := range []struct {
		name, session, wantSpec string
	}{
		{name: "the session of an IPv4 client", session: "192.0.2.1 50000 192.0.2.10 22", wantSpec: "host=192.0.2.1,addr=192.0.2.1,laddr=192.0.2.10,lport=22"},
		{name: "the session of an IPv6 client", session: "2001:db8::1 50000 2001:db8::10 2222", wantSpec: "host=2001:db8::1,addr=2001:db8::1,laddr=2001:db8::10,lport=2222"},
		{name: "no session"},
		{name: "3 fields", session: "192.0.2.1 50000 192.0.2.10"},
		{name: "a client that is a host name", session: "web1 50000 192.0.2.10 22"},
		{name: "a server address with a zone", session: "192.0.2.1 50000 fe80::1%eth0 22"},
		{name: "a port of 0", session: "192.0.2.1 50000 192.0.2.10 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParseSSHConnection(tc.session)
			if got := p.spec(); tc.wantSpec != "" && (err != nil || got != tc.wantSpec) || tc.wantSpec == "" && !errors.Is(err, ErrSession) {
				t.Errorf("ParseSSHConnection(%q) = %q, %v; want %q, or %v for no spec", tc.session, got, err, tc.wantSpec, ErrSession)
			}
		})
	}
}
