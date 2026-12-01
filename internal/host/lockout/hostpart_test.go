package lockout

import (
	"net/netip"
	"strings"
	"testing"
)

func TestHostPartHoldsWhereAllowedUserMatchesIt(t *testing.T) {
	owner := client{addr: netip.MustParseAddr("192.0.2.1")}
	ten := client{addr: netip.MustParseAddr("10.0.0.1")}
	for _, tc := range []struct {
		name        string
		from        client
		host        string
		useDNS      bool
		allow, deny bool
	}{
		{name: "the client's address", from: owner, host: "192.0.2.1", allow: true, deny: true},
		{name: "another address", from: owner, host: "127.0.0.1"},
		{name: "a prefix that holds the client", from: owner, host: "192.0.2.0/24", allow: true, deny: true},
		{name: "a glob of the client's address", from: owner, host: "192.0.2.*", allow: true, deny: true},
		{name: "a negated prefix after one that holds", from: owner, host: "192.0.2.0/24,!192.0.2.0/25"},
		{name: "a prefix with host bits set, which sshd refuses", from: owner, host: "192.0.2.1/24", deny: true},
		{name: "inet_aton shorthand for the client's address, which netip refuses", from: ten, host: "10.1", deny: true},
		{name: "the client's address in hex, which netip refuses", from: ten, host: "0xa000001", deny: true},
		{name: "a prefix length with a leading zero, which netip refuses", from: ten, host: "10.0.0.0/08", deny: true},
		{name: "an IPv6 prefix with a zone, which netip reads as the zone 1/64", from: owner, host: "fe80::1%1/64", deny: true},
		{name: "a prefix length with a sign, which strtonum takes", from: ten, host: "10.0.0.0/+8", deny: true},
		{name: "a negative zero prefix length, which strtonum takes", from: ten, host: "0.0.0.0/-0", deny: true},
		{name: "a prefix length after a blank, which strtonum takes", from: ten, host: "10.0.0.0/ 8", deny: true},
		{name: "an octal part, which inet_aton takes", from: ten, host: "012.0.0.1", deny: true},
		{name: "an IPv4-mapped address", from: ten, host: "::ffff:10.0.0.1", deny: true},
		{name: "an IPv4-mapped prefix", from: ten, host: "::ffff:10.0.0.0/104", deny: true},
		{name: "an IPv6 address in upper case, which netip spells in lower case", from: owner, host: "FE80::1", deny: true},
		{name: "an IPv6 prefix in upper case, which netip spells in lower case", from: owner, host: "2001:DB8::/32", deny: true},
		{name: "a glob holding a slash, which the host does not read", from: ten, host: "10.0.0.*/8", deny: true},
		{name: "a prefix in netip's spelling that holds the client", from: ten, host: "10.0.0.0/8", allow: true, deny: true},
		{name: "a glob of the last part of the client's address", from: ten, host: "10.0.0.*", allow: true, deny: true},
		{name: "a host name glob, which never names an address", from: ten, host: "*.example.com"},
		{name: "a list with a subpattern as long as sshd's limit, which sshd stops at", from: ten, host: "*," + strings.Repeat("q", maxPattern), deny: true},
		{name: "a client that is not known", host: "192.0.2.1", deny: true},
		{name: "a host name that a reverse lookup gives", from: owner, host: "192.0.2.1", useDNS: true, deny: true},
		{name: "a check that judges no session", from: anyClient, host: "127.0.0.1", allow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if allow, deny := tc.from.holds(tc.host, false, tc.useDNS), tc.from.holds(tc.host, true, tc.useDNS); allow != tc.allow || deny != tc.deny {
				t.Errorf("holds(%q) = %v on an AllowUsers and %v on a DenyUsers; want %v and %v", tc.host, allow, deny, tc.allow, tc.deny)
			}
		})
	}
}
