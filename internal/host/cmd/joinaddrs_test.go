//go:build unix

package cmd

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestTheOffersAddrsAreTheGlobalAddressesIPv4FirstAndAtMost16(t *testing.T) {
	many := make([]string, 0, maxOfferAddrs+1)
	for i := range maxOfferAddrs + 1 {
		many = append(many, fmt.Sprintf("10.0.0.%d", i+1))
	}
	for _, c := range []struct {
		name        string
		found, want []string
	}{
		{"IPv4 before IPv6, and each family in its order", []string{"2001:db8::1", "192.0.2.10", "2001:db8::2", "10.0.0.5"},
			[]string{"192.0.2.10", "10.0.0.5", "2001:db8::1", "2001:db8::2"}},
		{"loopback, link-local, a zone, the unspecified address and a repeat left out, a mapped IPv4 address unmapped",
			[]string{"127.0.0.1", "::1", "169.254.1.1", "fe80::1", "2001:db8::1%eth0", "0.0.0.0", "::ffff:192.0.2.10", "192.0.2.10"},
			[]string{"192.0.2.10"}},
		{"the first 16", many, many[:maxOfferAddrs]},
	} {
		t.Run(c.name, func(t *testing.T) {
			found := make([]netip.Addr, 0, len(c.found))
			for _, s := range c.found {
				found = append(found, netip.MustParseAddr(s))
			}
			if got := offerAddrs(found); !slices.Equal(got, c.want) {
				t.Errorf("offerAddrs(%s) = %q, want %q", strings.Join(c.found, " "), got, c.want)
			}
		})
	}
}
