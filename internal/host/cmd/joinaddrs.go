//go:build unix

package cmd

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

const maxOfferAddrs = 16

// offerAddrs gives each global unicast address once, IPv4 before IPv6, in netip's spelling, and at most [maxOfferAddrs].
// An address with a zone is left out, since a zone names an interface of this server only.
func offerAddrs(found []netip.Addr) []string {
	var v4, v6 []netip.Addr
	for _, a := range found {
		a = a.Unmap()
		switch {
		case !a.IsGlobalUnicast() || a.Zone() != "" || slices.Contains(v4, a) || slices.Contains(v6, a):
		case a.Is4():
			v4 = append(v4, a)
		default:
			v6 = append(v6, a)
		}
	}
	all := slices.Concat(v4, v6)
	all = all[:min(len(all), maxOfferAddrs)]
	out := make([]string, 0, len(all))
	for _, a := range all {
		out = append(out, a.String())
	}
	return out
}

var errSelfAddr = errors.New("a --self-addr is not a global address of this server in netip's spelling, is given twice, or is past the 16 an offer holds")

// checkSelfAddrs holds the --self-addr addresses from the confining parent to the rules that [offerAddrs] keeps, at most
// 16 and none twice. A list that breaks one is refused whole, since a parent that wrote it is not this build's.
func checkSelfAddrs(given []string) error {
	if len(given) > maxOfferAddrs {
		return fmt.Errorf("%w: %d of them", errSelfAddr, len(given))
	}
	for i, s := range given {
		a, err := netip.ParseAddr(s)
		switch {
		case err != nil || a.String() != s || a.Is4In6():
		case !a.IsGlobalUnicast() || a.Zone() != "":
		case slices.Contains(given[:i], s):
		default:
			continue
		}
		return fmt.Errorf("%w: %s", errSelfAddr, canon.Quote([]byte(s)))
	}
	return nil
}
