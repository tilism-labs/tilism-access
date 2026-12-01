package lockout

import (
	"net/netip"
	"strings"
)

// client is whom refusal judges the host part of an AllowUsers or DenyUsers entry against, since `sshd -T` prints it and
// never evaluates it.
type client struct {
	addr netip.Addr
	// anyone is a check that no session is judged for ([Checker.Check]), where an entry with a host part holds for some
	// clients only, so it lists the account and denies nothing.
	anyone bool
}

var anyClient = client{anyone: true}

func clientOf(p Peer) client { return client{addr: p.Client} }

// holds is whether an entry's host part host holds for c, on a list that denies when deny is set. An unknown client, a
// host name from a reverse lookup (UseDNS yes), or an unreadable host part holds for a DenyUsers and not for an
// AllowUsers, which fails closed.
func (c client) holds(host string, deny, useDNS bool) bool {
	switch {
	case c.anyone:
		return !deny
	case !c.addr.IsValid() || useDNS:
		return deny
	}
	switch hostAndIP(c.addr, host) {
	case 1:
		return true
	case 0:
		return false
	}
	return deny
}

// hostAndIP is OpenSSH's match_host_and_ip for a client whose host name is its address: 1 when patterns names addr and no
// negated entry does, 0 when it does not, and -1 for a list with an entry that sshd or the host can't read.
func hostAndIP(addr netip.Addr, patterns string) int {
	mip := addrList(addr, patterns)
	switch mip {
	case -2:
		return -1
	case -1:
		return 0
	}
	if mhost := patternList(addr.String(), patterns); mhost == -1 || mhost == 0 && mip == 0 {
		return 0
	}
	return 1
}

// addrList is OpenSSH's addr_match_list: 1 when an entry of list holds addr, -1 when a negated one does, 0 when none
// does, and -2 for an entry that sshd or the host can't read, an empty one among them.
func addrList(addr netip.Addr, list string) int {
	ret := 0
	for e := range strings.SplitSeq(list, ",") {
		neg := strings.HasPrefix(e, "!")
		if neg {
			e = e[1:]
		}
		found := false
		switch p, isPrefix, readable := readEntry(e); {
		case !readable:
			return -2
		case isPrefix:
			found = p.Contains(addr)
		default:
			found = match(e, addr.String())
		}
		if found {
			if neg {
				return -1
			}
			ret = 1
		}
	}
	return ret
}

// readEntry is e as addr_pton_cidr reads it, judged from an allow-list of spellings so that every other spelling is unreadable and
// fails closed. sshd reads spellings that netip refuses (10.1, 0xa000001), and judging such an entry as a glob would let a DenyUsers
// through that sshd holds.
func readEntry(e string) (p netip.Prefix, isPrefix, readable bool) {
	if a, err := netip.ParseAddr(e); err == nil {
		if a.Zone() != "" || a.Is4In6() || a.String() != e {
			return netip.Prefix{}, false, false
		}
		return netip.PrefixFrom(a, a.BitLen()), true, true
	}
	if p, err := netip.ParsePrefix(e); err == nil {
		return p, true, !p.Addr().Is4In6() && p.String() == e && p == p.Masked()
	}
	return netip.Prefix{}, false, hostGlob(e)
}

// hostGlob is whether e is a host name or a glob that no address spelling of sshd's is. A pattern of [maxPattern] bytes or
// more is not one, since sshd gives 0 for its whole list on such a subpattern, so it fails closed.
func hostGlob(e string) bool {
	if len(e) >= maxPattern {
		return false
	}
	notAddress := false
	for _, r := range e {
		switch {
		case r == '*' || r == '?':
			notAddress = true
		case 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z':
			notAddress = notAddress || !strings.ContainsRune("abcdefxABCDEFX", r)
		case '0' <= r && r <= '9' || r == '.' || r == '-':
		default:
			return false
		}
	}
	return notAddress
}

// maxPattern is the length of a subpattern at which OpenSSH's match_pattern_list stops and answers 0, the size of its
// 1024-byte buffer.
const maxPattern = 1023

// patternList is OpenSSH's match_pattern_list with its patterns in lower case: 1 when an entry matches s, -1 when a
// negated one does, and 0 when none does.
func patternList(s, patterns string) int {
	got := 0
	for e := range strings.SplitSeq(strings.ToLower(patterns), ",") {
		neg := strings.HasPrefix(e, "!")
		if !match(strings.TrimPrefix(e, "!"), s) {
			continue
		}
		if neg {
			return -1
		}
		got = 1
	}
	return got
}
