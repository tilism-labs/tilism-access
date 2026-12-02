//go:build unix

package cmd

import (
	"net"
	"net/netip"
)

// hostAddrs is the addresses of this server's up interfaces. A confined join may not open the netlink or routing socket
// that net.Interfaces uses, so the unconfined parent reads them and hands the child --self-addr
// ([joinOptions.confinedArgs]).
func hostAddrs() ([]netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(n.IP); ok {
					out = append(out, addr)
				}
			}
		}
	}
	return out, nil
}
