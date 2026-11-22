package lab

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"strings"
)

// Network is the Docker network of a run's containers that talk to each other. Only [Lab.Network] makes one, so that a
// caller cannot name `host` or `bridge` and get a network that reaches outside.
type Network struct {
	name    string
	gateway netip.Addr
}

func (n *Network) Name() string { return n.name }

// Gateway is the VM's address on the network, which the containers reach. A process on the VM that serves them listens on
// this address and never on 0.0.0.0, which would also answer on every other interface of the VM.
func (n *Network) Gateway() netip.Addr { return n.gateway }

// Network is the lab's 1 network, which it makes on the first call and returns on every later one. It is internal: the
// containers reach each other by container name and the VM at [Network.Gateway], and nothing beyond the VM.
func (l *Lab) Network(ctx context.Context) (*Network, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.network != nil {
		return l.network, nil
	}
	name := namePrefix + l.id
	res, err := docker(ctx, nil, "network", "create", "--internal", "--ipv6=false", "--label", Label+"="+l.id, name)
	switch {
	case err != nil:
		return nil, fmt.Errorf("lab: network %s: %w", name, err)
	case res.Exit != 0:
		return nil, fmt.Errorf("lab: network %s: exit %d: %s", name, res.Exit, bytes.TrimSpace(res.Stderr))
	}
	// The network has no IPv6, so its first IPAM entry is its IPv4 subnet, and Docker gives the bridge the gateway of it.
	gateway, err := inspectAddr(ctx, "network", name, "{{(index .IPAM.Config 0).Gateway}}")
	if err != nil {
		return nil, err
	}
	l.network = &Network{name: name, gateway: gateway}
	return l.network, nil
}

// Address is the IPv4 address of c on n, which the VM reaches, because the VM cannot resolve a container's name. It is
// the address that Docker gave c, whichever other networks c is on.
func (c *Container) Address(ctx context.Context, n *Network) (netip.Addr, error) {
	return inspectAddr(ctx, "container", c.Name, fmt.Sprintf("{{(index .NetworkSettings.Networks %q).IPAddress}}", n.name))
}

func inspectAddr(ctx context.Context, kind, name, format string) (netip.Addr, error) {
	res, err := docker(ctx, nil, kind, "inspect", "--format", format, name)
	switch {
	case err != nil:
		return netip.Addr{}, fmt.Errorf("lab: inspect %s %s: %w", kind, name, err)
	case res.Exit != 0:
		return netip.Addr{}, fmt.Errorf("lab: inspect %s %s: exit %d: %s", kind, name, res.Exit, bytes.TrimSpace(res.Stderr))
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(string(res.Stdout)))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("lab: %s %s has no address: %w", kind, name, err)
	}
	return addr, nil
}
