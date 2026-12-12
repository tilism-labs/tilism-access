package integrationsshd

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/e2e/images"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
)

// The rows of the lab's network are not parallel: [lab.Lab.Sweep] in the last one removes every container of the run, so it must not overlap a row that
// has a container up.
const networkService = "alpine-3.24"

func networkImage(t *testing.T) (*lab.Lab, string) {
	t.Helper()
	l := labFor(t)
	tag, err := l.Image(networkService, images.Dockerfile(networkService))
	if err != nil {
		t.Fatal(err)
	}
	return l, tag
}

func removeOnCleanup(t *testing.T, c *lab.Container) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), commandTimeout)
		defer cancel()
		if err := c.Remove(ctx); err != nil {
			t.Errorf("remove %s: %v", c.Name, err)
		}
	})
}

// execIn runs argv in c as root and returns its result. A command that is not in the image stops the test, so a failure
// always means the command ran.
func execIn(t *testing.T, c *lab.Container, argv ...string) lab.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), commandTimeout)
	defer cancel()
	res, err := c.Exec(ctx, lab.Cmd{Argv: argv})
	if err != nil {
		t.Fatalf("%s: %v", strings.Join(argv, " "), err)
	}
	return res
}

func TestIntegrationSshdContainersOnALabNetworkReachEachOtherByNameAndTheVMGatewayAndNothingBeyond(t *testing.T) {
	citier.Require(t)
	l, tag := networkImage(t)
	n, err := l.Network(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	a, err := l.Start(t.Context(), l.Name("net-a"), tag, lab.OpenRC, lab.OnNetwork(n))
	if err != nil {
		t.Fatal(err)
	}
	removeOnCleanup(t, a)
	b, err := l.Run(t.Context(), l.Name("net-b"), tag, lab.OnNetwork(n))
	if err != nil {
		t.Fatal(err)
	}
	removeOnCleanup(t, b)

	for _, p := range [][2]*lab.Container{{a, b}, {b, a}} {
		if res := execIn(t, p[0], "ping", "-c", "1", "-W", "3", p[1].Name); res.Exit != 0 {
			t.Errorf("%s does not reach %s by name:\n%s", p[0].Name, p[1].Name, res.Combined())
		}
	}
	got, err := a.Address(t.Context(), n)
	if err != nil {
		t.Fatal(err)
	}
	if own := ownAddress(t, a); got != own {
		t.Errorf("Address of %s is %s, and the container reports %s", a.Name, got, own)
	}

	if res := execIn(t, a, "ip", "route"); strings.Contains("\n"+string(res.Stdout), "\ndefault") {
		t.Errorf("the network has a default route:\n%s", res.Stdout)
	}
	if res := execIn(t, a, "nslookup", "example.com"); res.Exit == 0 {
		t.Errorf("%s resolves an outside name:\n%s", a.Name, res.Combined())
	}

	// Listen on the gateway address and nowhere else, as the coordinator's e2e does. The listener, not a port that the VM
	// happens to serve, makes the row fail on a wrong address.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(n.Gateway().String(), "0"))
	if err != nil {
		t.Fatalf("listen on the gateway %s: %v", n.Gateway(), err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	listener, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(int(listener.Port()))
	if res := execIn(t, a, "nc", "-w", "3", listener.Addr().String(), port); res.Exit != 0 {
		t.Errorf("%s does not reach the VM's listener at %s:\n%s", a.Name, listener, res.Combined())
	}
}

func ownAddress(t *testing.T, c *lab.Container) netip.Addr {
	t.Helper()
	out := strings.Fields(string(execIn(t, c, "ip", "-4", "-o", "addr", "show", "eth0").Stdout))
	i := slices.Index(out, "inet")
	if i < 0 || i+1 == len(out) {
		t.Fatalf("eth0 of %s has no IPv4 address: %q", c.Name, out)
	}
	p, err := netip.ParsePrefix(out[i+1])
	if err != nil {
		t.Fatalf("eth0 of %s: %v", c.Name, err)
	}
	return p.Addr()
}

func TestIntegrationSshdRunKeepsTheImagesEntrypointAndTakesTheEnvironmentAndMemoryLimit(t *testing.T) {
	citier.Require(t)
	l, tag := networkImage(t)
	c, err := l.Run(t.Context(), l.Name(t.Name()), tag, lab.Env("TILISM_E2E_VAR=value"), lab.Memory("256m"))
	if err != nil {
		t.Fatal(err)
	}
	removeOnCleanup(t, c)

	for _, want := range []struct {
		argv []string
		out  string
	}{
		{[]string{"printenv", "TILISM_E2E_VAR"}, "value"},
		{[]string{"cat", "/sys/fs/cgroup/memory.max"}, "268435456"},
		{[]string{"cat", "/proc/1/comm"}, "init"},
		{[]string{"ip", "route"}, ""},
	} {
		if res := execIn(t, c, want.argv...); res.Exit != 0 || strings.TrimSpace(string(res.Stdout)) != want.out {
			t.Errorf("%s exited %d and printed %q, want exit 0 and %q", strings.Join(want.argv, " "), res.Exit, res.Stdout, want.out)
		}
	}
}

func TestIntegrationSshdSweepRemovesTheLabNetwork(t *testing.T) {
	citier.Require(t)
	l, tag := networkImage(t)
	n, err := l.Network(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	c, err := l.Run(t.Context(), l.Name(t.Name()), tag, lab.OnNetwork(n))
	switch {
	case err == nil:
		removeOnCleanup(t, c)
		t.Errorf("a container started on %s after Sweep", n.Name())
	case !strings.Contains(err.Error(), n.Name()+" not found"):
		t.Errorf("starting on %s after Sweep failed, but not as a network that is not found: %v", n.Name(), err)
	}
}
