package e2evm

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/internal/vm"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
)

func TestE2eVMTheOwnersAdminCertificateLogsInAfterInstallAndTheFirstDocument(t *testing.T) {
	citier.Require(t)
	g := startGuest(t)
	h := installBuild(t, g)
	server := serverName()
	admin, stranger := signer(t), signer(t)
	anchor, err := fixture.Anchor(server, admin.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	doc, err := fixture.Grants(server, admin, now)
	if err != nil {
		t.Fatal(err)
	}

	step(t, "enrol", func(ctx context.Context) error { return h.Enrol(ctx, anchor) })
	var build string
	step(t, "build ID", func(ctx context.Context) error {
		var err error
		build, err = h.Build(ctx)
		return err
	})
	entry, err := fixture.InboxEntry(build, doc)
	if err != nil {
		t.Fatal(err)
	}
	step(t, "deliver the first document", func(ctx context.Context) error { return h.Deliver(ctx, "grants-1", entry) })
	requireApplied(t, h, doc.Hash)

	keys := t.TempDir()
	principal := fixture.Principal(fixture.Account, server)
	for _, c := range []struct {
		name string
		ca   ssh.Signer
		exit int
	}{{"admin", admin, 0}, {"stranger", stranger, 255}} {
		login, err := fixture.Certificate(c.ca, principal, now)
		if err != nil {
			t.Fatal(err)
		}
		key, err := login.Write(keys, c.name)
		if err != nil {
			t.Fatal(err)
		}
		step(t, "the login with the "+c.name+" certificate", func(ctx context.Context) error {
			res, err := g.SSH(ctx, key, fixture.Account, false, nil, "true")
			if err == nil && res.Exit != c.exit {
				verbose, _ := g.SSH(ctx, key, fixture.Account, true, nil, "true")
				log, _ := g.Exec(ctx, lab.Cmd{Argv: []string{"journalctl", "--no-pager", "-n", "100", "-u", "ssh.service"}})
				err = fmt.Errorf("exited %d, want %d:\nssh -v:\n%s\nsshd's log:\n%s", res.Exit, c.exit, verbose.Combined(), log.Combined())
			}
			return err
		})
	}

	// The harness's own key is in the harness account's authorized_keys, which the first sshd would read if apply left it
	// reading that file. Port 2223 is the harness's alone, so a login with this key on port 22 has to be refused.
	step(t, "the harness's own key on port 22", func(ctx context.Context) error {
		res, err := g.SSH(ctx, g.HarnessKey(), vm.Account, false, nil, "true")
		if err == nil && res.Exit != 255 {
			err = fmt.Errorf("exited %d, want 255, a refusal:\n%s", res.Exit, res.Combined())
		}
		return err
	})
}

func TestE2eVMTheGuestReachesNothingOutsideItsVM(t *testing.T) {
	citier.Require(t)
	g := startGuest(t)
	connect := func(host string, port int) []string {
		return []string{"timeout", "10", "bash", "-c", "exec 3<>/dev/tcp/$0/$1", host, strconv.Itoa(port)}
	}
	for _, c := range []struct {
		name  string
		argv  []string
		works bool
	}{
		{"a connect to the guest's own sshd, which is the control of the connects", connect("127.0.0.1", 22), true},
		{"a lookup of localhost, which is the control of the lookup", []string{"getent", "hosts", "localhost"}, true},
		{"a connect to the QEMU gateway on the port that QEMU listens on", connect(vm.Gateway, vm.ForwardPort), false},
		{"a connect to 192.0.2.1:80, an address that is documentation only", connect("192.0.2.1", 80), false},
		{"a lookup of example.com", []string{"getent", "hosts", "example.com"}, false},
	} {
		step(t, c.name, func(ctx context.Context) error {
			res, err := g.Exec(ctx, lab.Cmd{Argv: c.argv})
			if err == nil && (res.Exit == 0) != c.works {
				err = fmt.Errorf("exited %d, but the probe should succeed: %t:\n%s", res.Exit, c.works, res.Combined())
			}
			return err
		})
	}
}
