package t1

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/e2e/drive"
	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
)

func (h *host) requireEnrolRefused(anchor []byte) {
	h.t.Helper()
	res := h.apply(anchor, "enroll")
	stderr := string(res.Stderr)
	if res.Exit == 0 || !strings.Contains(stderr, platform.ErrInvalid.Error()) || !strings.Contains(stderr, fmt.Sprintf("id=%q", h.traits.refusedID)) {
		h.fatalf("enroll exited %d, want the platform's refusal of id %q (%v):\nstdout %s\nstderr %s", res.Exit, h.traits.refusedID, platform.ErrInvalid, res.Stdout, stderr)
	}
}

func (h *host) requireRunRefusedBelowFloor() {
	h.t.Helper()
	res := h.apply(nil, "run")
	if res.Exit == 0 || len(res.Stdout) != 0 || !strings.Contains(string(res.Stderr), generation.ErrNoKRLListing.Error()) {
		h.fatalf("run exited %d, want the refusal of a host whose OpenSSH can't list a key revocation list (%v):\nstdout %s\nstderr %s",
			res.Exit, generation.ErrNoKRLListing, res.Stdout, res.Stderr)
	}
}

// putSyncKey writes sync/key.pub as the sync account, because enroll writes the first applied report only once that key
// exists.
func (h *host) putSyncKey() {
	h.t.Helper()
	h.must(drive.AsSync(fixture.Line(signer(h.t).PublicKey()), "tee", drive.SpoolDir+"/sync/key.pub"))
}

func (h *host) step(f func(context.Context, drive.Host) error) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), commandTimeout)
	defer cancel()
	if err := f(ctx, h.drive()); err != nil {
		h.fatal(err)
	}
}

func (h *host) enrol(anchor []byte) {
	h.t.Helper()
	h.step(func(ctx context.Context, d drive.Host) error {
		got, err := d.EnrolKeys(ctx, anchor)
		switch {
		case err != nil:
			return err
		case got.ReportPub == nil || bytes.Equal(got.ReportPub.Marshal(), got.HostPub.Marshal()):
			return fmt.Errorf("enroll answered the report key %v, which is no key or the host key", got.ReportPub)
		}
		return nil
	})
}

func (h *host) build() string {
	h.t.Helper()
	var build string
	h.step(func(ctx context.Context, d drive.Host) error {
		var err error
		build, err = d.Build(ctx)
		return err
	})
	return build
}

func (h *host) deliver(entry []byte) {
	h.t.Helper()
	h.delivered++
	name := fmt.Sprintf("entry-%d", h.delivered)
	h.step(func(ctx context.Context, d drive.Host) error { return d.Deliver(ctx, name, entry) })
}

func (h *host) send(d fixture.Document) {
	h.t.Helper()
	entry, err := fixture.InboxEntry(h.build(), d)
	if err != nil {
		h.fatal(err)
	}
	h.deliver(entry)
}

func (h *host) requireApplied(hash string) {
	h.t.Helper()
	h.step(func(ctx context.Context, d drive.Host) error { return d.RequireApplied(ctx, hash) })
}

type session struct {
	account string
	options []string
	command []string
}

type sessionOpt func(*session)

func asAccount(account string) sessionOpt { return func(s *session) { s.account = account } }

func withOptions(options ...string) sessionOpt {
	return func(s *session) { s.options = append(s.options, options...) }
}

func running(argv ...string) sessionOpt { return func(s *session) { s.command = argv } }

// loginAs presents the certificate to the container's sshd with the row's own ssh and returns ssh's exit status: 0 for a
// login that its command ended, 255 for a refusal, and otherwise the command's. A login with no certificate presents its
// key as itself.
func (h *host) loginAs(name string, l fixture.Login, verbose bool, opts ...sessionOpt) lab.Result {
	h.t.Helper()
	s := session{account: fixture.Account, command: []string{"true"}}
	for _, o := range opts {
		o(&s)
	}
	key := "/root/t1-" + name
	files := []lab.File{{Path: key, Data: l.Key, Mode: 0o600}}
	if len(l.Cert) > 0 {
		files = append(files, lab.File{Path: key + "-cert.pub", Data: l.Cert, Mode: 0o644})
	}
	h.put(files...)
	argv := append([]string{"ssh"}, fixture.SSHOptions(key, verbose)...)
	argv = append(argv, s.options...)
	argv = append(argv, s.account+"@127.0.0.1")
	return h.try(lab.Cmd{Argv: append(argv, s.command...)})
}

func (h *host) requireLogin(name string, l fixture.Login, want int, opts ...sessionOpt) {
	h.t.Helper()
	if res := h.loginAs(name, l, false, opts...); res.Exit != want {
		verbose := h.loginAs(name, l, true, opts...)
		log := h.try(lab.Cmd{Argv: []string{"journalctl", "--no-pager", "-n", "100", "-u", "ssh.service", "-u", "sshd.service"}})
		h.fatalf("the login with the %s certificate exited %d, want %d:\nssh -v:\n%s\nsshd's log:\n%s", name, res.Exit, want, verbose.Combined(), log.Combined())
	}
}

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	s, err := fixture.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	return s
}
