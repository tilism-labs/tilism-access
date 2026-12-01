package login

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var errNoPolicy = errors.New("this device follows no published policy, so it can't tell which servers you log in to. Run tilism publish first")

// Login is `tilism login`: it follows the head, signs and keeps the owner's login certificate, and writes the ssh config that
// makes ssh use it. A nil Verifier means the one that [publish.Publisher] makes from the ssh-keygen on the PATH, and Exe is an
// absolute path that [sshconfig.CheckPath] accepts.
type Login struct {
	Admin    keys.Admin
	Life     time.Duration
	Verifier sigdoc.Verifier
	Exe      string
}

// Run signs under the owner lock and then the lock of the login certificate, so `ensure` does not sign one as well, and writes
// the ssh config. A head that can't be followed or has ended stops it before any key is made or asked, with no fallback to a
// stored head. A config that can't be written after the certificate was kept is an error, and the certificate stays.
func (l Login) Run(ctx context.Context) error {
	return l.Admin.LockedLogin(func(paths localstate.Paths, s *keys.State) error {
		head, err := l.follow(ctx, paths, s)
		if err != nil {
			return err
		}
		cert, err := SignAndStore(ctx, l.Admin, paths.Owner, *s, head, l.Life)
		if err != nil {
			return err
		}
		until := Until(cert).Local().Format("15:04")
		written, err := l.writeConfig(paths.Owner, head)
		if err != nil {
			return fmt.Errorf("you are signed in until %s, but the ssh config wasn't written: %w", until, err)
		}
		_, _ = fmt.Fprintf(l.Admin.Out, "Signed in to %d servers until %s.\n", Servers(cert.ValidPrincipals), until)
		for _, left := range written.Skipped {
			_, _ = fmt.Fprintf(l.Admin.Out, "Left out of your ssh config: %s, %s.\n", left.Name, left.Reason)
		}
		for _, note := range written.Notes {
			_, _ = fmt.Fprintln(l.Admin.Out, note)
		}
		return nil
	})
}

// writeConfig needs the owner lock held by its caller, as [sshconfig.Write] and [hosts.Load] do.
func (l Login) writeConfig(owner string, head policydoc.Doc) (sshconfig.Written, error) {
	pins, err := hosts.Load(owner)
	if err != nil {
		return sshconfig.Written{}, err
	}
	return sshconfig.Write(sshconfig.Input{State: owner, Exe: l.Exe, Head: head, Hosts: pins})
}

// Renew is the signing of `tilism ensure`, whose caller holds the login certificate lock alone, and it reads no network and
// takes no owner lock because ensure runs under ssh. It signs only for the stored head that the owner state follows, and a
// stored head ahead of or behind the state's is [publish.ErrStateOffTheStoredHead]. It returns when the certificate ends.
func (l Login) Renew(ctx context.Context) (time.Time, error) {
	paths, s, err := l.Admin.Owner()
	if err != nil {
		return time.Time{}, err
	}
	if !s.Published || s.Head == nil {
		return time.Time{}, errNoPolicy
	}
	head, err := publish.Publisher{Admin: l.Admin, Verifier: l.Verifier}.StateHead(ctx, paths, s)
	if err != nil {
		return time.Time{}, err
	}
	cert, err := SignAndStore(ctx, l.Admin, paths.Owner, s, head.Doc(), l.Life)
	if err != nil {
		return time.Time{}, err
	}
	return Until(cert), nil
}

// follow returns the verified head that s follows, which [publish.Publisher.FollowHead] gives and is not an ended one.
func (l Login) follow(ctx context.Context, paths localstate.Paths, s *keys.State) (policydoc.Doc, error) {
	if !s.Published || s.Head == nil {
		return policydoc.Doc{}, errNoPolicy
	}
	service, err := s.Service()
	if err != nil {
		return policydoc.Doc{}, err
	}
	key, err := l.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return policydoc.Doc{}, err
	}
	head, _, err := publish.Publisher{Admin: l.Admin, Verifier: l.Verifier}.FollowHead(ctx, paths, service, s, key.Read)
	if err != nil {
		return policydoc.Doc{}, err
	}
	return head.Doc(), nil
}
