package login

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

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

// Run signs under the lock of the login certificate, so `ensure` does not sign one as well, and holds the owner lock only to
// read the state and keep the result, which a state changed meanwhile does not keep. A head that can't be followed or has ended
// stops it before any key is made or asked, with no fallback to a stored head. A config that can't be written after the
// certificate was kept is an error, and the certificate stays.
func (l Login) Run(ctx context.Context) error {
	return l.Admin.LockedLogin(ctx, func(snap *keys.Snapshot) (func() error, error) {
		paths, s := snap.Paths, &snap.State
		followed, err := l.follow(ctx, paths, s)
		if err != nil {
			return nil, err
		}
		head := followed.Head().Doc()
		cert, err := sign(ctx, l.Admin, paths.Owner, *s, head, l.Life)
		if err != nil {
			return nil, err
		}
		return func() error {
			if err := l.publisher().KeepRead(ctx, paths, s, followed); err != nil {
				return err
			}
			if err := store(l.Admin, paths.Owner, *s, cert); err != nil {
				return err
			}
			return l.configure(paths.Owner, head, cert)
		}, nil
	})
}

func (l Login) configure(owner string, head policydoc.Doc, cert *ssh.Certificate) error {
	until := publish.When(Until(cert))
	written, err := l.writeConfig(owner, head)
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
}

func (l Login) publisher() publish.Publisher {
	return publish.Publisher{Admin: l.Admin, Verifier: l.Verifier}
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
	head, err := l.publisher().StateHead(ctx, paths, s)
	if err != nil {
		return time.Time{}, err
	}
	cert, err := SignAndStore(ctx, l.Admin, paths.Owner, s, head.Doc(), l.Life)
	if err != nil {
		return time.Time{}, err
	}
	return Until(cert), nil
}

// follow is the verified follow of the head of the policy that s follows, made with no lock held and written by
// [publish.Publisher.KeepRead]. The head is never an ended one.
func (l Login) follow(ctx context.Context, paths localstate.Paths, s *keys.State) (publish.ReadFollow, error) {
	if !s.Published || s.Head == nil {
		return publish.ReadFollow{}, errNoPolicy
	}
	service, err := s.Service()
	if err != nil {
		return publish.ReadFollow{}, err
	}
	key, err := l.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return publish.ReadFollow{}, err
	}
	return l.publisher().FollowToRead(ctx, paths, service, s, key.Read)
}
