package publish

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// The refusals of [caServer], made before any ssh runs. Each text is a sentence to the owner and holds no key material.
var (
	// ErrCANotAdded is a server that this device holds no record of, so it has no pinned key and no tilism access that
	// host add put there.
	ErrCANotAdded = errors.New("publish: this device did not add that server, so no CA can be put on it")
	// ErrCAPinUnconfirmed is a record whose pin nothing but the owner's answer vouched for. A man in the middle could answer the
	// install with a CA key of its own, which the policy would then make every server trust.
	ErrCAPinUnconfirmed = errors.New("publish: nothing but your answer vouched for that server's key, and a CA's reach is every server")
)

// checkCAServer is the 1 owner of which servers a CA verb may reach. A name that is no host name is a [UsageError], a server
// with no record is [ErrCANotAdded], and with mustVouch a pin that does not vouch is [ErrCAPinUnconfirmed]. A verb that trusts
// an answer of the server sets mustVouch.
func checkCAServer(paths localstate.Paths, server string, mustVouch bool) error {
	if err := checkHostName(server); err != nil {
		return err
	}
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return err
	}
	record, added := store[server]
	switch {
	case !added:
		return fmt.Errorf("%w. Run tilism host add %s first", ErrCANotAdded, server)
	case mustVouch && !record.Pin.Vouches():
		return fmt.Errorf("%w. Check the key on %s with ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub, and confirm it once host add can (it was pinned by %s)", ErrCAPinUnconfirmed, server, record.Pin)
	}
	data, err := policy.ReadFile(filepath.Join(paths.Owner, policy.FileName))
	if err != nil {
		return fmt.Errorf("reading %s: %w", policy.FileName, err)
	}
	switch _, named, err := hostEntry(data, server); {
	case err != nil:
		return err
	case !named:
		return fmt.Errorf("%s names no host %s, so the policy that follows the install can't name its CA. Put its entry back, as tilism host add made it", policy.FileName, server)
	}
	return nil
}

// HostCAArgs is what `tilism ca host` asks. NoTPM keeps the CA's key in a 0600 file that only the CA's own user reads, where
// the default is the server's TPM.
type HostCAArgs struct {
	Server  string
	NoTPM   bool
	Environ []string
}

// Command is the command line that runs this ca host again, for advice. It keeps --no-tpm when the run had it, because a
// server that made its key in a file refuses a run that asks for the TPM.
func (a HostCAArgs) Command() string {
	words := []string{"tilism", "ca", "host", canon.ShellWord(a.Server)}
	if a.NoTPM {
		words = append(words, "--no-tpm")
	}
	return strings.Join(words, " ")
}

// HostCA is `tilism ca host SERVER`: it has a server that host add added run the routine CA and publishes the policy that names
// it, in 1 approval. No ssh runs under the owner lock, and a failure after the install says that running the command again
// finishes it.
func (p Publisher) HostCA(ctx context.Context, a HostCAArgs) error {
	if err := checkLife(p.Life); err != nil {
		return err
	}
	if err := checkHostName(a.Server); err != nil {
		return err
	}
	if err := p.needTerminal("ca host publishes the policy that names the CA", a.Command()); err != nil {
		return err
	}
	setup, err := p.CASetup(ctx, a.Server)
	if err != nil {
		return err
	}
	custody := enrol.CustodyTPM
	if a.NoTPM {
		custody = enrol.CustodyFile
	}
	p.sayCAPlan(a.Server, custody, setup.Held)
	session, err := setup.Owner.Open(a.Environ, a.Server)
	if err != nil {
		return err
	}
	spec := enrol.CASpec{CoordinatorURL: setup.CoordinatorURL, CoordinatorPin: setup.CoordinatorPin, CoordinatorRoot: setup.CoordinatorRoot,
		Tenant: setup.Tenant, Custody: custody, Anchor: setup.Anchor}
	installed, err := installCA(ctx, session, a.Server, spec)
	switch {
	case errors.Is(err, enrol.ErrCARefused):
		return err
	case err != nil:
		return p.afterCAInstall(a, err)
	}
	say(p.Admin.Out, "Signing this makes %s your routine CA (key %s), so it signs your agents' everyday certificates. Keep agents off it.\n", a.Server, ssh.FingerprintSHA256(installed.CA))
	switch err := p.PublishCAMove(ctx, CAMove{CA: installed.CA, Relay: installed.Relay, Name: a.Server}); {
	case errors.Is(err, ErrCAUnchanged):
		say(p.Admin.Out, "%s is already your routine CA.\n", a.Server)
		return nil
	case err != nil:
		return p.afterCAInstall(a, err)
	}
	say(p.Admin.Out, "%s is now your routine CA.\n", a.Server)
	return nil
}

func (p Publisher) sayCAPlan(server, custody, held string) {
	where := "in " + server + "'s TPM"
	if custody == enrol.CustodyFile {
		where = "in a 0600 file that only its own user reads, which is not encrypted"
	}
	say(p.Admin.Out, "Installing the routine CA on %s, with its key %s. It will sign your agents' everyday certificates for every server, so keep agents off %s.\n", server, where, server)
	if held != "" && held != server {
		say(p.Admin.Out, "Your routine CA is on %s now. Once this publish is out %s signs nothing, and tilism ca uninstall %s removes its key.\n", held, held, held)
	}
}

// installCA runs the install over session and closes it. A session that fails to close is an error whatever the install did, and
// running ca host again finishes it, because the server keeps the keys.
func installCA(ctx context.Context, session *enrol.Session, server string, spec enrol.CASpec) (enrol.CAKeys, error) {
	installed, err := enrol.InstallCA(ctx, session, server, spec)
	return installed, closeSession(session, err)
}

// closeSession closes session and returns err joined with the failure to close, if any. A session that fails to close is an
// error whatever the run on it did.
func closeSession(session *enrol.Session, err error) error {
	if closeErr := session.Close(); closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return err
}

// afterCAInstall is the error of a step from the install on. A busy lock and a locked read key are a [LookError], and every
// other error says that the server may run a CA that the policy doesn't name yet and what finishes that.
func (p Publisher) afterCAInstall(a HostCAArgs, err error) error {
	lead := fmt.Sprintf("%s may run the routine CA, and your policy doesn't name it yet", a.Server)
	err = afterRemote(err, lead, a.Command()+", which keeps its keys")
	var look *LookError
	if errors.As(err, &look) {
		return err
	}
	finish := fmt.Sprintf("Run %s again to finish it, which keeps its keys, or tilism ca uninstall %s to remove it. %s", a.Command(), a.Server, notYetApplied)
	if p.signedMoveWaits() {
		finish = "The signed move is kept, and tilism publish sends it"
	}
	return fmt.Errorf("%s. %s: %w", lead, finish, err)
}

// UninstallCAArgs is what `tilism ca uninstall` asks. Yes answers whether to remove the CA, which is otherwise asked on a
// terminal, and ssh gets only what [ownerssh.Env] keeps of Environ.
type UninstallCAArgs struct {
	Server  string
	Yes     bool
	Environ []string
}

// Command is the command line that runs this removal again, for advice. It has no --yes, because a run again asks.
func (a UninstallCAArgs) Command() string { return "tilism ca uninstall " + canon.ShellWord(a.Server) }

const caRemovalCost = "the CA's key for good, and agents get no routine certificates on any server until tilism ca host names a new CA. Your own logins and break-glass don't use it. If you think the key was stolen, run tilism ca host on another server now, because your servers trust the old key until a new CA is published."

// UninstallCA is `tilism ca uninstall SERVER`: it asks, then has the server remove its routine CA over the owner's session. It
// takes no owner lock, because a refusal would keep a suspected thief's key in place. Its ssh config goes into a private
// directory of this run, never the owner's own, since an unlocked known_hosts write could replace a newer one.
func (p Publisher) UninstallCA(ctx context.Context, a UninstallCAArgs) (err error) {
	if err := checkHostName(a.Server); err != nil {
		return err
	}
	if !a.Yes {
		if err := p.needTerminal("ca uninstall asks you to confirm the removal", a.Command()); err != nil {
			return &UsageError{fmt.Errorf("%w, or add --yes", err)}
		}
	}
	paths, _, err := p.Admin.Owner()
	if err != nil {
		return err
	}
	if err := checkCAServer(paths, a.Server, false); err != nil {
		return err
	}
	head, err := p.StoredHead(ctx, paths)
	switch {
	case errors.Is(err, policydoc.ErrExpired):
		return fmt.Errorf("no ssh config can be written to log in to %s with, and nothing was changed: %w. %s", a.Server, err, republishAdvice)
	case err != nil:
		return fmt.Errorf("the policy that this device last stored can't be read, so no ssh config can be written to log in to %s with, and nothing was changed. Run tilism login: %w", a.Server, err)
	}
	owner, err := p.writePrivateOwnerConfig(paths, head.Doc())
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := owner.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	if err := owner.Check(a.Server); err != nil {
		return err
	}
	named, fingerprint, err := storedCA(head.Doc(), a.Server)
	if err != nil {
		return err
	}
	closing := p.sayCARemoval(a.Server, named, fingerprint)
	if !a.Yes {
		switch yes, err := p.Admin.Confirm(bufio.NewReader(p.Admin.In), "Remove the CA from "+a.Server+"?"); {
		case err != nil:
			return err
		case !yes:
			return fmt.Errorf("not removed, and nothing was changed on %s", a.Server)
		}
	}
	session, err := owner.Open(a.Environ, a.Server)
	if err != nil {
		return err
	}
	switch err := closeSession(session, enrol.UninstallCA(ctx, session, a.Server)); {
	case errors.Is(err, enrol.ErrCARefused):
		return err
	case err != nil:
		return fmt.Errorf("%w. Running %s again finishes what it began. %s", err, a.Command(), notYetApplied)
	}
	say(p.Admin.Out, "%s has no routine CA now.\n", a.Server)
	if closing != "" {
		say(p.Admin.Out, "%s\n", closing)
	}
	return nil
}

// sayCARemoval is step 5 of [Publisher.UninstallCA]. It returns the line that closes a finished removal, which is "" when the
// policy names no CA on server, so that the opening and the close of 1 case are decided in 1 place.
func (p Publisher) sayCARemoval(server string, named bool, fingerprint string) (closing string) {
	if named {
		say(p.Admin.Out, "Your policy names %s as your routine CA (key %s). Removing it deletes %s\n", server, fingerprint, caRemovalCost)
		closing = "Your policy still names its key, which nobody holds now. Running tilism ca host on another server names a new one."
	} else {
		say(p.Admin.Out, "Your stored policy names no CA on %s, so removing it stops nothing that the policy uses.\n", server)
	}
	if p.signedMoveWaits() {
		say(p.Admin.Out, "A signed policy waits on this device. If it names %s's CA, run tilism change cancel before tilism publish sends it.\n", server)
	}
	return closing
}

func storedCA(head policydoc.Doc, server string) (named bool, fingerprint string, err error) {
	if head.CAHost.Name != server {
		return false, "", nil
	}
	key, err := names.KeyLine(head.RoutineCA)
	if err != nil {
		return false, "", fmt.Errorf("the routine CA of the stored policy: %w", err)
	}
	return true, ssh.FingerprintSHA256(key), nil
}

func (p Publisher) signedMoveWaits() bool {
	paths, _, err := p.Admin.Owner()
	if err != nil {
		return false
	}
	waits, err := localstate.PendingPublishExists(paths.Owner)
	return err == nil && waits
}
