package publish

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
)

// The refusals of [checkCAServer]. Each text is a sentence to the owner and holds no key material.
var (
	// ErrCANotAdded is a server that this device holds no record of, so it has no pinned key and no Tilism Access that
	// host add put there.
	ErrCANotAdded = errors.New("publish: this device did not add that server, so no CA can be put on it")
	// ErrCAPinUnconfirmed is a record whose pin nothing verified, a first-use pin whose check the owner skipped. A man in the
	// middle could have answered the enrol with a report key whose reports would name a CA key of its own, which the policy
	// would make every server trust.
	ErrCAPinUnconfirmed = errors.New("publish: nothing verified that server's key, and a CA's reach is every server")
)

// checkCAServer is the 1 owner of which servers a CA verb may name. A name that is no host name is a [UsageError], a server
// with no record is [ErrCANotAdded], and with mustVouch a pin that does not vouch is [ErrCAPinUnconfirmed]. A verb that trusts
// what the server says sets mustVouch.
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
		return fmt.Errorf("%w. Run tlmaccess host add %s first", ErrCANotAdded, server)
	case mustVouch && !record.Pin.Vouches():
		return fmt.Errorf("%w. Check the key on %s with %s, and confirm it once host add can (it was pinned by %s)", ErrCAPinUnconfirmed, server, hosts.KeyCommand, record.Pin)
	}
	data, err := policy.ReadFile(filepath.Join(paths.Owner, policy.FileName))
	if err != nil {
		return fmt.Errorf("reading %s: %w", policy.FileName, err)
	}
	switch _, named, err := hostEntry(data, server); {
	case err != nil:
		return err
	case !named:
		return fmt.Errorf("%s names no host %s, so the policy can't name its CA. Put its entry back, as tlmaccess host add made it", policy.FileName, server)
	}
	return nil
}

// HostCAArgs is what `tlmaccess ca host` asks. NoTPM accepts a routine CA key that the server holds in a 0600 file that only the
// CA's own user reads, which is not encrypted.
type HostCAArgs struct {
	Server string
	NoTPM  bool
}

// Command is the command line that runs this ca host again, for advice. It keeps --no-tpm when the run had it, so that a run
// again is the same run.
func (a HostCAArgs) Command() string {
	words := []string{"tlmaccess", "ca", "host", canon.ShellWord(a.Server)}
	if a.NoTPM {
		words = append(words, "--no-tpm")
	}
	return strings.Join(words, " ")
}

// ErrOldReport is a server whose latest verified report is more than 10 minutes from this device's clock, so its routine CA
// keys can't be checked as current.
var ErrOldReport = errors.New("publish: the server's latest report is more than 10 minutes from this device's clock")

// HostCA is `tlmaccess ca host SERVER`: a publish that makes a server that host add added the routine CA, with the keys of its
// latest verified report, in 1 approval. The publish checks the report again under its own lock, because another device may
// have published since. A busy lock and a locked read key are exit 75 and 77.
func (p Publisher) HostCA(ctx context.Context, a HostCAArgs) error {
	if err := p.checkHostCA(a); err != nil {
		return err
	}
	if err := p.needTerminal("ca host publishes the policy that names the CA", a.Command()); err != nil {
		return err
	}
	_, err := p.moveCAToServer(ctx, a)
	switch {
	case errors.Is(err, ErrCAUnchanged):
		say(p.Admin.Out, "%s is already your routine CA.\n", a.Server)
		return nil
	case err != nil:
		return err
	}
	say(p.Admin.Out, "%s is now your routine CA, which it starts once it applies this policy.\n", a.Server)
	return nil
}

// HostCAApp is [Publisher.HostCA]'s steps with no terminal, where the approval is the signer helper's window. It returns the
// head that the coordination service holds once it took the move, and [ErrCAUnchanged] when the head names the server already.
func (p Publisher) HostCAApp(ctx context.Context, a HostCAArgs) (*keys.Head, error) {
	if err := p.checkHostCA(a); err != nil {
		return nil, err
	}
	p.Admin.Terminal = false
	return p.moveCAToServer(ctx, a)
}

func (p Publisher) checkHostCA(a HostCAArgs) error {
	if err := checkLife(p.Life); err != nil {
		return err
	}
	return checkHostName(a.Server)
}

func (p Publisher) moveCAToServer(ctx context.Context, a HostCAArgs) (*keys.Head, error) {
	move, err := p.reportedCA(ctx, a)
	if err != nil {
		return nil, err
	}
	return p.PublishCAMove(ctx, move)
}

// reportedCA is step 3 of [Publisher.HostCA], under the owner lock and with no ssh: the routine CA that the server's latest
// verified report gives. It refuses, before any key but the read key is opened, an account with no head ([ErrCANoHead]), a
// signed pair that waits ([ErrCAPairFirst]), a head that does not name the server ([ErrNotHeadHost]), and what
// [checkCAServer] refuses.
func (p Publisher) reportedCA(ctx context.Context, a HostCAArgs) (move CAMove, err error) {
	err = p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		service, err := s.Service()
		if err != nil {
			return err
		}
		if err := checkLaterWithNoPair(paths, *s, ErrCANoHead, ErrCAPairFirst); err != nil {
			return err
		}
		read, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
		if err != nil {
			return err
		}
		followed, verifier, err := p.FollowHead(ctx, paths, service, s, read.Read)
		if err != nil {
			return err
		}
		head := followed.Doc()
		if err := checkCAHostable(paths, head, a.Server); err != nil {
			return err
		}
		store, err := hosts.Load(paths.Owner)
		if err != nil {
			return err
		}
		report, _, err := enrol.ReadReport(ctx, enrol.KeyDocRead{Service: service, Tenant: s.Tenant, Host: a.Server, Read: read.Read,
			Verifier: verifier, Head: head, Kept: store[a.Server].KeyDoc, Now: p.Admin.Now()})
		if err != nil {
			return fmt.Errorf("the latest report of %s could not be read, so its routine CA key can't be checked, and nothing was changed: %w", a.Server, err)
		}
		move, err = p.checkReportedCA(paths.Owner, a, head, report)
		if err != nil {
			return err
		}
		move.beforeAsk = func(next policydoc.Doc) error {
			if _, err := p.checkReportedCA(paths.Owner, a, next, report); err != nil {
				return err
			}
			p.sayCAChoice(next, move)
			return nil
		}
		return nil
	})
	return move, err
}

// checkCAHostable refuses, before the server's report is read, a server that head does not name ([ErrNotHeadHost]) or
// that [checkCAServer] does not hold.
func checkCAHostable(paths localstate.Paths, head policydoc.Doc, server string) error {
	if _, named := head.Hosts.Get(server); !named {
		return fmt.Errorf("%w: %s", ErrNotHeadHost, canon.Quote([]byte(server)))
	}
	return checkCAServer(paths, server, true)
}

// hostCAWouldTake is whether `tlmaccess ca host server`, run now with no --no-tpm, would take report as its routine CA's keys. It is
// the 1 owner of that question for `status --json`'s `ca_ready`, and any refusal, a state that can't be read included, is false.
func (p Publisher) hostCAWouldTake(paths localstate.Paths, head policydoc.Doc, server string, report hostreport.AppliedReport) bool {
	if checkCAHostable(paths, head, server) != nil {
		return false
	}
	_, err := p.checkReportedCA(paths.Owner, HostCAArgs{Server: server}, head, report)
	return err == nil
}

func (p Publisher) checkReportedCA(owner string, a HostCAArgs, head policydoc.Doc, report hostreport.AppliedReport) (CAMove, error) {
	removed, err := caRemoved(owner, a.Server)
	if err != nil {
		return CAMove{}, err
	}
	return caOfReport(a, head, report, removed, p.Admin.Now())
}

// caOfReport holds report, by the clock now and under head, to these checks in order: a ts within [hostreport.ClockWindow]
// of now or [ErrOldReport], a routine CA key or [ErrCAKey], neither key in removed or [ErrCARemoved], neither key held by
// head or [ErrCAKeyHeld] ([ErrCAUnchanged] when head names them on the server already), and a custody that a.NoTPM accepts
// or [ErrCACustody].
func caOfReport(a HostCAArgs, head policydoc.Doc, report hostreport.AppliedReport, removed []ssh.PublicKey, now time.Time) (CAMove, error) {
	if err := checkReportAge(a.Server, report, now); err != nil {
		return CAMove{}, err
	}
	k, err := report.CAKeys()
	if err != nil {
		return CAMove{}, err
	}
	noKey := fmt.Sprintf("%s has no key for a routine CA yet. It makes one on its next run, unless it can't run a routine CA (it needs Linux with systemd), so run this again in a minute or check tlmaccess status %[1]s", a.Server)
	if err := caKeyOf(k, noKey); err != nil {
		return CAMove{}, err
	}
	if isRemoved(k, removed) {
		return CAMove{}, fmt.Errorf("%w. %s still reports the CA key that tlmaccess ca uninstall removed. Run this again once %[2]s has made its new key, which it does on its next run", ErrCARemoved, a.Server)
	}
	held := fmt.Sprintf("%s reports a routine CA key that your account already uses, so it wasn't made your routine CA. Reinstall Tilism Access on %[1]s", a.Server)
	if err := caNotHeld(head, a.Server, k, held); err != nil {
		return CAMove{}, err
	}
	if err := caCustodyOf(a.Server, k, CAChoice{CA: true, NoTPM: a.NoTPM}); err != nil {
		return CAMove{}, err
	}
	return CAMove{CA: k.Pub, Relay: k.RelayPub, Name: a.Server}, nil
}

// checkReportAge is [ErrOldReport] unless report has a ts within [hostreport.ClockWindow] of now, before or after. That is
// the window that the coordinator holds an applied-state report to, so it can serve none older.
func checkReportAge(server string, report hostreport.AppliedReport, now time.Time) error {
	at := time.Unix(int64(report.TS), 0).UTC() //nolint:gosec // G115: the decoder holds ts to 2^53-1
	if age := now.Sub(at); age > hostreport.ClockWindow || age < -hostreport.ClockWindow {
		return fmt.Errorf("%w. %s hasn't reported in the last 10 minutes (its latest report is from %s), so its CA key can't be checked. Check that it is up, and run this again",
			ErrOldReport, server, at.Format(time.RFC3339))
	}
	return nil
}

// UninstallCAArgs is what `tlmaccess ca uninstall` asks. Yes answers whether to remove the CA, which is otherwise asked on a
// terminal, and ssh gets only what [ownerssh.Env] keeps of Environ.
type UninstallCAArgs struct {
	Server  string
	Yes     bool
	Environ []string
}

// Command is the command line that runs this removal again, for advice. It has no --yes, because a run again asks.
func (a UninstallCAArgs) Command() string {
	return "tlmaccess ca uninstall " + canon.ShellWord(a.Server)
}

const caRemovalCost = "the CA's key for good, and agents get no routine certificates on any server until tlmaccess ca host names a new CA. Your own logins and break-glass don't use it. If you think the key was stolen, run tlmaccess ca host on another server now, because your servers trust the old key until a new CA is published."

// UninstallCA is `tlmaccess ca uninstall SERVER`: it says what removing the routine CA stops, asks, and has the server remove it
// over the owner's session. It takes no owner lock, because a refusal would keep a suspected thief's key in place, and writes
// its ssh config to a private directory, because an unlocked write of the owner's known_hosts could trust a dropped admin key
// again. The removal mark is written before any ssh runs.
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
		return fmt.Errorf("the policy that this device last stored can't be read, so no ssh config can be written to log in to %s with, and nothing was changed. Run tlmaccess login: %w", a.Server, err)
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
	stored, err := storedCA(head.Doc(), a.Server)
	if err != nil {
		return err
	}
	closing := p.sayCARemoval(a.Server, stored)
	if !a.Yes {
		switch yes, err := p.Admin.Confirm(bufio.NewReader(p.Admin.In), "Remove the CA from "+a.Server+"?"); {
		case err != nil:
			return err
		case !yes:
			return fmt.Errorf("not removed, and nothing was changed on %s", a.Server)
		}
	}
	if err := p.markRemoval(ctx, paths, head.Doc(), a.Server, stored); err != nil {
		return fmt.Errorf("the removal mark of %s could not be written, so nothing was removed, because tlmaccess ca host could name the removed key again without it: %w", a.Server, err)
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

// markRemoval adds to server's removal mark the keys that the stored head names for server and the routine CA pair of server's
// latest verified report, when this device can read one. A report that can't be read adds nothing and stops nothing, because
// the removal of a key thought stolen must not wait on the network.
func (p Publisher) markRemoval(ctx context.Context, paths localstate.Paths, head policydoc.Doc, server string, stored []ssh.PublicKey) error {
	marked := stored
	k, read := p.latestCAKeys(ctx, paths, head, server)
	switch {
	case !read:
		say(p.Admin.Out, "Couldn't read %s's latest report, so for the next 10 minutes tlmaccess ca host %[1]s may not tell its removed key from its new one.\n", server)
	case k.Held():
		marked = append(marked, k.Pub, k.RelayPub)
	}
	return markCARemoved(paths.Owner, server, marked...)
}

// latestCAKeys is the routine CA pair of server's latest report that verifies and is within [hostreport.ClockWindow] of this
// device's clock, and false when this run can read no such report.
func (p Publisher) latestCAKeys(ctx context.Context, paths localstate.Paths, head policydoc.Doc, server string) (hostreport.CAKeys, bool) {
	_, s, err := p.Admin.Owner()
	if err != nil {
		return hostreport.CAKeys{}, false
	}
	service, err := s.Service()
	if err != nil {
		return hostreport.CAKeys{}, false
	}
	read, err := p.Admin.OpenReadKey(ctx, paths.Owner, s)
	if err != nil {
		return hostreport.CAKeys{}, false
	}
	verifier, err := p.OpenVerifier(ctx, paths)
	if err != nil {
		return hostreport.CAKeys{}, false
	}
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return hostreport.CAKeys{}, false
	}
	now := p.Admin.Now()
	report, _, err := enrol.ReadReport(ctx, enrol.KeyDocRead{Service: service, Tenant: s.Tenant, Host: server, Read: read.Read,
		Verifier: verifier, Head: head, Kept: store[server].KeyDoc, Now: now})
	if err != nil || checkReportAge(server, report, now) != nil {
		return hostreport.CAKeys{}, false
	}
	k, err := report.CAKeys()
	return k, err == nil
}

// sayCARemoval is step 5 of [Publisher.UninstallCA]. It returns the line that closes a finished removal, which is "" when the
// policy names no CA on server, so that the opening and the close of 1 case are decided in 1 place.
func (p Publisher) sayCARemoval(server string, stored []ssh.PublicKey) (closing string) {
	if len(stored) > 0 {
		say(p.Admin.Out, "Your policy names %s as your routine CA (key %s). Removing it deletes %s\n", server, ssh.FingerprintSHA256(stored[0]), caRemovalCost)
		closing = "Your policy still names its key, which nobody holds now. Running tlmaccess ca host on another server names a new one."
	} else {
		say(p.Admin.Out, "Your stored policy names no CA on %s, so removing it stops nothing that the policy uses.\n", server)
	}
	if p.signedMoveWaits() {
		say(p.Admin.Out, "A signed policy waits on this device. If it names %s's CA, run tlmaccess change cancel before tlmaccess publish sends it.\n", server)
	}
	return closing
}

// storedCA is the routine CA key and the relay key that head names for server, the CA key first, and none when head names
// another CA host or none. The error is a refusal that no verified head reaches.
func storedCA(head policydoc.Doc, server string) ([]ssh.PublicKey, error) {
	if head.CAHost.Name != server {
		return nil, nil
	}
	ca, err := names.KeyLine(head.RoutineCA)
	if err != nil {
		return nil, fmt.Errorf("the routine CA of the stored policy: %w", err)
	}
	relay, err := names.KeyLine(head.CAHost.RelayKey)
	if err != nil {
		return nil, fmt.Errorf("the relay key of the stored policy: %w", err)
	}
	return []ssh.PublicKey{ca, relay}, nil
}

// closeSession closes session and returns err joined with the failure to close, if any. A session that fails to close is an
// error whatever the run on it did.
func closeSession(session *enrol.Session, err error) error {
	if closeErr := session.Close(); closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return err
}

func (p Publisher) signedMoveWaits() bool {
	paths, _, err := p.Admin.Owner()
	if err != nil {
		return false
	}
	waits, err := localstate.PendingPublishExists(paths.Owner)
	return err == nil && waits
}
