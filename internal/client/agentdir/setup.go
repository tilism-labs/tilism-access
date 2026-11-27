package agentdir

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/ownerwarn"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	// approvalWait is how long a setup on a terminal waits for the owner. It covers the join's own reads of the invite and the
	// setup's reads of the owner's policy together.
	approvalWait = 10 * time.Minute
	policyEvery  = 10 * time.Second

	waitAgain = "Run tilism init agent again once your owner has approved."
)

var errWaitEnded = errors.New("agentdir: the wait for the owner's approval ended")

// Setup is the agent's setup, `tilism init agent`, registered as the setup of [machine.Agent]. It holds the Admin that
// opens the agent's key and speaks to the person.
type Setup struct {
	Admin keys.Admin

	sleep    func(ctx context.Context, d time.Duration) error
	exe      string
	caLayout *calayout.Layout
}

// errRunsTheCA is the refusal of a machine that holds any part of the routine CA, which is never on a machine that runs
// agents.
//
//nolint:staticcheck // ST1005: the closing full stop is part of the sentence that the person reads
var errRunsTheCA = errors.New("This machine runs your routine CA (or what is left of one). The CA must never run where an agent does. " +
	"Run the agent on another machine, or tilism ca uninstall this server from your owner's device.")

// refuseCA refuses a machine that runs the routine CA. A check that can't run refuses too, since an agent must not start beside
// a CA that nobody could rule out.
func (s Setup) refuseCA() error {
	layout := calayout.DefaultLayout()
	if s.caLayout != nil {
		layout = *s.caLayout
	}
	switch installed, err := calayout.Installed(layout); {
	case err != nil:
		return fmt.Errorf("can't tell whether this machine runs the routine CA: %w", err)
	case installed:
		return errRunsTheCA
	}
	return nil
}

// IsAgentToken reports whether text is an agent's join token, which routes `tilism init --token` with no mode named to this
// setup. A token of another version of the format is an agent's token too, which the setup then refuses by name
// ([join.ErrTokenVersion]).
func IsAgentToken(text string) bool {
	tok, err := join.DecodeToken(text)
	if err != nil {
		return errors.Is(err, join.ErrTokenVersion)
	}
	tok.Forget()
	return true
}

// Run sets this machine up as an agent of the owner whose join token it is given, and is done when the owner's verified
// policy holds the agent's key. A machine that holds any part of the routine CA is refused before anything is written, and a
// token for the recorded invite sends no join, since a second join of 1 invite would cancel it. The caller holds the mode
// lock.
func (s Setup) Run(ctx context.Context, in machine.SetupInput) error {
	if err := s.refuseCA(); err != nil {
		return err
	}
	dir := in.Paths.Agent
	if in.Token == nil {
		if rec, err := Load(dir); err != nil {
			return err
		} else if !rec.Joined() {
			if err := machine.SetState(in.Paths.Mode, machine.Agent, machine.NotJoined); err != nil {
				return err
			}
			s.say("%s\n", machine.AgentNotJoined)
			return machine.ErrSetupWaiting
		}
	}
	if err := machine.SetState(in.Paths.Mode, machine.Agent, machine.Started); err != nil {
		return err
	}
	lock, err := in.Lock.LockAgent(in.Paths)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	rec, err := Load(dir)
	if err != nil {
		return err
	}
	var tok join.Token
	var text string
	if in.Token != nil {
		if text, err = in.Token(); err != nil {
			return err
		}
		if tok, err = join.DecodeToken(text); err != nil {
			return err
		}
		defer tok.Forget()
		if rec.Tenant != "" && rec.Tenant != tok.Account().Tenant {
			return errors.New("agentdir: this agent directory belongs to another owner's account. Use --agent-dir DIR for a second one")
		}
	}
	if ownerwarn.CanWrite(in.Paths.Owner) {
		s.say("%s\n", ownerwarn.DangerLine)
	}
	key, err := Ensure(ctx, s.Admin, dir)
	if err != nil {
		return err
	}

	w := &waiter{sleep: s.sleep, left: approvalWait}
	if in.Token != nil {
		if err := s.joinOwner(ctx, dir, text, tok, key, rec.InviteID == tok.InviteID(), w); err != nil {
			return err
		}
	}
	head, name, err := s.approved(ctx, dir, key, w)
	if err != nil {
		return err
	}
	rec, err = Load(dir)
	if err != nil {
		return err
	}
	rec.Name = name
	if err := Save(dir, rec); err != nil {
		return err
	}
	if err := s.readyForSSH(ctx, dir, head, name, key.PublicKey()); err != nil {
		return err
	}
	if err := machine.SetState(in.Paths.Mode, machine.Agent, machine.Done); err != nil {
		return err
	}
	s.say("This machine is agent %s of your owner's account.\n", name)
	return nil
}

// joinOwner joins the invite of tok with the agent's key, or, when recorded, waits for it again with [join.Resume], which sends
// no join. The join is recorded in agent.json when [join.Join] says it stood, before the wait for a reveal, so a run that ends
// during the wait still has it.
func (s Setup) joinOwner(ctx context.Context, dir, text string, tok join.Token, key *keys.AgentKey, recorded bool, w *waiter) error {
	joined := recorded
	in := join.JoinInput{
		Token: text, Now: s.Admin.Now, Sleep: w.wait,
		Out: &codeOut{out: s.Admin.Out, first: func() { w.noMore = !s.Admin.Terminal }},
		Joined: func() error {
			joined = true
			return recordJoin(dir, tok)
		},
	}
	var err error
	if recorded {
		_, err = join.Resume(ctx, key.PublicKey(), in)
	} else {
		_, err = join.Join(ctx, key, in)
	}
	switch {
	case errors.Is(err, errWaitEnded) && joined:
		return nil
	case recorded && errors.Is(err, join.ErrTokenExpired):
		// The token stops working at the invite's expires, which an owner may have approved before, so the policy decides, as
		// it does for a run with no token.
		return nil
	case joined && (errors.Is(err, join.ErrCancelled) || errors.Is(err, join.ErrTokenExpired)):
		// The invite is over, so a run with no token would wait for ever on it. The key stays, and a new token joins again.
		return errors.Join(err, forgetJoin(dir))
	case joined && errors.Is(err, join.ErrWaitInterrupted):
		// agent.json holds the join here, so a rerun with the same token shows the code again and one with none follows the
		// policy.
		return fmt.Errorf("%w. %s", ctx.Err(), waitAgain)
	case errors.Is(err, join.ErrBadReveal):
		// A reveal that no owner device sealed means the service served what the owner's devices did not make, so it is
		// kept beside agent.json, where the owner can find it later.
		path, recErr := join.Record(dir, tok.InviteID(), s.Admin.Now(), err)
		if recErr != nil {
			return errors.Join(err, recErr)
		}
		return fmt.Errorf("%w. The invite's record is %s", err, path)
	}
	return err
}

func forgetJoin(dir string) error {
	rec, err := Load(dir)
	if err != nil {
		return err
	}
	rec.Tenant, rec.Service, rec.InviteID, rec.Anchor, rec.Name = "", nil, "", nil, ""
	return Save(dir, rec)
}

// recordJoin writes the join that tok named into agent.json, beside the key, and drops a name that an earlier join of
// this directory had, since the new owner's policy has not named this key yet.
func recordJoin(dir string, tok join.Token) error {
	rec, err := Load(dir)
	if err != nil {
		return err
	}
	acct := tok.Account()
	version, hash := tok.Anchor()
	rec.Tenant, rec.Service, rec.InviteID, rec.Name = acct.Tenant, &Service{URL: acct.URL, Pin: acct.Pin}, tok.InviteID(), ""
	rec.Anchor = &Anchor{Version: version, Hash: hash}
	return Save(dir, rec)
}

// approved follows the owner's policy until its verified head holds the agent's key, and returns the name that the head gives
// the key. Only [Self] on the head that [Follow] verified decides, whatever the coordination service says of the invite.
func (s Setup) approved(ctx context.Context, dir string, key *keys.AgentKey, w *waiter) (policydoc.Doc, string, error) {
	for {
		head, name, err := FollowAs(ctx, dir, key, s.Admin.Now())
		switch {
		case err == nil:
			return head.Doc(), name, nil
		case !errors.Is(err, ErrNotInHead) && !errors.Is(err, coordinator.ErrNotAnAgentYet):
			return policydoc.Doc{}, "", err
		}
		if !s.Admin.Terminal || w.noMore {
			break
		}
		if err := w.wait(ctx, policyEvery); err != nil {
			if errors.Is(err, errWaitEnded) {
				break
			}
			return policydoc.Doc{}, "", err
		}
	}
	s.say("%s\n", waitAgain)
	return policydoc.Doc{}, "", machine.ErrSetupWaiting
}

// readyForSSH writes the agent's ssh files from the verified head and has the login holder keep the key. The config keeps the
// logins of the approved certificates that the directory still holds, because a setup run again would otherwise leave a live
// approval's login with no block until the next `wait`.
func (s Setup) readyForSSH(ctx context.Context, dir string, head policydoc.Doc, name string, pub ssh.PublicKey) error {
	exe := s.exe
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return fmt.Errorf("the tilism program that ssh runs as ensure: %w", err)
		}
	}
	approved, err := keepApproved(dir, s.Admin.Now())
	if err != nil {
		return fmt.Errorf("the agent's approved certificates could not be read: %w", err)
	}
	if _, err := sshconfig.WriteAgent(sshconfig.AgentInput{Dir: dir, Exe: exe, Head: head, Agent: name, Key: pub, Approved: approved}); err != nil {
		return fmt.Errorf("the agent's ssh files could not be written: %w", err)
	}
	if _, err := HoldLoginKey(ctx, s.Admin, dir, true); err != nil {
		return fmt.Errorf("the agent's key could not be held for ssh: %w", err)
	}
	return nil
}

func (s Setup) say(format string, a ...any) { _, _ = fmt.Fprintf(s.Admin.Out, format, a...) }

// waiter is the clock of 1 setup run: it refuses to sleep past the time that is left, or at all once nobody is there to
// wait.
type waiter struct {
	sleep  func(ctx context.Context, d time.Duration) error
	left   time.Duration
	noMore bool
}

func (w *waiter) wait(ctx context.Context, d time.Duration) error {
	if w.noMore || d > w.left {
		w.noMore = true
		return errWaitEnded
	}
	w.left -= d
	if w.sleep != nil {
		return w.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// codeOut is the output that the pairing code is written to, which runs first once, as the first write reaches out.
type codeOut struct {
	out   io.Writer
	first func()
	done  bool
}

func (c *codeOut) Write(p []byte) (int, error) {
	if !c.done {
		c.first()
		c.done = true
	}
	return c.out.Write(p)
}
