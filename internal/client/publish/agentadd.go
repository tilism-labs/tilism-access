package publish

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
)

// AddAgent is `tilism agent add NAME`. Admin.Out holds the join token and nothing else, because the token is a secret that the
// owner carries by hand, and everything else, the publish's diff included, is said on Admin.Err. A busy lock or a locked read
// key comes back as it is before the invite is sent and as a [LookError] after.
func (p Publisher) AddAgent(ctx context.Context, name string) (err error) {
	tokenOut := p.Admin.Out
	p.Admin.Out = p.Admin.Err
	run, err := p.InviteAgent(ctx, name)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := run.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	word := canon.ShellWord(name)
	return afterRemote(run.approve(ctx, tokenOut), "the invite for "+word+" was sent", "tilism agent add "+word)
}

// approve clears the invite secret once the token is printed, because the approval needs no secret.
func (r *InviteRun) approve(ctx context.Context, tokenOut io.Writer) error {
	token, err := r.Token().Encode()
	if err != nil {
		return err
	}
	word := canon.ShellWord(r.name)
	say(tokenOut, "%s\n", token)
	r.pending.Forget()
	say(r.p.Admin.Err, "On the agent machine, put this token in a file and run tilism init agent --token-file FILE, or run tilism init agent --token and paste it. The token is a secret that works once.\n"+
		"Waiting for %s to join until %s. Keep this command running, because only this run can approve the join. Ctrl-C stops the wait and leaves the invite open until %[2]s, and the next tilism agent add %[1]s offers to cancel it.\n", word, hhmm(r.pending.Expires()))
	m, err := r.AwaitJoin(ctx)
	if err != nil {
		return err
	}
	if err := r.PublishAgent(ctx, m); err != nil {
		return err
	}
	if err := r.AfterPublish(ctx); err != nil {
		return err
	}
	say(r.p.Admin.Err, "%s is in your policy. On the agent machine, tilism init agent finishes the setup.\n", word)
	return nil
}

// publishAgent is unexported because the publish that adds an agent's key is the approval of the agent's join, allowed only
// after the pairing code matched. [InviteRun.PublishAgent] is the exported entry, and it takes the [join.Matched] that only a
// matched code makes.
func (p Publisher) publishAgent(ctx context.Context, paths localstate.Paths, name, keyLine string) error {
	add := func(old []byte) ([]byte, error) { return policy.AddAgent(old, name, keyLine) }
	words := editWords{lead: "the code matched", kept: "names the agent", change: "Adding the agent"}
	return p.withPolicyEdit(ctx, paths, add, p.Publish, words)
}

// errNotThisMatch is a [join.Matched] that this run's invite did not make, which includes the zero value.
var errNotThisMatch = errors.New("the key was not approved by the code of this run's invite, so it is not published")

// PublishAgent publishes the agent's key that the owner's code approved, which is the approval of the join. It takes the
// [join.Matched] of [InviteRun.AwaitJoin], the only value that a matched code makes, and refuses one that another invite made
// ([errNotThisMatch]). A publish that does not happen restores policy.yaml, and the invite is cancelled when the run closes.
func (r *InviteRun) PublishAgent(ctx context.Context, m join.Matched) error {
	if m.InviteID() != r.id {
		return errNotThisMatch
	}
	err := r.p.publishAgent(ctx, r.paths, m.Agent(), keyLine(m.Key()))
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrChangeWaits), errors.Is(err, ErrPairWaits):
		r.ended = true
		return err
	}
	return fmt.Errorf("%w. The invite for %[2]s is cancelled when this command ends, so run tilism agent add %[2]s again and give the agent the new token", err, canon.ShellWord(m.Agent()))
}
