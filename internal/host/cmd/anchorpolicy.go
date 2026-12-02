//go:build unix

package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/hostanswer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var errRolledBackAnchor = errors.New("this server is rolled back, so it takes no policy anchor until enroll runs again")

// anchorPolicy stores the policy anchor on standard input as state/follower.json and answers with the record it reads back, so
// a write that did not land is a failure. A longer input than the anchor's cap is refused, never cut. It also removes the
// policy files and marker that sync staged, so the host signs nothing until sync answers for the new anchor.
func anchorPolicy(ctx context.Context, e Env, args []string) error {
	if err := flags(flag.NewFlagSet("anchor-policy", flag.ContinueOnError), args); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(e.Stdin, hostanchor.MaxPolicyAnchor+1))
	if err != nil {
		return fmt.Errorf("read the anchor: %w", err)
	}
	a, err := hostanchor.DecodePolicyAnchor(raw)
	if err != nil {
		return err
	}
	h, err := openHost(ctx, e)
	if err != nil {
		return err
	}
	defer h.close()
	unlock, err := h.store.Lock(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	if _, err := h.store.Enrolment(ctx); err != nil {
		return err
	}
	switch off, err := h.store.RolledBack(ctx); {
	case err != nil:
		return err
	case off:
		return errRolledBackAnchor
	}
	if err := h.anchorFollower(ctx, a); err != nil {
		return err
	}
	saved, ok, err := h.store.Follower().Load(ctx)
	switch {
	case err != nil:
		return fmt.Errorf("read back what was written: %w", err)
	case !ok:
		return errors.New("read back what was written: there is no record")
	}
	return answer(e, &hostanswer.PolicyAnchored{Hash: saved.Anchor.Hash, V: outputVersion, Version: saved.Anchor.Version})
}

// anchorFollower makes a the host's policy anchor, under the state lock that the caller holds.
func (h *host) anchorFollower(ctx context.Context, a policydoc.Anchor) error {
	// The outbox's policy.json goes first, then the staged files, then the marker, then the record, so that every stop
	// leaves a host that either follows nothing yet or has policy.json written again from its record by the next run. The
	// other order would leave a policy.json that describes the replaced head.
	if err := h.spool.RemovePolicyHeld(); err != nil {
		return err
	}
	if err := h.spool.DropPolicyInbox(); err != nil {
		return err
	}
	if err := h.store.DropPolicyMarker(ctx); err != nil {
		return err
	}
	return h.store.WriteAnchor(ctx, a)
}
