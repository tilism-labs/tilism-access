package publish

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// The refusals of [Publisher.CASetup] and [Publisher.PublishCAMove], besides the errors of the packages that they call. None
// holds key material.
var (
	// ErrCANoHead is an account with no published policy, which has no policy to move the CA in.
	ErrCANoHead = errors.New("publish: this account has no published policy yet, so no routine CA can be named. Run tilism publish first")
	// ErrCAPairFirst is a signed change that waits, for the coordination service or for more admin keys. It is sent as it was
	// signed, so the move would not ride in it.
	ErrCAPairFirst = errors.New("publish: a signed policy waits, for the coordination service or for more of your admin keys, and the routine CA can't move until it is accepted or cancelled. Run tilism publish first, which sends it when it needs no more keys and otherwise says what it waits for, or tilism change cancel to drop it")
	// ErrCAUnchanged is a move to the CA, relay key and host that the head already names. Nothing was signed or sent, and
	// the caller reports it as done.
	ErrCAUnchanged = errors.New("publish: the published policy already names this routine CA")
	// ErrCAMoveDiffers is a compile that differs from the head in more than the routine CA. The move signs the CA alone, so
	// the owner publishes the rest first, which asks for its own confirmation.
	ErrCAMoveDiffers = errors.New("publish: this publish would change more than the routine CA. Run tilism publish first, and then tilism ca host again, which keeps the keys that it made")
	ErrCAKeys        = errors.New("publish: a routine CA move needs the CA key and the relay key")
)

// CAMove is the routine CA that a publish names: the CA's key, the CA host's relay key, and the host's name. The keys are
// those that this run's install on the host reported, held in memory and never read back from a file.
type CAMove struct {
	CA    ssh.PublicKey
	Relay ssh.PublicKey
	Name  string
}

// setOn is the 1 place that writes a routine CA onto sources, so no document gets the CA fields any other way. A move with no
// key is [ErrCAKeys].
func (m CAMove) setOn(src *policy.Sources) error {
	if m.CA == nil || m.Relay == nil {
		return ErrCAKeys
	}
	src.RoutineCA, src.RoutineCAOperator = keyLine(m.CA), names.OperatorCustomer
	src.CAHost = policydoc.CAHost{Name: m.Name, RelayKey: keyLine(m.Relay)}
	return nil
}

// vet holds the compile c to the move before the owner is asked and before any key is opened: the routine CA, its operator
// and its host must be the only difference from head ([onlyCADiffers]).
func (CAMove) vet(head policydoc.Doc, c compiled) error { return onlyCADiffers(head, c.doc) }

// onlyCADiffers is [ErrCAMoveDiffers] unless doc is head with another routine CA, operator and host, or none. It asks
// [policy.Unchanged], the 1 owner of "the same as the head", so that every other change refuses alike.
func onlyCADiffers(head, doc policydoc.Doc) error {
	moved := doc
	moved.RoutineCA, moved.RoutineCAOperator, moved.CAHost = head.RoutineCA, head.RoutineCAOperator, head.CAHost
	same, err := policy.Unchanged(head, moved)
	switch {
	case err != nil:
		return err
	case !same:
		return ErrCAMoveDiffers
	}
	return nil
}

// caMoveOf is the move that a saved pair makes, which `tilism publish` sends with no second approval: nil when saved holds
// the head's own routine CA or holds it without the CA host of a server that saved takes out, and otherwise the CA, relay key
// and host that saved names, provided that is all it changes ([onlyCADiffers]). A pair that drops the CA or names an
// unreadable key is refused.
func caMoveOf(head, saved policydoc.Doc) (*CAMove, error) {
	sameCA := saved.RoutineCA == head.RoutineCA && saved.RoutineCAOperator == head.RoutineCAOperator
	// A removal of the CA's server drops the CA host with the server ([dropRemovedCAHost]), which is no move.
	removal := saved.CAHost == (policydoc.CAHost{}) && removedCAHost(head, saved) != ""
	if sameCA && (saved.CAHost == head.CAHost || removal) {
		return nil, nil //nolint:nilnil // no move is the answer, which is no failure
	}
	if err := onlyCADiffers(head, saved); err != nil {
		return nil, err
	}
	ca, err := names.KeyLine(saved.RoutineCA)
	if err != nil {
		return nil, fmt.Errorf("the routine CA of the saved policy: %w", err)
	}
	relay, err := names.KeyLine(saved.CAHost.RelayKey)
	if err != nil {
		return nil, fmt.Errorf("the relay key of the saved policy: %w", err)
	}
	return &CAMove{CA: ca, Relay: relay, Name: saved.CAHost.Name}, nil
}

// CAInstall is what the install of a customer's routine CA on 1 server needs from this device; its anchor and its ca-sha256
// pin root come from the head that this device verified. Held is the machine that the head already names as the CA's, or ""
// when it names none.
type CAInstall struct {
	Tenant          string
	CoordinatorURL  string
	CoordinatorPin  string
	CoordinatorRoot string
	Anchor          policydoc.Anchor
	Owner           enrol.OwnerConfig
	Held            string
}

// CASetup follows the head under the owner lock and returns what the CA's install on server needs; it signs nothing, sends
// nothing and runs no ssh. It refuses in this order: [ErrCANoHead], [ErrCAPairFirst], [policydoc.ErrExpired], [ErrNotHeadHost],
// [enrol.ErrNoCoordinatorRoot], [ErrCANotAdded], [ErrCAPinUnconfirmed] and [enrol.ErrNoOwnerBlock]. The anchor is the verified
// head's version, hash, admin keys and threshold, which no staged key is in.
func (p Publisher) CASetup(ctx context.Context, server string) (CAInstall, error) {
	var out CAInstall
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) (err error) {
		out, err = p.caSetup(ctx, paths, s, server)
		return err
	})
	return out, err
}

func (p Publisher) caSetup(ctx context.Context, paths localstate.Paths, s *keys.State, server string) (CAInstall, error) {
	service, err := s.Service()
	if err != nil {
		return CAInstall{}, err
	}
	if err := checkLaterWithNoPair(paths, *s, ErrCANoHead, ErrCAPairFirst); err != nil {
		return CAInstall{}, err
	}
	readKey, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return CAInstall{}, err
	}
	head, _, err := p.FollowHead(ctx, paths, service, s, readKey.Read)
	if err != nil {
		return CAInstall{}, err
	}
	doc := head.Doc()
	if _, named := doc.Hosts.Get(server); !named {
		return CAInstall{}, fmt.Errorf("%w: %s", ErrNotHeadHost, canon.Quote([]byte(server)))
	}
	root, err := enrol.CoordinatorRoot(doc, service)
	if err != nil {
		return CAInstall{}, err
	}
	if err := checkCAServer(paths, server, true); err != nil {
		return CAInstall{}, err
	}
	owner, err := p.writeOwnerConfig(paths, doc)
	if err != nil {
		return CAInstall{}, err
	}
	if err := owner.Check(server); err != nil {
		return CAInstall{}, err
	}
	anchor := anchorOf(head)
	if err := policydoc.CheckAnchor(anchor); err != nil {
		return CAInstall{}, fmt.Errorf("the anchor of the head policy: %w", err)
	}
	return CAInstall{Tenant: s.Tenant, CoordinatorURL: s.CoordinatorURL, CoordinatorPin: s.CoordinatorPin, CoordinatorRoot: root, Anchor: anchor,
		Owner: owner, Held: doc.CAHost.Name}, nil
}

func anchorOf(head policydoc.Parsed) policydoc.Anchor {
	doc := head.Doc()
	a := policydoc.Anchor{Threshold: int(doc.AdminThreshold), Version: doc.Version, Hash: head.Hash()} //nolint:gosec // G115: the threshold is at most 15
	for _, k := range doc.AdminKeys.All() {
		a.Keys = append(a.Keys, k.Key)
	}
	return a
}

// PublishCAMove publishes the policy after the head with m as its routine CA, in 1 approval that signs the policy, its key
// list and every server's grants document. Before a key opens it refuses [ErrCANoHead], [ErrCAPairFirst],
// [policydoc.ErrExpired] and [ErrCAMoveDiffers], and a move the head already holds is [ErrCAUnchanged] whatever p.Republish
// says. A failure after the signing leaves the pair for `tilism publish`.
func (p Publisher) PublishCAMove(ctx context.Context, m CAMove) error {
	if err := checkLife(p.Life); err != nil {
		return err
	}
	p.Republish = false
	return p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		return p.publishCAMove(ctx, paths, s, m)
	})
}

func (p Publisher) publishCAMove(ctx context.Context, paths localstate.Paths, s *keys.State, m CAMove) error {
	service, err := s.Service()
	if err != nil {
		return err
	}
	if err := checkLaterWithNoPair(paths, *s, ErrCANoHead, ErrCAPairFirst); err != nil {
		return err
	}
	pl, adopted, err := p.laterPlan(ctx, paths, service, s, nil, &m, nil)
	switch {
	case err != nil:
		return err
	case adopted:
		return ErrCAPairFirst
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	pub, err := p.pair(ctx, paths, file, s, pl)
	switch {
	case errors.Is(err, errNothing):
		return ErrCAUnchanged
	case err != nil:
		return err
	}
	_, err = p.send(ctx, service, paths, s, file, pub, pl)
	return err
}
