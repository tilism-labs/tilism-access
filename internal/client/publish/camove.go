package publish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// The refusals of [Publisher.PublishCAMove], which `tilism ca host` also makes before it reads the server's report. None holds
// key material.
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
	ErrCAMoveDiffers = errors.New("publish: this publish would change more than the routine CA. Run tilism publish first, and then the CA command again")
	ErrCAKeys        = errors.New("publish: a routine CA move needs the CA key and the relay key")
)

// CAMove is the routine CA that a publish names: the CA's key, the CA host's relay key, and the host's name. The keys are
// those that the host sent ([caOf]), held in memory and never read back from a file, and beforeAsk, when set, runs over the
// followed head before the owner is asked.
type CAMove struct {
	CA     ssh.PublicKey
	Relay  ssh.PublicKey
	Name   string
	Hosted bool

	beforeAsk func(head policydoc.Doc) error
}

// setOn is the 1 place that writes a routine CA onto sources, so no document gets the CA fields any other way. A hosted
// move's CA key line carries the fixed comment [names.HostedCAHost], so that no text that the vendor chose reaches a
// document that the owner signs. A move with no key is [ErrCAKeys].
func (m CAMove) setOn(src *policy.Sources) error {
	if m.CA == nil || m.Relay == nil {
		return ErrCAKeys
	}
	if m.Hosted {
		src.RoutineCA, src.RoutineCAOperator = keyLine(m.CA)+" "+names.HostedCAHost, ""
	} else {
		src.RoutineCA, src.RoutineCAOperator = keyLine(m.CA), names.OperatorCustomer
	}
	src.CAHost = policydoc.CAHost{Name: m.Name, RelayKey: keyLine(m.Relay)}
	return nil
}

// vet holds the compile c to the move before the owner is asked and before any key is opened: the routine CA, its operator
// and its host must be the only difference from head ([onlyCADiffers]), and only then does the move's own beforeAsk run over
// head.
func (m CAMove) vet(head policydoc.Doc, c compiled) error {
	if err := onlyCADiffers(head, c.doc); err != nil || m.beforeAsk == nil {
		return err
	}
	return m.beforeAsk(head)
}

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

// checkCAAloneWouldDiffer is [onlyCADiffers] over the compile with no move, asked before the move has a key, because the hosted
// CA's bind leaves a pending key for 24 hours. The compile's findings are shown only when it ends in a refusal, because the
// publish that follows compiles again and says them.
func (p Publisher) checkCAAloneWouldDiffer(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, followed policydoc.Parsed) error {
	var said bytes.Buffer
	quiet := p
	quiet.Admin.Out = &said
	r, err := quiet.overHead(ctx, paths, service, s, read, followed, nil, false)
	if err == nil {
		err = onlyCADiffers(followed.Doc(), r.out.Doc)
	}
	if err != nil {
		say(p.Admin.Out, "%s", said.String())
	}
	return err
}

// caMoveOf is the move that a saved pair makes, which `tilism publish` sends with no second approval: nil when saved holds the
// head's own routine CA or holds it without the CA host of a server that saved takes out, and otherwise the CA, relay key and
// host that saved names, provided that is all it changes ([onlyCADiffers]) or the CA host is a server that saved adds. A pair
// that drops the CA or names an unreadable key is refused.
func caMoveOf(head, saved policydoc.Doc) (*CAMove, error) {
	sameCA := saved.RoutineCA == head.RoutineCA && saved.RoutineCAOperator == head.RoutineCAOperator
	// A removal of the CA's server drops the CA host with the server ([dropRemovedCAHost]), which is no move.
	removal := saved.CAHost == (policydoc.CAHost{}) && removedCAHost(head, saved) != ""
	if sameCA && (saved.CAHost == head.CAHost || removal) {
		return nil, nil //nolint:nilnil // no move is the answer, which is no failure
	}
	if !addsCAHost(head, saved) && !addsHostedCA(head, saved) {
		if err := onlyCADiffers(head, saved); err != nil {
			return nil, err
		}
	}
	ca, err := names.KeyLine(saved.RoutineCA)
	if err != nil {
		return nil, fmt.Errorf("the routine CA of the saved policy: %w", err)
	}
	relay, err := names.KeyLine(saved.CAHost.RelayKey)
	if err != nil {
		return nil, fmt.Errorf("the relay key of the saved policy: %w", err)
	}
	return &CAMove{CA: ca, Relay: relay, Name: saved.CAHost.Name, Hosted: saved.RoutineCAOperator != names.OperatorCustomer}, nil
}

// addsHostedCA is whether saved gives the hosted CA to a head that names no routine CA, which the publish that adds an agent
// does beside its own change.
func addsHostedCA(head, saved policydoc.Doc) bool {
	return head.RoutineCA == "" && saved.RoutineCA != "" && saved.RoutineCAOperator == "" && saved.CAHost.Name == names.HostedCAHost
}

// addsCAHost is whether saved names as its CA host a server that head lacks, which only the publish that adds that server
// with --ca signs.
func addsCAHost(head, saved policydoc.Doc) bool {
	name := saved.CAHost.Name
	_, inHead := head.Hosts.Get(name)
	_, inSaved := saved.Hosts.Get(name)
	return name != "" && inSaved && !inHead
}

// PublishCAMove publishes the policy after the head with m as its routine CA, in 1 approval that signs the policy, its key
// list and every server's grants document. Before a key opens it refuses [ErrCANoHead], [ErrCAPairFirst],
// [policydoc.ErrExpired] and [ErrCAMoveDiffers], and a move the head already holds is [ErrCAUnchanged] whatever p.Republish
// says. A failure after the signing leaves the pair for `tilism publish`, and the result is the head that the service took, or
// nil when none was published.
func (p Publisher) PublishCAMove(ctx context.Context, m CAMove) (*keys.Head, error) {
	if err := checkLife(p.Life); err != nil {
		return nil, err
	}
	p.Republish = false
	var published *keys.Head
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var err error
		published, err = p.publishCAMove(ctx, paths, s, m)
		return err
	})
	return published, err
}

func (p Publisher) publishCAMove(ctx context.Context, paths localstate.Paths, s *keys.State, m CAMove) (*keys.Head, error) {
	service, err := s.Service()
	if err != nil {
		return nil, err
	}
	if err := checkLaterWithNoPair(paths, *s, ErrCANoHead, ErrCAPairFirst); err != nil {
		return nil, err
	}
	pl, adopted, err := p.laterPlan(ctx, paths, service, s, nil, &m, nil)
	switch {
	case err != nil:
		return nil, err
	case adopted:
		return nil, ErrCAPairFirst
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	pub, err := p.pair(ctx, paths, file, s, pl)
	switch {
	case errors.Is(err, errNothing):
		return nil, ErrCAUnchanged
	case err != nil:
		return nil, err
	}
	if _, err := p.send(ctx, service, paths, s, file, pub, pl); err != nil {
		return nil, err
	}
	if s.Head == nil {
		return nil, nil //nolint:nilnil // a state that records no head after a send has none to name, which is no failure
	}
	published := *s.Head
	return &published, nil
}
