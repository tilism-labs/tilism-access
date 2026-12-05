package publish

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// The refusals of [Publisher.PublishConsoleMove], besides the errors of the packages that it calls. None holds key material.
var (
	ErrConsoleNoHead = errors.New("publish: this account has no published policy yet, so its console can't move. Run tilism publish first")
	// ErrConsolePairFirst is a signed change that waits, for the coordination service or for more admin keys. It is sent as it
	// was signed, so the move would not ride in it. Its stop is `console-pair-first`.
	ErrConsolePairFirst = errors.New("publish: a signed policy waits, for the coordination service or for more of your admin keys, and the console can't move until it is accepted or cancelled. Run tilism publish first, which sends it when it needs no more keys and otherwise says what it waits for, or tilism change cancel to drop it")
	// ErrConsoleUnchanged is a move to the console that the head already names. Nothing was signed or sent, and the caller
	// reports it as done.
	ErrConsoleUnchanged = errors.New("publish: the published policy already names this console")
	// ErrConsoleMoveDiffers is a compile, or a kept pair, that differs from the head in more than the console. The move signs
	// the console alone, so the owner publishes the rest first.
	ErrConsoleMoveDiffers  = errors.New("publish: this publish would change more than the console. Run tilism publish first, and then tilism console move again")
	errConsoleURL          = errors.New("publish: a console move needs the console's https origin, such as https://console.example.com")
	errNoRecoverySignature = errors.New("publish: the recovery key's signature of the console move is missing, so nothing was sent")
)

// ConsoleMove is the console that a publish moves the account to: URL is the new `console_url`, which the owner confirms
// as the decoded difference from the head.
type ConsoleMove struct {
	URL string
}

// setOn is the 1 place outside package policy that writes a policy's console. A URL that is not a console_url
// ([keys.CheckConsoleSite]), the empty one included, is refused.
func (m ConsoleMove) setOn(src *policy.Sources) error {
	if err := CheckConsoleMoveURL(m.URL); err != nil {
		return err
	}
	src.Carried.ConsoleURL = m.URL
	return nil
}

// vet holds the compile c to the move before the owner is asked and before any key is opened: the console is the only
// difference from head.
func (m ConsoleMove) vet(head policydoc.Doc, c compiled) error {
	return onlyConsoleDiffers(head, c.doc)
}

// CheckConsoleMoveURL is the rule of the URL of a move, which `tilism console move` holds argv to as a usage error before it
// opens anything: a console_url ([keys.CheckConsoleSite]), and not empty.
func CheckConsoleMoveURL(url string) error {
	if url == "" {
		return errConsoleURL
	}
	if err := keys.CheckConsoleSite(url); err != nil {
		return fmt.Errorf("%w: %w", errConsoleURL, err)
	}
	return nil
}

func onlyConsoleDiffers(head, doc policydoc.Doc) error {
	moved := doc
	moved.Services.ConsoleURL = head.Services.ConsoleURL
	same, err := policy.Unchanged(head, moved)
	switch {
	case err != nil:
		return err
	case !same:
		return ErrConsoleMoveDiffers
	}
	return nil
}

func consoleMoveOf(head, saved policydoc.Doc) (*ConsoleMove, error) {
	if saved.Services.ConsoleURL == head.Services.ConsoleURL {
		return nil, nil //nolint:nilnil // no move is the answer, which is no failure
	}
	if err := onlyConsoleDiffers(head, saved); err != nil {
		return nil, err
	}
	return &ConsoleMove{URL: saved.Services.ConsoleURL}, nil
}

// ConsoleMoveArgs is 1 run of `tilism console move URL`. With JSON, the app's form, the recovery key signs only on a
// ConfirmMove that is the hash that the `confirm-move` stop of the run before it printed.
type ConsoleMoveArgs struct {
	URL         string
	Recovery    keys.RecoveryChoice
	JSON        bool
	ConfirmMove string
}

// ConsoleMoved is what a console move did: From is the console of the head that the run followed, or "", and Published the
// head that the coordination service holds once it took the move, nil when the run published nothing.
type ConsoleMoved struct {
	From      string
	Published *keys.Head
}

// consoleMoveStops is the table of a console move's stops. It is the move's own and not rows of [stopIDs], because the app's
// recovery opens a recovery key file too, and its 3 wrong passphrases are that form's `other`.
var consoleMoveStops = stopTable{
	{ErrConfirmMove, stopConfirmMove},
	{ErrConsolePairFirst, stopConsolePair},
	{signer.ErrDeclined, stopDeclined},
	{keys.ErrNotHeadRecoveryKey, stopOtherKey},
	{keys.ErrRecoveryPassphraseWrong, stopNotSigned},
	{keys.ErrCallRecoveryPassphrase, stopNotSigned},
}

// ConsoleMoveStopID is the id of the stop that err ends a console move with, and [stopOther] for an end that no row of
// [consoleMoveStops] names.
func ConsoleMoveStopID(err error) string { return consoleMoveStops.of(err) }

// PublishConsoleMove publishes the policy after the head with a.URL as its console_url and nothing else changed. Every
// refusal, [ErrConsoleMoveDiffers] among them, comes before a key is opened. Under a head with a recovery key, the recovery
// signer signs the compiled policy after the preview and before the touch.
func (p Publisher) PublishConsoleMove(ctx context.Context, a ConsoleMoveArgs) (ConsoleMoved, error) {
	if err := CheckConsoleMoveURL(a.URL); err != nil {
		return ConsoleMoved{}, err
	}
	if err := checkLife(p.Life); err != nil {
		return ConsoleMoved{}, err
	}
	p.Republish = false
	var moved ConsoleMoved
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var err error
		moved, err = p.publishConsoleMove(ctx, paths, s, a)
		return err
	})
	return moved, err
}

func (p Publisher) publishConsoleMove(ctx context.Context, paths localstate.Paths, s *keys.State, a ConsoleMoveArgs) (ConsoleMoved, error) {
	service, err := s.Service()
	if err != nil {
		return ConsoleMoved{}, err
	}
	if err := checkLaterWithNoPair(paths, *s, ErrConsoleNoHead, ErrConsolePairFirst); err != nil {
		return ConsoleMoved{}, err
	}
	pl, adopted, err := p.laterPlan(ctx, paths, service, s, nil, ConsoleMove{URL: a.URL}, nil)
	switch {
	case err != nil:
		return ConsoleMoved{}, err
	case adopted:
		return ConsoleMoved{}, ErrConsolePairFirst
	}
	head := pl.head.Doc()
	moved := ConsoleMoved{From: head.Services.ConsoleURL}
	switch {
	case head.Services.ConsoleURL == a.URL:
		return moved, ErrConsoleUnchanged
	case head.AdminThreshold > 1:
		return moved, keys.CoSigningRefusal(int(head.AdminThreshold), "moving the console") //nolint:gosec // a threshold is at most the count of admin keys
	case len(head.RecoveryKeys()) > 0:
		p.withRecoverySignature(ctx, paths, s, &pl, a)
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	pub, err := p.pair(ctx, paths, file, s, pl)
	switch {
	case errors.Is(err, errNothing):
		return moved, ErrConsoleUnchanged
	case err != nil:
		return moved, err
	}
	if _, err := p.send(ctx, service, paths, s, file, pub, pl); err != nil {
		return moved, err
	}
	if s.Head != nil {
		published := *s.Head
		moved.Published = &published
	}
	return moved, nil
}

// withRecoverySignature has pl, the plan of a move over a head with a recovery key, carry that key's signature. Once the
// owner has said yes, the recovery signer signs the compiled policy before the touch, so a no, a key file that is gone or 3
// wrong passphrases end the run with nothing signed and nothing kept.
func (p Publisher) withRecoverySignature(ctx context.Context, paths localstate.Paths, s *keys.State, pl *plan, a ConsoleMoveArgs) {
	var sig []byte
	compile, head := pl.compile, pl.head
	pl.compile = func() (compiled, error) {
		c, err := compile()
		if err != nil {
			return compiled{}, err
		}
		signed, err := p.SignByRecoveryKey(ctx, paths, *s, &head, RecoverySigning{Policy: c.policy, Key: a.Recovery, JSON: a.JSON, ConfirmMove: a.ConfirmMove})
		if err != nil {
			return compiled{}, err
		}
		sig = signed.Sig
		return c, nil
	}
	pl.complete = func(ctx context.Context, file string, kept changes.Change) (changes.Change, error) {
		if sig == nil || kept.Pair.GetPolicy() == nil {
			return changes.Change{}, errNoRecoverySignature
		}
		kept.Pair.Policy.Sigs = append(kept.Pair.Policy.Sigs, sig)
		return kept, writeChange(ctx, file, kept)
	}
}
