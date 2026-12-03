package cmdtab

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

var keyRevokeFlags = []Flag{
	{Name: "keep", Kind: String, Value: "LABEL", Help: "keep the device LABEL, which the drops would drop with the lost one, and not yet built, so it is refused"},
	{Name: "confirm-drops", Kind: String, Value: "HASH", Help: "the owner's yes to the drops whose policy is HASH, which the run that listed them printed"},
	{Name: "drop-carry", Kind: Bool, Help: "the owner's 1 step that drops everything that the drops carry, which builds them with no carry"},
}

var keyRevokeJSONOnly = []string{"keep", "confirm-drops", "drop-carry"}

// heldCarryLine is the line that a `--drop-carry` beside a held removal leaves on stderr, because the helper has signed
// the drops already.
const heldCarryLine = "--drop-carry changes nothing while a removal that the helper has signed is held, because the drops are signed already"

// keyRevokeHandler runs the terminal form [terminalKeyRevoke] or, with --json, [Call.keyRevokeJSON]. A call into the app has
// no terminal to ask the keep question on, so it runs only the --json form.
func keyRevokeHandler(ctx context.Context, c *Call) error {
	return keyRevokeOver((*Call).removal)(ctx, c)
}

func keyRevokeOver(engineOf func(*Call) removalEngine) Handler {
	return func(ctx context.Context, c *Call) error {
		if c.Has("json") {
			return c.keyRevokeJSON(ctx, engineOf(c))
		}
		if signer.InProcess(ctx) {
			return &ExitError{ExitUsage, errors.New("a call into the app runs only key revoke --json, because the form with no --json asks its questions at a terminal")}
		}
		for _, name := range keyRevokeJSONOnly {
			if c.Has(name) {
				return &ExitError{ExitUsage, fmt.Errorf("--%s is a flag of key revoke --json. Run tilism help key revoke for its forms", name)}
			}
		}
		return terminalKeyRevoke(ctx, c)
	}
}

// removalFlags checks the flags of c: LABEL is a name an admin key may have, HASH is a policy hash, the 2 answers come once
// and not together, and an answer needs its LABEL. Every refusal is exit 2 and names no value but the label, which is quoted.
// [Call.refuseKeep] is refused last, so that the other rules hold once --keep is built.
func (c *Call) removalFlags() (removalRun, error) {
	var run removalRun
	if len(c.Args) > 1 {
		return run, errors.New("key revoke --json takes at most 1 admin key label. Run tilism help key revoke for its forms")
	}
	// --keep is left out because the parser holds only its last value, so a repeat of it can't be seen.
	for _, name := range []string{"confirm-drops", "drop-carry"} {
		if c.Repeated(name) {
			return run, fmt.Errorf("--%s comes at most once", name)
		}
	}
	if len(c.Args) == 1 {
		run.Label = c.Args[0]
		if err := checkKeyLabel(run.Label); err != nil {
			return run, err
		}
	}
	run.DropCarry = c.Has("drop-carry")
	if given := c.Values("confirm-drops"); len(given) > 0 {
		run.ConfirmDrops = given[0]
		if !names.ValidPreviousHash(run.ConfirmDrops) {
			return run, errors.New("--confirm-drops takes the hash of the drops' policy, which is sha256: and 64 lower-case hexadecimal digits")
		}
	}
	switch {
	case run.ConfirmDrops != "" && run.DropCarry:
		return run, errors.New("--confirm-drops and --drop-carry are 2 answers, and a run takes 1")
	case run.Label == "" && (run.ConfirmDrops != "" || run.DropCarry || c.Has("keep")):
		return run, errors.New("--keep, --confirm-drops and --drop-carry answer a choice of a device, so they need its LABEL")
	}
	return run, c.refuseKeep()
}

// refuseKeep refuses --keep until the keep choice is built: every device but the lost one stays, whatever --keep says, so a run
// that took it would show the owner a tick that does nothing.
func (c *Call) refuseKeep() error {
	if c.Has("keep") {
		return errors.New("--keep is not built in this Tilism Access yet, so every device but the lost one stays")
	}
	return nil
}

// keyRevokeJSON checks the flags before it opens anything and ends at the document of where the run stopped, which [endRemoval]
// prints.
func (c *Call) keyRevokeJSON(ctx context.Context, removal removalEngine) error {
	run, err := c.removalFlags()
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	session, err := removal.Begin(ctx)
	if err != nil {
		return endRemoval(c.Stdout, removalDoc{}, err)
	}
	defer func() { _ = session.Close() }()
	doc, err := c.takeRemovalStep(ctx, session, run)
	if err != nil {
		// A step that fails before it can say what the record is, such as the follow, leaves `started` to the state.
		doc.Started = doc.Started || session.Held()
	}
	return endRemoval(c.Stdout, doc, err)
}

// takeRemovalStep follows the head, reads the removal's phase and takes the step of the first one that holds. The engine stops
// at the threshold only in the step that builds, so the let-go's writes come before the threshold stop.
func (c *Call) takeRemovalStep(ctx context.Context, session removalSession, run removalRun) (removalDoc, error) {
	if err := session.Follow(ctx); err != nil {
		return removalDoc{}, err
	}
	view, err := session.Phase(ctx, run)
	if err != nil {
		return removalDoc{}, err
	}
	if view.Phase.holdsRecord() && run.DropCarry {
		say(c.Stderr, "tilism: %s\n", heldCarryLine)
	}
	switch view.Phase {
	case phaseNone, phaseChosen:
	case phaseLanded:
		return session.Land(ctx)
	case phaseSigned:
		return session.Resend(ctx)
	case phaseLetGo:
		// A failed let-go leaves the record held, because the record is the last thing that it writes, and no step builds then.
		if err := session.LetGo(ctx); err != nil {
			return removalDoc{}, err
		}
		// The record's choice builds again, and the owner's yes was to the drops that the record held.
		run = removalRun{removalChoice: view.Choice}
	}
	return session.Choose(ctx, run)
}

// checkKeyLabel refuses a LABEL that is not the name of an admin key, and quotes the label and no other value.
func checkKeyLabel(label string) error {
	if names.ValidAccount(label) {
		return nil
	}
	return fmt.Errorf("an admin key's label starts with a lower-case letter or _ and has up to 32 letters, digits, - and _, and %s is not one", canon.Quote([]byte(label)))
}
