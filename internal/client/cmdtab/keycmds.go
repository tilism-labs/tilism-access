package cmdtab

import (
	"context"
	"errors"
	"slices"
	"strconv"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
	"github.com/tilism-labs/tlmaccess/internal/signer"
	"github.com/tilism-labs/tlmaccess/pkg/names"
)

// The key handlers are adapters: each hands the keys package its plain arguments and gives a wrong command line the exit code 2.

func (c *Call) adminFor() keys.Admin {
	a := c.Admin
	a.State, a.In, a.Out, a.Err = c.State, c.Stdin, c.Stdout, c.Stderr
	return a
}

func keyListHandler(_ context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("key list takes no arguments. Run tlmaccess help key list for its form")}
	}
	return c.adminFor().List(c.Has("json"))
}

// keyReviewHandler runs only the JSON form in a call into the app, because the terminal's form asks at a terminal. The JSON
// form refuses bad flags as a usage error before anything is opened. It prints the document at every end but exit 2, 75 and
// 77: exit 1 with its `stop`, exit 3 while `waiting_for` holds a value, and exit 0 otherwise.
func keyReviewHandler(ctx context.Context, c *Call) error {
	review := publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}
	return keyReviewOver(review.Review)(ctx, c)
}

// keyReviewOver is [keyReviewHandler] over run, which a test replaces. A nil document is a run that did not start and
// prints none, as do the ends of [publish.LockedOut].
func keyReviewOver(run func(context.Context, *publish.ReviewAnswer) (*publish.ReviewDoc, error)) Handler {
	return func(ctx context.Context, c *Call) error {
		switch {
		case len(c.Args) > 0:
			return &ExitError{ExitUsage, errors.New("key review takes no arguments. Run tlmaccess help key review for its form")}
		case !c.Has("json") && signer.InProcess(ctx):
			return &ExitError{ExitUsage, errors.New("key review asks which records to retire, which needs a terminal, and a call into the app has none. Run it with --json")}
		case !c.Has("json") && (c.Has("offer") || c.Has("retire")):
			return &ExitError{ExitUsage, errors.New("--offer and --retire come only with --json")}
		case !c.Has("json"):
			_, err := run(ctx, nil)
			return err
		}
		answer, err := reviewAnswer(c)
		if err != nil {
			return &ExitError{ExitUsage, err}
		}
		doc, err := run(ctx, &answer)
		if doc == nil || publish.LockedOut(err) {
			return err
		}
		if werr := doc.Write(c.Stdout); werr != nil {
			return errors.Join(err, werr)
		}
		if err == nil && len(doc.WaitingFor) > 0 {
			return &ExitError{Code: ExitLook}
		}
		return err
	}
}

// reviewAnswer refuses as a usage error a HASH that is not `sha256:` and 64 lower-case hex digits, an ID that is no record
// ID, a repeated value, `--retire` without `--offer`, and an `all` that does not come alone. No refusal repeats a value.
func reviewAnswer(c *Call) (publish.ReviewAnswer, error) {
	retire := c.Values("retire")
	switch {
	case c.Repeated("offer"):
		return publish.ReviewAnswer{}, errors.New("--offer comes at most once")
	case len(retire) > 0 && !c.Has("offer"):
		return publish.ReviewAnswer{}, errors.New("--retire comes only with --offer, which names the document that it answers")
	case slices.Contains(retire, "all") && len(retire) > 1:
		return publish.ReviewAnswer{}, errors.New("--retire all comes alone, since it retires every record of the offer")
	case len(slices.Compact(slices.Sorted(slices.Values(retire)))) < len(retire):
		return publish.ReviewAnswer{}, errors.New("--retire names each record at most once")
	}
	offer := ""
	if v := c.Values("offer"); len(v) > 0 {
		if offer = v[0]; !names.ValidPreviousHash(offer) {
			return publish.ReviewAnswer{}, errors.New("--offer takes the offer of the review's document, which is sha256: and 64 lower-case hex digits")
		}
	}
	for _, id := range retire {
		if id != "all" && !names.ValidPreviousHash(id) {
			return publish.ReviewAnswer{}, errors.New("--retire takes a record ID of the offer, which is sha256: and 64 lower-case hex digits, or all")
		}
	}
	return publish.ReviewAnswer{Offer: offer, Retire: retire}, nil
}

func keyAddHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("key add takes 1 key label. Run tlmaccess help key add for its form")}
	}
	pub := ""
	if v := c.Values("pub"); len(v) == 1 {
		pub = v[0]
	}
	return c.adminFor().Add(ctx, c.Args[0], pub)
}

func keyRequireHandler(_ context.Context, c *Call) error {
	usage := &ExitError{ExitUsage, errors.New("key require takes 1 number, how many of your admin keys a key change needs. Run tlmaccess help key require for its form")}
	if len(c.Args) != 1 {
		return usage
	}
	n, err := strconv.Atoi(c.Args[0])
	if err != nil {
		return usage
	}
	return c.adminFor().Require(n)
}

func keyShowHandler(_ context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("key show takes 1 key label. Run tlmaccess key list to see them")}
	}
	return c.adminFor().Show(c.Args[0])
}

func keyUnlockHandler(ctx context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("key unlock takes no arguments. Run tlmaccess help key unlock for its form")}
	}
	if !c.Has("json") {
		return c.adminFor().UnlockReadKey(ctx)
	}
	err := c.adminFor().UnlockReadKeyJSON(ctx)
	if errors.As(err, new(keys.UnlockStopped)) {
		return &ExitError{ExitLook, err}
	}
	return err
}

func keyCheckHandler(ctx context.Context, c *Call) error {
	if len(c.Args) > 1 {
		return &ExitError{ExitUsage, errors.New("key check takes at most 1 key label. Run tlmaccess key list to see them")}
	}
	label := ""
	if len(c.Args) == 1 {
		label = c.Args[0]
	}
	return c.adminFor().Check(ctx, label)
}
