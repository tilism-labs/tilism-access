package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/client/relaypin"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// caHostHandler is `tilism ca host SERVER [--no-tpm] [--json]`, an adapter over [publish.Publisher.HostCA] and
// [publish.Publisher.HostCAApp] that gives its usage errors the code that host add gives them ([hostAddExit]). It is a publish
// that logs in to nothing, so it reads nothing of this machine's platform.
func caHostHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("ca host takes 1 server name. Run tilism help ca host for its form")}
	}
	if err := callNeedsJSON(ctx, c, "ca host"); err != nil {
		return err
	}
	args := publish.HostCAArgs{Server: c.Args[0], NoTPM: c.Has(noTPMFlag.Name)}
	p := c.caPublisher()
	if c.Has("json") {
		published, err := p.HostCAApp(ctx, args)
		return endCAMove(c.Stdout, published, err)
	}
	return hostAddExit(p.HostCA(ctx, args))
}

// caManagedHandler is `tilism ca managed [--json [--confirm-move HASH]]`, an adapter over [publish.Publisher.ManagedCA] and
// [publish.Publisher.ManagedCAApp] that takes the vendor relay keys of this release ([relaypin.Release]), the only keys that its
// check of the hosted CA's binding trusts. It reads nothing of this machine's platform.
func caManagedHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 0 {
		return &ExitError{ExitUsage, errors.New("ca managed takes no arguments. Run tilism help ca managed for its form")}
	}
	if err := callNeedsJSON(ctx, c, "ca managed"); err != nil {
		return err
	}
	confirm, err := c.caConfirmMove()
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	p := c.caPublisher()
	p.RelayPins = relaypin.Release()
	if c.Has("json") {
		published, err := p.ManagedCAApp(ctx, confirm)
		return endCAMove(c.Stdout, published, err)
	}
	return hostAddExit(p.ManagedCA(ctx))
}

// callNeedsJSON is the usage error of a call into the app that runs command with no --json, whose form asks the owner to
// confirm at a terminal, which a call has none of.
func callNeedsJSON(ctx context.Context, c *Call, command string) error {
	if signer.InProcess(ctx) && !c.Has("json") {
		return &ExitError{ExitUsage, fmt.Errorf("%s asks you to confirm what it signs, which needs a terminal, and a call into the app has none. Run it with --json", command)}
	}
	return nil
}

// caPublisher is the Publisher of a CA move. In the --json form its sentences go to stderr, so that stdout holds only the
// document.
func (c *Call) caPublisher() publish.Publisher {
	admin := c.adminFor()
	if c.Has("json") {
		admin.Out = c.Stderr
	}
	return publish.Publisher{Admin: admin, Life: publish.DefaultLife}
}

// caConfirmMove is the --confirm-move HASH of `ca managed`, held before anything is opened: at most once, only with --json, and
// a policy hash's spelling.
func (c *Call) caConfirmMove() (string, error) {
	switch given := c.Values("confirm-move"); {
	case c.Repeated("confirm-move"):
		return "", errors.New("--confirm-move comes at most once")
	case len(given) == 0:
		return "", nil
	case !c.Has("json"):
		return "", errors.New("--confirm-move is a flag of ca managed --json. Run tilism help ca managed for its forms")
	case !names.ValidPreviousHash(given[0]):
		return "", errors.New("--confirm-move takes the hash that the confirm-move stop printed, which is sha256: and 64 lower-case hexadecimal digits")
	default:
		return given[0], nil
	}
}

const caMoveVersion = 1

const caMoveEndUnchanged = "unchanged"

// caMoveDoc is the document of `ca host --json` and `ca managed --json`. Every key is always present, and the lists are `[]`
// and never null.
type caMoveDoc struct {
	V           int           `json:"v"`
	Policy      *statusPolicy `json:"policy"`
	End         *string       `json:"end"`
	ConfirmMove *string       `json:"confirm_move"`
	Warnings    []string      `json:"warnings"`
	Grants      []caMoveGrant `json:"grants"`
	GrantsMore  int           `json:"grants_more"`
	Stop        *string       `json:"stop"`
}

// caMoveGrant is 1 grant of policy.yaml that is refused under a routine CA that Tilism Access holds: its line in the file and
// the finding's words.
type caMoveGrant struct {
	Line    int    `json:"line"`
	Message string `json:"message"`
}

// endCAMove prints the document of the app's form of a CA move and returns its exit: 0 for a move that the coordination service
// holds or a CA that the head names already, and 1 for a stop. A busy lock, a locked read key and a command line that breaks its
// rule print nothing and keep their exits, 75, 77 and 2.
func endCAMove(out io.Writer, published *keys.Head, err error) error {
	var usage *publish.UsageError
	if publish.LockedOut(err) || errors.As(err, &usage) {
		return hostAddExit(err)
	}
	doc := caMoveDoc{V: caMoveVersion, Warnings: []string{}, Grants: []caMoveGrant{}}
	if published != nil {
		doc.Policy = &statusPolicy{Version: published.Version, Hash: published.Hash}
	}
	if errors.Is(err, publish.ErrCAUnchanged) {
		end := caMoveEndUnchanged
		doc.End, err = &end, nil
	}
	var confirm publish.CAConfirmStop
	var grants publish.CAGrantsStop
	switch {
	case errors.As(err, &confirm):
		doc.ConfirmMove, doc.Warnings = &confirm.Hash, confirm.Warnings
	case errors.As(err, &grants):
		shown, more := grants.Listed()
		for _, f := range shown {
			doc.Grants = append(doc.Grants, caMoveGrant{Line: f.Line, Message: f.Message})
		}
		doc.GrantsMore = more
	}
	if err != nil {
		id := publish.CAMoveStopID(err)
		doc.Stop = &id
	}
	if werr := jsondoc.Write(out, doc); werr != nil {
		return errors.Join(err, werr)
	}
	if err != nil {
		// A new error with the same words, so that the exit is the stop's 1 whatever err wraps.
		return &ExitError{ExitFailed, errors.New(err.Error())}
	}
	return nil
}

// ownerSessionPublisher is the Publisher of a command that logs in to an enrolled server as the owner, which needs the tilism
// program that the owner's ssh config runs as `ensure`.
func ownerSessionPublisher(c *Call, command string) (publish.Publisher, error) {
	exe, err := os.Executable()
	if err != nil {
		return publish.Publisher{}, fmt.Errorf("%s: the tilism program that ssh runs as ensure: %w", command, err)
	}
	return publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife, Exe: exe}, nil
}

// caUninstallHandler is `tilism ca uninstall SERVER [--yes]`, an adapter over [publish.Publisher.UninstallCA]. A name that is
// no host name and a run with neither a terminal nor --yes are exit 2, and every other refusal, a "n" and a removal that
// failed included, is exit 1. It reads nothing of this machine's platform.
func caUninstallHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("ca uninstall takes 1 server name. Run tilism help ca uninstall for its form")}
	}
	p, err := ownerSessionPublisher(c, "ca uninstall")
	if err != nil {
		return err
	}
	return hostAddExit(p.UninstallCA(ctx, publish.UninstallCAArgs{Server: c.Args[0], Yes: c.Has("yes"), Environ: os.Environ()}))
}
