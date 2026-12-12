package cmdtab

import (
	"context"
	"errors"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
)

type breakGlassRun func(ctx context.Context, key ssh.PublicKey) (publish.AppResult, error)

// keyBreakGlassEntry is `tlmaccess key break-glass --pub FILE --json`, which takes the public line of a key that the app made, so
// it never holds the private key. It is InCall because it asks nothing and the admin key signs through the call's callback.
func keyBreakGlassEntry() Entry {
	return inCall(Entry{Name: "key break-glass", Sets: Owner,
		Summary: "add a break-glass key, an emergency key that you keep offline, to your policy, and publish it behind your approval",
		Flags:   []Flag{{Name: "pub", Kind: String, Value: "FILE", Help: "with --json, the public key line of the break-glass key, as an absolute path"}},
		Output:  "key break-glass --json (cmd/tlmaccess/JSON.md)",
		Example: "tlmaccess key break-glass --pub /home/me/.ssh/tilism-break-glass.pub --json", Handler: keyBreakGlassHandler})
}

func keyBreakGlassHandler(ctx context.Context, c *Call) error {
	return keyBreakGlassOver(c.appPublisher().PublishBreakGlass)(ctx, c)
}

// keyBreakGlassOver refuses a bad command line as a usage error before anything is opened, and prints the document in 1 write
// after the run, so that a usage error leaves stdout empty.
func keyBreakGlassOver(run breakGlassRun) Handler {
	return func(ctx context.Context, c *Call) error {
		file, err := c.breakGlassPub()
		if err != nil {
			return &ExitError{ExitUsage, err}
		}
		key, err := keys.ReadKeyLine(file)
		if err != nil {
			return &ExitError{ExitUsage, err}
		}
		res, err := run(ctx, key)
		return endBreakGlass(c.Stdout, res, err)
	}
}

// breakGlassPub is the --pub FILE of `key break-glass --json`, held to step 1: no argument, --json, and --pub once, as an
// absolute path, because the app's working directory is not this run's.
func (c *Call) breakGlassPub() (string, error) {
	switch {
	case len(c.Args) > 0:
		return "", errors.New("key break-glass takes no arguments. Run tlmaccess help key break-glass for its form")
	case !c.Has("json"):
		return "", errors.New("key break-glass is the app's form, which takes --json. To add a break-glass key by hand, put its line under break_glass in policy.yaml and run tlmaccess publish")
	case !c.Has("pub"):
		return "", errors.New("key break-glass takes --pub FILE, the public key line of the break-glass key")
	case c.Repeated("pub"):
		return "", errors.New("--pub comes at most once")
	}
	return c.absolutePath("pub")
}

// breakGlassDoc is the document of `key break-glass --json`. Every key is always present, and the lists are `[]` and never null.
type breakGlassDoc struct {
	publishDoc
	Stop *string `json:"stop"`
}

// endBreakGlass prints the document of a run and returns its exit: 0 for a key that the coordination service holds, 3 for a wait
// that the document names, and 1 for a stop. A busy lock, a locked read key and a command line that breaks its rule print nothing
// and keep their exits, 75, 77 and 2.
func endBreakGlass(out io.Writer, res publish.AppResult, err error) error {
	var exit *ExitError
	if publish.LockedOut(err) || errors.As(err, &exit) {
		return err
	}
	doc := breakGlassDoc{publishDoc: newPublishDoc(res)}
	if err != nil {
		id := publish.BreakGlassStopID(err)
		doc.Stop = &id
	}
	if werr := jsondoc.Write(out, doc); werr != nil {
		return errors.Join(err, werr)
	}
	switch {
	case err != nil:
		// A new error with the same words, so that the exit is the stop's 1 whatever err wraps.
		return &ExitError{ExitFailed, errors.New(err.Error())}
	case res.Waiting != "":
		return &ExitError{Code: ExitLook}
	}
	return nil
}
