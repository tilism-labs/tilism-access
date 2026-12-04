package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/tilism-labs/tilism-access/internal/client/handoff"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/signin"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

const signinJSONVersion = 1

const signinApplied = "applied"

var signinCodeFlags = localstate.CodeFlags{Stdin: "app-code-stdin", File: "app-code-file"}

type signinForms interface {
	Start(ctx context.Context, provider, client string) (string, error)
	Finish(ctx context.Context, code string) error
	RemoveMethod(ctx context.Context, id string) error
	Toggle(ctx context.Context, on bool) error
}

// signinFormsOf approves each change in the signer's window ([signin.SignerWindow]) and asks or opens nothing.
func signinFormsOf(ctx context.Context, c *Call) signinForms {
	o := signin.NewOwner(c.adminFor(), nil, nil)
	o.Approval = signin.SignerWindow(signer.InProcess(ctx))
	return o
}

// signinBeginDoc has exactly 1 of URL and Stop set.
type signinBeginDoc struct {
	V    int     `json:"v"`
	URL  *string `json:"url"`
	Stop *string `json:"stop"`
}

// signinEndDoc has exactly 1 of End and Stop set.
type signinEndDoc struct {
	V    int     `json:"v"`
	End  *string `json:"end"`
	Stop *string `json:"stop"`
}

// signinAddJSON holds the flags, and the code of a finish, before anything is opened, and the form then prints where it
// ended.
func signinAddJSON(ctx context.Context, c *Call, forms signinForms) error {
	inCall := signer.InProcess(ctx)
	switch begin, finish := c.Has("begin"), c.Has("finish"); {
	case begin == finish:
		return &ExitError{ExitUsage, errors.New("signin add --json takes 1 of --begin and --finish")}
	case begin:
		provider, err := c.signinBeginArgs()
		if err != nil {
			return &ExitError{ExitUsage, err}
		}
		client := handoff.ClientMac
		if inCall {
			client = handoff.ClientIPhone
		}
		page, err := forms.Start(ctx, provider, client)
		if err != nil {
			return signinStopped(c, err, func(stop *string) any { return signinBeginDoc{V: signinJSONVersion, Stop: stop} })
		}
		return jsondoc.Write(c.Stdout, signinBeginDoc{V: signinJSONVersion, URL: &page})
	}
	code, err := c.signinFinishCode(inCall)
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	return signinEnded(c, forms.Finish(ctx, code))
}

func (c *Call) signinBeginArgs() (string, error) {
	switch {
	case len(c.Args) != 1 || !names.ValidMethod(c.Args[0]):
		return "", errors.New("signin add --begin --json takes 1 provider: google, github, apple or passkey")
	case c.Has(signinCodeFlags.Stdin) || c.Has(signinCodeFlags.File):
		return "", errors.New("signin add --begin --json takes no code, which comes with --finish")
	}
	return c.Args[0], nil
}

// signinFinishCode reads the code of a finish from stdin or from the private file at the absolute PATH
// ([localstate.OpenPrivateFile]) and holds it to the challenge grammar. No error holds a byte of what was read.
func (c *Call) signinFinishCode(inCall bool) (string, error) {
	stdin, file := c.Has(signinCodeFlags.Stdin), c.Has(signinCodeFlags.File)
	switch {
	case len(c.Args) != 0:
		return "", errors.New("signin add --finish --json takes no provider, because the begin recorded it")
	case c.Repeated(signinCodeFlags.File):
		return "", fmt.Errorf("--%s comes at most once", signinCodeFlags.File)
	}
	if err := signinCodeFlags.Check(stdin, file, inCall); err != nil {
		return "", err
	}
	var line []byte
	var err error
	switch {
	case stdin:
		line, err = localstate.ReadCodeInput(c.Stdin)
	case file:
		line, err = c.signinCodeFile()
	default:
		return "", fmt.Errorf("signin add --finish --json takes the code with --%s outside a call into the app and --%s in one", signinCodeFlags.Stdin, signinCodeFlags.File)
	}
	if err != nil {
		return "", fmt.Errorf("the code can't be read: %w", err)
	}
	if !readauth.ValidChallenge(string(line)) {
		return "", errors.New("the code is not 43 characters of unpadded URL-safe base64, so it is no code of a sign-in")
	}
	return string(line), nil
}

func (c *Call) signinCodeFile() ([]byte, error) {
	path, err := c.absolutePath(signinCodeFlags.File)
	if err != nil {
		return nil, err
	}
	f, err := localstate.OpenPrivateFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return localstate.ReadCodeInput(io.LimitReader(f, 4096))
}

func signinRemoveJSON(ctx context.Context, c *Call, forms signinForms) error {
	v := c.Values("method-id")
	switch {
	case len(c.Args) != 0 || c.Has("method"):
		return &ExitError{ExitUsage, errors.New("signin remove --json takes --method-id ID and nothing else")}
	case len(v) != 1 || !names.ValidHex16(v[0]):
		return &ExitError{ExitUsage, errors.New("signin remove --json takes --method-id once, with a method's id: 32 lower-case hexadecimal digits")}
	}
	return signinEnded(c, forms.RemoveMethod(ctx, v[0]))
}

func signinProvidersJSON(ctx context.Context, c *Call, forms signinForms, on bool) error {
	return signinEnded(c, forms.Toggle(ctx, on))
}

func signinEnded(c *Call, err error) error {
	if err != nil {
		return signinStopped(c, err, func(stop *string) any { return signinEndDoc{V: signinJSONVersion, Stop: stop} })
	}
	end := signinApplied
	return jsondoc.Write(c.Stdout, signinEndDoc{V: signinJSONVersion, End: &end})
}

// signinStopped prints the document that doc makes of a [signin.Stop] at exit 3, with err's line on stderr. Any other err,
// which comes only before anything was signed, is returned at its own exit with nothing on stdout.
func signinStopped(c *Call, err error, doc func(stop *string) any) error {
	word, ok := signin.Stop(err)
	if !ok {
		return err
	}
	if werr := jsondoc.Write(c.Stdout, doc(&word)); werr != nil {
		return werr
	}
	return &ExitError{ExitLook, err}
}
