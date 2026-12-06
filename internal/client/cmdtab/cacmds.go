package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/client/relaypin"
)

// caHostHandler is `tilism ca host SERVER [--no-tpm]`, an adapter over [publish.Publisher.HostCA] that gives its usage errors
// the code that host add gives them ([hostAddExit]). It is a publish that logs in to nothing, so it reads nothing of this
// machine's platform.
func caHostHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("ca host takes 1 server name. Run tilism help ca host for its form")}
	}
	p := publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}
	return hostAddExit(p.HostCA(ctx, publish.HostCAArgs{Server: c.Args[0], NoTPM: c.Has(noTPMFlag.Name)}))
}

// caManagedHandler is `tilism ca managed`, an adapter over [publish.Publisher.ManagedCA] that takes the vendor relay keys of
// this release ([relaypin.Release]), the only keys that its check of the hosted CA's binding trusts. It reads nothing of this
// machine's platform.
func caManagedHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 0 {
		return &ExitError{ExitUsage, errors.New("ca managed takes no arguments. Run tilism help ca managed for its form")}
	}
	p := publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife, RelayPins: relaypin.Release()}
	return hostAddExit(p.ManagedCA(ctx))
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
