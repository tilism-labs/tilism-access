package cmdtab

import (
	"context"
	"errors"
	"os"

	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

// hostRemoveHandler leaves every decision to [publish.Publisher.RemoveHost]. No flag answers the question that the publish
// asks, so a forced removal is confirmed by a person at a terminal as every publish is.
func hostRemoveHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("host remove takes 1 server name. Run tilism help host remove for its form")}
	}
	p, err := ownerSessionPublisher(c, "host remove")
	if err != nil {
		return err
	}
	return ownerEditExit(p.RemoveHost(ctx, publish.HostRemove{Name: c.Args[0], Force: c.Has("force"), Environ: os.Environ()}))
}
