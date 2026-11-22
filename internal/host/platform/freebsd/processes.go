package freebsd

import (
	"context"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
)

// Processes cannot answer here: FreeBSD has no procfs by default and runner.Kill cannot read a pid's program there.
// Sessions are not ended on FreeBSD, and the caller shows that as a danger line.
func (*FreeBSD) Processes() platform.Processes { return processes{} }

type processes struct{}

func (processes) List(context.Context) ([]platform.Proc, error) { return nil, platform.ErrUnsupported }

func (processes) ReadAuth(context.Context, int, string) ([]byte, error) {
	return nil, platform.ErrUnsupported
}
