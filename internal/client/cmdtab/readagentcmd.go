package cmdtab

import (
	"context"
	"fmt"
	"net"
	"os"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
)

// readAgentHandler is the hidden process that [readagent.Start] launches to hold the unlocked read key. It takes the key and
// the socket only from descriptors its starter gave it, so a command line run by hand fails at once and a key never shows in
// a process list.
func readAgentHandler(ctx context.Context, c *Call) error {
	return serveHolder(ctx, c, "read-agent", keys.ServeReadKey)
}

// loginAgentHandler is the hidden `tilism login-agent --socket PATH`, which [readagent.StartAt] launches to hold the
// owner's login key for ssh.
func loginAgentHandler(ctx context.Context, c *Call) error {
	return serveHolder(ctx, c, "login-agent", keys.ServeLoginKey)
}

func serveHolder(ctx context.Context, c *Call, command string, serve func(context.Context, *os.File, *net.UnixListener, string) error) error {
	sock := c.Values("socket")
	if len(c.Args) != 0 || len(sock) != 1 {
		return &ExitError{ExitUsage, fmt.Errorf("%s takes only --socket PATH, and is started by Tilism Access itself", command)}
	}
	key, l, err := readagent.Inherited()
	if err != nil {
		return err
	}
	defer func() { _ = key.Close() }()
	return serve(ctx, key, l, sock[0])
}
