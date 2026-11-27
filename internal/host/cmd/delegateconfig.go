//go:build unix

package cmd

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/tilism-labs/tilism-access/internal/delegatecheck"
	"github.com/tilism-labs/tilism-access/internal/host/delegateconf"
	"github.com/tilism-labs/tilism-access/internal/hostanswer"
)

// writeDelegateConfig reads at most the file's cap and 1 byte more, so that [delegatecheck.Decode] refuses a longer input and
// never cuts it, and a refused input leaves the old file. It writes and reads back under the state lock, so that 2 runs
// cannot answer with each other's rule count. The input is read before the lock, so that a stalled pipe cannot hold it.
func writeDelegateConfig(ctx context.Context, e Env, args []string) error {
	if err := flags(flag.NewFlagSet("write-delegate-config", flag.ContinueOnError), args); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(e.Stdin, delegatecheck.MaxConfig+1))
	if err != nil {
		return fmt.Errorf("read the config: %w", err)
	}
	h, err := openHost(ctx, e)
	if err != nil {
		return err
	}
	defer h.close()
	unlock, err := h.store.Lock(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	if err := delegateconf.Write(e.Run, e.Paths.Etc, raw); err != nil {
		return err
	}
	c, err := delegateconf.Load(e.Paths.Etc)
	if err != nil {
		return fmt.Errorf("read back what was written: %w", err)
	}
	return answer(e, &hostanswer.DelegateConfig{Rules: uint64(len(c.Rules)), V: outputVersion})
}
