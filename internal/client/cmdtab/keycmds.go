package cmdtab

import (
	"context"
	"errors"
	"strconv"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

// The key handlers are adapters: each hands the keys package its plain arguments and gives a wrong command line the exit code 2.

func (c *Call) adminFor() keys.Admin {
	a := c.Admin
	a.State, a.In, a.Out, a.Err = c.State, c.Stdin, c.Stdout, c.Stderr
	return a
}

func keyListHandler(_ context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("key list takes no arguments. Run tilism help key list for its form")}
	}
	return c.adminFor().List(c.Has("json"))
}

func keyAddHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("key add takes 1 key label. Run tilism help key add for its form")}
	}
	pub := ""
	if v := c.Values("pub"); len(v) == 1 {
		pub = v[0]
	}
	return c.adminFor().Add(ctx, c.Args[0], pub)
}

func keyRequireHandler(_ context.Context, c *Call) error {
	usage := &ExitError{ExitUsage, errors.New("key require takes 1 number, how many of your admin keys a key change needs. Run tilism help key require for its form")}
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
		return &ExitError{ExitUsage, errors.New("key show takes 1 key label. Run tilism key list to see them")}
	}
	return c.adminFor().Show(c.Args[0])
}

func keyUnlockHandler(ctx context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("key unlock takes no arguments. Run tilism help key unlock for its form")}
	}
	return c.adminFor().UnlockReadKey(ctx)
}

func keyCheckHandler(ctx context.Context, c *Call) error {
	if len(c.Args) > 1 {
		return &ExitError{ExitUsage, errors.New("key check takes at most 1 key label. Run tilism key list to see them")}
	}
	label := ""
	if len(c.Args) == 1 {
		label = c.Args[0]
	}
	return c.adminFor().Check(ctx, label)
}
