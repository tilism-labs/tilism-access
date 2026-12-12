package cmdtab

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/tilism-labs/tlmaccess/internal/client/login"
)

// loginHandler holds the hours to the range before the owner state is read, so that a count that no login can have costs no
// touch and no network.
func loginHandler(ctx context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("login takes no arguments. Run tlmaccess help login for its form")}
	}
	life := login.MaxLife
	if c.Has("hours") {
		var err error
		if life, err = login.LifeOfHours(c.Int("hours")); err != nil {
			return &ExitError{ExitUsage, err}
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("login: the tlmaccess program that ssh runs as ensure: %w", err)
	}
	return login.Login{Admin: c.adminFor(), Life: life, Exe: exe}.Run(ctx)
}
