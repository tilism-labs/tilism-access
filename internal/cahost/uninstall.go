package cahost

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
)

// Uninstall removes the CA and its keys from this machine, as root. It stops and removes the unit first, so a failure never
// leaves a running CA with no keys, and refuses [ErrUserTaken] before anything is removed. Every step accepts a path that
// is already gone, so a rerun finishes what a failed run began.
func Uninstall(ctx context.Context, t Target) error {
	l, ex := t.machine()
	if err := checkLayout(l); err != nil {
		return err
	}
	acct, exists, err := judgedAccount(l)
	if err != nil {
		return err
	}
	if err := checkStateDir(l, acct, exists); err != nil {
		return err
	}
	if err := removeUnit(ctx, ex, l); err != nil {
		return err
	}
	// The state directory belongs to the CA user, which has no process left, so no entry of it can be swapped for a link
	// while it is removed, and RemoveAll never follows one.
	if err := os.RemoveAll(l.StateDir); err != nil {
		return fmt.Errorf("cahost: %w", err)
	}
	for _, p := range []string{l.ConfigFile(), tempName(l.ConfigFile()), l.ConfigDir} {
		if err := removeIfThere(p); err != nil {
			return err
		}
	}
	if !exists {
		return nil
	}
	_, err = ex.Run(ctx, Command{Program: "userdel", Args: []string{User}})
	return err
}

// checkStateDir refuses a state directory that [Install] would refuse as someone else's: a link, or a directory owned by
// neither the CA user nor root. Without an account, only root's passes.
func checkStateDir(l Layout, acct Account, exists bool) error {
	ca := owner{-1, -1}
	if exists {
		ca = owner{acct.UID, acct.GID}
	}
	d, _, err := openOwnedDir(l.StateDir, ca)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	return d.Close()
}

func removeUnit(ctx context.Context, ex Exec, l Layout) error {
	switch _, err := os.Lstat(l.UnitFile()); {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("cahost: %w", err)
	}
	if _, err := ex.Run(ctx, Command{Program: "systemctl", Args: []string{"disable", "--now", calayout.UnitName}}); err != nil {
		return err
	}
	if err := removeIfThere(l.UnitFile()); err != nil {
		return err
	}
	if err := removeIfThere(tempName(l.UnitFile())); err != nil {
		return err
	}
	_, err := ex.Run(ctx, Command{Program: "systemctl", Args: []string{"daemon-reload"}})
	return err
}
