package cahost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
)

// Uninstall removes the CA and its key pair from this machine, as root. It stops and disables the unit first, so a failure
// never leaves a running CA with no keys, and refuses [ErrUserTaken] before anything is removed. It takes apply's state lock
// unless held is [ApplyHoldsLock], and a lock that another holds is [ErrApplyRuns].
func Uninstall(ctx context.Context, t Target, held ApplyLock) (err error) {
	l, ex := t.machine()
	if err := checkLayout(l); err != nil {
		return err
	}
	unlock, err := takeApplyLock(l, held)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	acct, exists, err := judgedAccount(l)
	if err != nil {
		return err
	}
	if err := checkStateDir(l, acct, exists); err != nil {
		return err
	}
	if err := disableUnit(ctx, ex, l); err != nil {
		return err
	}
	// The state directory belongs to the CA user, which has no process left, so no entry of it can be swapped for a link
	// while it is removed. The legacy directory goes too, since it may hold an old CA's private key that nothing else
	// removes.
	for _, dir := range []string{l.StateDir, l.LegacyStateDir} {
		if err := removeDirIfThere(dir); err != nil {
			return err
		}
	}
	// Apply's record of the pair goes once the keys are gone, so that no report built after it names the deleted pair.
	for _, p := range []string{l.Record, l.ConfigFile(), tempName(l.ConfigFile()), l.ConfigDir} {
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

var removeTree = os.RemoveAll

// removeDirIfThere removes whatever is at dir, and nothing when Lstat finds nothing there. The check comes first because
// apply's ProtectSystem=strict leaves /var/lib read-only, and Linux refuses an unlink on a read-only mount with EROFS even
// when the name is not there.
func removeDirIfThere(dir string) error {
	switch _, err := os.Lstat(dir); {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("cahost: %w", err)
	}
	switch err := removeTree(dir); {
	case errors.Is(err, syscall.EROFS):
		return fmt.Errorf("cahost: %w: this run can't write %s, so run `tlmaccess ca uninstall SERVER` from the owner's device, which removes it as root", err, dir)
	case err != nil:
		return fmt.Errorf("cahost: %w", err)
	}
	return nil
}

// checkStateDir refuses a state directory that [Install] would refuse as someone else's: a link, or a directory owned by
// neither the CA user nor root. Without an account, only root's passes.
func checkStateDir(l Layout, acct Account, exists bool) error {
	ca := owner{-1, -1}
	if exists {
		ca = owner{int(acct.UID), int(acct.GID)}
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
