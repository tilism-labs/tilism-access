package cahost

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
)

var ErrUserTaken = errors.New("cahost: the account is not a service account that this install may use")

// judge refuses an existing account of the CA's name that is root's, a regular account's, one with a login shell, or one
// whose uid another entry has, because the install would then give a person's account, or another service's, the CA's keys,
// or remove it.
func judge(l Layout, a Account) error {
	first, last, err := l.RegularUIDs()
	if err != nil {
		return err
	}
	switch {
	case a.UID == 0:
		return fmt.Errorf("%w: %s has uid 0", ErrUserTaken, User)
	case int(a.UID) >= first && int(a.UID) <= last:
		return fmt.Errorf("%w: %s has uid %d, which is in the range %d to %d of regular accounts", ErrUserTaken, User, a.UID, first, last)
	case !linux.IsNologinShell(a.Shell):
		return fmt.Errorf("%w: %s has the login shell %q", ErrUserTaken, User, a.Shell)
	case a.SharedUID:
		return fmt.Errorf("%w: %s has uid %d, which another account has too", ErrUserTaken, User, a.UID)
	}
	return nil
}
