// Package cahost holds the root modes of tlmaccess-ca, which make the routine CA's key pair on a Linux server with systemd,
// start and stop the CA, and remove it with its pair. No root mode holds a key: tlmaccess-ca makes the keys as the CA user,
// so the root process and every other login user never read them.
package cahost

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
)

const (
	User     = calayout.User
	tssGroup = "tss"
)

// Layout is where the CA lives on a machine. [calayout] owns the type, so that a tool that only asks [Installed] never
// links the installer.
type Layout = calayout.Layout

type Account = calayout.Account

// DefaultLayout is the layout of a machine. [tpmkey] owns the TPM's device path, and calayout cannot import it without
// linking the TPM library, so the default adds it here.
func DefaultLayout() Layout {
	l := calayout.DefaultLayout()
	l.TPMDevice = tpmkey.Device
	return l
}

// errLayout is a path of the layout that the install could not put into a unit or a config safely.
var errLayout = errors.New("cahost: the layout names a path that is not absolute, clean and plain")

// checkLayout refuses a path that is relative, not clean, or has a character that a unit file reads as more than a name: a
// space, a quote, a percent sign, a dollar sign or a control character would change what the unit runs.
func checkLayout(l Layout) error {
	for _, p := range []string{l.StateDir, l.LegacyStateDir, l.ConfigDir, l.Binary, l.UnitDir, l.TPMDevice, l.StatusFile, l.Record} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.IndexFunc(p, notPlain) >= 0 {
			return fmt.Errorf("%w: %q", errLayout, p)
		}
	}
	return nil
}

func notPlain(r rune) bool {
	letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
	return !letter && (r < '0' || r > '9') && !strings.ContainsRune("/._-", r)
}
