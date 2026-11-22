//go:build !linux

package journey

import "os"

// openPTY is Linux's: this stub keeps the package building on a developer's Mac. The tests that need a terminal skip on
// errNoPTY.
func openPTY() (master, slave *os.File, err error) {
	return nil, nil, errNoPTY
}
