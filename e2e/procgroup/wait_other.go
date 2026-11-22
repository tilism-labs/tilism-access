//go:build !linux

package procgroup

import "errors"

// waitExited fails for every child, so on a non-Linux build Reap fails by design and not by a bug. Reap's order needs waitid with WNOWAIT, which only Linux
// gives, and any other order could signal a recycled pid.
func waitExited(int) error {
	return errors.New("waiting for an exit without collecting it is Linux's")
}
