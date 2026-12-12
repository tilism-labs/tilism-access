//go:build unix

package netdenial

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestOnlyAFamilyRefusalCountsAsDenial(t *testing.T) {
	for _, c := range []struct {
		err  error
		want State
	}{
		{unix.EAFNOSUPPORT, Denied},
		{unix.EMFILE, Unknown},
		{nil, Open},
	} {
		if got := classify(c.err); got != c.want {
			t.Errorf("classify(%v) = %d; want %d", c.err, got, c.want)
		}
	}
}
