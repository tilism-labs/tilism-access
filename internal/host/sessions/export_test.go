package sessions

import (
	"testing"
	"time"
)

func SetScopeBound(t *testing.T, d time.Duration) {
	t.Helper()
	was := scopeBound
	scopeBound = d
	t.Cleanup(func() { scopeBound = was })
}
