package verify

import (
	"testing"

	"github.com/tilism-labs/tilism-access/internal/nonettest"
)

// The package is imported by root-run tlmaccess-apply, whose dependency guard bans every network client package.
func TestImportsNoNetworkClientPackage(t *testing.T) {
	nonettest.NoNetworkClientImports(t, "golang.org/x/crypto/ssh")
}
