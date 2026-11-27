package delegatecheck

import (
	"testing"

	"github.com/tilism-labs/tilism-access/internal/nonettest"
)

// The host links this package to run the owner's checks, and tlmaccess-apply must not link the owner's tool, the daemon's
// local state or the approver.
func TestThePackageLinksNothingOfTheOwnersToolTheDaemonOrTheApprover(t *testing.T) {
	nonettest.NoDependencyOn(t, "github.com/tilism-labs/tilism-access/internal/delegatecheck",
		"github.com/tilism-labs/tilism-access/internal/client", "github.com/tilism-labs/tilism-access/internal/daemon", "github.com/tilism-labs/tilism-access/internal/approver")
}
