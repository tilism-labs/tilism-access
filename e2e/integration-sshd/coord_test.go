package integrationsshd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/e2e/coord"
	"github.com/tilism-labs/tilism-access/e2e/coord/coordfake"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
)

func TestCoordinatorFake(t *testing.T) { coordfake.RunIfAsked() }

const rolesStandIn = `CREATE ROLE tlmaccess_owner NOLOGIN;
CREATE ROLE tlmaccess_migrate LOGIN BYPASSRLS IN ROLE tlmaccess_owner;
CREATE ROLE tlmaccess_app LOGIN;
`

func TestIntegrationSshdCoordinatorStarterReachesPostgresAndRemovesIt(t *testing.T) {
	citier.Require(t)
	l := labFor(t)
	var postgres string
	t.Run("start", func(t *testing.T) {
		roles := filepath.Join(t.TempDir(), "roles.sql")
		if err := os.WriteFile(roles, []byte(rolesStandIn), 0o600); err != nil {
			t.Fatal(err)
		}
		c := coord.Start(t, l, coord.Options{
			Binary:   coordfake.Binary(t, "TestCoordinatorFake"),
			RolesSQL: roles,
			Env:      []string{coordfake.EnvMode + "=dial-db"},
		})
		if postgres = c.PostgresName(); postgres == "" {
			t.Fatal("the coordinator has no Postgres container")
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), commandTimeout)
	defer cancel()
	if state := (&lab.Container{Name: postgres}).State(ctx); !strings.Contains(state, "No such") {
		t.Errorf("%s is still there after the test: %s", postgres, state)
	}
}
