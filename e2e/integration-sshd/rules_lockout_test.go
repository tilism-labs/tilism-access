package integrationsshd

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
	"github.com/tilism-labs/tilism-access/internal/host/lockout"
)

const (
	// siteConfig is read before tilism's drop-in (10-tlmaccess.conf), and its Match block ends with the file. A block
	// appended to the main config after the Include could not override the drop-in, since sshd keeps the first value of an
	// option.
	siteConfig    = "/etc/ssh/sshd_config.d/00-integration-sshd-site.conf"
	lockAccount   = "sshdlock"
	exitRunFailed = 1
)

func (h *host) matchAccount(account, setting string) {
	h.t.Helper()
	h.put(lab.File{Path: siteConfig, Data: []byte("Match User " + account + "\n    " + setting + "\n"), Mode: 0o644})
}

// algorithmsKeyword is the keyword that the row's sshd reads the accepted public key algorithms under. OpenSSH 8.5
// renamed it, and a version before it refuses PubkeyAcceptedAlgorithms in `sshd -t`.
func (h *host) algorithmsKeyword() string {
	h.t.Helper()
	var major, minor int
	if _, err := fmt.Sscanf(h.row.ID, "OpenSSH_%d.%d", &major, &minor); err != nil {
		h.fatalf("the version %q of the row does not read as OpenSSH_<major>.<minor>: %v", h.row.ID, err)
	}
	if major < 8 || major == 8 && minor < 5 {
		return "PubkeyAcceptedKeyTypes"
	}
	return "PubkeyAcceptedAlgorithms"
}

func TestIntegrationSshdAWideningThatTheHostsSshdWouldShutTheOwnerOutOfIsRefusedBeforeItsSwap(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		const harmless = "X11Forwarding no"
		rows := []struct {
			name    string
			setting string
			refused error
		}{
			{"algorithms", r.algorithmsKeyword() + " ssh-ed25519", lockout.ErrRefused},
			{"forcecommand", "ForceCommand /usr/sbin/nologin", lockout.ErrTrapped},
			{"authorizedkeysfile", "AuthorizedKeysFile .ssh/authorized_keys", lockout.ErrOverridden},
			{"harmless", harmless, nil},
		}
		r.matchAccount(lockAccount, harmless)
		v1 := r.land()
		owner := r.cert(r.admin, r.principal(fixture.Account))
		r.requireLogin("owner", owner, exitLogin)

		lock := r.principal(lockAccount)
		v2, err := fixture.Grants(r.server, r.admin, r.now, fixture.Follows(v1, 2), fixture.RootAccount(lockAccount), fixture.AdminPrincipals(lockAccount, lock))
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			r.matchAccount(lockAccount, row.setting)
			r.send(v2)
			if row.refused == nil {
				r.requireApplied(v2.Hash)
				r.requireLogins(
					loginCase{name: "owner", ca: r.admin, principal: r.principal(fixture.Account), exit: exitLogin},
					loginCase{name: lockAccount, ca: r.admin, principal: lock, exit: exitLogin, session: []sessionOpt{asAccount(lockAccount)}},
				)
				continue
			}
			if res := r.apply(nil, "run"); res.Exit != exitRunFailed || !strings.Contains(string(res.Stderr), row.refused.Error()) {
				r.fatalf("%s: run exited %d, want %d with %q on standard error:\nstdout %s\nstderr %s", row.name, res.Exit, exitRunFailed, row.refused, res.Stdout, res.Stderr)
			}
			r.requireApplied(v1.Hash)
		}
	})
}
