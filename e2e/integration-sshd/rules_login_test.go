package integrationsshd

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const (
	exitLogin   = 0
	exitRefused = 255
)

func TestIntegrationSshdACertificateThatHasExpiredIsRefused(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		r.land()
		principal := r.principal(fixture.Account)
		r.requireLogins(
			loginCase{name: "valid", ca: r.admin, principal: principal, exit: exitLogin},
			loginCase{name: "expired", ca: r.admin, principal: principal, exit: exitRefused,
				opts: []fixture.CertOption{fixture.Window(r.now.Add(-2*time.Hour), r.now.Add(-time.Minute))}},
		)
	})
}

// The bare account name comes first, because a line without principals= makes sshd compare the certificate's principal with the
// account name, which refuses the principal case too.
func TestIntegrationSshdACertificateForTheBareAccountNameIsRefused(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		r.land()
		r.requireLogins(
			loginCase{name: "bare", ca: r.admin, principal: fixture.Account, exit: exitRefused},
			loginCase{name: "principal", ca: r.admin, principal: r.principal(fixture.Account), exit: exitLogin},
		)
	})
}

func TestIntegrationSshdACertificateFromAKeyThatIsNotTheRoutineCAIsRefused(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		principal := r.principal("rt")
		r.land(fixture.RoutineCA(r.routine.PublicKey()), fixture.RoutinePrincipals(fixture.Account, principal))
		r.requireLogins(
			loginCase{name: "routine", ca: r.routine, principal: principal, exit: exitLogin},
			loginCase{name: "stranger", ca: signer(t), principal: principal, exit: exitRefused},
		)
	})
}

func TestIntegrationSshdARoutineAndBoundedLinesTurnOnATerminalAndNoForwarding(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		owner, routine, bounded := r.principal(fixture.Account), r.principal("rt"), r.principal("bd")
		r.land(fixture.RoutineCA(r.routine.PublicKey()), fixture.RoutinePrincipals(fixture.Account, routine),
			fixture.BoundedLines(fixture.Account, bundle.Line{CA: "routine", Principal: bounded}))
		forward := []sessionOpt{withOptions("-o", "ExitOnForwardFailure=yes", "-R", "127.0.0.1:28022:127.0.0.1:22")}
		forwards := []fixture.CertOption{fixture.Permit(fixture.PermitPortForwarding)}
		r.requireLogins(
			loginCase{name: "terminal", ca: r.routine, principal: routine, exit: exitLogin,
				opts: []fixture.CertOption{fixture.Permit(fixture.PermitPty)}, session: []sessionOpt{withOptions("-tt"), running("tty")}},
			loginCase{name: "adminforward", ca: r.admin, principal: owner, exit: exitLogin, opts: forwards, session: forward},
			loginCase{name: "routineforward", ca: r.routine, principal: routine, exit: exitRefused, opts: forwards, session: forward, reaches: true},
			loginCase{name: "boundedforward", ca: r.routine, principal: bounded, exit: exitRefused, opts: forwards, session: forward, reaches: true},
		)
	})
}

const (
	delegationMargin = time.Hour
	expiryLead       = 2 * time.Minute
	expirySlack      = 15 * time.Second
)

func TestIntegrationSshdADelegatedPrincipalIsRefusedAfterItsExpiryTime(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		principal := r.principal("deploy")
		delegationEnd := time.Unix(time.Now().Add(delegationMargin+expiryLead).Unix(), 0)
		delegation := fixture.PolicyDelegation(r.server, signer(t).PublicKey(), delegationEnd, fixture.Account)
		r.land(fixture.RoutineCA(r.routine.PublicKey()), fixture.AddDelegation("dev", delegation), fixture.Delegated(fixture.Account, "dev", principal))
		lineEnd := delegationEnd.Add(-delegationMargin)
		login := r.cert(r.routine, principal)
		if !time.Now().Before(lineEnd) {
			r.fatalf("the line ends at %s, before the first login, which the document took too long to apply for", lineEnd)
		}
		r.requireLogin("before", login, exitLogin)
		time.Sleep(time.Until(lineEnd.Add(expirySlack)))
		r.requireLogin("after", login, exitRefused)
		if written := r.writtenExpiry(fixture.Account); !written.Equal(lineEnd) {
			r.fatalf("the line's expiry-time is %s, want %s, which is the delegation's end less %s", written, lineEnd, delegationMargin)
		}
	})
}

var expiryTimeOption = regexp.MustCompile(`expiry-time="([0-9]{14})"`)

func (h *host) writtenExpiry(account string) time.Time {
	h.t.Helper()
	var keys string
	config := string(h.must(lab.Cmd{Argv: []string{"sshd", "-T"}}))
	for line := range strings.Lines(config) {
		if f := strings.Fields(line); len(f) > 1 && strings.EqualFold(f[0], "authorizedkeysfile") && strings.Contains(f[1], "/keys/") {
			keys = path.Join(path.Dir(f[1]), account)
			break
		}
	}
	if keys == "" {
		h.fatalf("sshd -T names no AuthorizedKeysFile in a keys directory:\n%s", config)
	}
	text := string(h.must(lab.Cmd{Argv: []string{"cat", keys}}))
	found := expiryTimeOption.FindAllStringSubmatch(text, -1)
	if len(found) != 1 {
		h.fatalf("%s has %d expiry-time options, want 1:\n%s", keys, len(found), text)
	}
	at, err := time.Parse("20060102150405", found[0][1])
	if err != nil {
		h.fatal(err)
	}
	out := strings.TrimSpace(string(h.must(lab.Cmd{Argv: []string{"date", "-d", at.Format("2006-01-02 15:04:05"), "+%s"}})))
	secs, err := strconv.ParseInt(out, 10, 64)
	if err != nil {
		h.fatal(fmt.Sprintf("date printed %q for the end of the line", out))
	}
	return time.Unix(secs, 0)
}
