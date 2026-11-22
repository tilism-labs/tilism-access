package coord

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/lab"
)

const (
	// postgresImage is the Postgres that the coordinator's own CI runs, pinned by digest.
	postgresImage = "postgres:18.7-trixie@sha256:2ea8630df176ad090ec92136dee850397c5af8781e4bcf2e4162593691c61bbc"
	postgresPort  = "5432"

	dbName      = "tlmaccess"
	roleOwner   = "tlmaccess_owner"
	roleMigrate = "tlmaccess_migrate"
	roleApp     = "tlmaccess_app"

	poolMaxConns = "pool_max_conns"
	appPoolSize  = "8"

	rolesSQLCap = 1 << 20
)

type database struct {
	migrate, app string
	red          *redactor
}

type postgres struct {
	database
	name string
}

// startPostgres runs the pinned Postgres on n and makes the 3 roles and the database in it. Every error has the 3
// passwords removed, because Postgres logs the statement of a failed CREATE or ALTER ROLE, password included.
func startPostgres(t testing.TB, l *lab.Lab, n *lab.Network, rolesSQL string, b bounds) (postgres, error) {
	t.Helper()
	pw, err := newPasswords()
	if err != nil {
		return postgres{}, err
	}
	name := l.Name(t.Name() + "-postgres")
	c := &lab.Container{Name: name}
	// The removal is registered before the container exists, so that a run that fails halfway through still removes it.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), b.remove)
		defer cancel()
		if err := c.Remove(ctx); err != nil {
			t.Errorf("coord: remove %s: %v", name, pw.red.clean(err.Error()))
		}
	})
	return bootstrap(name, pw, func(super string, rolePasswords [2]string) (string, error) {
		return bringUp(t.Context(), l, n, c, rolesSQL, super, rolePasswords, b)
	})
}

type passwords struct {
	super, migrate, app string
	red                 *redactor
}

func newPasswords() (passwords, error) {
	var pw [3]string
	for i := range pw {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return passwords{}, fmt.Errorf("make a password: %w", err)
		}
		pw[i] = hex.EncodeToString(raw)
	}
	return passwords{super: pw[0], migrate: pw[1], app: pw[2], red: newRedactor(pw[:]...)}, nil
}

// bootstrap puts the error text of bring, which quotes the statements of a failed ALTER ROLE, through the redactor here,
// once, so that no bring has to remember it. The error still wraps bring's, so that a caller can ask errors.Is for a
// deadline.
func bootstrap(name string, pw passwords, bring func(super string, rolePasswords [2]string) (addr string, err error)) (postgres, error) {
	addr, err := bring(pw.super, [2]string{pw.migrate, pw.app})
	if err != nil {
		return postgres{}, pw.red.scrub(err)
	}
	migrate, app := roleDSNs(addr, pw.migrate, pw.app)
	return postgres{database: database{migrate: migrate, app: app, red: pw.red}, name: name}, nil
}

// Only the app DSN sets pool_max_conns, because the coordinator sizes its main pool by it and refuses a DSN without it. The migrate DSN must not carry it: migrate's single pgx
// connection sends it to Postgres as a startup setting, and Postgres refuses the connection.
func roleDSNs(addr, migratePW, appPW string) (migrate, app string) {
	dsn := func(role, password string, query url.Values) string {
		u := url.URL{Scheme: "postgres", User: url.UserPassword(role, password), Host: net.JoinHostPort(addr, postgresPort), Path: "/" + dbName, RawQuery: query.Encode()}
		return u.String()
	}
	return dsn(roleMigrate, migratePW, url.Values{"sslmode": {"disable"}}),
		dsn(roleApp, appPW, url.Values{"sslmode": {"disable"}, poolMaxConns: {appPoolSize}})
}

func bringUp(ctx context.Context, l *lab.Lab, n *lab.Network, c *lab.Container, rolesSQL, super string, rolePasswords [2]string, b bounds) (string, error) {
	roles, err := readRoles(rolesSQL)
	if err != nil {
		return "", err
	}
	runCtx, cancel := context.WithTimeout(ctx, b.pull)
	defer cancel()
	if _, err := l.Run(runCtx, c.Name, postgresImage, lab.OnNetwork(n), lab.Env("POSTGRES_PASSWORD="+super)); err != nil {
		return "", err
	}
	if err := waitReady(ctx, c, b); err != nil {
		return "", err
	}
	// The statements go over the container's local socket on stdin, never in argv, where `ps` on the VM would show them.
	// roles.sql makes the roles with no passwords, which are set here, after it.
	script := fmt.Sprintf("%s\nCREATE DATABASE %s OWNER %s;\nALTER ROLE %s PASSWORD '%s';\nALTER ROLE %s PASSWORD '%s';\n",
		roles, dbName, roleOwner, roleMigrate, rolePasswords[0], roleApp, rolePasswords[1])
	stepCtx, cancelStep := context.WithTimeout(ctx, b.step)
	defer cancelStep()
	res, err := c.Exec(stepCtx, lab.Cmd{Stdin: []byte(script), Argv: []string{"psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres"}})
	switch {
	case err != nil:
		return "", fmt.Errorf("the role bootstrap: %w", err)
	case res.Exit != 0:
		return "", fmt.Errorf("the role bootstrap exited %d; last lines:\n%s", res.Exit, lastLines(res.Combined(), logLines, lineWidth))
	}
	addr, err := c.Address(stepCtx, n)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

// readRoles reads roles.sql up to its cap. Options.validate has checked its size, and the read is bounded again because
// the file can change in between.
func readRoles(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the caller names its own roles.sql, and Options.validate checked it
	if err != nil {
		return "", fmt.Errorf("read roles.sql: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, rolesSQLCap+1))
	switch {
	case err != nil:
		return "", fmt.Errorf("read roles.sql: %w", err)
	case len(b) > rolesSQLCap:
		return "", fmt.Errorf("roles.sql is larger than %d bytes", rolesSQLCap)
	}
	return strings.TrimSpace(string(b)), nil
}

// waitReady polls pg_isready on 127.0.0.1, which answers only once the image's own initialisation is over: its temporary
// server listens on the local socket alone.
func waitReady(ctx context.Context, c *lab.Container, b bounds) error {
	ctx, cancel := context.WithTimeout(ctx, b.pgReady)
	defer cancel()
	var last string
	for {
		execCtx, cancelExec := context.WithTimeout(ctx, b.pgExec)
		res, err := c.Exec(execCtx, lab.Cmd{Argv: []string{"pg_isready", "-h", "127.0.0.1", "-U", "postgres"}})
		cancelExec()
		switch {
		case err == nil && res.Exit == 0:
			return nil
		case err != nil:
			last = err.Error()
		default:
			last = strings.TrimSpace(res.Combined())
		}
		select {
		case <-ctx.Done():
			logCtx, cancelLog := context.WithTimeout(context.WithoutCancel(ctx), b.step)
			defer cancelLog()
			return fmt.Errorf("the Postgres container did not answer pg_isready within %v: %s; its log:\n%s", b.pgReady, last, lastLines(c.Logs(logCtx), logLines, lineWidth))
		case <-time.After(b.pgPoll):
		}
	}
}
