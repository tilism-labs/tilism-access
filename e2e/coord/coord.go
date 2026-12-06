// Package coord starts the coordinator for an end-to-end test: a Postgres container on the lab's network and the
// tlmaccess-coordinator binary on the VM, listening on the network's gateway only. It imports no coordinator package and
// never skips: a start that fails stops the test.
package coord

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/capped"
)

// The coordinator's interface, which this package assumes and nothing else names: each subcommand, flag and variable. A
// mismatch with the real binary is fixed in this block.
const (
	cmdKey     = "key"
	subInit    = "init"
	cmdMigrate = "migrate"
	cmdServe   = "serve"

	flagKEK         = "--kek"
	flagTLSCert     = "--tls-cert"
	flagTLSKey      = "--tls-key"
	flagService     = "--service"
	flagAPIListen   = "--api-listen"
	flagInternal    = "--internal-listen"
	flagAuditExport = "--audit-export-dir"
	flagScratch     = "--scratch"

	// internalListen is the metrics listener, which must name 1 specific address.
	internalListen = "127.0.0.1:0"

	envMigrateDSN = "TLMACCESS_MIGRATE_DSN"
	envAppDSN     = "TLMACCESS_APP_DSN"
)

type Options struct {
	// Binary is the absolute path of the tlmaccess-coordinator binary. It is required, and a path that is not an
	// executable file fails the test.
	Binary string
	// RolesSQL is the path of the coordinator's deploy/postgres/roles.sql, which the starter runs once as the Postgres
	// superuser to make the 3 roles. It is required, and a path that is not a regular file of at most 1 MiB fails the
	// test.
	RolesSQL string
	// Env holds extra KEY=value entries for every process of the binary. An entry without "=" and an entry that sets a
	// variable that the starter sets itself are refused.
	Env []string
	// Scratch is the directory that serve gets as --scratch: a real directory that the test's user owns, with mode 0700
	// and no ancestor writable by its group or others, so one under t.TempDir() does not work. When it is empty, Start
	// makes a private directory in the working directory and removes it when the test ends.
	Scratch string
	// ServeArgs holds extra flags for serve alone, each 1 "--name=value" argument, following the starter's own flags.
	// An entry of another shape, or one that names a flag that the starter sets itself, is refused, so a caller can add
	// to serve's flags but never replace one.
	ServeArgs []string
}

var starterFlags = []string{flagKEK, flagTLSCert, flagTLSKey, flagService, flagAPIListen, flagInternal, flagAuditExport, flagScratch}

type Coordinator struct {
	url, pin, kek string
	postgres      string
	run           *runner
	log           *capped.Tail
}

// Start starts Postgres on l's network and the coordinator on the network's gateway, and returns once the coordinator
// completes a TLS handshake that checks its pin. It never skips, any failure stops the test, and the cleanup stops the
// coordinator and then removes Postgres.
func Start(t testing.TB, l *lab.Lab, o Options) *Coordinator {
	t.Helper()
	c, err := start(t, l, o)
	if err != nil {
		t.Fatalf("coord: %v", err)
	}
	return c
}

func start(t testing.TB, l *lab.Lab, o Options) (*Coordinator, error) {
	if err := o.validate(); err != nil {
		return nil, err
	}
	n, err := l.Network(t.Context())
	if err != nil {
		return nil, err
	}
	pg, err := startPostgres(t, l, n, o.RolesSQL, defaultBounds)
	if err != nil {
		return nil, err
	}
	c, err := startOn(t, n.Gateway(), pg.database, o, defaultBounds, pickPort)
	if err != nil {
		return nil, err
	}
	c.postgres = pg.name
	return c, nil
}

// URL is the coordinator's origin, "https://<gateway>:<port>".
func (c *Coordinator) URL() string { return c.url }

// Pin is the pin of the coordinator's certificate, "sha256:" and 64 hex digits.
func (c *Coordinator) Pin() string { return c.pin }

// KEKFile is the KEK file that serve got, which `tenant create --kek` takes.
func (c *Coordinator) KEKFile() string { return c.kek }

// PostgresName is the name of the Postgres container. It is empty for a coordinator that the process layer started on a
// Postgres of its own.
func (c *Coordinator) PostgresName() string { return c.postgres }

// Log is what serve printed so far, its last 4 MiB, with every secret that the starter made removed.
func (c *Coordinator) Log() string { return c.run.red.clean(c.log.String()) }

const commandOutputCap = 1 << 20

// Command runs the binary with args in the operator's environment, which holds both DSNs, and returns its standard
// output. A nonzero exit or more than 1 MiB of output is an error that carries no DSN or password, and a ctx without a
// deadline gets 2 minutes.
func (c *Coordinator) Command(ctx context.Context, args ...string) ([]byte, error) {
	if len(args) == 0 {
		return nil, errors.New("coord: Command needs a subcommand")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultBounds.command)
		defer cancel()
	}
	res := c.run.tool(ctx, commandOutputCap, c.run.operatorEnv(), args...)
	switch {
	case res.err != nil:
		return nil, fmt.Errorf("coord: %s %s", args[0], c.run.describe(res))
	case res.truncated:
		return nil, fmt.Errorf("coord: %s wrote more than the %d byte cap of standard output", args[0], commandOutputCap)
	}
	return res.stdout, nil
}

func (o Options) validate() error {
	if o.Binary == "" {
		return errors.New("Options.Binary is empty; set it to the tlmaccess-coordinator binary (COORDINATOR_BIN)")
	}
	// os/exec resolves a relative path against the runner's directory, so a relative Binary that the check finds from the
	// test's directory is none that the start can run.
	if !filepath.IsAbs(o.Binary) {
		return fmt.Errorf("Options.Binary %q is not an absolute path", clip(o.Binary))
	}
	if err := checkFile(o.Binary, true, math.MaxInt64); err != nil {
		return fmt.Errorf("Options.Binary %q is not an executable file: %w", o.Binary, err)
	}
	if o.RolesSQL == "" {
		return errors.New("Options.RolesSQL is empty; set it to the coordinator's deploy/postgres/roles.sql")
	}
	if err := checkFile(o.RolesSQL, false, rolesSQLCap); err != nil {
		return fmt.Errorf("Options.RolesSQL %q is not a usable file: %w", o.RolesSQL, err)
	}
	if o.Scratch != "" && !filepath.IsAbs(o.Scratch) {
		return fmt.Errorf("Options.Scratch %q is not an absolute path", clip(o.Scratch))
	}
	for _, e := range o.Env {
		key, _, ok := strings.Cut(e, "=")
		switch {
		case !ok || key == "":
			return fmt.Errorf("Options.Env entry %q is not KEY=value, and exec would copy that variable from the test process", clip(e))
		case reservedEnv(key):
			return fmt.Errorf("Options.Env sets %s, which the starter sets itself", key)
		}
	}
	for _, a := range o.ServeArgs {
		name, _, ok := strings.Cut(a, "=")
		switch {
		case !ok || !strings.HasPrefix(name, "--") || len(name) == len("--"):
			return fmt.Errorf("Options.ServeArgs entry %q is not 1 --name=value argument", clip(a))
		case slices.Contains(starterFlags, name):
			return fmt.Errorf("Options.ServeArgs sets %s, which the starter sets itself", name)
		}
	}
	return nil
}

func checkFile(path string, executable bool, maxSize int64) error {
	fi, err := os.Stat(path)
	switch {
	case err != nil:
		return err
	case !fi.Mode().IsRegular():
		return fmt.Errorf("its mode is %v, not a regular file", fi.Mode())
	case executable && fi.Mode().Perm()&0o111 == 0:
		return fmt.Errorf("its mode %v has no execute bit", fi.Mode().Perm())
	case fi.Size() == 0 || fi.Size() > maxSize:
		return fmt.Errorf("it has %d bytes, and a usable file has 1 to %d", fi.Size(), maxSize)
	}
	return nil
}

type bounds struct {
	pull       time.Duration
	pgReady    time.Duration
	pgPoll     time.Duration
	pgExec     time.Duration
	step       time.Duration
	keyInit    time.Duration
	migrate    time.Duration
	serveReady time.Duration
	servePoll  time.Duration
	serveProbe time.Duration
	term       time.Duration
	kill       time.Duration
	remove     time.Duration
	command    time.Duration
}

// serve waits up to 30 s for calls in flight and 10 s more after SIGTERM, so the stop gives it 45 s.
var defaultBounds = bounds{
	pull:       5 * time.Minute,
	pgReady:    60 * time.Second,
	pgPoll:     250 * time.Millisecond,
	pgExec:     10 * time.Second,
	step:       30 * time.Second,
	keyInit:    time.Minute,
	migrate:    2 * time.Minute,
	serveReady: 30 * time.Second,
	servePoll:  200 * time.Millisecond,
	serveProbe: 2 * time.Second,
	term:       45 * time.Second,
	kill:       5 * time.Second,
	remove:     30 * time.Second,
	command:    2 * time.Minute,
}
