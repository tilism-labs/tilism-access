// Package coordfake is the 1 fake coordinator that the tests of e2e/coord and its T1 row share: a real process that takes the
// coordinator's command line, in the mode that COORDFAKE_MODE names. Import it from _test.go files only, because it links
// "testing".
package coordfake

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	EnvMode = "COORDFAKE_MODE"
	EnvOut  = "COORDFAKE_OUT"

	dialDBTimeout = 10 * time.Second
	floodBytes    = 2 << 20
)

var helperName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// Binary writes an executable script into t.TempDir() that runs this test binary on the helper test, and returns its path,
// which Options.Binary names.
func Binary(t testing.TB, helper string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("coordfake: the test binary's path: %v", err)
	}
	// The path goes into a single-quoted word of a shell script, so a quote in it would end the word.
	if strings.ContainsAny(exe, "'\n") || !helperName.MatchString(helper) {
		t.Fatalf("coordfake: cannot write a script for the test binary %q and the helper %q", exe, helper)
	}
	path := filepath.Join(t.TempDir(), "tlmaccess-coordinator")
	// The race detector sleeps 1 s before a process exits, by default, which makes each of the fake's runs 1 s long.
	script := fmt.Sprintf("#!/bin/sh\nGORACE=atexit_sleep_ms=0 exec '%s' -test.run='^%s$' -- \"$@\"\n", exe, helper)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil { //nolint:gosec // G306: the script must be executable
		t.Fatalf("coordfake: write the script: %v", err)
	}
	return path
}

// RunIfAsked is the whole body of the helper test. It returns at once unless EnvMode is set, and otherwise runs the fake on
// the arguments after "--" and exits with its status.
func RunIfAsked() {
	mode := os.Getenv(EnvMode)
	if mode == "" {
		return
	}
	os.Exit(run(mode, flag.Args()))
}

func run(mode string, args []string) int {
	if len(args) == 0 {
		return failf("no subcommand")
	}
	switch args[0] {
	case "key":
		return keyInit(args[1:])
	case "migrate":
		return migrate(mode)
	case "serve":
		return serve(mode, args[1:])
	}
	if args[0] == "leak" {
		return exitWithDSNs(4)
	}
	if mode == "flood" {
		chunk := make([]byte, 1<<10)
		for range floodBytes / len(chunk) {
			if _, err := os.Stdout.Write(chunk); err != nil {
				return failf("write: %v", err)
			}
		}
		return 0
	}
	if mode == "hang" {
		if err := startSleeper(); err != nil {
			return failf("%v", err)
		}
		time.Sleep(time.Hour)
	}
	fmt.Println("fake ran:", strings.Join(args, " "))
	return 0
}

func failf(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "fake coordinator: "+format+"\n", args...)
	return 1
}

func exitWithDSNs(status int) int {
	fmt.Fprintln(os.Stderr, "fake coordinator: stopping")
	for _, name := range []string{"TLMACCESS_MIGRATE_DSN", "TLMACCESS_APP_DSN"} {
		fmt.Fprintf(os.Stderr, "%s=%s\n", name, os.Getenv(name))
	}
	return status
}

func keyInit(args []string) int {
	fs := flag.NewFlagSet("key init", flag.ContinueOnError)
	kek := fs.String("kek", "", "")
	if len(args) == 0 || args[0] != "init" || fs.Parse(args[1:]) != nil || *kek == "" {
		return failf("usage: key init --kek PATH")
	}
	if err := os.WriteFile(*kek, []byte("fake kek\n"), 0o600); err != nil {
		return failf("%v", err)
	}
	return 0
}

// poolMaxConns sizes the coordinator's main pool. serve needs it in the app DSN, and migrate refuses it, because
// migrate's single pgx connection would send it to Postgres as a startup setting.
const poolMaxConns = "pool_max_conns"

func hasPoolMaxConns(name string) (bool, error) {
	u, err := url.Parse(os.Getenv(name))
	if err != nil {
		return false, fmt.Errorf("the %s: %w", name, err)
	}
	return u.Query().Has(poolMaxConns), nil
}

func migrate(mode string) int {
	if has, err := hasPoolMaxConns("TLMACCESS_MIGRATE_DSN"); err != nil {
		return failf("%v", err)
	} else if has {
		return failf("migrate: connect: FATAL: unrecognized configuration parameter %q", poolMaxConns)
	}
	switch mode {
	case "migrate-fail":
		return exitWithDSNs(2)
	case "dial-db":
		u, err := url.Parse(os.Getenv("TLMACCESS_MIGRATE_DSN"))
		if err != nil {
			return failf("the migrate DSN: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), dialDBTimeout)
		defer cancel()
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", u.Host)
		if err != nil {
			return failf("dial the database: %v", err)
		}
		_ = conn.Close()
	}
	return 0
}

type serveFlags struct {
	cert, key, kek, service, api, internal, audit, scratch string
	vendorRelay                                            string
}

func recordVendorRelay(key string) error {
	out := os.Getenv(EnvOut)
	if out == "" || key == "" {
		return nil
	}
	return os.WriteFile(out+".vendor", []byte(key+"\n"), 0o600) //nolint:gosec // G703: the path is the test's own file
}

// refuseScratch prints pkg/sshsig's refusal of a scratch directory that someone else could redirect. The ssh-keygen path
// can be any executable file, because the ancestor check comes before the probe that runs it.
func refuseScratch(scratch string) int {
	_, err := sshsig.NewOpenSSHVerifier(context.Background(), "/bin/sh", scratch)
	return failf("verify: %v", err)
}

func recordScratch(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return fmt.Errorf("--scratch %q is not a directory", dir)
	}
	out := os.Getenv(EnvOut)
	if out == "" {
		return nil
	}
	return os.WriteFile(out+".scratch", []byte(fmt.Sprintf("%04o %s\n", fi.Mode().Perm(), dir)), 0o600) //nolint:gosec // G703: the path is the test's own file
}

func serve(mode string, args []string) int {
	if out := os.Getenv(EnvOut); out != "" {
		if err := os.WriteFile(out+".pid", []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil { //nolint:gosec // G703: the path is the test's own file
			return failf("%v", err)
		}
	}
	var f serveFlags
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.StringVar(&f.cert, "tls-cert", "", "")
	fs.StringVar(&f.key, "tls-key", "", "")
	fs.StringVar(&f.kek, "kek", "", "")
	fs.StringVar(&f.service, "service", "", "")
	fs.StringVar(&f.api, "api-listen", "", "")
	fs.StringVar(&f.internal, "internal-listen", "", "")
	fs.StringVar(&f.audit, "audit-export-dir", "", "")
	fs.StringVar(&f.scratch, "scratch", "", "")
	fs.StringVar(&f.vendorRelay, "vendor-relay-key", "", "")
	if err := fs.Parse(args); err != nil {
		return failf("%v", err)
	}
	if err := recordScratch(f.scratch); err != nil {
		return failf("%v", err)
	}
	if err := recordVendorRelay(f.vendorRelay); err != nil {
		return failf("%v", err)
	}
	if has, err := hasPoolMaxConns("TLMACCESS_APP_DSN"); err != nil {
		return failf("%v", err)
	} else if !has {
		return failf("serve: open the store and the sealer: store: the DSN sets no %s, so the main pool has no size of its own", poolMaxConns)
	}
	if mode == "exit" {
		return exitWithDSNs(3)
	}
	if mode == "scratch-refused" {
		return refuseScratch(f.scratch)
	}
	if mode == "silent" {
		// A sleep and not select{}, which the runtime ends as a deadlock when no other goroutine can run.
		time.Sleep(time.Hour)
		return 0
	}
	if err := checkServe(f); err != nil {
		return failf("%v", err)
	}
	pair, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		return failf("%v", err)
	}
	// What a test reads from EnvOut is written before the listener opens, because the starter returns on the first
	// handshake.
	switch mode {
	case "env":
		err = os.WriteFile(os.Getenv(EnvOut), []byte(strings.Join(os.Environ(), "\n")+"\n"), 0o600) //nolint:gosec // G703: the path is the test's own file
	case "stubborn":
		signal.Ignore(syscall.SIGTERM)
		err = startSleeper()
	case "orphan":
		// The sleep inherits the ignored SIGTERM through exec, and serve takes it back below to exit on it.
		signal.Ignore(syscall.SIGTERM)
		err = startSleeper()
		signal.Reset(syscall.SIGTERM)
	}
	if err != nil {
		return failf("%v", err)
	}
	l, err := tls.Listen("tcp", f.api, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
	if err != nil {
		return failf("%v", err)
	}
	fmt.Fprintf(os.Stderr, "serving on %s, TLMACCESS_APP_DSN=%s\n", f.api, os.Getenv("TLMACCESS_APP_DSN"))
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = conn.Read(make([]byte, 1))
			}()
		}
	}()
	if mode == "stubborn" {
		time.Sleep(time.Hour)
		return 0
	}
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	<-term
	return 0
}

func startSleeper() error {
	sleeper := exec.CommandContext(context.Background(), "/bin/sleep", "600")
	if err := sleeper.Start(); err != nil {
		return err
	}
	pids := strconv.Itoa(os.Getpid()) + " " + strconv.Itoa(sleeper.Process.Pid) + "\n"
	return os.WriteFile(os.Getenv(EnvOut), []byte(pids), 0o600) //nolint:gosec // G703: the path is the test's own file
}

func checkServe(f serveFlags) error {
	for name, path := range map[string]string{"tls-cert": f.cert, "tls-key": f.key, "kek": f.kek} {
		if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("--%s %q is not a file", name, path)
		}
	}
	if fi, err := os.Stat(f.audit); err != nil || !fi.IsDir() {
		return fmt.Errorf("--audit-export-dir %q is not a directory", f.audit)
	}
	if f.internal != "127.0.0.1:0" {
		return fmt.Errorf("--internal-listen is %q, want 127.0.0.1:0", f.internal)
	}
	pair, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		return err
	}
	if want := "https://" + f.api + "," + svc.LeafPin(pair.Certificate[0]).String(); f.service != want {
		return fmt.Errorf("--service is %q, want %q", f.service, want)
	}
	return nil
}
