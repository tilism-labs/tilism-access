package coord

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/procgroup"
	"github.com/tilism-labs/tilism-access/internal/capped"
	"github.com/tilism-labs/tilism-access/pkg/svc"
	"github.com/tilism-labs/tilism-access/pkg/svc/dial"
)

const (
	// maxServeStarts is how many times serve starts when the port that was picked is taken between the pick and the
	// listen.
	maxServeStarts = 3
	toolOutputCap  = 64 << 10
	stderrCap      = 64 << 10
	waitDelay      = 5 * time.Second
	addrInUse      = "address already in use"
	// leafBefore and leafAfter bound the certificate's validity around now, longer than the longest tier's timeout so
	// that the dial package's validity check holds for the whole run.
	leafBefore = time.Hour
	leafAfter  = 24 * time.Hour
)

var errServeExited = errors.New("serve exited before it answered")

func reservedEnv(key string) bool {
	return slices.Contains([]string{"PATH", "HOME", "TMPDIR", envMigrateDSN, envAppDSN}, key)
}

// runner builds the environment of every process it starts from nothing: a fixed PATH, HOME and TMPDIR, the DSN that
// the step needs, and Options.Env. It never reads os.Environ(), so that nothing of the test process, such as a CI
// token, reaches the binary.
type runner struct {
	bin       string
	home      string
	db        database
	extra     []string
	serveArgs []string
	red       *redactor
}

func (r *runner) env(dsns ...string) []string {
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + r.home, "TMPDIR=" + r.home}
	return append(append(env, dsns...), r.extra...)
}

func (r *runner) migrateEnv() []string { return r.env(envMigrateDSN + "=" + r.db.migrate) }
func (r *runner) appEnv() []string     { return r.env(envAppDSN + "=" + r.db.app) }

func (r *runner) operatorEnv() []string {
	return r.env(envMigrateDSN+"="+r.db.migrate, envAppDSN+"="+r.db.app)
}

type toolResult struct {
	stdout    []byte
	stderr    string
	truncated bool
	err       error
}

func (r *runner) describe(res toolResult) string {
	return fmt.Sprintf("failed: %v; last lines:\n%s", res.err, lastLines(r.red.clean(string(res.stdout)+res.stderr), logLines, lineWidth))
}

func (r *runner) tool(ctx context.Context, limit int, env []string, args ...string) toolResult {
	cmd := exec.CommandContext(ctx, r.bin, args...) //nolint:gosec // G204: the binary is the caller's, checked as an executable file, and args are argv, never a shell line
	cmd.Env = env
	cmd.Dir = r.home
	cmd.SysProcAttr = groupAttr()
	cmd.WaitDelay = waitDelay
	out := capped.New(limit)
	errs := capped.NewTail(stderrCap)
	cmd.Stdout, cmd.Stderr = out, errs
	// The context's end kills the binary, and Reap kills the rest of its group once it has exited.
	err := cmd.Start()
	if err == nil {
		err = procgroup.New(cmd, nil).Reap()
	}
	if err != nil && ctx.Err() != nil {
		err = fmt.Errorf("%w (%w)", err, ctx.Err())
	}
	return toolResult{stdout: out.Bytes(), stderr: errs.String(), truncated: out.Truncated(), err: err}
}

func (r *runner) step(ctx context.Context, bound time.Duration, name string, env []string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	if res := r.tool(ctx, toolOutputCap, env, args...); res.err != nil {
		return fmt.Errorf("%s %s", name, r.describe(res))
	}
	return nil
}

type leaf struct {
	certFile, keyFile string
	pin               svc.Pin
}

func makeLeaf(dir string, addr netip.Addr, now time.Time) (leaf, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return leaf{}, fmt.Errorf("certificate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return leaf{}, fmt.Errorf("certificate serial number: %w", err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "tlmaccess-coordinator e2e"},
		NotBefore:             now.Add(-leafBefore),
		NotAfter:              now.Add(leafAfter),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.IP(addr.AsSlice())},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return leaf{}, fmt.Errorf("certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return leaf{}, fmt.Errorf("certificate key: %w", err)
	}
	l := leaf{certFile: filepath.Join(dir, "tls-cert.pem"), keyFile: filepath.Join(dir, "tls-key.pem"), pin: svc.LeafPin(der)}
	for _, f := range []struct {
		path, kind string
		der        []byte
	}{{l.certFile, "CERTIFICATE", der}, {l.keyFile, "PRIVATE KEY", keyDER}} {
		if err := os.WriteFile(f.path, pem.EncodeToMemory(&pem.Block{Type: f.kind, Bytes: f.der}), 0o600); err != nil {
			return leaf{}, fmt.Errorf("write %s: %w", filepath.Base(f.path), err)
		}
	}
	return l, nil
}

// pickPort is a free port on addr. It is a pick and not a reservation, so serve can still find it taken.
func pickPort(ctx context.Context, addr netip.Addr) (int, error) {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(addr.String(), "0"))
	if err != nil {
		return 0, fmt.Errorf("pick a port on %s: %w", addr, err)
	}
	defer func() { _ = l.Close() }()
	got, err := netip.ParseAddrPort(l.Addr().String())
	if err != nil {
		return 0, fmt.Errorf("pick a port on %s: %w", addr, err)
	}
	return int(got.Port()), nil
}

// startOn runs key init and migrate and starts serve on addr, which must be 1 specific address, and returns once serve
// answers a handshake that checks its pin. On success it registers the stop of serve with t.Cleanup, and on failure
// serve is already stopped.
func startOn(t testing.TB, addr netip.Addr, db database, o Options, b bounds, pick func(context.Context, netip.Addr) (int, error)) (*Coordinator, error) {
	t.Helper()
	if !addr.IsValid() || addr.IsUnspecified() {
		return nil, fmt.Errorf("serve would listen on %v, which is not 1 specific address, and the coordinator must answer on the lab network's gateway only", addr)
	}
	if err := o.validate(); err != nil {
		return nil, err
	}
	home := t.TempDir()
	r := &runner{bin: o.Binary, home: home, db: db, extra: o.Env, serveArgs: o.ServeArgs, red: db.red}
	lf, err := makeLeaf(home, addr, time.Now())
	if err != nil {
		return nil, err
	}
	files := serveFiles{leaf: lf, kek: filepath.Join(home, "kek"), audit: filepath.Join(home, "audit")}
	if err := os.Mkdir(files.audit, 0o700); err != nil {
		return nil, fmt.Errorf("make the audit export directory: %w", err)
	}
	ctx := t.Context()
	// key init writes the KEK and its probe, and refuses a KEK that exists, so the path is not made here.
	if err := r.step(ctx, b.keyInit, "key init", r.env(), cmdKey, subInit, flagKEK, files.kek); err != nil {
		return nil, err
	}
	if err := r.step(ctx, b.migrate, "migrate", r.migrateEnv(), cmdMigrate); err != nil {
		return nil, err
	}
	// The directory is made just before serve, so that a start that fails earlier leaves none, and its removal is
	// registered before serve's stop, so that serve has ended when the directory goes.
	if files.scratch, err = scratchDir(t, o); err != nil {
		return nil, err
	}
	for start := 1; ; start++ {
		port, err := pick(ctx, addr)
		if err != nil {
			return nil, err
		}
		log := capped.NewTail(logCap)
		c, p, err := r.serve(ctx, addr, port, files, log, b)
		if err == nil {
			t.Cleanup(func() { c.cleanup(t, p, b) })
			return c, nil
		}
		// Only a port taken in the gap since the pick is worth another start, and only serve's own words say so.
		if start < maxServeStarts && errors.Is(err, errServeExited) && strings.Contains(log.String(), addrInUse) {
			continue
		}
		return nil, err
	}
}

type serveFiles struct {
	leaf       leaf
	kek, audit string
	scratch    string
}

// serve starts serve on addr and port and waits for it to answer. A serve that does not answer is stopped before the
// error returns. On success the caller owns the process.
func (r *runner) serve(ctx context.Context, addr netip.Addr, port int, f serveFiles, log *capped.Tail, b bounds) (*Coordinator, *proc, error) {
	listen := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	service, err := svc.New("https://"+listen, f.leaf.pin.String(), "", "")
	if err != nil {
		return nil, nil, fmt.Errorf("the coordinator's URL: %w", err)
	}
	cfg, err := dial.TLSConfig(service)
	if err != nil {
		return nil, nil, fmt.Errorf("the coordinator's TLS configuration: %w", err)
	}
	args := []string{cmdServe,
		flagTLSCert, f.leaf.certFile, flagTLSKey, f.leaf.keyFile, flagKEK, f.kek,
		flagService, service.URL() + "," + f.leaf.pin.String(),
		flagAPIListen, listen, flagInternal, internalListen, flagAuditExport, f.audit,
		flagScratch, f.scratch}
	args = append(args, r.serveArgs...)
	p, err := startProc(ctx, r, log, r.appEnv(), args)
	if err != nil {
		return nil, nil, err
	}
	if err := p.waitReady(ctx, listen, cfg, b); err != nil {
		err = fmt.Errorf("%w; last lines:\n%s", err, lastLines(r.red.clean(log.String()), logLines, lineWidth))
		if stopErr := p.stop(b); stopErr != nil {
			err = fmt.Errorf("%w; %w", err, stopErr)
		}
		return nil, nil, err
	}
	return &Coordinator{url: service.URL(), pin: f.leaf.pin.String(), kek: f.kek, run: r, log: log}, p, nil
}

type proc struct {
	pid   int
	group *procgroup.Group
	done  chan struct{}
	err   error // how it ended, read only once done is closed
}

// The command's context never ends, so that the test's context ending does not kill serve before the cleanup has stopped
// it in order.
func startProc(ctx context.Context, r *runner, out *capped.Tail, env, args []string) (*proc, error) {
	cmd := exec.CommandContext(context.WithoutCancel(ctx), r.bin, args...) //nolint:gosec // G204: as in tool
	cmd.Env = env
	cmd.Dir = r.home
	cmd.SysProcAttr = groupAttr()
	cmd.WaitDelay = waitDelay
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", cmdServe, err)
	}
	p := &proc{pid: cmd.Process.Pid, group: procgroup.New(cmd, nil), done: make(chan struct{})}
	go func() {
		// A child of serve that outlives it, and that ignored the stop's SIGTERM, would otherwise be left running. Reap
		// kills the group once serve has exited and before it is collected, so that no unrelated process can have taken
		// the group's number (TestStopEndsTheWholeProcessGroup, the orphan row).
		p.err = p.group.Reap()
		close(p.done)
	}()
	return p, nil
}

func (p *proc) status() string {
	if p.err == nil {
		return "exit status 0"
	}
	return p.err.Error()
}

func (p *proc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// waitReady polls a handshake that checks the pin, which succeeds only once serve has opened its store and its
// listener. It ends on the first handshake, on serve's exit and on the deadline, and the last 2 are different errors.
func (p *proc) waitReady(ctx context.Context, listen string, cfg *tls.Config, b bounds) error {
	deadline := time.NewTimer(b.serveReady)
	defer deadline.Stop()
	tick := time.NewTicker(b.servePoll)
	defer tick.Stop()
	for {
		probeErr := handshake(ctx, listen, cfg, b.serveProbe)
		if probeErr == nil {
			return nil
		}
		select {
		case <-p.done:
			return fmt.Errorf("%w at https://%s: %s", errServeExited, listen, p.status())
		case <-deadline.C:
			return fmt.Errorf("serve did not answer at https://%s within %v: %w", listen, b.serveReady, probeErr)
		case <-ctx.Done():
			return fmt.Errorf("serve was not answering at https://%s when the test ended: %w", listen, probeErr)
		case <-tick.C:
		}
	}
}

func handshake(ctx context.Context, listen string, cfg *tls.Config, bound time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	conn, err := (&tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}).DialContext(ctx, "tcp", listen)
	if err != nil {
		return err
	}
	return conn.Close()
}

// stop ends serve's whole process group: SIGTERM, then SIGKILL after the bound. It returns an error only for a serve
// that is still running after SIGKILL.
func (p *proc) stop(b bounds) error {
	if p.exited() {
		return nil
	}
	// Signal sends nothing once serve is being collected, so that a serve that ends between the check above and here
	// cannot make the signal reach a stranger's group.
	_ = p.group.Signal(syscall.SIGTERM)
	if p.waitDone(b.term) {
		return nil
	}
	_ = p.group.Signal(syscall.SIGKILL)
	if p.waitDone(b.kill) {
		return nil
	}
	return fmt.Errorf("serve (pid %d) is still running %v after SIGKILL", p.pid, b.kill)
}

func (p *proc) waitDone(bound time.Duration) bool {
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-p.done:
		return true
	case <-timer.C:
		return false
	}
}

// cleanup is the test's t.Cleanup for a coordinator that came up. A serve that ended before it, whatever its status, is a
// failure of the test, so that a crash in the middle is never silent. An end that the stop's own signal caused is not.
func (c *Coordinator) cleanup(t testing.TB, p *proc, b bounds) {
	lines := lastLines(c.run.red.clean(c.log.String()), logLines, lineWidth)
	if p.exited() {
		t.Errorf("coord: serve exited during the test: %s; its last lines:\n%s", p.status(), lines)
		return
	}
	if t.Failed() {
		t.Logf("coord: serve's last lines:\n%s", lines)
	}
	if err := p.stop(b); err != nil {
		t.Errorf("coord: %v", err)
	}
}
