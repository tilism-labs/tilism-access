//go:build unix

package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/e2e/coord"
	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/internal/testrelease"
	"github.com/tilism-labs/tilism-access/e2e/journey"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/cmdtab"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
)

const (
	envTilismBin  = "TILISM_BIN"
	envReleaseDir = "TLA_RELEASE_DIR"
	envRolesSQL   = "COORDINATOR_ROLES_SQL"
)

const (
	journeyHost       = "web1"
	journeyAccount    = "deploy"
	journeyOwnerLabel = "owner"
	journeyPassphrase = "journey passphrase"
	journeyTenant     = "journey"

	stepRunTimeout = 5 * time.Minute
	appliedTimeout = 4 * time.Minute
	logWait        = 30 * time.Second
	// maxPassphraseAsks is the most times that 1 run may ask for the same passphrase: a prompt that comes more often is a
	// program that asks again after each answer.
	maxPassphraseAsks = 10
)

const (
	promptKeyKind    = "for a device with neither\n> "
	promptKeyLabel   = "(lower-case letters, digits, - and _):\n> "
	promptSaved      = "Press Enter once you have saved it: "
	promptAccount    = "Is that your account? [y/N] "
	promptInclude    = "Add them? [y/N] "
	promptServerKey  = "Is that the server's key? [y/N] "
	promptSign       = "Sign and publish this? [y/N] "
	promptReadNew    = "Passphrase for this device's read key: "
	promptReadAgain  = "Type the passphrase for this device's read key again: "
	promptReadOpen   = "Enter the passphrase of this device's read key: "
	promptKeyFileNew = "Passphrase: "
	promptAgain      = "Again: "
	promptOwnerKey   = "/keys/" + journeyOwnerLabel + ": "
)

var promptRecoveryKeys = []string{"/keys/recovery-1: ", "/keys/recovery-2: ", "/keys/recovery-1): ", "/keys/recovery-2): "}

var recoveryPassphrase = regexp.MustCompile(`shown once:\n\n  ([^\n]+)\n`)

const firstPolicy = "hosts: {}\ngrants:\n  - {who: owner, as: " + journeyAccount + ", on: \"*\"}\n"

// TestJourneyOwner runs the owner's first day, from `tilism init owner` to an ssh into a server with the owner's login
// certificate, against a real coordinator and sshd. Without COORDINATOR_BIN it skips, and with TLA_REQUIRE_COORDINATOR=1 it
// fails.
func TestJourneyOwner(t *testing.T) {
	j := newOwnerJourney(t, journey.CoordinatorBinary(t))
	journey.Journey{Name: "owner", Steps: []journey.Step{
		{Name: "init owner makes the owner key and the 2 recovery keys", Run: j.initOwner},
		{Name: "the operator makes the account and init owner takes its token", Run: j.takeAccount},
		{Name: "publish makes the first policy", Run: j.firstPublish},
		{Name: "host add pins the server on the first-use answer, installs it and enrols it", Run: j.hostAddFirstUse},
		{Name: "host add confirms the pin with the server's fingerprint", Run: j.hostAddFingerprint},
		{Name: "the host applies the policy that names it, which status shows", Run: j.hostApplies},
		{Name: "login signs the owner certificate and writes the ssh config", Run: j.login},
		{Name: "ssh logs in with the owner certificate and sshd logs its serial", Run: j.sshWithCertificate},
	}, OnFail: j.failureState}.Test(t)
}

type ownerJourney struct {
	t             *testing.T
	inputs        journeyInputs
	lab           *lab.Lab
	tilism        *journey.Tilism
	coord         *coord.Coordinator
	host          *sysvHost
	systemd       []*sysvHost
	fx            testrelease.Fixture
	home          string
	scratch       string
	address       string
	bootstrap     string
	bootstrapLine []byte
	anchor        journey.Anchor

	// recoveryMu guards recovery: a step that outlasted its deadline keeps running while OnFail reports the failure, and
	// both redact.
	recoveryMu sync.Mutex
	recovery   string
}

type journeyInputs struct{ coordinatorBin, tilismBin, fixtureDir, rolesSQL string }

func newOwnerJourney(t *testing.T, coordinatorBin string) *ownerJourney {
	t.Helper()
	// With the coordinator given, a variable that is not set is a failure and not a skip, because a half-set environment is a
	// mistake and a skip would look like a pass.
	in := journeyInputs{coordinatorBin: coordinatorBin}
	for _, v := range []struct {
		name string
		into *string
	}{{envTilismBin, &in.tilismBin}, {envReleaseDir, &in.fixtureDir}, {envRolesSQL, &in.rolesSQL}} {
		if *v.into = os.Getenv(v.name); *v.into == "" {
			t.Fatalf("%s is not set, and the owner journey needs it (make floor sets all 3)", v.name)
		}
	}
	j := newJourneyBase(t, in)
	j.startHost()
	j.startOwner()
	return j
}

func newJourneyBase(t *testing.T, in journeyInputs) *ownerJourney {
	t.Helper()
	// A program that is missing is a lack of the runner, not a mistake of the caller, so it is a skip, or a failure under the
	// floor's switch.
	journey.RequirePrograms(t, "ssh", "ssh-agent", "ssh-add", "ssh-keygen")
	for _, path := range []*string{&in.coordinatorBin, &in.tilismBin, &in.fixtureDir, &in.rolesSQL} {
		abs, err := filepath.Abs(*path)
		if err != nil {
			t.Fatal(err)
		}
		*path = abs
	}
	fx, err := testrelease.OpenFixture(in.fixtureDir)
	if err != nil {
		t.Fatal(err)
	}
	// The owner's home is short because tilism's holder sockets are in it and a unix socket's path is limited, and its
	// ancestors pass the verifier's check.
	home := journey.Home(t)
	if err := holderSocketsFit(home); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The coordinator's scratch is beside the test binary because the verifier needs a directory whose ancestors only root
	// and its user can write, which /tmp is not.
	scratch, err := os.MkdirTemp(filepath.Dir(exe), "j-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) })
	buildContext, err := fs.Sub(imageFiles, "images")
	if err != nil {
		t.Fatal(err)
	}
	l, err := lab.New(buildContext)
	if err != nil {
		t.Fatal(err)
	}
	if err := sweep(t, l); err != nil {
		t.Fatal(err)
	}
	j := &ownerJourney{t: t, inputs: in, lab: l, fx: fx, scratch: scratch, home: home}
	j.makeFirstContactKey()
	return j
}

// startOwner starts the coordinator, the ssh-agent that holds the first-contact key, and the owner's tilism. It comes after the
// journey's servers, which the coordinator's network is made with.
func (j *ownerJourney) startOwner() {
	t := j.t
	j.coord = coord.Start(t, j.lab, coord.Options{Binary: j.inputs.coordinatorBin, RolesSQL: j.inputs.rolesSQL, Scratch: mkdir(t, j.scratch, "coordinator")})
	sock := j.holdFirstContactKey()
	if err := j.useTilism(j.inputs.tilismBin, j.home, "SSH_AUTH_SOCK="+sock); err != nil {
		t.Fatal(err)
	}
	// The holders of the unlocked read key and of the login key outlive the tilism that started them, and end when their
	// socket is gone.
	t.Cleanup(func() { removeHolderSockets(journey.OwnerDir(j.home)) })
}

func holderSocketsFit(home string) error {
	_, pub, err := fixture.NewKeyFile()
	if err != nil {
		return err
	}
	ownerDir := journey.OwnerDir(home)
	_, readErr := readagent.SocketPath(func(string) string { return "" }, ownerDir, pub)
	_, loginErr := readagent.LoginSocketPath(ownerDir)
	if err := errors.Join(readErr, loginErr); err != nil {
		return fmt.Errorf("the home %s is too deep for tilism's holder sockets (journey.Home makes it under $XDG_RUNTIME_DIR, or the user's home when that is not set, so a shorter one of those makes a shorter home): %w", home, err)
	}
	return nil
}

// useTilism makes the journey's tilism, which redacts the recovery passphrase and any join token from every error that quotes
// its output.
func (j *ownerJourney) useTilism(bin, home string, extra ...string) error {
	tl, err := journey.NewTilism(bin, home, extra...)
	if err != nil {
		return err
	}
	tl.Redact = j.redact
	j.tilism = tl
	return nil
}

func (j *ownerJourney) startHost() {
	if _, err := j.lab.Image(imageSysvinit, "sysvinit.Dockerfile"); err != nil {
		j.t.Fatal(err)
	}
	j.host, j.address = j.startServer(journeyHost, imageHostAdd, "hostadd.Dockerfile", lab.Sysvinit)
	j.host.waitFor("syslogd and cron are running", "sh", "-c", "ps -C syslogd >/dev/null && ps -C cron >/dev/null")
	j.host.waitFor("sshd is running", "sh", "-c", "pgrep -x sshd >/dev/null || /etc/init.d/ssh start >/dev/null 2>&1; pgrep -x sshd >/dev/null")
}

func (j *ownerJourney) startServer(name, service, dockerfile string, init lab.Init) (*sysvHost, string) {
	t := j.t
	tag, err := j.lab.Image(service, dockerfile)
	if err != nil {
		t.Fatal(err)
	}
	n, err := j.lab.Network(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	c, err := j.lab.Start(t.Context(), j.lab.Name(t.Name()+"-"+name), tag, init, lab.OnNetwork(n))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), cmdTimeout)
		defer cancel()
		if err := c.Remove(ctx); err != nil {
			t.Errorf("remove %s: %v", c.Name, err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), cmdTimeout)
	defer cancel()
	addr, err := c.Address(ctx, n)
	if err != nil {
		t.Fatal(err)
	}
	file := lab.File{Path: "/home/" + journeyAccount + "/.ssh/authorized_keys", Data: j.bootstrapLine, Mode: 0o644}
	if err := c.Put(ctx, file); err != nil {
		t.Fatal(err)
	}
	h := &sysvHost{t: t, c: c}
	if init == lab.Systemd {
		h.state = systemdState
		j.systemd = append(j.systemd, h)
	}
	return h, addr.String()
}

// failureState is the state of every systemd server for [journey.Journey].OnFail, or "" when there is none. A journal can
// quote what a step passed to a unit, so it is redacted as the output of tilism is.
func (j *ownerJourney) failureState() string {
	var states []string
	for _, h := range j.systemd {
		states = append(states, "the state of "+h.c.Name+":\n"+j.redact(h.stateReport()))
	}
	return strings.Join(states, "\n")
}

func (j *ownerJourney) makeFirstContactKey() {
	keyFile, pub, err := fixture.NewKeyFile()
	if err != nil {
		j.t.Fatal(err)
	}
	j.bootstrap = filepath.Join(j.scratch, "bootstrap")
	if err := os.WriteFile(j.bootstrap, keyFile, 0o600); err != nil {
		j.t.Fatal(err)
	}
	j.bootstrapLine = fixture.Line(pub)
}

func (j *ownerJourney) holdFirstContactKey() string {
	t := j.t
	dir, err := os.MkdirTemp("", "ja-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent")
	if len(sock) >= 100 {
		t.Fatalf("the agent's socket path %s is too long for a unix socket", sock)
	}
	agent := exec.CommandContext(t.Context(), "ssh-agent", "-D", "-a", sock) //nolint:gosec // G204: the socket is in a directory that this test made
	agent.Env = []string{"PATH=" + os.Getenv("PATH")}
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Wait() }) // t.Context() ends before the cleanups run, and that kills the agent
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ssh-agent made no socket at %s", sock)
		}
	}
	add := exec.CommandContext(t.Context(), "ssh-add", j.bootstrap) //nolint:gosec // G204: a key file that this test wrote
	add.Env = []string{"PATH=" + os.Getenv("PATH"), "SSH_AUTH_SOCK=" + sock}
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("ssh-add of the first-contact key: %v: %s", err, canon.Quote(out))
	}
	return sock
}

func removeHolderSockets(stateDir string) {
	socks, _ := filepath.Glob(filepath.Join(stateDir, "run", "*.sock"))
	for _, s := range socks {
		_ = os.Remove(s)
	}
}

func (j *ownerJourney) secrets() []journey.Rule {
	rules := []journey.Rule{
		journey.Typed(promptReadOpen, journeyPassphrase),
		journey.Typed(promptReadNew, journeyPassphrase),
		journey.Typed(promptReadAgain, journeyPassphrase),
		journey.Typed(promptKeyFileNew, journeyPassphrase),
		journey.Typed(promptAgain, journeyPassphrase),
		journey.Typed(promptOwnerKey, journeyPassphrase),
	}
	for _, prompt := range promptRecoveryKeys {
		rules = append(rules, journey.Rule{Prompt: prompt, Reply: func(seen []byte) (string, error) {
			recovery := j.remember(seen)
			if recovery == "" {
				return "", errors.New("no output has shown the recovery passphrase yet, so there is none to type")
			}
			return recovery, nil
		}})
	}
	for i := range rules {
		rules[i].Max = maxPassphraseAsks
	}
	return rules
}

// saved is the rule for the question that ends the recovery keys' notice. It keeps the passphrase as soon as the output holds
// it.
func (j *ownerJourney) saved() journey.Rule {
	return journey.Rule{Prompt: promptSaved, Reply: func(seen []byte) (string, error) {
		j.remember(seen)
		return "", nil
	}}
}

// remember keeps the passphrase of the last recovery notice that seen holds and returns the passphrase known by now, "" before
// any notice. It is safe to call at once from a step that outlasted its deadline and from OnFail.
func (j *ownerJourney) remember(seen []byte) string {
	j.recoveryMu.Lock()
	defer j.recoveryMu.Unlock()
	if all := recoveryPassphrase.FindAllSubmatch(seen, -1); len(all) > 0 {
		j.recovery = string(all[len(all)-1][1])
	}
	return j.recovery
}

// redact replaces the recovery passphrase and every join token in text with a marker, and every text that holds tilism's output
// and goes to a failure message must pass through it. It learns the passphrase from text itself, so a run that ends between the
// notice and its question is redacted too.
func (j *ownerJourney) redact(text string) string {
	if recovery := j.remember([]byte(text)); recovery != "" {
		text = strings.ReplaceAll(text, recovery, "[recovery passphrase]")
	}
	return redactJoinToken(text)
}

// tailOf redacts the secrets before it cuts the output, so that a cut inside one leaves no part of it.
func tailOf(tl *journey.Tilism, output []byte) string {
	text := string(output)
	if tl.Redact != nil {
		text = tl.Redact(text)
	}
	return tail([]byte(text))
}

func (j *ownerJourney) run(ctx context.Context, want int, contains []string, rules []journey.Rule, args ...string) (journey.Result, error) {
	return runTilism(ctx, j.tilism, want, contains, append(rules, j.secrets()...), args...)
}

// runTilism runs tl under the bound of 1 run and expects the exit code want and each text of contains in the output. A failure
// quotes the end of the output with what tl's Redact hides left out, because the output shows a secret once.
func runTilism(ctx context.Context, tl *journey.Tilism, want int, contains []string, rules []journey.Rule, args ...string) (journey.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, stepRunTimeout)
	defer cancel()
	res, err := tl.Converse(ctx, rules, args...)
	if err != nil {
		return res, err
	}
	if res.Exit != want {
		return res, fmt.Errorf("tilism %s exited %d, want %d: %s", strings.Join(args, " "), res.Exit, want, tailOf(tl, res.Output))
	}
	for _, text := range contains {
		if !strings.Contains(string(res.Output), text) {
			return res, fmt.Errorf("tilism %s printed no %q: %s", strings.Join(args, " "), text, tailOf(tl, res.Output))
		}
	}
	return res, nil
}

// tail is the last 800 bytes of output as a quoted string of printable text. It is not [canon.Quote], which clips to the first
// 32 bytes, because a failure needs the end of the output.
func tail(output []byte) string {
	const keep = 800
	if len(output) > keep {
		output = output[len(output)-keep:]
	}
	return strconv.Quote(string(output))
}

func (j *ownerJourney) initOwner(ctx context.Context) error {
	res, err := j.run(ctx, cmdtab.ExitLook, []string{"tenant create"}, []journey.Rule{
		journey.Typed(promptKeyKind, "3"),
		journey.Typed(promptKeyLabel, journeyOwnerLabel),
		j.saved(),
	}, "init", "owner")
	if err != nil {
		return err
	}
	// ParseAnchor's error quotes the end of its input, which holds the recovery notice, so it is given the output with the
	// passphrase already out.
	j.anchor, err = journey.ParseAnchor([]byte(j.redact(string(res.Output))))
	return err
}

func (j *ownerJourney) takeAccount(ctx context.Context) error {
	acct, err := journey.CreateTenantFor(ctx, j.coord, journeyTenant, j.anchor)
	if err != nil {
		return err
	}
	token := filepath.Join(j.scratch, "account.token")
	if err := journey.WriteToken(token, acct); err != nil {
		return err
	}
	_, err = j.run(ctx, 0, []string{acct.Tenant}, []journey.Rule{
		journey.Typed(promptAccount, "y"),
		journey.Typed(promptInclude, "n"),
	}, "init", "owner", "--token-file", token)
	return err
}

func (j *ownerJourney) firstPublish(ctx context.Context) error {
	policy := filepath.Join(journey.OwnerDir(j.home), "policy.yaml")
	if err := os.WriteFile(policy, []byte(firstPolicy), 0o600); err != nil {
		return err
	}
	_, err := j.run(ctx, 0, nil, []journey.Rule{journey.Typed(promptSign, "y")}, "publish")
	return err
}

func (j *ownerJourney) hostAddFirstUse(ctx context.Context) error {
	_, err := j.run(ctx, cmdtab.ExitLook, []string{"its key is not confirmed"}, []journey.Rule{
		journey.Typed(promptServerKey, "y"),
		journey.Typed(promptSign, "y"),
	}, "host", "add", journeyHost, "--target", journeyAccount+"@"+j.address, "--release", j.fx.V1)
	return err
}

func (j *ownerJourney) hostAddFingerprint(ctx context.Context) error {
	fingerprint, err := j.host.fingerprint(ctx)
	if err != nil {
		return err
	}
	_, err = j.run(ctx, 0, []string{"pin fingerprint"}, []journey.Rule{journey.Typed(promptSign, "y")},
		"host", "add", journeyHost, "--fingerprint", fingerprint)
	return err
}

func (h *sysvHost) fingerprint(ctx context.Context) (string, error) {
	line, err := h.read(ctx, "/etc/ssh/ssh_host_ed25519_key.pub")
	if err != nil {
		return "", err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		return "", fmt.Errorf("the server's host key: %w", err)
	}
	return ssh.FingerprintSHA256(key), nil
}

func (j *ownerJourney) hostApplies(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, appliedTimeout)
	defer cancel()
	return j.tilism.WaitApplied(ctx, journeyHost)
}

func (j *ownerJourney) login(ctx context.Context) error {
	res, err := j.run(ctx, 0, []string{"Signed in to 1 servers until"}, nil, "login")
	if err != nil {
		return err
	}
	if strings.Contains(string(res.Output), "Left out of your ssh config") {
		return fmt.Errorf("login left a server out of the ssh config: %s", tailOf(j.tilism, res.Output))
	}
	return nil
}

func (j *ownerJourney) sshWithCertificate(ctx context.Context) error {
	owner := journey.OwnerDir(j.home)
	cert, err := readCertificate(filepath.Join(owner, filepath.FromSlash(localstate.LoginCertFile)))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, stepRunTimeout)
	defer cancel()
	// The environment holds no SSH_AUTH_SOCK, so that no agent can offer the first-contact key. HOME is the tilism child's,
	// because the `ensure` that the config runs finds its mode file through it.
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + j.home}
	got, err := sshAs(ctx, env, filepath.Join(owner, "ssh", "config"), journeyHost)
	if err != nil {
		return err
	}
	if got != journeyAccount {
		return fmt.Errorf("ssh %s ran as %s, want %s", journeyHost, canon.Quote([]byte(got)), journeyAccount)
	}
	return j.host.requireAcceptedCertificate(ctx, journeyAccount, cert)
}

func readCertificate(path string) (*ssh.Certificate, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a file that tilism wrote in the journey's own directory
	if err != nil {
		return nil, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return nil, fmt.Errorf("the certificate in %s: %w", filepath.Base(path), err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, fmt.Errorf("%s holds a %s, not a certificate", filepath.Base(path), pub.Type())
	}
	return cert, nil
}

func sshAs(ctx context.Context, env []string, config, target string) (string, error) {
	cmd := exec.CommandContext(ctx, "ssh", "-F", config, "-o", "BatchMode=yes", target, "id", "-un") //nolint:gosec // G204: literals and the journey's own paths
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("ssh %s: %w: %s", target, err, tail(stderr.Bytes()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

const acceptedScript = `grep -rIh "Accepted publickey" /var/log || true`

func certIdentity(cert *ssh.Certificate) string {
	return fmt.Sprintf("ID %s (serial %d) ", cert.KeyId, cert.Serial)
}

func (h *sysvHost) requireAcceptedCertificate(ctx context.Context, account string, cert *ssh.Certificate) error {
	accepted := "Accepted publickey for " + account + " "
	identity := certIdentity(cert)
	var lines string
	for deadline := time.Now().Add(logWait); ; time.Sleep(time.Second) {
		res, err := h.c.Exec(ctx, lab.Cmd{Argv: []string{"sh", "-c", acceptedScript}})
		if err != nil {
			return err
		}
		lines = string(res.Stdout)
		for line := range strings.SplitSeq(lines, "\n") {
			if strings.Contains(line, accepted) && strings.Contains(line, "-CERT ") && strings.Contains(line, identity) {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sshd logged no acceptance of the certificate (%s) for %s, and what it logged is %s", identity, account, tail([]byte(lines)))
		}
	}
}

func (h *sysvHost) read(ctx context.Context, path string) ([]byte, error) {
	res, err := h.c.Exec(ctx, lab.Cmd{Argv: []string{"cat", path}})
	if err != nil {
		return nil, err
	}
	if res.Exit != 0 {
		return nil, fmt.Errorf("cat %s exited %d: %s", path, res.Exit, tail([]byte(res.Combined())))
	}
	return res.Stdout, nil
}
