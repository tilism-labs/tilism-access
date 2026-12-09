package apply

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/generation/generationtest"
	"github.com/tilism-labs/tilism-access/internal/host/lockout/lockouttest"
	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/revert"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/host/rootreach"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/internal/tpmkey/tpmtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Fixtures go through rootowned, which refuses /tmp, so they live in a trusted root.
func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

const (
	nowUnix = 1_900_000_000
	tenant  = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"
	server  = "s1"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func signer(t testing.TB, name string) ssh.Signer {
	t.Helper()
	seed := sha256.Sum256([]byte("tlmaccess apply test key " + name))
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func p384Signer(name string) ssh.Signer { return sshsigtest.P384("tlmaccess apply test key " + name) }

func line(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

// killed is the panic of a crash point, which stops the run as a killed process stops: nothing after it runs.
type killed struct{ point string }

type rig struct {
	writeFail                  func(path string) error
	unlogged                   bool
	t                          *testing.T
	stateDir, storeDir, etcDir string
	fake                       *runnertest.Fake
	verifier                   *sshsig.OpenSSHVerifier
	admin, hostKey             ssh.Signer
	admins                     []ssh.Signer
	probe, reload, sshdT       error
	onProbe, onFail            func()
	onPoint                    func(point string)
	crash, fail                string
	clock                      time.Time
	scan                       rootreach.Result
	scanErr, timer             error
	scanHangs                  bool
	onScan                     func()
	scanTimeout                time.Duration
	enforceTimeout             time.Duration
	begin                      func(context.Context)
	hung                       int
	hang                       time.Duration
	reloads                    []error
	login                      ssh.PublicKey
	authFile                   bool
	authGone                   bool
	privsep                    error
	floor                      error
	accts                      *fakeAccounts
	real                       *realHost
	privsepRuns                int
	last                       func() (hostreport.AppliedReport, bool, error)
	tpm                        tpmkey.Chip
	bootSkew                   time.Duration
	bootErr                    error
	renameFail                 string
}

// lastIs is a reader of the newest applied report that answers a, or that there is none for nil. The value that comes with
// "none" would say rolled_back if anything read it, so a reader that ignores the flag is told apart.
func lastIs(a *hostreport.AppliedReport) func() (hostreport.AppliedReport, bool, error) {
	return func() (hostreport.AppliedReport, bool, error) {
		if a == nil {
			return hostreport.AppliedReport{Version: 99}, false, nil
		}
		return *a, true, nil
	}
}

func (r *rig) makePrivsepDir() error {
	r.privsepRuns++
	return r.privsep
}

const sessionPID = 4242

func newRig(t *testing.T) *rig {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("ssh-keygen is not in the build image")
		}
		t.Skip("no ssh-keygen")
	}
	r := &rig{t: t, stateDir: dir(t, 0o700), storeDir: dir(t, 0o755), etcDir: dir(t, 0o755), verifier: newVerifier(t), admin: signer(t, "admin"),
		hostKey: signer(t, "host"), clock: time.Unix(nowUnix, 0), accts: newFakeAccounts(), tpm: tpmtest.New()}
	r.admins = []ssh.Signer{r.admin}
	must(t, os.Mkdir(filepath.Join(r.etcDir, "sshd_config.d"), 0o755))                                                       //nolint:gosec // G301: sshd's include directory
	must(t, os.WriteFile(r.sshdConfig(), []byte("Include "+filepath.Join(r.etcDir, "sshd_config.d", "*.conf")+"\n"), 0o644)) //nolint:gosec // G306: sshd's main config
	real := runner.New()
	r.fake = &runnertest.Fake{Runs: map[int]string{sessionPID: "sshd"}, Script: func(c runner.Cmd) ([]byte, error) {
		if out, ok, err := lockouttest.Answer(c); ok {
			return out, err
		}
		switch c.Name {
		case "ssh-keygen":
			return runnertest.RunReal(real, c)
		case "systemd-run":
			return nil, r.timer
		case "sshd":
			if len(c.Args) == 1 && c.Args[0] == "-t" && r.sshdT != nil {
				return []byte("sshd: a line of the live configuration is bad"), r.sshdT
			}
		}
		return nil, nil
	}}
	return r
}

func dir(t *testing.T, mode os.FileMode) string {
	t.Helper()
	d := t.TempDir()
	must(t, os.Chmod(d, mode))
	return d
}

func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make")
	}
	scratch, err := os.MkdirTemp(parent, "apply-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(scratch) }) //nolint:gosec // scratch is the directory MkdirTemp just made
	keygen, err := exec.LookPath("ssh-keygen")
	must(t, err)
	keygen, err = filepath.Abs(keygen)
	must(t, err)
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	must(t, err)
	return v
}

// session is the rig's host as sessions.Enforce reads it. Enforce judges the connections in the order of their PIDs, and
// the hung ones have the lower, so the rig's own is the last.
type session struct{ r *rig }

var sessionStart = time.Unix(nowUnix-600, 0)

const sessionAuth = "/tmp/sshauth.AAAAAAAAAAAAAAA"

const hungPID = sessionPID - 1000

func (s session) List(context.Context) ([]platform.Proc, error) {
	if s.r.login == nil {
		return nil, nil
	}
	list := []platform.Proc{{PID: sessionPID, PPID: 1, UID: 0, Cmd: "sshd: deploy [priv]", Start: sessionStart}}
	if s.r.authFile {
		s.r.fake.Runs[sessionPID+1] = "sshd"
		list = append(list,
			platform.Proc{PID: sessionPID + 1, PPID: sessionPID, UID: 1000, Cmd: "sshd: deploy@pts/0", Start: sessionStart},
			platform.Proc{PID: sessionPID + 2, PPID: sessionPID + 1, UID: 1000, Cmd: "-bash", Auth: sessionAuth, Start: sessionStart})
	}
	for i := range s.r.hung {
		s.r.fake.Runs[hungPID+i] = "sshd"
		list = append(list, platform.Proc{PID: hungPID + i, PPID: 1, UID: 0, Cmd: "sshd: deploy [priv]", Start: sessionStart})
	}
	return list, nil
}

func (s session) ReadAuth(_ context.Context, pid int, path string) ([]byte, error) {
	c, ok := s.r.login.(*ssh.Certificate)
	if !s.r.authFile || !ok || pid != sessionPID || path != sessionAuth {
		return nil, platform.ErrUnsupported
	}
	if s.r.authGone {
		return nil, fs.ErrNotExist
	}
	return append([]byte("publickey "), ssh.MarshalAuthorizedKey(c)...), nil
}

func (s session) Accepted(ctx context.Context, pid int, _ time.Time) (report.Acceptance, bool, error) {
	if pid < sessionPID {
		select {
		case <-ctx.Done():
		case <-time.After(s.r.hang):
		}
		return report.Acceptance{}, false, errors.New("the journal did not answer")
	}
	if s.r.login == nil || pid != sessionPID {
		return report.Acceptance{}, false, nil
	}
	if c, ok := s.r.login.(*ssh.Certificate); ok {
		return report.Acceptance{Key: ssh.FingerprintSHA256(c.Key), Cert: true, CA: ssh.FingerprintSHA256(c.SignatureKey), ID: c.KeyId, Serial: c.Serial}, true, nil
	}
	return report.Acceptance{Key: ssh.FingerprintSHA256(s.r.login)}, true, nil
}

func (r *rig) sshdReload(context.Context) error {
	if len(r.reloads) == 0 {
		return r.reload
	}
	err := r.reloads[0]
	r.reloads = r.reloads[1:]
	return err
}

func (r *rig) config() Config {
	r.t.Helper()
	gens, krl := r.gens(), r.t.TempDir()
	pub, err := generation.NewPublisher(gens, r.publishRunner(), r.sshdReload, os.DirFS("/"),
		platform.Profile{SSHDConfig: r.sshdConfig(), DropIn: r.dropIn()})
	must(r.t, err)
	return Config{
		StateDir: r.stateDir, Store: r.store(), Generations: gens, Publisher: pub, Runner: renames{r.fake, r}, Platform: systemd(r.t),
		Verifier: r.verifier, Probe: r.answerProbe, PrivsepDir: r.makePrivsepDir, Floor: func(context.Context) error { return r.floor }, HostKey: r.hostKey.PublicKey(),
		RootReach: r.rootReach(), Processes: session{r}, Logins: session{r}, Killer: r.fake, Clock: func() time.Time { return r.clock },
		Boot: r.bootReading, Family: rootgroups.Linux, Accounts: r.accounts(), TPM: r.tpm, Etc: r.etcDir,
		LiveKRL: func(ctx context.Context, keys [][]byte) ([]bool, error) {
			return gens.QueryLiveKRL(ctx, r.fake, krl, keys)
		},
	}
}

func (r *rig) accounts() Accounts {
	if r.real != nil {
		return r.real.accounts
	}
	return r.accts
}

func (r *rig) rootReach() Scanner {
	if r.real != nil {
		return r.real.scan
	}
	return scanner{r}
}

const bootID = "3f2e1d0c-4b5a-4968-8776-655443322110"

var bootedAt = time.Unix(nowUnix-86400, 0)

func (r *rig) bootReading() (platform.Boot, error) {
	if r.bootErr != nil {
		return platform.Boot{}, r.bootErr
	}
	return platform.Boot{ID: bootID, Since: r.clock.Sub(bootedAt) + r.bootSkew}, nil
}

func (r *rig) shift(wall, boot time.Duration) {
	r.clock, r.bootSkew = r.clock.Add(wall), r.bootSkew+boot-wall
}

func (r *rig) pipeline() *Pipeline {
	r.t.Helper()
	cfg := r.config()
	p, err := New(cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	gens := cfg.Generations
	hook := func(at string) error {
		if r.onPoint != nil {
			r.onPoint(at)
		}
		switch at {
		case r.crash:
			panic(killed{at})
		case r.fail:
			return answer(r.onFail, errFailed)
		}
		return nil
	}
	p.crash, p.scanTimeout, p.enforceTimeout = hook, r.scanTimeout, r.enforceTimeout
	generationtest.CrashAt(gens, hook)
	return p
}

type writes struct{ r *rig }

func (w writes) WriteFile(path string, data []byte, mode os.FileMode) error {
	if w.r.writeFail != nil {
		if err := w.r.writeFail(path); err != nil {
			return err
		}
	}
	if w.r.unlogged {
		return (&runner.Host{}).WriteFile(path, data, mode)
	}
	return w.r.fake.WriteFile(path, data, mode)
}

func (w writes) Mkdir(path string, mode os.FileMode) error            { return w.r.fake.Mkdir(path, mode) }
func (w writes) Remove(path string) error                             { return w.r.fake.Remove(path) }
func (w writes) TryLock(path string) (unlock func() error, err error) { return w.r.fake.TryLock(path) }

type renames struct {
	*runnertest.Fake
	r *rig
}

func (n renames) Rename(oldpath, newpath string) error {
	if n.r.renameFail != "" && oldpath == filepath.Join(n.r.stateDir, n.r.renameFail) {
		return errFailed
	}
	return n.Fake.Rename(oldpath, newpath)
}

func (r *rig) store() *state.Store {
	r.t.Helper()
	st, err := state.Open(r.stateDir, writes{r}, r.verifier)
	if err != nil {
		r.t.Fatal(err)
	}
	return st
}

func (r *rig) gens() *generation.Store {
	r.t.Helper()
	g, err := generation.New(r.storeDir)
	if err != nil {
		r.t.Fatal(err)
	}
	return g
}

func systemd(t *testing.T) platform.Platform {
	t.Helper()
	o := linux.OS(func(string) bool { return true })
	prof, err := platform.DecodeProfile(o.Variants[0].Profile)
	must(t, err)
	host := fstest.MapFS{"run/systemd/system": &fstest.MapFile{}}
	return o.Variants[0].New(prof, host, host)
}

func answer(hook func(), err error) error {
	if hook != nil {
		hook()
	}
	return err
}

func (r *rig) answerProbe(context.Context) error {
	err := answer(r.onProbe, r.probe)
	if unread, rerr := r.gens().ReloadPending(); rerr != nil || unread || !r.linked() {
		return errors.Join(loginprobe.ErrRefused, rerr)
	}
	return err
}

var errFailed = errors.New("the rig failed this step")

func (r *rig) sshdConfig() string { return filepath.Join(r.etcDir, "sshd_config") }
func (r *rig) dropIn() string     { return filepath.Join(r.etcDir, "sshd_config.d", render.DropInFile) }

func (r *rig) linked() bool {
	_, err := os.Lstat(r.dropIn())
	return err == nil
}

func (r *rig) enrol() {
	r.t.Helper()
	keys := make([]ssh.PublicKey, len(r.admins))
	for i, a := range r.admins {
		keys[i] = a.PublicKey()
	}
	must(r.t, r.store().SetEnrolment(r.t.Context(), verify.Enrolment{Tenant: tenant, Server: server, AdminKeys: keys, Threshold: 1}))
}

func (r *rig) enrolFor(first verify.Signed) {
	r.t.Helper()
	d, err := bundle.ParseDraft(bundle.KindGrants, first.Raw)
	must(r.t, err)
	g, _ := d.DraftGrants()
	keys := func(lines bundle.List[string]) []ssh.PublicKey {
		var out []ssh.PublicKey
		for _, l := range lines.All() {
			k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
			must(r.t, err)
			out = append(out, k)
		}
		return out
	}
	must(r.t, r.store().SetEnrolment(r.t.Context(), verify.Enrolment{Tenant: tenant, Server: server, AdminKeys: keys(g.AdminKeys),
		Threshold: int(g.AdminThreshold), BreakGlass: keys(g.BreakGlass), RecoveryKeys: keys(g.RecoveryKeys)})) //nolint:gosec // G115: at most 15
}

func (r *rig) failMarkWrites() {
	r.writeFail = func(path string) error {
		if filepath.Base(path) == "mark.json" {
			return errFailed
		}
		return nil
	}
}

func (r *rig) keep(rev bundle.Revocation, by ...ssh.Signer) string {
	r.t.Helper()
	in := r.record(bundle.KindRevokeOwner, rev, by...)
	keys := make([]ssh.PublicKey, len(by))
	for i, k := range by {
		keys[i] = k.PublicKey()
	}
	must(r.t, r.store().KeepRecord(r.t.Context(), in, verify.RecordVerdict{Verdict: verify.Verdict{Outcome: verify.Accepted}, Kept: true,
		Namespace: bundle.NamespaceRevokeOwner, Signers: keys}))
	return bundle.RecordID(in.Raw)
}

func (r *rig) record(kind bundle.Kind, rev bundle.Revocation, by ...ssh.Signer) verify.Signed {
	r.t.Helper()
	role, named := map[bundle.Kind]string{bundle.KindRevokeOwner: "owner", bundle.KindRevokeAgent: "agent", bundle.KindRevokeNarrowing: "narrowing"}[kind]
	if !named {
		role = rev.Role
	}
	ns := namespaceOf(kind)
	rev.Tenant, rev.Role, rev.Scope = tenant, role, "server:"+server
	_, raw, err := bundle.NewRevocationDraft(kind, rev)
	must(r.t, err)
	in := verify.Signed{Raw: raw}
	for _, k := range by {
		sig, err := sshsig.Sign(k, ns, raw)
		must(r.t, err)
		in.Sigs = append(in.Sigs, sig)
	}
	return in
}

func namespaceOf(kind bundle.Kind) string {
	return map[bundle.Kind]string{bundle.KindRevokeOwner: bundle.NamespaceRevokeOwner, bundle.KindRevokeAgent: bundle.NamespaceRevokeAgent,
		bundle.KindRevokeNarrowing: bundle.NamespaceRevokeNarrowing, bundle.KindRevokeDelegated: bundle.NamespaceRevokeDelegated}[kind]
}

func (r *rig) listed(k ssh.PublicKey) bool {
	r.t.Helper()
	file := filepath.Join(r.t.TempDir(), "key.pub")
	must(r.t, os.WriteFile(file, ssh.MarshalAuthorizedKey(k), 0o600))
	krl := filepath.Join(r.storeDir, "current", render.KRLFile)
	out, _ := exec.CommandContext(r.t.Context(), "ssh-keygen", "-Q", "-f", krl, file).CombinedOutput() //nolint:gosec // G204: fixed arguments and test paths
	return strings.Contains(string(out), "REVOKED")
}

func principals(names ...string) bundle.List[string] {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = n + "@" + server
	}
	return bundle.NewList(out...)
}

func (r *rig) doc(version uint64, previous string, change func(*bundle.Grants), names ...string) verify.Signed {
	r.t.Helper()
	acc, err := bundle.NewEntries(bundle.Entry[bundle.Account]{Name: "deploy", Value: bundle.Account{AdminPrincipals: principals(names...)}})
	must(r.t, err)
	keys := make([]string, len(r.admins))
	for i, a := range r.admins {
		keys[i] = line(a.PublicKey())
	}
	g := bundle.Grants{Tenant: tenant, Server: server, Version: version, Previous: previous, Expires: nowUnix + 86400,
		AdminKeys: bundle.NewList(keys...), AdminThreshold: 1, Accounts: acc}
	if change != nil {
		change(&g)
	}
	_, raw, err := bundle.NewGrantsDraft(g)
	must(r.t, err)
	in := verify.Signed{Raw: raw}
	for _, a := range r.admins {
		sig, err := sshsig.Sign(a, bundle.NamespaceGrants, raw)
		must(r.t, err)
		in.Sigs = append(in.Sigs, sig)
	}
	return in
}

func (r *rig) apply(o Options, docs ...verify.Signed) (out Outcome, rep Report, err error) {
	r.t.Helper()
	return r.runWith(Trigger{}, o, docs...)
}

func (r *rig) runWith(t Trigger, o Options, docs ...verify.Signed) (out Outcome, rep Report, err error) {
	r.t.Helper()
	if t.Last == nil {
		t.Last = r.last
	}
	p := r.pipeline()
	defer func() {
		switch v := recover().(type) {
		case nil:
		case killed:
			err = errKilled(v)
		default:
			panic(v)
		}
	}()
	rep, err = p.Run(r.t.Context(), t, func(ctx context.Context) error {
		for _, d := range docs {
			var aerr error
			if out, aerr = p.Apply(ctx, d, o); aerr != nil {
				return aerr
			}
		}
		return nil
	})
	return out, rep, err
}

type errKilled struct{ point string }

func (e errKilled) Error() string { return "killed at " + e.point }

func (r *rig) appliedHash() string {
	r.t.Helper()
	doc, ok, err := r.store().Applied(r.t.Context())
	must(r.t, err)
	if !ok {
		return ""
	}
	return doc.Hash()
}

type held struct {
	applied                   string
	staged, record, confirmed bool
	replaced                  []string
	keys                      string
}

func (r *rig) held() held {
	r.t.Helper()
	ctx := r.t.Context()
	h := held{applied: r.appliedHash()}
	var err error
	h.replaced, err = r.store().Replaced(ctx)
	must(r.t, err)
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(r.stateDir, name))
		return err == nil
	}
	h.staged, h.record, h.confirmed = exists("applying.json"), exists(revert.RecordName), exists(state.ConfirmedName)
	gens := r.gens()
	must(r.t, gens.Integrity())
	b, _, err := gens.LiveFile("keys/deploy", 1<<20)
	must(r.t, err)
	h.keys = string(bytes.TrimSpace(b))
	return h
}
