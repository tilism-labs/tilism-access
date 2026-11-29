package ensure

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var epoch = time.Unix(1_800_000_000, 0)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type harness struct {
	t      *testing.T
	state  string
	stderr *lockedBuffer
	renews atomic.Int32
	heads  atomic.Int32
	starts atomic.Int32

	mu         sync.Mutex
	key        ssh.PublicKey
	held       ssh.PublicKey
	restartKey ssh.PublicKey
	head       policydoc.Doc
}

func storedHash(version uint64) string { return "sha256:" + strconv.FormatUint(version, 16) }

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, state: filepath.Join(t.TempDir(), "owner"), stderr: &lockedBuffer{}, key: newKey(t)}
	h.held, h.restartKey = h.key, h.key
	if err := os.MkdirAll(h.state, 0o700); err != nil {
		t.Fatal(err)
	}
	h.setHead(headOf(t, 3, nil))
	return h
}

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func headOf(t *testing.T, version uint64, more []string) policydoc.Doc {
	t.Helper()
	pairs := []policydoc.Entry[policydoc.Host]{
		{Name: "web1", Value: policydoc.Host{Names: policydoc.NewList("www"), Addrs: policydoc.NewList("10.0.0.5", "2001:db8::5")}},
		{Name: "db1", Value: policydoc.Host{RootAccount: "rescue"}},
	}
	for _, name := range more {
		pairs = append(pairs, policydoc.Entry[policydoc.Host]{Name: name})
	}
	hosts, err := policydoc.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	owner := func(as, on string) policydoc.Grant { return policydoc.Grant{Who: policydoc.OwnerWho, As: as, On: on} }
	return policydoc.Doc{Version: version, Hosts: hosts, Grants: policydoc.NewList(owner("ops", "*"), owner("rescue", "db1"))}
}

func (h *harness) setHead(head policydoc.Doc) {
	h.t.Helper()
	h.mu.Lock()
	h.head = head
	h.mu.Unlock()
	if err := keys.Save(h.state, keys.State{Head: &keys.Head{Version: head.Version, Hash: storedHash(head.Version), Threshold: 1}}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) storedHead() policydoc.Doc {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.head
}

func (h *harness) loginKey(_ context.Context, _ keys.State, start bool) (ssh.PublicKey, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.held == nil {
		if !start {
			return nil, keys.ErrLoginKeyNotHeld
		}
		h.starts.Add(1)
		h.held = h.restartKey
	}
	return h.held, nil
}

func certFor(t *testing.T, certType uint32, after, before uint64) []byte {
	t.Helper()
	return certWithKeyID(t, certType, policydoc.OwnerLoginKeyID, after, before)
}

func certWithKeyID(t *testing.T, certType uint32, keyID string, after, before uint64) []byte {
	t.Helper()
	return certOf(t, newKey(t), certType, keyID, []string{"ops@web1"}, after, before)
}

func certOf(t *testing.T, key ssh.PublicKey, certType uint32, keyID string, principals []string, after, before uint64) []byte {
	t.Helper()
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: key, CertType: certType, KeyId: keyID, ValidPrincipals: principals, ValidAfter: after, ValidBefore: before}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(cert)
}

func goodCert(t *testing.T) []byte {
	t.Helper()
	at := uint64(epoch.Unix()) //nolint:gosec // G115: a test time
	return certFor(t, ssh.UserCert, at-60, at+12*3600)
}

func (h *harness) goodLogin(principals ...string) []byte {
	h.t.Helper()
	at := uint64(epoch.Unix()) //nolint:gosec // G115: a test time
	return certOf(h.t, h.key, ssh.UserCert, policydoc.OwnerLoginKeyID, principals, at-60, at+12*3600)
}

func (h *harness) currentLogin() []byte { return h.goodLogin(policydoc.OwnerLogins(h.storedHead())...) }

func (h *harness) writeCert(raw []byte) {
	h.t.Helper()
	if err := localstate.WriteFile(filepath.Join(h.state, localstate.LoginCertFile), raw); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) writeHeadRecord(version uint64) {
	h.t.Helper()
	if err := localstate.WriteFile(filepath.Join(h.state, localstate.LoginHeadFile), localstate.LoginHeadRecord(version, storedHash(version))); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) headRecord() string {
	raw, err := os.ReadFile(filepath.Join(h.state, localstate.LoginHeadFile))
	if err != nil {
		return ""
	}
	return string(raw)
}

func (h *harness) input(renewTakes time.Duration) Input {
	return Input{
		State: h.state, Host: "web1", Terminal: true, Now: func() time.Time { return epoch }, Err: h.stderr, Budget: 2 * time.Second,
		Head: func(context.Context) (policydoc.Doc, string, error) {
			h.heads.Add(1)
			head := h.storedHead()
			return head, storedHash(head.Version), nil
		},
		LoginKey: h.loginKey,
		Renew: func(ctx context.Context) (time.Time, error) {
			h.renews.Add(1)
			select {
			case <-time.After(renewTakes):
			case <-ctx.Done():
				return time.Time{}, ctx.Err()
			}
			h.writeCert(h.currentLogin())
			h.writeHeadRecord(h.storedHead().Version)
			return epoch.Add(12 * time.Hour), nil
		},
	}
}

func (h *harness) writeRecord(text string) {
	h.t.Helper()
	if err := localstate.WriteFile(filepath.Join(h.state, RecordFile), []byte(text)); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) recordExists() bool {
	_, err := os.Stat(filepath.Join(h.state, RecordFile))
	return err == nil
}

func (h *harness) hold() {
	h.t.Helper()
	f, err := os.OpenFile(filepath.Join(h.state, localstate.EnsureLockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = f.Close() })
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		h.t.Fatal(err)
	}
}

func TestRenewalIsNeededForAnyCertificateThatWontLogIn(t *testing.T) {
	at := uint64(epoch.Unix()) //nolint:gosec // G115: a test time
	tests := []struct {
		name string
		file func(t *testing.T) []byte
		good bool
	}{
		{name: "no file"},
		{name: "an empty file", file: func(*testing.T) []byte { return nil }},
		{name: "a good certificate in a file of 20 KiB", file: func(t *testing.T) []byte {
			return append(goodCert(t), bytes.Repeat([]byte("#"), 20<<10)...)
		}},
		{name: "text that is no key", file: func(*testing.T) []byte { return []byte("not a certificate\n") }},
		{name: "a host certificate", file: func(t *testing.T) []byte { return certFor(t, ssh.HostCert, at-60, at+12*3600) }},
		{name: "a certificate with another key ID than the owner's login", file: func(t *testing.T) []byte {
			return certWithKeyID(t, ssh.UserCert, "web1", at-60, at+12*3600)
		}},
		{name: "a certificate that is not valid yet", file: func(t *testing.T) []byte { return certFor(t, ssh.UserCert, at+60, at+12*3600) }},
		{name: "an expired certificate", file: func(t *testing.T) []byte { return certFor(t, ssh.UserCert, at-7200, at-60) }},
		{name: "9 minutes left", file: func(t *testing.T) []byte { return certFor(t, ssh.UserCert, at-3600, at+9*60) }},
		{name: "11 minutes left", file: func(t *testing.T) []byte { return certFor(t, ssh.UserCert, at-3600, at+11*60) }, good: true},
		{name: "a certificate with no end", file: func(t *testing.T) []byte { return certFor(t, ssh.UserCert, at-60, ssh.CertTimeInfinity) }, good: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			if tc.file != nil {
				h.writeCert(tc.file(t))
			}
			if _, got := goodCertificate(h.state, epoch); got != tc.good {
				t.Errorf("goodCertificate = %v, want %v", got, tc.good)
			}
		})
	}
}

func TestCanonicalHostTakesTheNamesAndAddressesThatSSHGivesAndNoOtherWord(t *testing.T) {
	tests := []struct {
		host string
		want string
	}{
		{"web1", "web1"},
		{"WEB1", "web1"},
		{"web1.example.test", "web1.example.test"},
		{"10.0.0.5", "10.0.0.5"},
		{"2001:db8::5", "2001:db8::5"},
		{"", ""},
		{"-oProxyCommand=x", ""},
		{"web1\n", ""},
		{strings.Repeat("a", 254), ""},
		{"10.0.0.05", ""},
		{"2001:DB8::5", ""},
		{"fe80::1%eth0", ""},
		{"web 1", ""},
	}
	for _, tc := range tests {
		got, err := canonicalHost(tc.host)
		if (tc.want == "") != errors.Is(err, ErrHost) || got != tc.want {
			t.Errorf("canonicalHost(%q) = %q, %v, want %q", tc.host, got, err, tc.want)
		}
	}
}

func TestEnsureActsOnlyOnTheHostsOfTheHead(t *testing.T) {
	tests := []struct {
		host       string
		wantRenews int32
	}{
		{"web1", 1}, {"WEB1", 1}, {"www", 1}, {"10.0.0.5", 1}, {"2001:db8::5", 1}, {"db1", 1}, {"root.db1", 1}, {"ROOT.DB1", 1},
		{"root.web1", 0}, {"db2", 0}, {"root.db2", 0}, {"10.0.0.6", 0}, {"web", 0},
	}
	for _, tc := range tests {
		t.Run(tc.host, func(t *testing.T) {
			h := newHarness(t)
			in := h.input(0)
			in.Host = tc.host
			if err := Run(t.Context(), in); err != nil {
				t.Fatal(err)
			}
			if got := h.renews.Load(); got != tc.wantRenews {
				t.Errorf("renewed %d times for %q, want %d", got, tc.host, tc.wantRenews)
			}
			if out := h.stderr.String(); tc.wantRenews == 0 && out != "" {
				t.Errorf("a host that is not the head's printed %q", out)
			}
		})
	}
}

func TestEnsureRenewsOnlyWhenTheLoginCannotWork(t *testing.T) {
	version2 := []string{"ops@db1", "ops@web1"}
	record := func(v uint64) string { return string(localstate.LoginHeadRecord(v, storedHash(v))) }
	tests := []struct {
		name                              string
		setup                             func(h *harness)
		host                              string
		noTerminal                        bool
		wantRenews, wantHeads, wantStarts int32
		wantRecord                        string
		wantSaid                          string
	}{
		{
			name:       "a good certificate, the holder holds its key and the record names the head",
			setup:      func(h *harness) { h.writeCert(h.currentLogin()); h.writeHeadRecord(3) },
			wantRecord: record(3),
		},
		{
			name:       "no holder, a terminal, and the store gives the key back",
			setup:      func(h *harness) { h.writeCert(h.currentLogin()); h.writeHeadRecord(3); h.held = nil },
			wantStarts: 1, wantHeads: 1, wantRecord: record(3),
		},
		{
			name: "no holder, a terminal, and a new key on the restart, as on the passphrase tier",
			setup: func(h *harness) {
				h.writeCert(h.currentLogin())
				h.writeHeadRecord(3)
				h.held, h.restartKey = nil, newKey(h.t)
			},
			wantStarts: 1, wantRenews: 1, wantHeads: 1, wantRecord: record(3),
		},
		{
			name:       "no holder, nobody there",
			setup:      func(h *harness) { h.writeCert(h.currentLogin()); h.writeHeadRecord(3); h.held = nil },
			noTerminal: true, wantHeads: 1, wantRecord: record(3), wantSaid: "isn't held",
		},
		{
			name:       "the holder holds another key",
			setup:      func(h *harness) { h.writeCert(h.currentLogin()); h.writeHeadRecord(3); h.held = newKey(h.t) },
			wantRenews: 1, wantHeads: 1, wantRecord: record(3),
		},
		{
			name:       "the head gave the owner rescue@db1 and ssh goes to root.db1",
			setup:      func(h *harness) { h.writeCert(h.goodLogin(version2...)); h.writeHeadRecord(2) },
			host:       "root.db1",
			wantRenews: 1, wantHeads: 1, wantRecord: record(3),
		},
		{
			name: "the head changed only web2's logins and ssh goes to web1",
			setup: func(h *harness) {
				h.writeCert(h.goodLogin(version2...))
				h.writeHeadRecord(2)
				h.setHead(headOf(h.t, 3, []string{"web2"}))
			},
			wantHeads: 1, wantRecord: record(2),
		},
		{
			name:      "the head changed and the certificate still names all of the owner's logins",
			setup:     func(h *harness) { h.writeCert(h.currentLogin()); h.writeHeadRecord(2) },
			wantHeads: 1, wantRecord: record(3),
		},
		{
			name:       "no record, and a certificate without rescue@db1",
			setup:      func(h *harness) { h.writeCert(h.goodLogin(version2...)) },
			host:       "root.db1",
			wantRenews: 1, wantHeads: 1, wantRecord: record(3),
		},
		{
			name: "a record that is garbage, and a certificate without rescue@db1",
			setup: func(h *harness) {
				h.writeCert(h.goodLogin(version2...))
				h.writeRaw(localstate.LoginHeadFile, "3 sha256:3 and more\n")
			},
			host:       "root.db1",
			wantRenews: 1, wantHeads: 1, wantRecord: record(3),
		},
		{
			name:       "a record of a version above the head's, and a certificate without rescue@db1",
			setup:      func(h *harness) { h.writeCert(h.goodLogin(version2...)); h.writeHeadRecord(9) },
			host:       "root.db1",
			wantRenews: 1, wantHeads: 1, wantRecord: record(3),
		},
		{
			name:       "a certificate with the principals that the previous binary named",
			setup:      func(h *harness) { h.writeCert(h.goodLogin("web1", "10.0.0.5", "root.web1")); h.writeHeadRecord(2) },
			wantRenews: 1, wantHeads: 1, wantRecord: record(3),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			tc.setup(h)
			in := h.input(0)
			in.Terminal = !tc.noTerminal
			if tc.host != "" {
				in.Host = tc.host
			}
			if err := Run(t.Context(), in); err != nil {
				t.Fatal(err)
			}
			if got := [3]int32{h.renews.Load(), h.heads.Load(), h.starts.Load()}; got != [3]int32{tc.wantRenews, tc.wantHeads, tc.wantStarts} {
				t.Errorf("renewed %d times, read the head %d times and started the holder %d times, want %d, %d and %d",
					got[0], got[1], got[2], tc.wantRenews, tc.wantHeads, tc.wantStarts)
			}
			if h.headRecord() != tc.wantRecord {
				t.Errorf("the record of the head is %q, want %q", h.headRecord(), tc.wantRecord)
			}
			said, wantSaid := h.stderr.String(), tc.wantSaid
			if tc.wantRenews > 0 {
				wantSaid = "signed in until "
			}
			if (wantSaid == "") != (said == "") || !strings.Contains(said, wantSaid) {
				t.Errorf("printed %q, want a line that holds %q", said, wantSaid)
			}
			if tc.noTerminal != h.recordExists() {
				t.Errorf("the record of a failure exists: %v, want %v", h.recordExists(), tc.noTerminal)
			}
		})
	}
}

func (h *harness) writeRaw(name, text string) {
	h.t.Helper()
	if err := localstate.WriteFile(filepath.Join(h.state, name), []byte(text)); err != nil {
		h.t.Fatal(err)
	}
}

func TestWithNoTerminalEnsureNeverWaitsAndNeverRenews(t *testing.T) {
	t.Run("another ensure holds the lock", func(t *testing.T) {
		h := newHarness(t)
		h.hold()
		in := h.input(0)
		in.Terminal = false
		start := time.Now()
		err := Run(t.Context(), in)
		if took := time.Since(start); err != nil || took > time.Second || h.renews.Load() != 0 || h.stderr.String() != "" || h.recordExists() {
			t.Errorf("Run = %v after %v, renewed %d times, printed %q, record %v; want nil at once, no renewal, no line and no record",
				err, took, h.renews.Load(), h.stderr.String(), h.recordExists())
		}
	})
	t.Run("the lock is free", func(t *testing.T) {
		h := newHarness(t)
		in := h.input(0)
		in.Terminal = false
		if err := Run(t.Context(), in); err != nil {
			t.Fatal(err)
		}
		out := h.stderr.String()
		if h.renews.Load() != 0 || strings.Count(out, "\n") != 1 || !strings.Contains(out, "nobody is here") || !h.recordExists() {
			t.Errorf("renewed %d times, printed %q, record %v; want no renewal, 1 line that says nobody is here, and the record", h.renews.Load(), out, h.recordExists())
		}
	})
}

func TestAFailureRecordSkipsATryOnlyInItsWindow(t *testing.T) {
	stamp := func(d time.Duration) string {
		return strconv.FormatInt(epoch.Add(d).Unix(), 10) + " the touch timed out\n"
	}
	tests := []struct {
		name       string
		record     string
		byHand     bool
		terminal   bool
		wantRenews int32
		wantLine   bool
	}{
		{"1 minute old, with a terminal", stamp(-time.Minute), false, true, 0, false},
		{"1 minute old, by hand", stamp(-time.Minute), true, true, 1, false},
		{"11 minutes old", stamp(-11 * time.Minute), false, true, 1, false},
		{"an hour ahead", stamp(time.Hour), false, true, 1, false},
		{"no number", "soon the touch timed out\n", false, true, 1, false},
		{"empty", "", false, true, 1, false},
		{"1 minute old, with no terminal", stamp(-time.Minute), false, false, 0, false},
		{"an hour ahead, with no terminal", stamp(time.Hour), false, false, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.writeRecord(tc.record)
			in := h.input(0)
			in.Terminal, in.ByHand = tc.terminal, tc.byHand
			if err := Run(t.Context(), in); err != nil {
				t.Fatal(err)
			}
			if got := h.renews.Load(); got != tc.wantRenews {
				t.Errorf("renewed %d times, want %d", got, tc.wantRenews)
			}
			if said := strings.Contains(h.stderr.String(), "nobody is here"); !tc.terminal && said != tc.wantLine {
				t.Errorf("said its line: %v, want %v (stderr %q)", said, tc.wantLine, h.stderr.String())
			}
		})
	}
}

func TestTheAdviceOfTheNoTerminalLinesWorksThroughTheRecordsTheyWrite(t *testing.T) {
	tests := []struct {
		name                   string
		setup                  func(h *harness)
		wantRenews, wantStarts int32
	}{
		{"a certificate that needs renewing", func(*harness) {}, 1, 0},
		{"a login key that nobody holds", func(h *harness) { h.writeCert(h.currentLogin()); h.writeHeadRecord(3); h.held = nil }, 0, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			tc.setup(h)
			in := h.input(0)
			in.Terminal = false
			if err := Run(t.Context(), in); err != nil {
				t.Fatal(err)
			}
			advice := regexp.MustCompile(`Run tilism ensure (\S+) in a terminal`).FindStringSubmatch(h.stderr.String())
			if advice == nil || !h.recordExists() {
				t.Fatalf("the line is %q and the record exists: %v, want a line that names tilism ensure with a host, and the record", h.stderr.String(), h.recordExists())
			}
			byHand := h.input(0)
			byHand.Host, byHand.ByHand = advice[1], true
			if err := Run(t.Context(), byHand); err != nil || h.renews.Load() != tc.wantRenews || h.starts.Load() != tc.wantStarts {
				t.Errorf("the advised command returned %v, renewed %d times and started the holder %d times, want nil, %d and %d through the fresh record",
					err, h.renews.Load(), h.starts.Load(), tc.wantRenews, tc.wantStarts)
			}
		})
	}
}

func TestTheBudgetEndsTheWaitForTheLock(t *testing.T) {
	h := newHarness(t)
	h.hold()
	in := h.input(0)
	in.Budget = 300 * time.Millisecond
	start := time.Now()
	err := Run(t.Context(), in)
	took := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), localstate.EnsureLockFile) || took < 250*time.Millisecond || took > 1500*time.Millisecond || h.renews.Load() != 0 {
		t.Errorf("Run = %v after %v, renewed %d times; want an error that names %s after about 300ms and no renewal", err, took, h.renews.Load(), localstate.EnsureLockFile)
	}
}

func TestEnsureTakesOnlyItsOwnLock(t *testing.T) {
	for _, terminal := range []bool{true, false} {
		t.Run("terminal "+strconv.FormatBool(terminal), func(t *testing.T) {
			h := newHarness(t)
			p := localstate.Paths{ModeLock: filepath.Join(filepath.Dir(h.state), "mode.lock"), Owner: h.state}
			mode, err := localstate.LockMode(p)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = mode.Release() }()
			owner, err := mode.LockOwner(p)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = owner.Release() }()
			in := h.input(0)
			in.Terminal = terminal
			if err := Run(t.Context(), in); err != nil {
				t.Errorf("Run while a setup command holds its locks = %v, want nil", err)
			}
			if terminal && h.renews.Load() != 1 {
				t.Errorf("renewed %d times, want 1", h.renews.Load())
			}
		})
	}
}

func TestASecondEnsureThatWaitedFindsTheCertificateRenewed(t *testing.T) {
	h := newHarness(t)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Go(func() { errs[i] = Run(t.Context(), h.input(200*time.Millisecond)) })
	}
	wg.Wait()
	if errors.Join(errs...) != nil || h.renews.Load() != 1 {
		t.Errorf("the runs ended with %v and called the renewer %d times, want nil and 1", errs, h.renews.Load())
	}
}

func TestACheckThatCannotRunIsAnErrorAndNeverAVerdict(t *testing.T) {
	tests := []struct {
		name    string
		headErr error
		noState bool
	}{
		{name: "a record that is damaged", headErr: errors.New("followerstore: the record file is damaged")},
		{name: "a signature that does not verify", headErr: errors.New("the saved head: sshsig: signing key is not trusted")},
		{name: "a head that has ended", headErr: errors.New("the stored head policy can't be used: policy has expired")},
		{name: "no state directory", noState: true},
	}
	for _, tc := range tests {
		for _, terminal := range []bool{true, false} {
			t.Run(tc.name+", terminal "+strconv.FormatBool(terminal), func(t *testing.T) {
				h := newHarness(t)
				in := h.input(0)
				in.Terminal = terminal
				in.Head = func(context.Context) (policydoc.Doc, string, error) {
					h.heads.Add(1)
					return policydoc.Doc{}, "", tc.headErr
				}
				if tc.noState {
					in.State = filepath.Join(t.TempDir(), "absent")
				}
				err := Run(t.Context(), in)
				text := h.stderr.String()
				if terminal {
					text = errText(err)
				}
				if !strings.Contains(text, "can't read the verified policy") || !strings.Contains(text, "web1") || (err != nil) != terminal {
					t.Errorf("Run = %v and printed %q, want the line about the verified policy for web1, as an error only with a terminal (%v)", err, h.stderr.String(), terminal)
				}
				if tc.noState && h.heads.Load() != 0 {
					t.Error("the head was asked for in a state directory that is not there")
				}
				if h.renews.Load() != 0 {
					t.Errorf("renewed %d times, want 0", h.renews.Load())
				}
				if !terminal {
					if _, statErr := os.Stat(in.State); (statErr == nil) != !tc.noState {
						t.Errorf("the state directory exists: %v, want %v", statErr == nil, !tc.noState)
					}
					before := h.stderr.String()
					if err := Run(t.Context(), in); err != nil || (!tc.noState && h.stderr.String() != before) {
						t.Errorf("the second run = %v and printed %q more, want nil and nothing", err, strings.TrimPrefix(h.stderr.String(), before))
					}
				}
			})
		}
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestARenewalThatSucceedsClearsTheRecordAndOneThatFailsWritesIt(t *testing.T) {
	t.Run("a success", func(t *testing.T) {
		for _, quiet := range []bool{false, true} {
			h := newHarness(t)
			h.writeRecord(strconv.FormatInt(epoch.Add(-time.Hour).Unix(), 10) + " the touch timed out\n")
			in := h.input(0)
			in.Quiet = quiet
			if err := Run(t.Context(), in); err != nil {
				t.Fatal(err)
			}
			said := strings.Contains(h.stderr.String(), "tilism: signed in until ")
			if h.recordExists() || said == quiet || strings.Count(h.stderr.String(), "\n") > 1 {
				t.Errorf("quiet %v: the record exists %v, stderr %q; want no record and the line unless quiet", quiet, h.recordExists(), h.stderr.String())
			}
		}
	})
	t.Run("failures", func(t *testing.T) {
		tests := []struct {
			name  string
			renew func(context.Context) (time.Time, error)
			say   string
		}{
			{name: "a renewer that fails", renew: func(context.Context) (time.Time, error) { return time.Time{}, errors.New("no touch\nin time") }, say: "no touch"},
			{name: "no renewer", say: "tilism login"},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				h := newHarness(t)
				in := h.input(0)
				in.Renew = tc.renew
				err := Run(t.Context(), in)
				if err == nil || !strings.Contains(err.Error(), tc.say) {
					t.Fatalf("Run = %v, want an error that says %q", err, tc.say)
				}
				raw, readErr := os.ReadFile(filepath.Join(h.state, RecordFile))
				if readErr != nil || strings.Count(string(raw), "\n") != 1 || !recordIsFresh(h.state, epoch) {
					t.Errorf("the record is %q, %v, want 1 fresh line", raw, readErr)
				}
				if err := Run(t.Context(), in); err != nil {
					t.Errorf("the next run = %v, want nil", err)
				}
			})
		}
	})
}
