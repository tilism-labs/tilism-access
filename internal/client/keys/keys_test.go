package keys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/recoverykey/recoverykeytest"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
)

const helperEnv = "TILISM_SIGNERTEST_HELPER"

const (
	readHelperWord   = "read"
	readHelperLogEnv = "TILISM_KEYSTEST_READ_HELPER_LOG"
	readHelperKeyEnv = "TILISM_KEYSTEST_READ_HELPER_KEY"
	touchHelperWord  = "touch"
)

// TestMain makes the test binary the exec helper for "TESTBINARY --" (signertest), "TESTBINARY -- read" ([readHelper]) and
// "TESTBINARY -- touch", a read key helper whose key asks for presence. It is also the login holder's process, when
// [readagent.StartAt] runs it as `tilism login-agent --socket PATH`.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == loginAgentCommand {
		os.Exit(runTestLoginAgent(os.Args))
	}
	if os.Getenv(helperEnv) == "1" {
		args := os.Args[1:]
		if i := slices.Index(args, "--"); i >= 0 {
			args = args[i+1:]
		}
		switch {
		case len(args) > 0 && args[0] == readHelperWord:
			os.Exit(serveReadHelper(args[1:]))
		case len(args) > 0 && args[0] == touchHelperWord:
			os.Exit(serveTouchHelper(args[1:]))
		}
		os.Exit(signertest.Serve(args, os.Stdin, os.Stdout, os.Stderr))
	}
	recoverykeytest.CheapSeal()
	os.Exit(m.Run())
}

// serveReadHelper is the read key helper's 1 call, which logs its arguments for [readHelperCalls]. A log that can't be
// written makes it exit 1 and answer nothing, because a test that asks what the helper was asked would otherwise pass on
// no evidence.
func serveReadHelper(args []string) int {
	if path := os.Getenv(readHelperLogEnv); path != "" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: the path is the test's own environment
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "read helper: the log can't be opened: %v\n", err)
			return 1
		}
		_, werr := fmt.Fprintln(f, strings.Join(args, " "))
		if cerr := f.Close(); werr != nil || cerr != nil {
			_, _ = fmt.Fprintf(os.Stderr, "read helper: the log can't be written: %v\n", errors.Join(werr, cerr))
			return 1
		}
	}
	serve := signertest.ServeOther
	if label := os.Getenv(readHelperKeyEnv); label != "" {
		serve = signertest.ServeKey(signertest.Key(label))
	}
	return serve(args, os.Stdin, os.Stdout, os.Stderr)
}

// serveTouchHelper is a read key helper whose key asks the owner for a touch on `sign`, so its `pub` without `--presence`
// fails with a reason that says so.
func serveTouchHelper(args []string) int {
	if len(args) > 0 && args[0] == "pub" && !slices.Contains(args, "--presence") {
		_, _ = fmt.Fprintln(os.Stderr, "touch helper: the key needs presence")
		return 1
	}
	return signertest.ServeOther(args, os.Stdin, os.Stdout, os.Stderr)
}

const (
	presence  = 0x01
	untouched = 0x00
)

var checkTime = time.Date(2026, 11, 17, 9, 30, 0, 0, time.UTC)

type world struct {
	admin               Admin
	paths               localstate.Paths
	out                 *bytes.Buffer
	prompt              *bytes.Buffer
	sk                  *sshsigtest.SK
	backup              *sshsigtest.SK
	soft                ssh.Signer
	stores              *secretstoretest.Fake
	recovery, recovery2 ssh.Signer
	typed               []string
	keygens             []string
	passphrases         map[string]string
	clearHandles        bool
}

type answers struct{ lines []string }

const pressEnter = "\n"

var passphraseShown = regexp.MustCompile(`\n\n  ([a-z-]+(?: [a-z-]+){4})\n\n`)

func (r *answers) Read(p []byte) (int, error) {
	if len(r.lines) == 0 {
		return 0, io.EOF
	}
	line := r.lines[0]
	r.lines = r.lines[1:]
	return copy(p, line+"\n"), nil
}

func (w *world) shownPassphrase() string {
	if m := passphraseShown.FindSubmatch(w.prompt.Bytes()); m != nil {
		return string(m[1])
	}
	return ""
}

func softSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newWorld(t *testing.T, input string, skFlags byte) *world {
	t.Helper()
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	sk, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, skFlags)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, skFlags)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{out: &bytes.Buffer{}, prompt: &bytes.Buffer{}, sk: sk, backup: backup, soft: softSigner(t), recovery: handleSigner(t), recovery2: softSigner(t), passphrases: map[string]string{}}
	var typed []string
	if input != "" {
		typed = strings.Split(strings.TrimSuffix(input, "\n"), "\n")
	}
	w.stores = secretstoretest.New(t, "fake-store")
	w.admin = New(getenv)
	w.admin.Stores = w.stores
	w.admin.Terminal, w.admin.In, w.admin.Out, w.admin.Err = true, &answers{lines: typed}, w.out, w.prompt
	w.admin.StderrTerminal = true
	w.admin.Now = func() time.Time { return checkTime }
	w.admin.Passphrase = func(prompt string) ([]byte, error) {
		w.prompt.WriteString(prompt + "\n")
		if len(w.typed) == 0 {
			return nil, io.EOF
		}
		line := w.typed[0]
		w.typed = w.typed[1:]
		return []byte(line), nil
	}
	w.admin.load = func(ctx context.Context, c signer.Config, ask signer.Ask) (*gate.Gate, error) {
		switch {
		case c.Kind == signer.KindSK && filepath.Base(c.Path) == backupLabel:
			return gate.New(w.backup), nil
		case c.Kind == signer.KindSK:
			return gate.New(w.sk), nil
		case c.Kind == signer.KindFile && filepath.Base(c.Path) == recoveryLabels[0]:
			return gate.New(w.recovery), nil
		case c.Kind == signer.KindFile && filepath.Base(c.Path) == recoveryLabels[1]:
			return gate.New(w.recovery2), nil
		case c.Kind == signer.KindFile:
			return gate.New(w.soft), nil
		}
		return gate.LoadAsking(ctx, c, ask)
	}
	w.admin.Keygen = func(_ context.Context, _, path, label, passphrase string) error {
		w.keygens = append(w.keygens, label)
		w.passphrases[label] = passphrase
		body := []byte("made for " + label)
		pub := body
		if passphrase != "" {
			handle, err := handleFile(w.clearHandles)
			if err != nil {
				t.Fatal(err)
			}
			body, pub = handle, ssh.MarshalAuthorizedKey(handleSigner(t).PublicKey())
		}
		if err := os.WriteFile(path, body, 0o600); err != nil { //nolint:gosec // G703: the path the key was to be made at, inside the test's temporary directory
			return err
		}
		return os.WriteFile(path+".pub", pub, 0o600) //nolint:gosec // G703: as above
	}
	if w.paths, err = w.admin.paths(); err != nil {
		t.Fatal(err)
	}
	return w
}

// handleKey is a private key file that asks for its passphrase, handlePassphrase, the same key in the clear, and the key's
// signer. 1 file serves every call because encrypting one takes a second under the race detector.
type handleKey struct {
	encrypted, plain []byte
	signer           ssh.Signer
}

const handlePassphrase = "a passphrase"

var handleFiles = sync.OnceValues(func() (handleKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return handleKey{}, err
	}
	enc, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(handlePassphrase))
	if err != nil {
		return handleKey{}, err
	}
	plain, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return handleKey{}, err
	}
	s, err := ssh.NewSignerFromKey(priv)
	return handleKey{pem.EncodeToMemory(enc), pem.EncodeToMemory(plain), s}, err
})

func handleFile(clear bool) ([]byte, error) {
	files, err := handleFiles()
	if clear {
		return files.plain, err
	}
	return files.encrypted, err
}

func handleSigner(t *testing.T) ssh.Signer {
	t.Helper()
	files, err := handleFiles()
	if err != nil {
		t.Fatal(err)
	}
	return files.signer
}

const backupLabel = "backup-1"

func helper(t *testing.T) string {
	t.Helper()
	t.Setenv(helperEnv, "1")
	// The race detector makes every process wait 1 s before it exits, which the helper would pay on each call.
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	return os.Args[0] + " --"
}

func readHelperCmd(t *testing.T) string {
	t.Helper()
	return helper(t) + " " + readHelperWord
}

// readHelper is [readHelperCmd] with a func that returns the calls that the helper has had so far, in order. It logs every
// run of the helper for the rest of the test, whoever starts it.
func readHelper(t *testing.T) (cmd string, calls func() []string) {
	t.Helper()
	log := filepath.Join(t.TempDir(), "read-helper.log")
	t.Setenv(readHelperLogEnv, log)
	return readHelperCmd(t), func() []string {
		raw, err := os.ReadFile(log) //nolint:gosec // G304: the log of the test's own helper
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if len(raw) == 0 {
			return nil
		}
		return strings.Split(strings.TrimSpace(string(raw)), "\n")
	}
}

func (w *world) initOwner(t *testing.T) error {
	t.Helper()
	m := machine.New(w.admin.Getenv)
	m.Out = w.out
	m.Setups[machine.Owner] = w.admin.OwnerSetup
	return m.Add(t.Context(), machine.Owner)
}

func (w *world) initOwnerKeys(t *testing.T) {
	t.Helper()
	if err := w.initOwner(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("init owner with no token: %v, want it to wait for the account token", err)
	}
}

func (w *world) ownerState(t *testing.T) State {
	t.Helper()
	s, err := Load(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (w *world) setState(t *testing.T, change func(*State)) {
	t.Helper()
	s := w.ownerState(t)
	change(&s)
	if err := Save(w.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
}

func skKey(w *world) Key {
	return Key{Label: "laptop", Pub: keyLine(w.sk.PublicKey()), Storage: signer.StorageSK, Kind: signer.StorageSK,
		Signer: signer.Config{Kind: signer.KindSK, Path: filepath.Join(w.paths.Owner, keysDir, "laptop")}, Checked: checkTime.Unix()}
}

func softKeyOf(w *world) Key {
	return Key{Label: "laptop", Pub: keyLine(w.soft.PublicKey()), Storage: signer.StorageSoftware, Kind: signer.StorageSoftware,
		Signer: signer.Config{Kind: signer.KindFile, Path: filepath.Join(w.paths.Owner, keysDir, "laptop")}, Checked: checkTime.Unix()}
}

func backupKeyOf(w *world) Key {
	return Key{Label: backupLabel, Pub: keyLine(w.backup.PublicKey()), Storage: signer.StorageSK, Kind: signer.StorageSK,
		Signer: signer.Config{Kind: signer.KindSK, Path: filepath.Join(w.paths.Owner, keysDir, backupLabel)}, Checked: checkTime.Unix()}
}

func recoveryKeyOf(w *world) Key { return recoveryKeysOf(w)[0] }

func recoveryKeysOf(w *world) []Key {
	out := make([]Key, len(recoveryLabels))
	for i, s := range []ssh.Signer{w.recovery, w.recovery2} {
		out[i] = Key{Label: recoveryLabels[i], Pub: keyLine(s.PublicKey()), Storage: signer.StorageSoftware, Kind: kindRecovery,
			Signer: signer.Config{Kind: signer.KindFile, Path: filepath.Join(w.paths.Owner, keysDir, recoveryLabels[i])}, Checked: checkTime.Unix()}
	}
	return out
}

func execKeyOf(t *testing.T, cmd []string, storage string) Key {
	t.Helper()
	return Key{Label: "mac", Pub: pinLine(t, signertest.Pub()), Storage: storage, Kind: storage,
		Signer: signer.Config{Kind: signer.KindExec, Cmd: cmd, Presence: true, Pub: signertest.Pub()}, Checked: checkTime.Unix()}
}

func uncheckedKey(k Key) Key {
	k.Checked = 0
	return k
}

func (w *world) withKey(t *testing.T) Key {
	t.Helper()
	k := skKey(w)
	k.Checked = 0
	w.saveWithReadKey(t, []Key{k})
	return k
}

func (w *world) withOtherDevicesKey(t *testing.T, readKey bool) Key {
	t.Helper()
	other, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, presence)
	if err != nil {
		t.Fatal(err)
	}
	phone := Key{Label: "phone", Pub: keyLine(other.PublicKey()), Storage: kindDevice, Kind: kindDevice}
	if readKey {
		w.saveWithReadKey(t, []Key{phone})
	} else if err := Save(w.paths.Owner, State{Keys: []Key{phone}}); err != nil {
		t.Fatal(err)
	}
	return phone
}

func (w *world) saveWithReadKey(t *testing.T, keys []Key) {
	t.Helper()
	readKey, err := ensureReadKey(t.Context(), w.paths.Owner, os.Geteuid(), w.stores)
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(w.paths.Owner, State{Keys: keys, ReadKey: readKey, ReadKeyStore: w.stores.Name()}); err != nil {
		t.Fatal(err)
	}
}

// readKeyLines are the lines of the plain read key that the world's store sealed and of the sealed file, which no output may
// hold. A short line is skipped, because the last line of a key may be a few characters that a public key line holds by
// chance.
func (w *world) readKeyLines(t *testing.T) []string {
	t.Helper()
	plain := w.stores.Plain()
	if len(plain) == 0 {
		t.Fatal("the store sealed no read key")
	}
	sealed, err := os.ReadFile(filepath.Join(w.paths.Owner, SealedReadKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, text := range [][]byte{plain, sealed} {
		for _, line := range strings.Split(string(text), "\n") {
			if len(line) >= 32 && !strings.HasPrefix(line, "-----") {
				lines = append(lines, line)
			}
		}
	}
	return lines
}

func (w *world) withBothKeys(t *testing.T) []Key {
	t.Helper()
	keys := []Key{skKey(w), backupKeyOf(w)}
	w.withUnchecked(t, keys)
	return keys
}

func (w *world) withSetupKeys(t *testing.T) []Key {
	t.Helper()
	keys := append([]Key{skKey(w)}, recoveryKeysOf(w)...)
	w.withUnchecked(t, keys)
	return keys
}

func (w *world) withUnchecked(t *testing.T, keys []Key) {
	t.Helper()
	for i := range keys {
		keys[i].Checked = 0
	}
	w.saveWithReadKey(t, keys)
}

func pinLine(t *testing.T, pin string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(pin)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	return keyLine(pk)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
