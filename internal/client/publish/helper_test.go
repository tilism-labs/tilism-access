package publish

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

// helperArg makes the test binary the signertest helper of 1 world, as `TESTBINARY helperArg DIR -- ARGS`. The settings
// are in a file in DIR and not in the environment, so that each world has its own fault, log and state while the tests
// run in parallel.
const helperArg = "-publish.signertest-helper"

const helperSettingsFile = "signertest.json"

const helperKeyEnv = "TILISM_PUBLISH_TEST_HELPER_KEY"

const helperKeyOther = "other"

// askpassScript is the 1 SSH_ASKPASS program of the test process. It answers by the key in KEYFILE.pub and not the path, because
// a recovery opens the backup key both where the test put it and where it copies it to.
//
//nolint:gosec // G101: a program that reads the answers and holds none
const askpassScript = `#!/bin/sh
key=${1##*Enter passphrase for }
case $key in
*\(*\):\ ) key=${key#*\(}; key=${key%\): } ;;
*) key=${key%: } ;;
esac
id=$(cut -d ' ' -f 2 "$key.pub" | tr '/+' '_-') || exit 1
answers=$(dirname "$0")/answers
echo asked >> "$answers/$id.asked"
[ -f "$answers/$id" ] || exit 1
exec cat "$answers/$id"
`

var askpassAnswers string

func askpassID(pub ssh.PublicKey) string {
	return strings.NewReplacer("/", "_", "+", "-").Replace(base64.StdEncoding.EncodeToString(pub.Marshal()))
}

func giveAnswer(t *testing.T, pub ssh.PublicKey, passphrase string) {
	t.Helper()
	if err := writeAnswer(pub, passphrase); err != nil {
		t.Fatal(err)
	}
}

func writeAnswer(pub ssh.PublicKey, passphrase string) error {
	path := filepath.Join(askpassAnswers, askpassID(pub))
	if passphrase == "" {
		return os.Remove(path)
	}
	return os.WriteFile(path, []byte(passphrase+"\n"), 0o600)
}

func askedFor(t *testing.T, pub ssh.PublicKey) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(askpassAnswers, askpassID(pub)+".asked")) //nolint:gosec // G304: a file in the test process's own directory
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return 0
	case err != nil:
		t.Fatal(err)
	}
	return strings.Count(string(raw), "\n")
}

// heavy skips the test under -short. A test is heavy when it takes over 30 s alone, or when it tests memory, load or a
// soak. Call it first in the test.
func heavy(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("heavy: runs in nightly.yml and at the release tag (build-sheets.md, Heavy tests)")
	}
}

// TestMain makes the test binary the exec helper of a world ([helperArg]). Otherwise it sets the SSH_ASKPASS program of
// [askpassScript] and a GORACE that keeps the race detector from waiting 1 s before each exit of a helper.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == helperArg {
		os.Exit(serveHelper(os.Args[2], os.Args[3:]))
	}
	dir, err := setUpProcess()
	if err != nil {
		_ = os.RemoveAll(dir) // os.Exit skips a defer, and a failed setup leaves the directory it made
		fmt.Fprintln(os.Stderr, "publish tests:", err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func setUpProcess() (string, error) {
	dir, err := os.MkdirTemp("", "publish-askpass-")
	if err != nil {
		return "", err
	}
	askpass := filepath.Join(dir, "askpass")
	if err := os.WriteFile(askpass, []byte(askpassScript), 0o700); err != nil { //nolint:gosec // G306: a program that the tests run
		return dir, err
	}
	askpassAnswers = filepath.Join(dir, "answers")
	if err := os.Mkdir(askpassAnswers, 0o700); err != nil {
		return dir, err
	}
	for name, value := range map[string]string{"SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "", "GORACE": "atexit_sleep_ms=0"} {
		if err := os.Setenv(name, value); err != nil {
			return dir, err
		}
	}
	return dir, nil
}

func serveHelper(dir string, args []string) int {
	raw, err := os.ReadFile(filepath.Join(dir, helperSettingsFile)) //nolint:gosec // G304: the directory that the test's own signer command names
	if err != nil {
		fmt.Fprintln(os.Stderr, "helper settings:", err)
		return 2
	}
	var settings map[string]string
	if err := json.Unmarshal(raw, &settings); err != nil {
		fmt.Fprintln(os.Stderr, "helper settings:", err)
		return 2
	}
	for name, value := range settings {
		if err := os.Setenv(name, value); err != nil {
			fmt.Fprintln(os.Stderr, "helper settings:", err)
			return 2
		}
	}
	if i := slices.Index(args, "--"); i >= 0 {
		args = args[i+1:]
	}
	if os.Getenv(helperKeyEnv) == helperKeyOther {
		return signertest.ServeOther(args, os.Stdin, os.Stdout, os.Stderr)
	}
	return signertest.Serve(args, os.Stdin, os.Stdout, os.Stderr)
}

type signerHelper struct {
	dir      string
	logPath  string
	settings map[string]string
}

func newSignerHelper(t *testing.T, dir string) *signerHelper {
	t.Helper()
	h := &signerHelper{dir: dir, logPath: filepath.Join(dir, "helper-calls"), settings: map[string]string{}}
	h.set(t, signertest.LogEnv, h.logPath)
	return h
}

func (h *signerHelper) cmd() []string { return []string{os.Args[0], helperArg, h.dir, "--"} }

func (h *signerHelper) serve(args []string, stdin []byte) (stdout, stderr []byte, status int, err error) {
	cmd := h.cmd()
	// A signer.Callback carries no context, so the helper's process is bounded by the test's own timeout.
	c := exec.CommandContext(context.Background(), cmd[0], append(cmd[1:], args...)...) //nolint:gosec // G204: the test binary, which serveHelper runs
	var out, errOut bytes.Buffer
	c.Stdin, c.Stdout, c.Stderr = bytes.NewReader(stdin), &out, &errOut
	var exit *exec.ExitError
	switch runErr := c.Run(); {
	case runErr == nil:
		return out.Bytes(), errOut.Bytes(), 0, nil
	case errors.As(runErr, &exit):
		return out.Bytes(), errOut.Bytes(), exit.ExitCode(), nil
	default:
		return nil, nil, 0, runErr
	}
}

func (h *signerHelper) withoutBatches(t *testing.T) {
	t.Helper()
	h.set(t, signertest.FaultEnv, signertest.FaultNoBatch)
}

func (h *signerHelper) set(t *testing.T, name, value string) {
	t.Helper()
	if value == "" {
		delete(h.settings, name)
	} else {
		h.settings[name] = value
	}
	if err := h.setLater(t, name, value)(); err != nil {
		t.Fatal(err)
	}
}

func (h *signerHelper) setLater(t *testing.T, name, value string) func() error {
	t.Helper()
	settings := maps.Clone(h.settings)
	if value == "" {
		delete(settings, name)
	} else {
		settings[name] = value
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(h.dir, helperSettingsFile)
	// A rename, so that a helper child that another call starts never reads the file half written.
	return func() error { return localstate.WriteFile(path, raw) }
}
