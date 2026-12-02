package enrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/ownerssh"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	caInstallDeadline   = 10 * time.Minute
	caUninstallDeadline = 5 * time.Minute
	caInstalledDeadline = time.Minute
	// caNotInstalled is the exit status of tlmaccess-ca --installed for a host with no part of a CA (cahost.ExitNotInstalled).
	// It is an answer, and never the 3 of --install's [ErrCANoTPM], because --installed gives every error 1.
	caNotInstalled = 3
	maxCAAnswer    = 4 << 10
	// maxCASpec is what tlmaccess-ca --install reads of its standard input, so that the host's own cap is never the first to
	// fire.
	maxCASpec = 64 << 10

	// CustodyTPM and CustodyFile are the 2 values of the spec's custody, which tlmaccess-ca's config takes. They are
	// cacmd.CustodyTPM and cacmd.CustodyFile, which this package may not import, because they bring the TPM library into the
	// owner's binary.
	CustodyTPM  = "tpm"
	CustodyFile = "file"
)

// The refusals of [InstallCA] and [UninstallCA], besides the errors of [ownerssh.Run]. ErrCARefused is the parent of the 4 that
// tlmaccess-ca tells apart by its exit status, each of which changes nothing on the server. An error that is none of them is a
// run that may have left a CA there or taken one half away.
var (
	ErrCARefused  = errors.New("enrol: the server refused to install the CA")
	ErrCANoTPM    = fmt.Errorf("%w: it has no usable TPM for the CA's key", ErrCARefused)
	ErrCAPlatform = fmt.Errorf("%w: it is not Linux with systemd and tlmaccess-ca", ErrCARefused)
	// ErrCAUserTaken is an account that is called tlmaccess-ca and that the install did not make, which it never repairs.
	ErrCAUserTaken = fmt.Errorf("%w: it has an account called tlmaccess-ca that is not a service account", ErrCARefused)
	// ErrCAKeyLost is a server whose CA config is in place but a key of it is gone, or whose TPM was cleared, so that a new
	// key would change the CA that the policy names.
	ErrCAKeyLost = fmt.Errorf("%w: its config is in place and a key of it is gone", ErrCARefused)

	// ErrCASpec is a spec that tlmaccess-ca would refuse for its size. Nothing was sent.
	ErrCASpec = errors.New("enrol: the spec for the CA is over what tlmaccess-ca reads")
	// ErrCAAnswer is an install that ended without the 1 JSON line of the CA key and the relay key, so that nothing is published
	// from it.
	ErrCAAnswer = errors.New("enrol: the server's install did not answer with the CA key and the relay key")
)

// CASpec is what the owner's device hands `tlmaccess-ca --install` on its standard input, as the JSON that cahost.Spec reads.
// CoordinatorRoot is the root that the pin names, as [CoordinatorRoot] gives it, and is left out for a leaf pin.
type CASpec struct {
	CoordinatorURL  string           `json:"coordinator_url"`
	CoordinatorPin  string           `json:"coordinator_pin"`
	CoordinatorRoot string           `json:"coordinator_root,omitempty"`
	Tenant          string           `json:"tenant"`
	Custody         string           `json:"custody"`
	Anchor          policydoc.Anchor `json:"anchor"`
}

// CAKeys is the public half of the CA's 2 keys, as the install on the server reported them: the routine CA's key and the
// key that its relay signs with.
type CAKeys struct {
	CA, Relay ssh.PublicKey
}

// InstallCA has the server of s run `sudo -n tlmaccess-ca --install` with spec on its standard input, and returns the 2 keys
// that it answers with. A spec over what the host reads is [ErrCASpec] before ssh runs, and an exit status that [caRefusal]
// knows is that refusal. An answer that is not exactly the 2 key lines, of the types that the CA makes for spec's custody, is
// [ErrCAAnswer].
func InstallCA(ctx context.Context, s *Session, server string, spec CASpec) (CAKeys, error) {
	raw, err := json.Marshal(spec)
	if err != nil {
		return CAKeys{}, fmt.Errorf("enrol: the spec for the CA: %w", err)
	}
	if len(raw) > maxCASpec {
		return CAKeys{}, fmt.Errorf("%w: %d bytes, over %d", ErrCASpec, len(raw), maxCASpec)
	}
	out, err := s.Run(ctx, caInstallCommand, bytes.NewReader(raw), ownerssh.Limits{Deadline: caInstallDeadline, MaxStdout: maxCAAnswer, MaxStderr: maxStderr})
	if err != nil {
		return CAKeys{}, caError(caInstall, server, err)
	}
	return parseCAAnswer(out, spec.Custody)
}

// UninstallCA has the server of s run `sudo -n tlmaccess-ca --uninstall`, which removes the CA's unit, state, config and user.
// Only exit status 0 is nil, so that a removal that did not finish is never read as one that did. Running it again finishes a
// removal that stopped half way.
func UninstallCA(ctx context.Context, s *Session, server string) error {
	if _, err := s.Run(ctx, caUninstallCommand, nil, ownerssh.Limits{Deadline: caUninstallDeadline, MaxStdout: maxCAAnswer, MaxStderr: maxStderr}); err != nil {
		return caError(caUninstall, server, err)
	}
	return nil
}

// CAInstalled has the server of s run `sudo -n tlmaccess-ca --installed`, which changes nothing, and reports whether any part
// of a CA is on it: true for exit status 0 and false for [caNotInstalled]. Any other end is an error, so that only the host's
// answer of none is ever read as no CA.
func CAInstalled(ctx context.Context, s *Session, server string) (bool, error) {
	_, err := s.Run(ctx, caInstalledCommand, nil, ownerssh.Limits{Deadline: caInstalledDeadline, MaxStdout: maxCAAnswer, MaxStderr: maxStderr})
	var exit interface{ ExitCode() int }
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &exit) && exit.ExitCode() == caNotInstalled:
		return false, nil
	}
	return false, caError(caInstalled, server, err)
}

type caMode int

const (
	caInstall caMode = iota
	caUninstall
	caInstalled
)

// removalRefused is a refusal of --uninstall. It prints the sentinel's reason after its own lead, because the sentinels' texts
// say that the install was refused, and it unwraps to the sentinel.
type removalRefused struct{ kind error }

func (e removalRefused) Error() string {
	reason, _ := strings.CutPrefix(e.kind.Error(), ErrCARefused.Error())
	return "enrol: the server refused to remove the CA" + reason
}

func (e removalRefused) Unwrap() error { return e.kind }

// caError returns the refusal that the exit status of a failed [ownerssh.Run] names, with the advice for server and the run's
// own error after it, or the run's error for any other status.
func caError(mode caMode, server string, err error) error {
	var exit interface{ ExitCode() int }
	if !errors.As(err, &exit) {
		return fmt.Errorf("enrol: tlmaccess-ca did not answer: %w", err)
	}
	advice, refusal := caRefusal(mode, exit.ExitCode(), server)
	if refusal == nil {
		return fmt.Errorf("enrol: tlmaccess-ca did not finish: %w", err)
	}
	return fmt.Errorf("%w. %s. %w", refusal, advice, err)
}

// caRefusal is the 1 table of what the exit status of tlmaccess-ca means to the owner's tool, for the mode that ran: codes 3 to 6
// are those of cmd/tlmaccess-ca/main.go, and 127 is the shell's for a host with no such file. --uninstall never exits 3 or 6, and
// --installed refuses nothing, so no such status is a refusal. A status that it does not know is a nil refusal.
func caRefusal(mode caMode, status int, server string) (advice string, refusal error) {
	uninstall := mode == caUninstall
	switch {
	case mode == caInstalled:
		return "", nil
	case status == 3 && !uninstall:
		return fmt.Sprintf("Run tilism ca host %s --no-tpm to keep the CA's key in a 0600 file that only the CA's own user reads, which is not encrypted", server), ErrCANoTPM
	case status == 4 || status == 127:
		if uninstall {
			return fmt.Sprintf("Nothing was removed on %[1]s, because a CA runs only on a server that has Linux with systemd and the host release that carries tlmaccess-ca, and tilism can't remove one from any other. If your policy names %[1]s as your routine CA and you think its key was stolen, run tilism ca host on another server now, because your servers trust the old key until a new CA is published", server), removalRefused{ErrCAPlatform}
		}
		return fmt.Sprintf("A CA runs only on a server that has Linux with systemd and the host release that carries tlmaccess-ca, so upgrade %s or choose another server", server), ErrCAPlatform
	case status == 5:
		if uninstall {
			return fmt.Sprintf("Nothing was removed on %[1]s, because tilism never deletes an account that it did not make. Rename or remove that account on %[1]s, and run tilism ca uninstall %[1]s again", server), removalRefused{ErrCAUserTaken}
		}
		return fmt.Sprintf("Rename or remove that account on %s, because tilism never repairs an account that it did not make", server), ErrCAUserTaken
	case status == 6 && !uninstall:
		return fmt.Sprintf("Run tilism ca uninstall %s and then tilism ca host %s, which makes a new CA key that your policy then names", server, server), ErrCAKeyLost
	}
	return "", nil
}

// caKeyType is the type of the CA key that an install makes under custody: ECDSA P-256 in the TPM, and ed25519 in a
// file. It is "" for a custody that makes none, which no key matches.
func caKeyType(custody string) string {
	switch custody {
	case CustodyTPM:
		return ssh.KeyAlgoECDSA256
	case CustodyFile:
		return ssh.KeyAlgoED25519
	}
	return ""
}

// parseCAAnswer reads exactly 1 JSON object with the fields ca and relay, each a key line, and nothing else, so that a host
// that printed more or less is never read as the owner's CA. A server that lies can name any key of the right types, which
// only the pin it is reached by holds against.
func parseCAAnswer(out []byte, custody string) (CAKeys, error) {
	body, ok := bytes.CutSuffix(out, []byte("\n"))
	if !ok {
		return CAKeys{}, fmt.Errorf("%w: the line has no end", ErrCAAnswer)
	}
	var lines struct {
		CA    string `json:"ca"`
		Relay string `json:"relay"`
	}
	if err := localstate.DecodeJSON(body, &lines); err != nil {
		return CAKeys{}, fmt.Errorf("%w: %s", ErrCAAnswer, canon.Quote([]byte(err.Error())))
	}
	var keys CAKeys
	var err error
	if keys.CA, err = names.KeyLine(lines.CA); err != nil {
		return CAKeys{}, fmt.Errorf("%w: the CA key: %w", ErrCAAnswer, err)
	}
	if keys.Relay, err = names.KeyLine(lines.Relay); err != nil {
		return CAKeys{}, fmt.Errorf("%w: the relay key: %w", ErrCAAnswer, err)
	}
	if want := caKeyType(custody); keys.CA.Type() != want {
		return CAKeys{}, fmt.Errorf("%w: the CA key is %s, and a CA with custody %s makes %s", ErrCAAnswer, keys.CA.Type(), canon.Quote([]byte(custody)), want)
	}
	if keys.Relay.Type() != ssh.KeyAlgoED25519 {
		return CAKeys{}, fmt.Errorf("%w: the relay key is %s, and the CA makes %s", ErrCAAnswer, keys.Relay.Type(), ssh.KeyAlgoED25519)
	}
	return keys, nil
}
