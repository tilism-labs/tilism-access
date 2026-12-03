package localstate

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// The files that the agent's commands keep in the agent directory. Each name that goes into a file name is held to its
// grammar by the function that joins it, so no caller can build a path from a name that holds a separator or a dot-dot.
const (
	// AgentPubFile is the public half of the agent's key, which the agent's ssh config names as its IdentityFile. The private
	// half is never in a file of this name.
	AgentPubFile = "ssh/id.pub"
	// EnsureFailedFile is the note that `ensure` leaves when it could not renew a certificate, below the agent directory.
	EnsureFailedFile = "ensure-failed"

	requestsDir = "requests"
	routineDir  = "routine"
	approvedDir = "approved"
)

// RequestFile is the file that keeps the request with the ID id, the 32 lower-case hex digits that follow `r-`, until it has
// been sent: dir/requests/ID.json.
func RequestFile(dir, id string) (string, error) {
	if !names.ValidHex16(id) {
		return "", badName("a request ID", id)
	}
	return filepath.Join(dir, requestsDir, id+".json"), nil
}

// RoutineCertFile is the routine certificate of the alias ROLE.HOST, which `ensure` writes and the agent's ssh config names as
// its CertificateFile: dir/routine/ALIAS-cert.pub.
func RoutineCertFile(dir, alias string) (string, error) {
	return aliasFile(dir, alias, "-cert.pub")
}

// RoutineAskFile is the signed ask that `ensure` keeps for the alias ROLE.HOST until the CA has answered it:
// dir/routine/ALIAS-ask.json.
func RoutineAskFile(dir, alias string) (string, error) {
	return aliasFile(dir, alias, "-ask.json")
}

// ApprovedCertFile is the certificate that the owner approved for the agent's login as account on host:
// dir/approved/ACCOUNT@HOST-cert.pub. The account may be root, since an approval is how the agent gets root.
func ApprovedCertFile(dir, account, host string) (string, error) {
	principal := account + "@" + host
	if _, ok := names.SplitPrincipal(principal); !ok {
		return "", badName("an account and a host", principal)
	}
	return filepath.Join(dir, approvedDir, principal+approvedSuffix), nil
}

const approvedSuffix = "-cert.pub"

// maxApprovedEntries bounds how many names of approved/ are read. A directory with more was filled by something other than
// `wait`.
const maxApprovedEntries = 256

// ApprovedCert is a file of approved/ that [ApprovedCertFile] could have made: the certificate for Account on Host, at Path.
type ApprovedCert struct{ Account, Host, Path string }

// ListApprovedCerts lists the approved certificates that dir keeps, leaving out any name that [ApprovedCertFile] would not make
// and anything that is not a regular file, so that no caller reads or removes a path that this package did not name. A
// directory with more than [maxApprovedEntries] names is an error.
func ListApprovedCerts(dir string) ([]ApprovedCert, error) {
	approved := filepath.Join(dir, approvedDir)
	f, err := os.Open(approved) //nolint:gosec // G304: the approved directory of the agent directory, whose parent is private
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("localstate: %w", err)
	}
	entries, err := f.ReadDir(maxApprovedEntries + 1)
	if errors.Is(err, io.EOF) { // ReadDir with a count answers an empty directory with EOF
		err = nil
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("localstate: %w", err)
	}
	if len(entries) > maxApprovedEntries {
		return nil, fmt.Errorf("localstate: %s holds more than %d entries, which no run of Tilism Access leaves. Remove the ones that are not approved certificates", approved, maxApprovedEntries)
	}
	var out []ApprovedCert
	for _, e := range entries {
		principal, ok := strings.CutSuffix(e.Name(), approvedSuffix)
		account, host, _ := strings.Cut(principal, "@")
		if !ok || !e.Type().IsRegular() {
			continue
		}
		if path, err := ApprovedCertFile(dir, account, host); err == nil && filepath.Base(path) == e.Name() {
			out = append(out, ApprovedCert{Account: account, Host: host, Path: path})
		}
	}
	slices.SortFunc(out, func(a, b ApprovedCert) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

func aliasFile(dir, alias, suffix string) (string, error) {
	if !names.ValidLowerHost(alias) {
		return "", badName("a routine alias", alias)
	}
	return filepath.Join(dir, routineDir, alias+suffix), nil
}

func badName(what, got string) error {
	return fmt.Errorf("localstate: %s is not %s of the agent directory", canon.Quote([]byte(got)), what)
}
