package enrol

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/ownerssh"
	"github.com/tilism-labs/tilism-access/internal/client/scan"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
)

var sessionLimits = ownerssh.Limits{Deadline: deadline, MaxStdout: maxKeyOutput, MaxStderr: maxStderr}

func ownerPort(t *testing.T, r rig) {
	t.Helper()
	enroltest.Write(t, r.owner.Config, strings.Replace(enroltest.Snapshot(r.owner.Config), fmt.Sprintf("Port %d", r.host.Port), "Port 1", 1))
}

// TestEverySSHLineTurnsGSSAPIKeyExchangeOff holds that an owner's config that turns Kerberos key exchange on does not reach
// ssh, which would then take the host's name from a ticket and skip the host key check. It is skipped where ssh has no such
// option.
func TestEverySSHLineTurnsGSSAPIKeyExchangeOff(t *testing.T) {
	r := newRig(t, false, "IgnoreUnknown GSSAPIKeyExchange", "GSSAPIKeyExchange yes")
	dump, err := ownerssh.Run(t.Context(), sshArgv(t.Context(), r.probeConfig(), []string{"-G"}, testTarget, ""), nil, os.Environ(), ownerssh.Limits{Deadline: deadline, MaxStdout: maxConfigDump, MaxStderr: maxStderr})
	if err != nil {
		t.Fatalf("ssh -G: %v", err)
	}
	if !strings.Contains(string(dump), "\ngssapikeyexchange ") {
		t.Skip("this ssh has no GSSAPIKeyExchange option")
	}
	if !strings.Contains(string(dump), "\ngssapikeyexchange no\n") {
		t.Errorf("an owner's config turned GSSAPIKeyExchange on, and ssh -G says:\n%s", dump)
	}
}

func TestSessionRunExitKeepsTheStatusAndThePin(t *testing.T) {
	const command = "failing"
	tests := []struct {
		name     string
		remote   string
		pin      func(t *testing.T) ssh.PublicKey
		wantErr  error
		wantExit int
	}{
		{name: "a command that fails on the pinned host", remote: command},
		{name: "no command", wantErr: ErrNoCommand},
		{
			name: "another key than the one that the host presents", remote: command, wantExit: 255,
			pin: func(t *testing.T) ssh.PublicKey { return enroltest.NewSigner(t).PublicKey() },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, false)
			r.host.Script(command, enroltest.Reply{Stderr: "why\n", Status: 3})
			pin := r.host.HostKey.PublicKey()
			if tt.pin != nil {
				pin = tt.pin(t)
			}
			s, err := OpenSession(r.probeConfig(), testTarget, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			res, err := s.RunExit(t.Context(), tt.remote, nil, sessionLimits)
			var exit *exec.ExitError
			switch {
			case tt.wantExit != 0 && (!errors.As(err, &exit) || exit.ExitCode() != tt.wantExit):
				t.Errorf("RunExit = %v, want a failed ssh that ended with %d", err, tt.wantExit)
			case tt.wantExit == 0 && !errors.Is(err, tt.wantErr):
				t.Errorf("RunExit = %v, want %v", err, tt.wantErr)
			case tt.remote == command && tt.wantExit == 0 && (res.Status != 3 || string(res.Stderr) != "why\n"):
				t.Errorf("RunExit = status %d and %q, want 3 and %q", res.Status, res.Stderr, "why\n")
			}
		})
	}
}

func TestSessionRunsPinnedToItsKey(t *testing.T) {
	tests := []struct {
		name              string
		setup             func(t *testing.T, r *rig)
		key               func(t *testing.T, r rig) ssh.PublicKey
		noKey             bool
		target            string
		remote            string
		wantOpen, wantRun error
		wantExit          int
		noConnection      bool
	}{
		{name: "the key that the host presents", remote: hostKeyCommand},
		{
			name: "an owner's config with its own IgnoreUnknown for an option of another build's ssh",
			setup: func(t *testing.T, r *rig) {
				enroltest.Write(t, r.owner.Config, enroltest.Snapshot(r.owner.Config)+"IgnoreUnknown UseKeychain\nUseKeychain yes\n")
			},
			remote: hostKeyCommand,
		},
		{
			name:   "a port that the owner's config does not have",
			setup:  func(t *testing.T, r *rig) { ownerPort(t, *r); r.port = r.host.Port },
			remote: hostKeyCommand,
		},
		{
			name:     "another key than the one that the host presents",
			key:      func(t *testing.T, _ rig) ssh.PublicKey { return enroltest.NewSigner(t).PublicKey() },
			remote:   hostKeyCommand,
			wantExit: 255,
		},
		{
			name: "another key than the pin, which a KnownHostsCommand of the owner's config lists for the host",
			setup: func(t *testing.T, r *rig) {
				listed := filepath.Join(t.TempDir(), "listed")
				enroltest.Write(t, listed, "* "+enroltest.KeyLine(r.host.HostKey.PublicKey()))
				enroltest.Write(t, r.owner.Config, enroltest.Snapshot(r.owner.Config)+"KnownHostsCommand /bin/cat "+listed+"\n")
			},
			key:      func(t *testing.T, _ rig) ssh.PublicKey { return enroltest.NewSigner(t).PublicKey() },
			remote:   hostKeyCommand,
			wantExit: 255,
		},
		{
			name:     "a key that is not ed25519",
			key:      func(t *testing.T, _ rig) ssh.PublicKey { return enroltest.NewECDSASigner(t).PublicKey() },
			wantOpen: hosts.ErrNotEd25519, noConnection: true,
		},
		{name: "no key", noKey: true, wantOpen: hosts.ErrNotEd25519, noConnection: true},
		{
			name:     "a port that no ssh connects to",
			setup:    func(_ *testing.T, r *rig) { r.port = 70000 },
			wantOpen: ErrPort, noConnection: true,
		},
		{name: "a target that ssh would read as an option", target: "-oProxyCommand=x", wantOpen: scan.ErrBadTarget, noConnection: true},
		{
			name: "a scratch directory that ssh would split into 2 files",
			setup: func(t *testing.T, r *rig) {
				r.scratch = filepath.Join(r.scratch, "a b")
				if err := os.Mkdir(r.scratch, 0o700); err != nil {
					t.Fatal(err)
				}
			},
			wantOpen: ErrScratch, noConnection: true,
		},
		{name: "no command, which ssh would answer with the host's login shell", wantRun: ErrNoCommand, noConnection: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, false)
			if tt.setup != nil {
				tt.setup(t, &r)
			}
			var key ssh.PublicKey
			switch {
			case tt.noKey:
			case tt.key != nil:
				key = tt.key(t, r)
			default:
				key = r.host.HostKey.PublicKey()
			}
			s, err := OpenSession(r.probeConfig(), cmp.Or(tt.target, testTarget), key)
			if !errors.Is(err, tt.wantOpen) {
				t.Fatalf("OpenSession = %v, want %v", err, tt.wantOpen)
			}
			if err == nil {
				out, runErr := s.Run(t.Context(), tt.remote, nil, sessionLimits)
				var exit *exec.ExitError
				switch {
				case tt.wantExit != 0 && (!errors.As(runErr, &exit) || exit.ExitCode() != tt.wantExit):
					t.Errorf("Run = %q, %v, want a failed ssh that ended with %d", out, runErr, tt.wantExit)
				case tt.wantExit == 0 && !errors.Is(runErr, tt.wantRun):
					t.Errorf("Run = %v, want %v", runErr, tt.wantRun)
				case tt.wantExit == 0 && tt.wantRun == nil && string(out) != enroltest.KeyLine(r.host.HostKey.PublicKey()):
					t.Errorf("Run printed %q, want the host's key line", out)
				}
				if err := s.Close(); err != nil {
					t.Errorf("Close = %v", err)
				}
			}
			if left, err := os.ReadDir(r.scratch); err != nil || len(left) != 0 {
				t.Errorf("the session left %d entries in its scratch directory, read with %v", len(left), err)
			}
			for i, c := range r.host.Seen() {
				if tt.noConnection {
					t.Fatalf("the host was connected to, and ran %q", c.Command)
				}
				if tt.wantExit != 0 && c.Command != "" {
					t.Errorf("connection %d ran %q on a host that is not the pin", i, c.Command)
				}
			}
		})
	}
}
