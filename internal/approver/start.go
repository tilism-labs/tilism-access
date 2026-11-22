package approver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	coordclient "github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	approverv1 "github.com/tilism-labs/tilism-access/pkg/proto/approver/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/approver/v1/approverv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// scratchName is the verifier's working directory inside the state directory, which the start has judged, so that the
// verifier's own check of its ancestors has an owner's directory to stop at.
const scratchName = "scratch"

// Run starts the approver that cfg describes and serves until ctx ends, which is a clean stop (nil). It returns the start's refusal, an
// [approvaljournal.ErrJournal] after which the approver must not run, or the delegation's absence at the first pass.
func Run(ctx context.Context, cfg Config, log *slog.Logger) error {
	poll, err := cfg.poll()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	a, err := start(ctx, cfg, log, time.Now)
	if err != nil {
		return err
	}
	return errors.Join(newLoop(a.Pass, poll, time.Now, log).run(ctx), a.state.Close())
}

// start makes the approver from cfg and refuses at the first key or state directory that [openTrusted] refuses, encrypted
// key, section its constructor refuses, failed ssh-keygen probe, state directory held by another approver ([ErrLocked]) or
// with no anchor, or unverified policy head. The state is opened last, so that a refusal before it leaves no lock held.
func start(ctx context.Context, cfg Config, log *slog.Logger, now func() time.Time) (*Approver, error) {
	key, err := loadKey(ctx, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	dir, err := openTrusted(cfg.StateDir, stateTrust)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	if err := dir.Close(); err != nil {
		return nil, err
	}
	service, err := svc.New(cfg.CoordinatorURL, cfg.CoordinatorPin, cfg.CoordinatorRoot, "")
	if err != nil {
		return nil, fmt.Errorf("%w: coordinator: %w", ErrConfig, err)
	}
	remote, err := dialCoordinator(service, cfg.Tenant, key, now)
	if err != nil {
		return nil, fmt.Errorf("%w: coordinator: %w", ErrConfig, err)
	}
	checks, ci, err := buildChecks(ctx, cfg)
	if err != nil {
		return nil, err
	}
	verifier, err := openVerifier(ctx, cfg.StateDir)
	if err != nil {
		return nil, err
	}
	state, err := Open(ctx, cfg.StateDir, verifier, remote.fetch, now())
	if err != nil {
		return nil, err
	}
	a, err := New(state, cfg.Tenant, key, remote, checks, ci, log)
	if err != nil {
		return nil, errors.Join(err, state.Close())
	}
	return a, nil
}

// errEncryptedKey is a key file that asks for a passphrase, which a daemon must never wait for: [signer.Load] would
// prompt on the terminal or run $SSH_ASKPASS.
var errEncryptedKey = errors.New("approver: the key file is encrypted, and the approver never asks for a passphrase")

// loadKey is the delegate's signer from the key file that [keyTrust] judged, checked for a passphrase before [signer.Load]
// can ask for one. The signer is given the name of the file that was opened and judged, which no rename can point at another
// file.
func loadKey(ctx context.Context, path string) (ssh.Signer, error) {
	f, err := openTrusted(path, keyTrust)
	if err != nil {
		return nil, err
	}
	s, err := loadJudgedKey(ctx, f)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("key_file %s: %w", path, err)
	}
	return s, nil
}

func loadJudgedKey(ctx context.Context, f *os.File) (ssh.Signer, error) {
	raw, err := keys.ReadKeyFile(f)
	if err != nil {
		return nil, err
	}
	if _, err := ssh.ParseRawPrivateKey(raw); errors.As(err, new(*ssh.PassphraseMissingError)) {
		return nil, errEncryptedKey
	}
	return signer.Load(ctx, signer.Config{Kind: signer.KindFile, Path: fmt.Sprintf("/dev/fd/%d", f.Fd())})
}

// buildChecks makes the owner's checks from cfg. The CI token is not a [Check], so it is returned apart.
func buildChecks(ctx context.Context, cfg Config) ([]Check, *CIToken, error) {
	rules, err := NewRules(cfg.Rules)
	if err != nil {
		return nil, nil, err
	}
	checks := []Check{rules}
	if cfg.WindowHours != "" {
		w, err := NewTimeWindow(cfg.WindowHours)
		if err != nil {
			return nil, nil, err
		}
		checks = append(checks, w)
	}
	if cfg.CITokensFile == "" {
		return checks, nil, nil
	}
	ci, err := NewCIToken(ctx, cfg.CITokensFile)
	if err != nil {
		return nil, nil, err
	}
	return checks, ci, nil
}

func openVerifier(ctx context.Context, stateDir string) (*sshsig.OpenSSHVerifier, error) {
	v, err := daemon.OpenVerifier(ctx, filepath.Join(stateDir, scratchName))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return v, nil
}

// remote is the coordinator's ApproverService as the approver uses it. It has procedures of both token kinds, so it holds
// 1 client for each: reads carry a read token, and Approve carries a call token over its body.
type remote struct {
	read, call approverv1connect.ApproverServiceClient
}

var _ Coordinator = remote{}

func dialCoordinator(service *svc.Service, tenant string, key ssh.Signer, now func() time.Time) (remote, error) {
	reads, err := coordclient.NewClient(service, tenant, readauth.Header, func(aud, proc string, _ []byte) (string, error) {
		return readauth.Make(key, aud, proc, now())
	})
	if err != nil {
		return remote{}, err
	}
	calls, err := coordclient.NewClient(service, tenant, readauth.CallHeader, func(aud, proc string, body []byte) (string, error) {
		return readauth.MakeCall(key, aud, proc, body, now())
	})
	if err != nil {
		return remote{}, err
	}
	return remote{read: approverv1connect.NewApproverServiceClient(reads), call: approverv1connect.NewApproverServiceClient(calls)}, nil
}

func (r remote) ListPending(ctx context.Context, req *approverv1.ListPendingRequest) (*approverv1.ListPendingResponse, error) {
	return r.read.ListPending(ctx, req)
}

func (r remote) Approve(ctx context.Context, req *approverv1.ApproveRequest) (*approverv1.ApproveResponse, error) {
	return r.call.Approve(ctx, req)
}

// fetch is the follower's [policydoc.Fetch]. A reply with no document is an error, because it can answer only a request that
// has an if_not, which this one has not.
func (r remote) fetch(ctx context.Context, version uint64) (policydoc.Signed, bool, error) {
	resp, err := call(ctx, "get policy", func(ctx context.Context) (*approverv1.ApproverServiceGetPolicyResponse, error) {
		return r.read.GetPolicy(ctx, &approverv1.ApproverServiceGetPolicyRequest{Version: &version})
	})
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return policydoc.Signed{}, false, nil
	case err != nil:
		return policydoc.Signed{}, false, err
	case resp.GetPolicy() == nil:
		return policydoc.Signed{}, false, fmt.Errorf("approver: get policy: %w", errMalformed)
	}
	return policydoc.Signed{Doc: resp.GetPolicy().GetObject(), Sigs: resp.GetPolicy().GetSigs()}, true, nil
}
