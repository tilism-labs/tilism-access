package publish

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	signinStopSent        = "request-sent"
	signinStopAlreadyOpen = "already-open"
)

var (
	// errConfirmedOtherTenant refuses a --confirm-tenant other than the tenant that the redeem kept, so that an app whose
	// view is stale can't join another account. It sends nothing and keeps the handle file.
	errConfirmedOtherTenant = fmt.Errorf("%w: --confirm-tenant is not the tenant of the account that the sign-in found, so nothing was sent. Pass the tenant of the document that the finish printed", machine.ErrUsage)
	errAlreadyOpen          = errors.New("an earlier request to join from this sign-in is still open, so nothing was sent. A Reject on one of your devices, or 600 seconds after that request was made, ends it")
)

// confirmSigninJoin refuses a T other than the handle's tenant before anything is removed. It removes the handle file before
// it sends anything, so the handle is sent once, and records the request with N before it is sent, so that a later run reads
// its answer. `already_exists` is the stop `already-open`.
func (p Publisher) confirmSigninJoin(ctx context.Context, in machine.SetupInput) error {
	lock, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	owner := in.Paths.Owner
	h, found, err := takeSigninJoinHandle(owner, in.Confirmed.Tenant)
	switch {
	case err != nil:
		return err
	case !found || !p.Admin.Now().Before(time.Unix(h.Expires, 0)):
		return p.signinJoinStop(nil, signinStopExpired, errStartAgain)
	}
	rec, err := p.signedSigninJoin(ctx, owner, h)
	if err != nil {
		return err
	}
	if err := join.WriteSigninJoin(owner, rec); err != nil {
		return err
	}
	return p.sendSigninJoin(ctx, rec, h.Handle)
}

// takeSigninJoinHandle reads the handle file in the owner state directory owner, holds its tenant to confirmed, and removes it,
// so that the handle is sent at most once. found is false when there is none; a tenant other than confirmed leaves the file.
func takeSigninJoinHandle(owner, confirmed string) (h signinJoinHandle, found bool, err error) {
	path := filepath.Join(owner, localstate.SigninJoinHandleFile)
	f, err := localstate.OpenPrivateFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return signinJoinHandle{}, false, nil
	case err != nil:
		return signinJoinHandle{}, false, err
	}
	defer func() { _ = f.Close() }()
	if err := decodeStrict(io.LimitReader(f, maxSigninJoinFile), &h); err != nil || h.V != 1 || !names.ValidTenant(h.Tenant) {
		return signinJoinHandle{}, false, fmt.Errorf("the sign-in join's handle file %s is not one that tilism init --join-signin --finish wrote. Move it away", path)
	}
	if confirmed != h.Tenant {
		return signinJoinHandle{}, false, errConfirmedOtherTenant
	}
	if err := os.Remove(path); err != nil {
		return signinJoinHandle{}, false, fmt.Errorf("the sign-in join's handle file could not be removed, so nothing was sent: %w", err)
	}
	return h, true, nil
}

// signedSigninJoin takes the seal key from the admin key's signer's answer to `seal-pub`, or the state's for a signer that
// answers `unknown command`. The admin key signs the request in [agentdoc.NamespaceJoinRequest] through the gate, the owner's 1
// approval in the app.
func (p Publisher) signedSigninJoin(ctx context.Context, owner string, h signinJoinHandle) (join.SigninJoinRecord, error) {
	s, err := keys.Load(owner)
	if err != nil {
		return join.SigninJoinRecord{}, err
	}
	i := slices.IndexFunc(s.Keys, func(k keys.Key) bool { return k.Label == h.Label })
	if i < 0 {
		return join.SigninJoinRecord{}, errors.New("the owner state holds no admin key of the label that the begin saved, so nothing was sent. Start the sign-in again")
	}
	key := s.Keys[i]
	g, err := p.Admin.SigningGate(ctx, s)
	if err != nil {
		return join.SigninJoinRecord{}, err
	}
	readKey, err := names.KeyLine(s.ReadKey)
	if err != nil {
		return join.SigninJoinRecord{}, fmt.Errorf("the owner state holds no read key for this join: %w", err)
	}
	seal, err := g.SealPub()
	switch {
	case errors.Is(err, signer.ErrSealPubUnsupported):
		seal = s.SealKey
	case err != nil:
		return join.SigninJoinRecord{}, fmt.Errorf("the signer did not answer with its seal key, so no join request was made: %w", err)
	}
	rec, err := join.NewSigninJoin(join.DeviceKeys{Key: g.PublicKey(), ReadKey: readKey, Kind: key.Kind, SealKey: seal}, h.Label, h.Tenant, h.HeadVersion, h.HeadHash, p.Admin.Now(), rand.Reader)
	if err != nil {
		return join.SigninJoinRecord{}, err
	}
	if err := g.Register(agentdoc.NamespaceJoinRequest, rec.Request); err != nil {
		return join.SigninJoinRecord{}, err
	}
	if rec.Sig, err = sshsig.Sign(g, agentdoc.NamespaceJoinRequest, rec.Request); err != nil {
		return join.SigninJoinRecord{}, fmt.Errorf("the admin key did not sign the join request, so it was not sent: %w", err)
	}
	rec.URL, rec.Pin = h.URL, h.Pin
	return rec, nil
}

func (p Publisher) sendSigninJoin(ctx context.Context, rec join.SigninJoinRecord, handle string) error {
	service, err := signinJoinService(rec.URL, rec.Pin)
	if err != nil {
		return err
	}
	resp, err := coordinator.CreateJoinRequest(ctx, service, handle, &ownerv1.CreateJoinRequestRequest{Request: &commonv1.Signed{Payload: rec.Request, Sig: rec.Sig}})
	switch {
	case connect.CodeOf(err) == connect.CodeAlreadyExists:
		return p.signinJoinStop(nil, signinStopAlreadyOpen, errAlreadyOpen)
	case coordinator.Unauthenticated(err):
		return p.signinJoinStop(nil, signinStopExpired, errStartAgain)
	case err != nil:
		return fmt.Errorf("the join request may not have reached the coordination service (%w). Run tilism init --join-signin --finish --json, which reads whether the service holds it", err)
	case resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
		return fmt.Errorf("the coordination service refused this device's join request (%s), so nothing was sent. Start the sign-in again", resp.GetRefusal())
	}
	return p.signinJoinStop(nil, signinStopSent, nil)
}
