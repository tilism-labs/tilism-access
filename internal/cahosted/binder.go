package cahosted

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/ca"
	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/hostedca"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Binder answers the coordinator's bind jobs of the vendor tenant: for each it makes a new key into the tenant's pending
// slot ([Store.Bind]) and signs the binding with that key and then with the vendor relay key. It implements [ca.Binder].
type Binder struct {
	store *Store
	relay ssh.Signer
	obs   Observer
}

var _ ca.Binder = (*Binder)(nil)

// NewBinder is the binder of store, which signs its second signature with relay, the vendor relay key.
func NewBinder(store *Store, relay ssh.Signer, obs Observer) *Binder {
	return &Binder{store: store, relay: relay, obs: obsOr(obs)}
}

// Bind answers job at now. A job that the hosted CA refuses is [ca.ErrBindRefused]: a bad anchor, the vendor tenant, an
// anchor that holds the vendor relay key, or a bind that [ErrFull] or the bounds of [Store.Bind] hold back. A nonce that is
// not [hostedca.NonceLen] bytes is refused here too, because the owner's device holds the binding to it.
func (b *Binder) Bind(_ context.Context, job *cav1.BindJob, now time.Time) (*commonv1.Entry, error) {
	anchor := policydoc.Anchor{Keys: job.GetAdminKeys(), Threshold: int(job.GetThreshold())}
	nonce := job.GetNonce()
	if len(nonce) != hostedca.NonceLen || job.GetTenant() == cav1.VendorTenant || b.holdsRelayKey(anchor) {
		b.obs.Bound(true)
		return nil, fmt.Errorf("%w: the nonce or the anchor is not one a binding can carry", ca.ErrBindRefused)
	}
	key, err := b.store.Bind(job.GetTenant(), anchor, now)
	switch {
	case errors.Is(err, ErrFull) || isRefusal(err):
		b.obs.Bound(true)
		return nil, fmt.Errorf("%w: %w", ca.ErrBindRefused, err)
	case err != nil:
		return nil, err
	}
	entry, err := b.sign(job, key, [hostedca.NonceLen]byte(nonce))
	if err != nil {
		return nil, err
	}
	b.obs.Bound(false)
	return entry, nil
}

// isRefusal reports whether err is a refusal of the anchor or the tenant, which are the job's fault, and not of the disk.
func isRefusal(err error) bool {
	for _, s := range []error{policydoc.ErrInvalid, policydoc.ErrKey, policydoc.ErrLimit, policydoc.ErrQuorum} {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

// holdsRelayKey reports whether an admin key of anchor is the vendor relay key, which the binding refuses as a key that
// appears twice.
func (b *Binder) holdsRelayKey(anchor policydoc.Anchor) bool {
	id := sshsig.SecretID(b.relay.PublicKey())
	for _, line := range anchor.Keys {
		if k, err := names.KeyLine(line); err == nil && sshsig.SecretID(k) == id {
			return true
		}
	}
	return false
}

// sign signs the binding of key for job with key first and the vendor relay key second, in [hostedca.Namespace].
// [hostedca.Encode] reads the binding back as a device would, so that no binding that a device refuses is signed.
func (b *Binder) sign(job *cav1.BindJob, key PendingKey, nonce [hostedca.NonceLen]byte) (*commonv1.Entry, error) {
	raw, err := hostedca.Encode(hostedca.Binding{
		AdminKeys:      canon.NewList(job.GetAdminKeys()...),
		AdminThreshold: uint64(job.GetThreshold()),
		Nonce:          hostedca.NonceText(nonce),
		RelayKey:       keyLine(b.relay.PublicKey()),
		RoutineCA:      keyLine(key.Signer.PublicKey()),
		Tenant:         job.GetTenant(),
	})
	if err != nil {
		return nil, fmt.Errorf("cahosted: the binding: %w", err)
	}
	own, err := sshsig.Sign(key.Signer, hostedca.Namespace, raw)
	if err != nil {
		return nil, fmt.Errorf("cahosted: sign with the new key: %w", err)
	}
	vendor, err := sshsig.Sign(b.relay, hostedca.Namespace, raw)
	if err != nil {
		return nil, fmt.Errorf("cahosted: sign with the vendor relay key: %w", err)
	}
	return &commonv1.Entry{Object: raw, Sigs: [][]byte{own, vendor}}, nil
}

func keyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
