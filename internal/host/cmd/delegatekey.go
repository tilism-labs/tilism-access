//go:build unix

package cmd

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/delegatekey"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
)

// delegateKey writes a new TPM key as pending before it returns, so that an enrol that stops later is repeated with the
// same key. A host that holds keys and has lost its TPM, or whose TPM fails, is an error, so enrol never takes a broken
// or missing chip for none.
func (h *host) delegateKey(ctx context.Context) (key ssh.PublicKey, issuer string, err error) {
	held, _, err := h.store.DelegateKeys(ctx)
	if err != nil {
		return nil, "", err
	}
	set, key, replaced, err := delegatekey.Ensure(ctx, h.e.TPM, held, h.e.Clock())
	switch {
	case errors.Is(err, tpmkey.ErrNoTPM) && len(held.Keys) == 0:
		note(h.e, "this server has no TPM at %s, so it gets no delegate key, and the owner approves its agents' requests", tpmkey.Device)
		return nil, "", nil
	case errors.Is(err, tpmkey.ErrNoTPM):
		return nil, "", fmt.Errorf("this server holds delegate keys in state/delegate-keys.json and has no TPM at %s to load them: %w", tpmkey.Device, err)
	case errors.Is(err, delegatekey.ErrDamaged):
		return nil, "", err
	case err != nil:
		return nil, "", fmt.Errorf("the TPM failed, and enrol needs it to make this server's delegate key: %w", err)
	}
	if err := h.store.SetDelegateKeys(ctx, set); err != nil {
		return nil, "", err
	}
	if replaced {
		note(h.e, "the TPM refused this server's earlier delegate key, which a TPM clear or a change of TPM does, so enrol made a new one and delegate_pub differs from the one it printed before")
	}
	issuer, err = h.ekIssuer()
	return key, issuer, err
}

// ekIssuer is "" with a note when the TPM holds no certificate or its issuer fails [hostanchor.ValidIssuer], so that an
// issuer that the client would refuse never fails the enrol. A TPM that refuses the read is an error.
func (h *host) ekIssuer() (string, error) {
	der, err := h.e.TPM.EKCertificate()
	var issuer string
	if err == nil {
		issuer, err = tpmkey.EKIssuer(der)
	}
	switch {
	case errors.Is(err, tpmkey.ErrNoEKCertificate):
		note(h.e, "this TPM holds no endorsement key certificate, so tilism will not delegate to this server")
		return "", nil
	case errors.Is(err, tpmkey.ErrEKCertificate):
		note(h.e, "%v, so tilism will not delegate to this server", err)
		return "", nil
	case err != nil:
		return "", fmt.Errorf("the TPM failed, and enrol needs it to read the issuer of its endorsement key certificate: %w", err)
	case !hostanchor.ValidIssuer(issuer):
		note(h.e, "the issuer of this TPM's endorsement key certificate is not printable ASCII of 1 to %d bytes, so tilism will not delegate to this server", hostanchor.MaxIssuer)
		return "", nil
	}
	return issuer, nil
}
