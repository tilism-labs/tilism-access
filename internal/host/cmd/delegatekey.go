//go:build unix

package cmd

import (
	"context"
	"errors"
	"flag"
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

var errRolledBackRotation = errors.New("this server is rolled back, so it makes no delegate key until enroll runs again")

// newDelegateKey writes the key set once, before it answers, so that the answer never names a key that was not written.
// Each refusal leaves the set as it was.
func newDelegateKey(ctx context.Context, e Env, args []string) error {
	fs := flag.NewFlagSet("new-delegate-key", flag.ContinueOnError)
	if err := flags(fs, args); err != nil {
		return err
	}
	h, err := openHost(ctx, e)
	if err != nil {
		return err
	}
	defer h.close()
	unlock, err := h.store.Lock(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	if _, err := h.store.Enrolment(ctx); err != nil {
		return err
	}
	switch off, err := h.store.RolledBack(ctx); {
	case err != nil:
		return err
	case off:
		return errRolledBackRotation
	}
	facts, err := e.Facts()
	if err != nil {
		return err
	}
	hostPub, err := sshdHostKey(facts.HostPub)
	if err != nil {
		return err
	}
	judged, err := facts.Enrol(ctx, e.SudoUser)
	if err != nil {
		return err
	}
	reportSigner, err := loadReportKey(e.Paths.Etc)
	if err != nil {
		return fmt.Errorf("the report key: %w", err)
	}
	held, _, err := h.store.DelegateKeys(ctx)
	if err != nil {
		return err
	}
	named, err := h.store.NamedDelegateKeys(ctx, held)
	if err != nil {
		return err
	}
	set, key, err := delegatekey.Rotate(ctx, h.e.TPM, held, named, h.e.Clock())
	switch {
	case errors.Is(err, tpmkey.ErrNoTPM):
		return fmt.Errorf("this server has no TPM, so it can't hold a delegate key: %w", err)
	case err != nil:
		return fmt.Errorf("the TPM failed, or the server holds no room for a delegate key: %w", err)
	}
	issuer, err := h.ekIssuer()
	if err != nil {
		return err
	}
	if err := h.store.SetDelegateKeys(ctx, set); err != nil {
		return err
	}
	return answerEnrolled(e, judged, hostanchor.Enrolled{HostPub: hostPub, ReportPub: reportSigner.PublicKey(), DelegatePub: key,
		CA: h.caRecord(ctx).Pair, EKIssuer: issuer})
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
		note(h.e, "this TPM holds no endorsement key certificate, so Tilism Access will not delegate to this server")
		return "", nil
	case errors.Is(err, tpmkey.ErrEKCertificate):
		note(h.e, "%v, so Tilism Access will not delegate to this server", err)
		return "", nil
	case err != nil:
		return "", fmt.Errorf("the TPM failed, and enrol needs it to read the issuer of its endorsement key certificate: %w", err)
	case !hostanchor.ValidIssuer(issuer):
		note(h.e, "the issuer of this TPM's endorsement key certificate is not printable ASCII of 1 to %d bytes, so Tilism Access will not delegate to this server", hostanchor.MaxIssuer)
		return "", nil
	}
	return issuer, nil
}
