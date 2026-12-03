package login

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// CertFile is the owner's login certificate in the owner state directory; [SignAndStore] is its only writer.
const CertFile = localstate.LoginCertFile

// errStateOffTheHead is an owner state that does not follow the head asked for; a caller of [SignAndStore] must rule it
// out first.
var errStateOffTheHead = errors.New("login: the owner state does not follow the policy that the login is for, so nothing was signed")

// SignAndStore signs the owner's login certificate for the verified head, keeps it in [CertFile] of dir and then the head's
// record ([localstate.LoginHeadFile]), and the caller holds the login certificate lock. Life and head are checked before any key
// is made, the gate's key must be an admin key of head, and [Check] runs before the atomic write, so no unchecked certificate is
// kept. A record that can't be written is said on a.Err and is no failure.
func SignAndStore(ctx context.Context, a keys.Admin, dir string, s keys.State, head policydoc.Doc, life time.Duration) (*ssh.Certificate, error) {
	cert, err := sign(ctx, a, dir, s, head, life)
	if err != nil {
		return nil, err
	}
	if err := store(a, dir, s, cert); err != nil {
		return nil, err
	}
	return cert, nil
}

// sign makes the certificate that [Check] accepts and writes nothing but the login key.
func sign(ctx context.Context, a keys.Admin, dir string, s keys.State, head policydoc.Doc, life time.Duration) (*ssh.Certificate, error) {
	if err := CheckLife(life); err != nil {
		return nil, err
	}
	if _, err := checkHead(head, a.Now()); err != nil {
		return nil, err
	}
	if s.Head == nil || s.Head.Version != head.Version {
		return nil, errStateOffTheHead
	}
	g, err := a.SigningGate(ctx, s)
	if err != nil {
		return nil, err
	}
	if !head.IsAdminKey(g.PublicKey()) {
		return nil, fmt.Errorf("%w: the key that signs for this device is not an admin key of the policy that you follow, so it can't sign your login", ErrInvalid)
	}
	key, err := a.LoginKey(ctx, dir, s, true)
	if err != nil {
		return nil, err
	}
	cert, err := Build(head, key, g.PublicKey(), a.Now(), life)
	if err != nil {
		return nil, err
	}
	_, _ = fmt.Fprintf(a.Err, "tilism: %s\n", g.Asking(fmt.Sprintf("your login to %d servers until %s", Servers(cert.ValidPrincipals), publish.When(Until(cert)))))
	if err := g.SignCert(cert); err != nil {
		return nil, fmt.Errorf("signing your login: %w", err)
	}
	if err := Check(head, key, cert, a.Now()); err != nil {
		return nil, fmt.Errorf("the certificate that was signed is not one that your policy allows, so it was not kept: %w", err)
	}
	return cert, nil
}

func store(a keys.Admin, dir string, s keys.State, cert *ssh.Certificate) error {
	if s.Head == nil {
		return errStateOffTheHead
	}
	if err := localstate.WriteFile(filepath.Join(dir, CertFile), ssh.MarshalAuthorizedKey(cert)); err != nil {
		return fmt.Errorf("your login was signed and checked, but it could not be saved: %w", err)
	}
	// The record only saves `ensure` a read of the head, so a write that fails is said and costs the login nothing.
	if err := localstate.WriteFile(filepath.Join(dir, localstate.LoginHeadFile), localstate.LoginHeadRecord(s.Head.Version, s.Head.Hash)); err != nil {
		_, _ = fmt.Fprintf(a.Err, "tilism: your login was signed and saved, but %s could not be written, so tilism ensure reads your policy again next time: %s\n", localstate.LoginHeadFile, names.Plain(err.Error(), 200))
	}
	return nil
}

// Until is when cert ends, for a certificate that [Build] made or [Check] accepted.
func Until(cert *ssh.Certificate) time.Time {
	return time.Unix(int64(cert.ValidBefore), 0) //nolint:gosec // G115: Build sets it from an int64, and Check refuses one with no end
}
