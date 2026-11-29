//go:build unix

package state

import (
	"context"

	"github.com/tilism-labs/tilism-access/internal/host/report"
)

// loginsName is the login step's state (report.LoginState). No file of the first document makes it, so a host without
// it has run no login step yet.
const loginsName = "logins.json"

var _ report.LoginStore = (*Store)(nil)

// LoginState is state/logins.json, and false for a host that has none. A file that does not decode is [ErrDamaged].
func (s *Store) LoginState(ctx context.Context) (report.LoginState, bool, error) {
	return read(ctx, s, loginsName, report.DecodeLoginState)
}

func (s *Store) DropLoginState(ctx context.Context) error { return s.remove(ctx, loginsName) }

func (s *Store) SetLoginState(ctx context.Context, st report.LoginState) error {
	b, err := report.EncodeLoginState(st)
	return s.put(ctx, loginsName, b, err)
}
