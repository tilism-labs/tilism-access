package accounts

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

// RootAccountRefusal is what plan would refuse of name as the root account of a document on this host of family, or nil
// when apply would make or adopt the account. Enrol asks it before the owner's policy names the account, so that a refused
// account is found before the owner approves it.
func (e Env) RootAccountRefusal(ctx context.Context, family rootgroups.Family, name string) error {
	ctx, e, stop := e.endOnDeadline(ctx)
	defer stop()
	w := Want{Family: family, RootAccount: name}
	c, err := e.read(ctx, w, Record{})
	if err != nil {
		return err
	}
	return errors.Join(w.judge(c, name).errs...)
}
