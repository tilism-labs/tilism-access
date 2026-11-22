package publish

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// SetupRoot is `tilism host setup-root NAME`: it adds the owner grant `{who: owner, as: ACCOUNT, on: NAME}`, ACCOUNT being the
// server's root_account or root, and publishes it through [Publisher.Publish], restoring policy.yaml when nothing was published.
// Every refusal comes before policy.yaml is touched. A signed pair that waits and a run with no terminal are refused, because
// either would leave the grant unpublished.
func (p Publisher) SetupRoot(ctx context.Context, name string) error {
	if !names.ValidLowerHost(name) {
		return &UsageError{fmt.Errorf("%s is not a host name in lower case", canon.Quote([]byte(name)))}
	}
	paths, _, err := p.Admin.Owner()
	if err != nil {
		return err
	}
	file := filepath.Join(paths.Owner, policy.FileName)
	data, err := policy.ReadFile(file)
	if err != nil {
		return fmt.Errorf("reading %s: %w", policy.FileName, err)
	}
	account, err := rootLogin(data, name)
	if err != nil {
		return err
	}
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return err
	}
	if _, held := store[name]; !held {
		return fmt.Errorf("this device holds no record of host %s, so it is not enrolled here. Run tilism host add %s, and nothing was changed", name, name)
	}
	head, err := p.StoredHead(ctx, paths)
	if err != nil {
		return fmt.Errorf("the policy that this device last stored can't be read, so nothing was changed. Run tilism login: %w", err)
	}
	login := account + "@" + name
	if slices.Contains(policydoc.OwnerLogins(head.Doc()), login) {
		say(p.Admin.Out, "The published policy already holds %s. Nothing was changed.\n", login)
		return nil
	}
	switch waits, err := localstate.PendingPublishExists(paths.Owner); {
	case err != nil:
		return err
	case waits:
		return fmt.Errorf("a signed policy waits in %s, for the coordination service or for more of your admin keys, so nothing was changed. Run tilism publish to send it, or tilism change cancel to drop it, and then run tilism host setup-root %s", filepath.Join(paths.Owner, localstate.PendingPublishFile), name)
	}
	if err := p.needTerminal("host setup-root publishes the policy that gives you the root login", "tilism host setup-root "+name); err != nil {
		return err
	}
	add := func(old []byte) ([]byte, error) {
		// The wrapper reads the file again, and an edit of it in between shows in the diff that the owner confirms, so the
		// account that the head was asked about is the one that is written.
		next, err := policy.AddOwnerGrant(old, account, name)
		if err != nil {
			return nil, err
		}
		say(p.Admin.Out, "This lets you log in as %s on %s, which reaches root there. It takes effect when %s applies the new policy.\n", account, name, name)
		return next, nil
	}
	words := editWords{lead: fmt.Sprintf("%s is not set up for your root login yet", name), kept: "keeps the grant for it", change: "The grant"}
	if err := p.withPolicyEdit(ctx, paths, add, p.Publish, words); err != nil {
		return err
	}
	say(p.Admin.Out, "%s takes your root login once it applies the policy. Run tilism login next, which signs you in with it.\n", name)
	return nil
}

func rootLogin(data []byte, name string) (string, error) {
	host, named, err := fileHost(data, name)
	switch {
	case err != nil:
		return "", err
	case !named:
		return "", fmt.Errorf("%s names no host %s, so there is no login to set up. Run tilism host add %s --target USER@HOST", policy.FileName, name, name)
	}
	return cmp.Or(host.RootAccount, names.RootAccount), nil
}
