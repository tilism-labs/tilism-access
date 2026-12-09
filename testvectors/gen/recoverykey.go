package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/testvectors"
)

const (
	recoveryFamily = "recoverykey"
	// recoveryPassphrase is the passphrase of every encrypted case. It is test data, and the manifest records it.
	recoveryPassphrase = "testvectors-recoverykey"
	recoveryLabel      = "recovery"
	recoveryRounds     = "100"
)

type recoveryRow struct {
	id         string
	keyArgs    []string
	passphrase string
	reason     string
}

var recoveryRows = []recoveryRow{
	{id: "recoverykey-accept-p384", keyArgs: []string{"-t", "ecdsa", "-b", "384"}, passphrase: recoveryPassphrase},
	{id: "recoverykey-accept-p256", keyArgs: []string{"-t", "ecdsa", "-b", "256"}, passphrase: recoveryPassphrase},
	{id: "recoverykey-refuse-ed25519", keyArgs: []string{"-t", "ed25519"}, passphrase: recoveryPassphrase, reason: "Type"},
	{id: "recoverykey-refuse-unencrypted", keyArgs: []string{"-t", "ecdsa", "-b", "384"}, reason: "Unencrypted"},
}

// recoverykey makes each key with ssh-keygen and a random salt, so a case keeps the files that it was made with.
func (g *gen) recoverykey(ctx context.Context) ([]*rec, error) {
	recs, err := g.existing(recoveryFamily)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, r := range recs {
		have[r.id] = true
	}
	var missing []recoveryRow
	for _, row := range recoveryRows {
		if !have[row.id] {
			missing = append(missing, row)
		}
	}
	if len(missing) == 0 {
		return recs, nil
	}
	v, err := g.ciVersion(recoveryFamily)
	if err != nil {
		return nil, err
	}
	var (
		mu    sync.Mutex
		added []*rec
		tasks []func(context.Context) error
	)
	for _, row := range missing {
		tasks = append(tasks, func(ctx context.Context) error {
			r, key, pub, err := g.recoveryKey(ctx, v, row)
			if err != nil {
				return fmt.Errorf("case %s: %w", row.id, err)
			}
			mu.Lock()
			defer mu.Unlock()
			added = append(added, r)
			g.writes[recoveryFamily+"/"+r.files["key"]] = key
			g.writes[recoveryFamily+"/"+r.files["pub"]] = pub
			return nil
		})
	}
	if err := g.each(ctx, tasks); err != nil {
		return nil, err
	}
	return append(recs, added...), nil
}

func (g *gen) recoveryKey(ctx context.Context, v testvectors.Version, row recoveryRow) (r *rec, key, pub []byte, err error) {
	work, err := g.stage(nil, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	args := append([]string{"ssh-keygen", "-q"}, row.keyArgs...)
	args = append(args, "-a", recoveryRounds, "-N", row.passphrase, "-C", recoveryLabel, "-f", "key")
	res, err := g.compose.run(ctx, v.Service, work, nil, args...)
	if err != nil {
		return nil, nil, nil, err
	}
	if res.exit != 0 {
		return nil, nil, nil, fmt.Errorf("ssh-keygen on %s: exit %d: %s", v.ID, res.exit, strings.TrimSpace(string(res.stderr)))
	}
	if key, err = os.ReadFile(filepath.Join(work, "key")); err != nil { //nolint:gosec // G304: a file in the directory this run made
		return nil, nil, nil, err
	}
	if pub, err = os.ReadFile(filepath.Join(work, "key.pub")); err != nil { //nolint:gosec // G304: as above
		return nil, nil, nil, err
	}
	r = &rec{id: row.id, source: testvectors.SourceSSHKeygen, want: testvectors.Refuse, reason: row.reason, passphrase: row.passphrase,
		files: map[string]string{"key": "key/" + row.id, "pub": "key/" + row.id + ".pub"}, openssh: map[string]string{}}
	if row.reason == "" {
		k, _, _, _, err := ssh.ParseAuthorizedKey(pub)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("public file: %w", err)
		}
		r.want, r.publicKey = testvectors.Accept, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	return r, key, pub, nil
}
