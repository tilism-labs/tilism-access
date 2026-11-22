package agentdir

import (
	"context"
	"fmt"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// HoldLoginKey makes sure that the login holder at dir/run/login.sock holds the agent key that agent.json records and no other,
// and returns that key. Without start anything else is [keys.ErrAgentKeyNotHeld]; with it the key is opened through the
// recorded store and goes to the holder, and no key is ever made nor any file written. The caller holds the agent lock.
func HoldLoginKey(ctx context.Context, a keys.Admin, dir string, start bool) (ssh.PublicKey, error) {
	rec, err := Load(dir)
	if err != nil {
		return nil, err
	}
	have, err := Present(dir)
	if err != nil {
		return nil, err
	}
	if err := checkRecord(rec, have, false); err != nil {
		return nil, err
	}
	expected, err := names.KeyLine(rec.Key)
	if err != nil {
		return nil, fmt.Errorf("agentdir: the key that %s records: %w", RecordFile, err)
	}
	sock, err := readagent.LoginSocketPath(dir)
	if err != nil {
		return nil, err
	}
	store, err := a.AgentKeyStore(ctx, rec.KeyStore)
	if err != nil {
		return nil, err
	}
	return a.HoldAgentKey(ctx, sock, filepath.Join(dir, SealedKeyFile), store, expected, start)
}
