package cahost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// Keygen makes this machine's routine CA key pair when it holds none, as root, and returns the pair; a pair that is there is
// the pair that it returns. Only the tlmaccess-ca process run as the CA user ever holds a private key. A TPM that is usable
// and fails is [ErrTPMKeygen], and no file key is made in its place.
func Keygen(ctx context.Context, t Target) (hostreport.CAKeys, error) {
	l, ex := t.machine()
	if err := checkMachine(l); err != nil {
		return hostreport.CAKeys{}, err
	}
	acct, exists, err := judgedAccount(l)
	if err != nil {
		return hostreport.CAKeys{}, err
	}
	custody := cacmd.CustodyFile
	if checkTPM(l) == nil {
		custody = cacmd.CustodyTPM
	}
	if acct, err = ensureAccount(ctx, ex, l, custody, acct, exists); err != nil {
		return hostreport.CAKeys{}, err
	}
	if err := ensureDir(l.StateDir, 0o700, owner{int(acct.UID), int(acct.GID)}); err != nil {
		return hostreport.CAKeys{}, err
	}
	stdin, err := json.Marshal(cacmd.KeyFiles{Custody: custody, CAKeyFile: l.CAKeyFile(), RelayKeyFile: l.RelayKeyFile(), StateDir: l.StateDir})
	if err != nil {
		return hostreport.CAKeys{}, fmt.Errorf("cahost: %w", err)
	}
	out, err := ex.Run(ctx, Command{Program: l.Binary, Args: []string{"--keys"}, Stdin: stdin, As: &acct})
	switch err = lostKeyOf(err); {
	case errors.Is(err, ErrKeyLost):
		return hostreport.CAKeys{}, err
	case err != nil && custody == cacmd.CustodyTPM:
		return hostreport.CAKeys{}, fmt.Errorf("%w: %w", ErrTPMKeygen, err)
	case err != nil:
		return hostreport.CAKeys{}, err
	}
	keys, err := cacmd.ParseKeys(out)
	if err != nil {
		return hostreport.CAKeys{}, fmt.Errorf("cahost: %w", err)
	}
	return hostreport.ParseCAKeys(custody, keys.CA, keys.Relay)
}

// Pair is the 1 JSON line that tlmaccess-ca --keygen prints of a [hostreport.CAKeys], which apply reads back with
// [hostreport.ParseCAKeys].
type Pair struct {
	Custody string `json:"ca_custody"`
	CAPub   string `json:"ca_pub"`
	Relay   string `json:"ca_relay_pub"`
}

func PairOf(k hostreport.CAKeys) Pair {
	custody, pub, relay := k.Lines()
	return Pair{Custody: custody, CAPub: pub, Relay: relay}
}
