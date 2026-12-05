package signin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

const maxRunFile = 1024

// keptRun is the record of 1 begin in [localstate.SigninAddRunFile]. It holds the tenant that began it, so that a finish
// never sends the run to another tenant's service.
type keptRun struct {
	Tenant   string `json:"tenant"`
	Provider string `json:"provider"`
	Change   string `json:"change"`
	Run      string `json:"run"`
	Verifier string `json:"verifier"`
}

// keepRun writes r's record in dir at mode 0600 through a temporary file and a rename ([localstate.WriteFile]),
// replacing the record of any earlier begin.
func keepRun(dir string, r run) error {
	data, err := json.Marshal(keptRun{Tenant: r.account.Tenant, Provider: r.provider, Change: r.change, Run: r.id, Verifier: r.verifier})
	if err != nil {
		return fmt.Errorf("signin: %w", err)
	}
	return localstate.WriteFile(filepath.Join(dir, localstate.SigninAddRunFile), data)
}

// takeRun reads the record in dir and removes it before it decodes it, so that the run it names is redeemed at most once.
// No record, one that is not 1 JSON object of the 5 fields in their grammars, and one of a tenant other than tenant is
// [ErrNoRun]. A record that can't be removed is an error.
func takeRun(dir, tenant string) (run, error) {
	path := filepath.Join(dir, localstate.SigninAddRunFile)
	f, err := localstate.OpenPrivateFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return run{}, ErrNoRun
	}
	if err != nil {
		return run{}, fmt.Errorf("signin: the record of the add can't be read: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRunFile+1))
	_ = f.Close()
	if err != nil {
		return run{}, fmt.Errorf("signin: the record of the add can't be read: %w", err)
	}
	if err := os.Remove(path); err != nil {
		return run{}, fmt.Errorf("signin: the record of the add can't be removed, so nothing was redeemed: %w", err)
	}
	r, err := decodeRun(data)
	if err == nil && r.account.Tenant != tenant {
		return run{}, fmt.Errorf("%w: it was begun for another account", ErrNoRun)
	}
	return r, err
}

// decodeRun is the run of a record's bytes, and [ErrNoRun] for bytes over [maxRunFile], a field that the record doesn't
// have, and a field outside its grammar. Only the tenant of the run's account is set.
func decodeRun(data []byte) (run, error) {
	var k keptRun
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if len(data) > maxRunFile || dec.Decode(&k) != nil || dec.More() {
		return run{}, fmt.Errorf("%w: its record doesn't read", ErrNoRun)
	}
	if _, err := readauth.S256(k.Verifier); err != nil || !names.ValidTenant(k.Tenant) || !names.ValidMethod(k.Provider) || !names.ValidHex16(k.Change) || !readauth.ValidChallenge(k.Run) {
		return run{}, fmt.Errorf("%w: its record doesn't read", ErrNoRun)
	}
	return run{account: keys.Account{Tenant: k.Tenant}, provider: k.Provider, change: k.Change, id: k.Run, verifier: k.Verifier}, nil
}
