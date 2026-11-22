package cakey

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
)

// LoadTPM loads the TPM key whose blob is at path, a file that passes [ReadPrivateFile] as the user uid's. A missing file is
// [fs.ErrNotExist], a cut or changed blob is [tpmkey.ErrBlob] or [tpmkey.ErrLoad], and a blob of another TPM or made useless
// by a TPM clear is [tpmkey.ErrLoad]. The caller closes the key.
func LoadTPM(ctx context.Context, chip tpmkey.Chip, path string, uid int) (*tpmkey.Key, error) {
	raw, err := ReadPrivateFile(path, uid)
	if err != nil {
		return nil, err
	}
	blob, err := tpmkey.ParseBlob(raw)
	if err != nil {
		return nil, fmt.Errorf("cakey: %s: %w", path, err)
	}
	return tpmkey.Load(ctx, chip, blob)
}

// CreateTPM makes a key in the TPM and saves its blob at path as [CreateFile] saves a key, never over a file that is
// there. The key is loaded before the blob is saved, so a blob that its own chip cannot load is never kept. The caller
// closes the key.
func CreateTPM(ctx context.Context, chip tpmkey.Chip, path string) (*tpmkey.Key, error) {
	k, blob, err := tpmkey.Create(ctx, chip)
	if err != nil {
		return nil, err
	}
	raw, err := blob.Marshal()
	if err == nil {
		err = keys.WriteNewKeyFile(path, raw)
	}
	if err != nil {
		return nil, errors.Join(err, k.Close())
	}
	return k, nil
}
