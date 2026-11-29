package bundle

import (
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// maxRun is the most documents that [CheckRun] reads, which is the most grants entries that 1 `follow` request holds.
const maxRun = 1024

// CheckRun holds run, 1 server's grants documents oldest first, to the admin keys and threshold of a baseline for tenant,
// and returns the last document, which is the server's base. The first must be an owner document that at least threshold
// of adminKeys signed, and each later one a delegated document held to the one before by [CheckStep]. The signers MUST be
// keys whose signatures were verified, as [Parsed.Keys] gives them.
func CheckRun(tenant string, adminKeys []ssh.PublicKey, threshold int, run []Parsed) (Grants, error) {
	switch {
	case len(run) > maxRun:
		return Grants{}, refuse(ErrLimit, "a run of %d documents, and a follow request holds %d", len(run), maxRun)
	case len(run) == 0:
		return Grants{}, refuse(ErrInvalid, "a run holds at least its owner document")
	case !names.ValidTenant(tenant):
		return Grants{}, refuse(ErrName, "tenant %s", quote([]byte(tenant)))
	}
	if err := CheckSigners(adminKeys, threshold); err != nil {
		return Grants{}, err
	}
	for i, p := range run {
		if p.grants == nil {
			return Grants{}, refuse(ErrInvalid, "document %d is not a grants document", i)
		}
	}
	first := run[0]
	if first.Kind() != KindGrants {
		return Grants{}, refuse(ErrInvalid, "the first document of a run is an owner document, and a delegate signed it")
	}
	if g, _ := first.Grants(); g.Tenant != tenant {
		return Grants{}, refuse(ErrScope, "the first document is for tenant %s, not for tenant %s", quote([]byte(g.Tenant)), quote([]byte(tenant)))
	}
	if err := AdminQuorum(first.Keys(), adminKeys, threshold); err != nil {
		return Grants{}, fmt.Errorf("document 0: %w", err)
	}
	applied := first.Current()
	for i := 1; i < len(run); i++ {
		if run[i].Kind() != KindGrantsDelegated {
			return Grants{}, refuse(ErrInvalid, "document %d is an owner document, which starts a run of its own", i)
		}
		step, err := CheckStep(applied, run[i], nil)
		if err != nil {
			return Grants{}, fmt.Errorf("document %d: %w", i, err)
		}
		applied = step.Applied(run[i])
	}
	base, _ := run[len(run)-1].Grants()
	return base, nil
}
