package bundle

import "github.com/tilism-labs/tilism-access/internal/canon"

// MaxSyncProof is the largest sync proof, in bytes. The wire cap of pkg/proto is derived from it.
const MaxSyncProof = 1024

// MaxString is the longest string a grants document or a revocation record may hold, in bytes as written. Schemas that
// carry such a field derive their caps from it.
const MaxString = 8 << 10

// limitsFor returns the caps of a kind of object, which hold for signed input too (see [canon.Limits]). They are set for
// the largest legal object of each kind, so a change that widens an object type must measure them again.
func limitsFor(k Kind) canon.Limits {
	switch k {
	case KindGrants, KindGrantsDelegated:
		return canon.Limits{MaxBytes: 4 << 20, MaxDepth: 8, MaxKey: 64, MaxString: MaxString, MaxEntries: 4096, MaxValues: 512_000, MaxHeld: 32 << 20}
	case KindRevokeOwner, KindRevokeNarrowing, KindRevokeAgent, KindRevokeDelegated:
		return canon.Limits{MaxBytes: 64 << 10, MaxDepth: 6, MaxKey: 64, MaxString: MaxString, MaxEntries: 1000, MaxValues: 20_000, MaxHeld: 4 << 20}
	case KindSync:
		// A sync proof is 7 fields in 1 object, and the largest legal one is under 700 bytes. MaxString is the longest
		// audience, 224 bytes as written, and MaxKey is head_version.
		return canon.Limits{MaxBytes: MaxSyncProof, MaxDepth: 1, MaxKey: 12, MaxString: 224, MaxEntries: 7, MaxValues: 8, MaxHeld: 4 << 10}
	}
	return canon.Limits{}
}
