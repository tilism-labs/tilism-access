// Package recoverykeytest makes recoverykey.Seal cheap for the tests of the packages that seal through it. It must never be
// linked into a shipped binary, so only _test.go files import it.
package recoverykeytest

import "github.com/tilism-labs/tilism-access/internal/client/recoverykey/internal/seam"

// CheapSeal is for a TestMain: Seal then writes the 16 rounds that the reader's check still takes, not the spec's 100.
func CheapSeal() { seam.SealRounds = 16 }
