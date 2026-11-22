// Package generationtest lets a test outside package generation stop a Store at one of its named crash points, as a killed process would, so
// that a caller can show that its next run converges. It must never be linked into a shipped binary, so only _test.go files import it.
package generationtest

import (
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/generation/internal/seam"
)

// CrashAt has every named point of s call crash, and a point whose call returns an error stops there with it. A nil
// crash never stops.
func CrashAt(s *generation.Store, crash func(point string) error) { seam.SetCrash(s, crash) }
