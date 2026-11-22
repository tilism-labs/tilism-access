// Package version reports the build's module version for --version output, and the build ID that sync and apply
// compare.
package version

import "runtime/debug"

// String returns the main module version the Go toolchain stamped: a tag such as v0.1.0, a pseudo-version (with +dirty
// for uncommitted changes), or "(devel)" when the build carries no version information.
func String() string {
	bi, _ := debug.ReadBuildInfo()
	return moduleVersion(bi)
}

// BuildID is the build's ID, which sync puts on every inbox envelope and apply refuses when it is not its own: the
// module version and, when stamped, the git commit, as "v0.1.0@<commit>". It is the only definition, so that sync and
// apply cannot drift apart and refuse each other's envelopes.
func BuildID() string {
	bi, _ := debug.ReadBuildInfo()
	return buildID(bi)
}

func moduleVersion(bi *debug.BuildInfo) string {
	if bi != nil && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}

func buildID(bi *debug.BuildInfo) string {
	id := moduleVersion(bi)
	if bi == nil {
		return id
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" && s.Value != "" {
			return id + "@" + s.Value
		}
	}
	return id
}
