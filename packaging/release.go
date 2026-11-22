package packaging

import _ "embed"

// releasePub is the 1 place a build pins its release key, so the package has no other key file, build tag or function that
// picks a key. It is unexported so that no linked package can reassign it.
//
//go:embed release.pub
var releasePub string

// ReleasePub is the release public key file, in authorized_keys form with `#` comment lines allowed. Until release prep
// pins a key it holds only comments, and release.Keys refuses it with ErrNoReleaseKey, so that no release verifies
// before then.
func ReleasePub() string { return releasePub }
