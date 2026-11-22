// Package bundle reads the signed objects a server applies; the coordinator imports it, so its exported API changes only with a version bump. [Parse] takes only an
// [sshsig.Verified], so nothing that was not checked reaches the decoder.
package bundle
