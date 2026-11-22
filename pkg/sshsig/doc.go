// Package sshsig writes and verifies SSHSIG signatures, the detached, armored signature format of OpenSSH. Code that acts
// on a signature calls [OpenSSHVerifier.Verify] or [OpenSSHVerifier.VerifyAll], which accept only when both [Verify] and
// `ssh-keygen -Y verify` accept.
package sshsig
