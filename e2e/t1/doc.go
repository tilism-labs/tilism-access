// Package t1 is testing tier T1: each OpenSSH row's real, version-pinned sshd, run under its distribution's init in a
// container with tlmaccess-apply. The TestT1 tests need Docker and the runner VM, and skip elsewhere through
// citier.Require.
package t1
