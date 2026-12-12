// Package e2evm is testing tier e2e-vm: a disposable VM for each test, which has the build installed by the release's own install.sh,
// for what needs the kernel, systemd as PID 1 or a reboot. The tests skip elsewhere, and `make e2e-vm` counts a skip as a failure.
package e2evm
