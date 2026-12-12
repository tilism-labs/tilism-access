// Package integrationsshd is testing tier integration-sshd: the real, version-pinned sshd of each OpenSSH row run under its distribution's init in
// a container, with tlmaccess-apply as a host runs it. The TestIntegrationSshd tests skip elsewhere, and `make integration-sshd` counts a skip as
// a failure.
package integrationsshd
