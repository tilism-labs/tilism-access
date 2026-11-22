// Package svc describes the coordination service as its clients see it: its address, how they recognise it, and the key
// they present to it. It does no I/O and imports no network client package, because root-run tlmaccess-apply validates
// a service description and its dependency guard bans those.
package svc
