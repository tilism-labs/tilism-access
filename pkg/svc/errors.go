package svc

import "errors"

// Contract failures. Callers test them with errors.Is. A message says what was wrong and never repeats a URL, which may
// hold a password or a token, or any input at length.
var (
	// ErrPinSyntax is a pin that is not "sha256:" or "ca-sha256:" followed by exactly 64 lower-case hex characters.
	ErrPinSyntax = errors.New("svc: bad pin")
	// ErrURL is a service URL that is not an origin: not https, a host that is not a lower-case ASCII name or IP
	// literal, a bad port, or a userinfo, path, query or fragment.
	ErrURL = errors.New("svc: bad service URL")
	// ErrServerName is a server name that is neither a host name nor an IP literal.
	ErrServerName = errors.New("svc: bad server name")
	// ErrNoCA is a "ca-sha256:" pin given without the root certificate it names.
	ErrNoCA = errors.New("svc: a CA pin needs its root certificate")
	// ErrRootInvalid is a root that is not exactly one PEM certificate, or not a self-signed CA that may sign
	// certificates. It is also a root that a server sent in its handshake whose PEM is over 8,192 bytes as written.
	ErrRootInvalid = errors.New("svc: bad root certificate")
	// ErrRootMismatch is a root whose hash is not the one the pin names, or a root given with a leaf pin.
	ErrRootMismatch = errors.New("svc: root certificate does not match the pin")
	// ErrClientKey is a certificate whose key is not a public key of [names.FetcherKey], a host sync key.
	ErrClientKey = errors.New("svc: client key is not of the host sync key's type")
)
