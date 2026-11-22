package sshsig

import "errors"

// Sentinel errors for every way a signature or a request to sign can be refused. Each is wrapped with detail, so
// callers test with [errors.Is] and never match on text.
var (
	// ErrArmor means the text is not a well-formed SSH SIGNATURE armor block: a missing or altered header or
	// footer, text outside the block, a bad base64 line, or a block over the size limit.
	ErrArmor = errors.New("sshsig: malformed armor")
	// ErrFormat means the decoded blob or its signature is not a canonical SSHSIG version 1: a wrong magic or
	// version, a truncated field, bytes after the last field, or a non-empty reserved field.
	ErrFormat = errors.New("sshsig: malformed signature")
	// ErrNamespace means the namespace is not 1 or more of A-Z, a-z, 0-9, '.', '_' and '-', or is not the one the caller
	// asked for.
	ErrNamespace     = errors.New("sshsig: wrong namespace")
	ErrHashAlgorithm = errors.New("sshsig: hash algorithm not allowed")
	// ErrSignatureAlgorithm means the key type or the signature algorithm is not one this package accepts, such
	// as DSA, a certificate, or an RSA signature made with SHA-1.
	ErrSignatureAlgorithm = errors.New("sshsig: signature algorithm not allowed")
	// ErrUntrustedKey means the key that made the signature is not among the keys the caller trusts.
	ErrUntrustedKey = errors.New("sshsig: signing key is not trusted")
	// ErrBadSignature means the signature does not verify over the message, or a signer returned one that does
	// not verify.
	ErrBadSignature = errors.New("sshsig: signature does not verify")
	// ErrUserPresence means a FIDO signature was made without the user-presence flag, so nobody touched the key.
	ErrUserPresence = errors.New("sshsig: FIDO signature without user presence")
	ErrKeyLine      = errors.New("sshsig: malformed public key line")
	// ErrSignatureCount means a list given to [OpenSSHVerifier.VerifyAll] is empty or longer than [MaxSignatures], or
	// the signers left by [Merge] are more than [MaxSignatures].
	ErrSignatureCount = errors.New("sshsig: wrong number of signatures")
	// ErrDuplicateSigner means 2 signatures in a list given to [OpenSSHVerifier.VerifyAll] carry the same public key,
	// so a quorum could be counted twice for one signer.
	ErrDuplicateSigner = errors.New("sshsig: two signatures by the same key")
	// ErrQuorum means fewer distinct trusted keys than the caller needed made a signature that both verifiers accept.
	// When signatures by keys outside the trusted set were ignored, it also wraps [ErrUntrustedKey], so a caller that
	// may learn the key later can defer and not refuse.
	ErrQuorum = errors.New("sshsig: not enough trusted signers")
	// ErrOpenSSHRefused means the Go verifier accepted a signature and ssh-keygen -Y verify refused it. A caller that
	// acts on a signature needs both to accept.
	ErrOpenSSHRefused = errors.New("sshsig: ssh-keygen refused the signature")
	// ErrCannotVerify means the check did not run to a verdict: ssh-keygen could not be started, ran out of time, was
	// cancelled, or failed in a way that is not a refusal. It says nothing about the signature, so a caller must
	// neither count it as a bad signature nor accept on it.
	ErrCannotVerify   = errors.New("sshsig: ssh-keygen could not be run to a verdict")
	ErrOpenSSHMissing = errors.New("sshsig: ssh-keygen not found")
	// ErrOpenSSHUnsupported means the ssh-keygen at the path fails the probe in [NewOpenSSHVerifier]: it does not
	// accept a signature this package accepts, or it accepts one that it should refuse.
	ErrOpenSSHUnsupported = errors.New("sshsig: ssh-keygen cannot verify what this package accepts")
)
