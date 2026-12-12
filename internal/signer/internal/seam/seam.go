// Package seam holds how signer opens a key file under its passphrase. Only signer and signertest can import it (internal),
// and only tests may import signertest, which internal/repocheck checks.
package seam

import "golang.org/x/crypto/ssh"

// ParseWithPassphrase is ssh.ParsePrivateKeyWithPassphrase outside tests.
var ParseWithPassphrase = ssh.ParsePrivateKeyWithPassphrase
