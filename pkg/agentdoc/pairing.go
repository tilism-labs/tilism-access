package agentdoc

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// pairingTag separates the pairing code's hash from every other use of SHA-256 on the same bytes.
const pairingTag = "tlmaccess-pairing-code-v1"

var pairingAlphabet = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// PairingCode is the 8 characters that the agent shows and the owner types before the device approves a join: the first 40 bits of SHA-256 over
// "tlmaccess-pairing-code-v1", inviteSeed and agentKey's wire form. It binds the join token's secret to the whole key that the agent is about to be given.
func PairingCode(inviteSeed []byte, agentKey ssh.PublicKey) (string, error) {
	if len(inviteSeed) != ed25519.SeedSize {
		return "", fmt.Errorf("agentdoc: the invite seed is %d bytes, and an ed25519 seed is %d", len(inviteSeed), ed25519.SeedSize)
	}
	h := sha256.New()
	h.Write([]byte(pairingTag))
	h.Write(inviteSeed)
	h.Write(agentKey.Marshal())
	return pairingAlphabet.EncodeToString(h.Sum(nil)[:5]), nil
}
