package console

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"

	"github.com/tilism-labs/tilism-access/internal/client/loopback"
)

// codeLabel is the label of the sign-in code's hash. It is fixed, because a device and a console have no way to agree on
// another.
const codeLabel = "tlmaccess-console-code-v1"

var codeEncoding = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// codeOf is the sign-in code of chal, 8 characters with no hyphen: the first 5 bytes of SHA-256 over S(label) || S(chal),
// with S the 4-byte big-endian length and the bytes, in the code alphabet. The device compares it with what the owner typed
// and never shows it.
func codeOf(chal [loopback.ChallengeSize]byte) string {
	var in []byte
	for _, field := range [][]byte{[]byte(codeLabel), chal[:]} {
		in = binary.BigEndian.AppendUint32(in, uint32(len(field))) //nolint:gosec // G115: a fixed label or 32 bytes
		in = append(in, field...)
	}
	sum := sha256.Sum256(in)
	return codeEncoding.EncodeToString(sum[:5])
}

// sameCode compares in a time that does not depend on where typed and code differ.
func sameCode(typed, code string) bool {
	return subtle.ConstantTimeCompare([]byte(typed), []byte(code)) == 1
}
