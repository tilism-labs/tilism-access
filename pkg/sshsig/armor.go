package sshsig

import (
	"encoding/base64"
	"fmt"
	"strings"
)

const (
	armorBegin = "-----BEGIN SSH SIGNATURE-----"
	armorEnd   = "-----END SSH SIGNATURE-----"
	armorWidth = 70
	// maxArmored bounds what Verify reads. A signature holds one public key and one signature, which stay under 5 KiB
	// even for a 16384-bit RSA key.
	maxArmored = 16 << 10
)

func armor(blob []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(blob)
	var out strings.Builder
	out.WriteString(armorBegin + "\n")
	for len(enc) > armorWidth {
		out.WriteString(enc[:armorWidth] + "\n")
		enc = enc[armorWidth:]
	}
	out.WriteString(enc + "\n" + armorEnd + "\n")
	return []byte(out.String())
}

// dearmor returns the blob inside an armor block, accepting one encoding and refusing the rest, so a block cut off or
// changed in transit cannot pass for the original. Line width is not checked, since PROTOCOL.sshsig says only that
// lines should be 76 characters.
func dearmor(armored []byte) ([]byte, error) {
	if len(armored) > maxArmored {
		return nil, fmt.Errorf("%w: %d bytes, limit %d", ErrArmor, len(armored), maxArmored)
	}
	rest, ok := strings.CutPrefix(string(armored), armorBegin+"\n")
	if !ok {
		return nil, fmt.Errorf("%w: no header at the start", ErrArmor)
	}
	body, ok := strings.CutSuffix(strings.TrimSuffix(rest, "\n"), "\n"+armorEnd)
	if !ok {
		return nil, fmt.Errorf("%w: no footer at the end", ErrArmor)
	}
	lines := strings.Split(body, "\n")
	for i, l := range lines {
		if l == "" {
			return nil, fmt.Errorf("%w: empty line %d", ErrArmor, i+1)
		}
		// The base64 decoder skips CR and LF, so a CRLF block would otherwise decode.
		if strings.Contains(l, "\r") {
			return nil, fmt.Errorf("%w: carriage return on line %d", ErrArmor, i+1)
		}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.Join(lines, ""))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrArmor, err)
	}
	return raw, nil
}
