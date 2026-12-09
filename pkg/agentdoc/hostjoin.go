package agentdoc

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

const accountCheckLabel = "tlmaccess-account-check-v1"

// JoinCode is a code of a server join as the owner typed it: Handle, its first 4 characters, is not secret, and
// [JoinCode.Secret] and PRS go into no message, log, error or document. They sit behind an unexported pointer so that fmt and
// encoding/json write neither, even where a JoinCode is a field of another value.
type JoinCode struct {
	Handle string
	hidden *joinSecret
}

type joinSecret struct {
	secret string
	prs    []byte
}

func (c JoinCode) Secret() string {
	if c.hidden == nil {
		return ""
	}
	return c.hidden.secret
}

// ReadJoinCode reads what the owner typed as a join code. Input that is no code is [ErrTypo], which sends nothing and
// costs nothing.
func ReadJoinCode(typed []byte) (JoinCode, error) {
	code, err := readCodeOf(typed, 3)
	if err != nil {
		return JoinCode{}, err
	}
	// 8 characters of the alphabet are 40 bits, so they always decode.
	prs, err := pairingAlphabet.DecodeString(code[4:])
	if err != nil {
		return JoinCode{}, ErrTypo
	}
	return JoinCode{Handle: code[:4], hidden: &joinSecret{secret: code[4:], prs: prs}}, nil
}

// PRS is the PAKE's password: the 40 bits of the secret's 8 characters, most significant bit first, as 5 bytes.
func (c JoinCode) PRS() []byte {
	if c.hidden == nil {
		return nil
	}
	return bytes.Clone(c.hidden.prs)
}

// String is c's handle alone, so that c formatted with %v, %+v or %s writes no secret.
func (c JoinCode) String() string { return c.Handle }

// GoString is c's handle alone, so that c formatted with %#v writes no secret.
func (c JoinCode) GoString() string { return c.Handle }

// LogValue is c's handle alone, so that c as a [slog] attribute writes no secret.
func (c JoinCode) LogValue() slog.Value { return slog.StringValue(c.Handle) }

// JoinSecret writes prs, the PAKE's 5-byte password, as the 8 characters of the code alphabet that [ReadJoinCode] reads
// back as prs. It goes into no message or log.
func JoinSecret(prs [5]byte) string { return pairingAlphabet.EncodeToString(prs[:]) }

// AccountCheck is the account check of tenant, keys and threshold, written as 16 characters of the code alphabet in 4 groups
// of 4. The keys are sorted here because the 2 sides may list them in different orders, and a tenant not in its 1 lower-case
// spelling is an error, so that no 2 spellings give 2 checks.
func AccountCheck(tenant string, threshold int, keys []ssh.PublicKey) (string, error) {
	switch {
	case threshold < 1 || len(keys) == 0:
		return "", fmt.Errorf("agentdoc: an account check of %d keys and the threshold %d", len(keys), threshold)
	case !names.ValidTenant(tenant):
		return "", errors.New("agentdoc: an account check of a tenant that is not a tenant ID")
	}
	wires := make([][]byte, 0, len(keys))
	for _, k := range keys {
		wires = append(wires, k.Marshal())
	}
	slices.SortFunc(wires, bytes.Compare)
	wires = slices.CompactFunc(wires, bytes.Equal)
	sum := sha256.Sum256(sasInput(accountCheckLabel, append([][]byte{[]byte(tenant), []byte(strconv.Itoa(threshold))}, wires...)...))
	return checkGroups(pairingAlphabet.EncodeToString(sum[:10])), nil
}

func checkGroups(check string) string {
	return strings.Join([]string{check[:4], check[4:8], check[8:12], check[12:]}, "-")
}

// IsAccountCheck is whether s is an account check exactly as [AccountCheck] writes it, such as `9K3K-9CYS-05KH-GE7Z`. A
// server compares checks by their bytes, so a lower-case or ungrouped spelling is refused rather than read as a check
// that no answer could match.
func IsAccountCheck(s string) bool {
	read, err := readCodeOf([]byte(s), 4)
	return err == nil && checkGroups(read) == s
}
