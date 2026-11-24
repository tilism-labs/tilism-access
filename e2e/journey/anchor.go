package journey

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

// Anchor is what the owner's tool prints for the operator to make the account from: the admin keys and threshold of the first
// policy, the read keys of the devices that make the account, and the owner's recovery keys.
type Anchor struct {
	Keys, ReadKeys, RecoveryKeys []string
	// Threshold is the value of --anchor-threshold; 0 leaves the flag to the coordinator's own default.
	Threshold int
}

const anchorHeading = "tenant create:\n"

// ParseAnchor reads the anchor flags out of the output of `tilism init owner` and refuses what it does not understand, such as
// a line with no --anchor-key or no --anchor-recovery-key. The error for output with no anchor line quotes the end of the
// output, so a caller redacts any secret out of it first.
func ParseAnchor(output []byte) (Anchor, error) {
	_, rest, found := strings.Cut(string(output), anchorHeading)
	if !found {
		return Anchor{}, fmt.Errorf("journey: the output has no line that introduces the anchor flags, %q: it ends %s", anchorHeading, quoteTail(output, nil))
	}
	line, _, _ := strings.Cut(rest, "\n")
	words, err := shellWords(strings.TrimRight(line, "\r"))
	if err != nil {
		return Anchor{}, err
	}
	var a Anchor
	for i := 0; i < len(words); i += 2 {
		if i+1 == len(words) {
			return Anchor{}, fmt.Errorf("journey: the anchor flag %s has no value", canon.Quote([]byte(words[i])))
		}
		switch flag, value := words[i], words[i+1]; flag {
		case "--anchor-key":
			a.Keys = append(a.Keys, value)
		case "--anchor-read-key":
			a.ReadKeys = append(a.ReadKeys, value)
		case "--anchor-recovery-key":
			a.RecoveryKeys = append(a.RecoveryKeys, value)
		case "--anchor-threshold":
			if a.Threshold, err = strconv.Atoi(value); err != nil || a.Threshold < 1 {
				return Anchor{}, fmt.Errorf("journey: --anchor-threshold %s is not a count", canon.Quote([]byte(value)))
			}
		default:
			return Anchor{}, fmt.Errorf("journey: %s is not an anchor flag that a journey knows", canon.Quote([]byte(flag)))
		}
	}
	if len(a.Keys) == 0 {
		return Anchor{}, errors.New("journey: the anchor line has no --anchor-key")
	}
	if len(a.RecoveryKeys) == 0 {
		return Anchor{}, errors.New("journey: the anchor line has no --anchor-recovery-key, and a tenant that a coordinator makes from v0.2 holds at least 1")
	}
	return a, nil
}

func (a Anchor) args() []string {
	var args []string
	for _, k := range a.Keys {
		args = append(args, "--anchor-key", k)
	}
	for _, k := range a.ReadKeys {
		args = append(args, "--anchor-read-key", k)
	}
	for _, k := range a.RecoveryKeys {
		args = append(args, "--anchor-recovery-key", k)
	}
	if a.Threshold > 0 {
		args = append(args, "--anchor-threshold", strconv.Itoa(a.Threshold))
	}
	return args
}

func CreateTenantFor(ctx context.Context, c Coordinator, name string, a Anchor) (keys.Account, error) {
	if name == "" || len(a.Keys) == 0 {
		return keys.Account{}, errors.New("journey: a tenant needs a name and at least 1 anchor key")
	}
	return createTenant(ctx, c, name, a.args())
}

// shellWords splits line into POSIX shell words for the 2 forms that [canon.ShellWord] writes: a word of safe characters and a word in single quotes. Any other quote, escape or expansion is
// an error, because a parser that guessed would pass a wrong key.
func shellWords(line string) ([]string, error) {
	var words []string
	var word strings.Builder
	inWord, quoted := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quoted && c == '\'':
			quoted = false
		case quoted:
			word.WriteByte(c)
		case c == '\'':
			quoted, inWord = true, true
		case strings.HasPrefix(line[i:], `\'`):
			word.WriteByte('\'')
			i++
			inWord = true
		case c == ' ':
			if inWord {
				words, inWord = append(words, word.String()), false
				word.Reset()
			}
		case strings.IndexByte("\\\"$`*?[]{}()<>|&;!#~\t\r\n", c) >= 0:
			return nil, fmt.Errorf("journey: the anchor line has %q outside quotes, which the owner's tool does not write", c)
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	if quoted {
		return nil, errors.New("journey: the anchor line has a quote that is never closed")
	}
	if inWord {
		words = append(words, word.String())
	}
	return words, nil
}
