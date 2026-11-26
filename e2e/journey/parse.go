package journey

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/tilism-labs/tilism-access/internal/client/approve"
	"github.com/tilism-labs/tilism-access/internal/client/join"
)

// Each parser here refuses output with none of the thing, output with 2 of it, and a match that the code which reads it
// refuses. The output of the join token holds the token, so no error quotes the output or what matched.

var (
	// joinTokenLine matches a line that starts with the first word of any version of the join token, so that a build that
	// prints another version's token fails with [join.ErrTokenVersion] and not as output with no token.
	joinTokenLine = regexp.MustCompile(`(?m)^tlmaccess-join-v\S* [^\n]*`)
	// pairingLine is the line of [join.PairingLine], with the code as its 1 group and the owner device after it. The
	// code's own form is checked by [pairingCode], so that a malformed code is told from no line.
	pairingLine = regexp.MustCompile(`(?m)^Your pairing code is ([^\s.]*)\. Type it on \S+ to approve this agent\.$`)
	// requestLine is a line that holds a request ID alone, as `tilism request` prints it. The same ID repeated inside a
	// sentence of its error is no line of its own.
	requestLine = regexp.MustCompile(`(?m)^(r-\S*)$`)
	// pairingCode is a pairing code as the agent shows it: 8 characters of upper-case Crockford base32, with a hyphen
	// after the 4th.
	pairingCode = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`)
)

// ParseJoinToken is the join token that `tilism agent add` printed on exactly 1 line of output, checked with
// [join.DecodeToken] and returned as printed. The token is a secret that works once, so no error repeats anything of the
// output.
func ParseJoinToken(output []byte) (string, error) {
	line, err := match(output, joinTokenLine, "join token", 0)
	if err != nil {
		return "", err
	}
	tok, err := join.DecodeToken(line)
	if err != nil {
		return "", fmt.Errorf("journey: the join token in the output is refused: %w", err)
	}
	tok.Forget()
	return line, nil
}

// ParseInviteCode is the pairing code that `tilism init agent` showed in output, which must hold exactly 1 line of
// [join.PairingLine], as shown, hyphen included, which is how the owner types it. It checks the code's spelling.
func ParseInviteCode(output []byte) (string, error) {
	code, err := match(output, pairingLine, "pairing code line", 1)
	if err != nil {
		return "", err
	}
	if !pairingCode.MatchString(code) {
		return "", fmt.Errorf("journey: the pairing code is %d bytes, and a code is 4 characters of Crockford's base32 in upper case, a hyphen and 4 more", len(code))
	}
	return code, nil
}

// ParseRequestID is the ID, `r-` and 32 hex digits, that `tilism request` printed alone on exactly 1 line of output,
// checked with [approve.ParseID].
func ParseRequestID(output []byte) (string, error) {
	line, err := match(output, requestLine, "request ID line", 1)
	if err != nil {
		return "", err
	}
	id, err := approve.ParseID(line)
	if err != nil {
		return "", fmt.Errorf("journey: %w", err)
	}
	return approve.FormatID(id), nil
}

// match is the text of the 1 match of re in output, or its group number group, and an error for none or more. what names the
// text in the error.
func match(output []byte, re *regexp.Regexp, what string, group int) (string, error) {
	all := re.FindAllSubmatch(output, 2)
	switch len(all) {
	case 1:
		return string(all[0][group]), nil
	case 0:
		return "", fmt.Errorf("journey: the output has no %s", what)
	default:
		return "", errors.New("journey: the output has more than 1 " + what + ", and a journey takes only 1")
	}
}
