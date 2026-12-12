package journey

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/tilism-labs/tlmaccess/internal/client/approve"
	"github.com/tilism-labs/tlmaccess/internal/client/join"
)

// Each parser here refuses output with none of the thing, output with 2 of it, and a match that the code which reads it
// refuses. The output of the join token holds the token, so no error quotes the output or what matched.

var (
	// joinTokenLine matches a line that starts with the first word of any version of the join token, so that a build that
	// prints another version's token fails with [join.ErrTokenVersion] and not as output with no token.
	joinTokenLine = regexp.MustCompile(`(?m)^tlmaccess-join-v\S* [^\n]*`)
	// deviceTokenLine is joinTokenLine for the device token, which `tlmaccess device add` prints in a terminal.
	deviceTokenLine = regexp.MustCompile(`(?m)^tlmaccess-device-v\S* [^\n]*`)
	// agentPairingLine is the line that shows a pairing code, [join.PairingLine] of an agent, with the code as its 1 group and the
	// owner device that it is typed on after it. The code's own form is checked by [pairingCode], so that a malformed code is
	// told from no line.
	agentPairingLine = regexp.MustCompile(`(?m)^Your pairing code is ([^\s.]*)\. Type it on \S+ to approve this agent\.$`)
	// devicePairingLine is agentPairingLine for a new owner device, whose line ends in "this device" (internal/client/publish,
	// devicejointerminal.go). Each parser reads only its own line, so that a journey that runs both never takes the code of one
	// for the other.
	devicePairingLine = regexp.MustCompile(`(?m)^Your pairing code is ([^\s.]*)\. Type it on \S+ to approve this device\.$`)
	// requestLine is a line that holds a request ID alone, which is how `tlmaccess request` prints it. The same ID is repeated
	// inside a sentence of its error, which is no line of its own.
	requestLine = regexp.MustCompile(`(?m)^(r-\S*)$`)
	// pairingCode is a pairing code as the agent shows it: 8 characters of upper-case Crockford base32, with a hyphen
	// after the 4th.
	pairingCode = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`)
)

// ParseJoinToken is the join token that `tlmaccess agent add` printed on exactly 1 line of output, checked with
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

// ParseDeviceToken is [ParseJoinToken] for the device token that `tlmaccess device add` printed in output, checked with
// [join.DecodeDeviceToken].
func ParseDeviceToken(output []byte) (string, error) {
	line, err := match(output, deviceTokenLine, "device token", 0)
	if err != nil {
		return "", err
	}
	tok, err := join.DecodeDeviceToken(line)
	if err != nil {
		return "", fmt.Errorf("journey: the device token in the output is refused: %w", err)
	}
	tok.Forget()
	return line, nil
}

// ParseInviteCode is the pairing code that `tlmaccess init agent` showed in output, which holds exactly 1 pairing code line of an
// agent, as it is shown, hyphen included, which is how the owner types it. It checks the code's spelling.
func ParseInviteCode(output []byte) (string, error) {
	return parsePairingCode(output, agentPairingLine)
}

// ParseDevicePairingCode is [ParseInviteCode] for the pairing code that a new owner device's `tlmaccess init --token-file` showed.
func ParseDevicePairingCode(output []byte) (string, error) {
	return parsePairingCode(output, devicePairingLine)
}

// parsePairingCode is the code of the 1 line of output that line matches, with its spelling checked.
func parsePairingCode(output []byte, line *regexp.Regexp) (string, error) {
	code, err := match(output, line, "pairing code line", 1)
	if err != nil {
		return "", err
	}
	if !pairingCode.MatchString(code) {
		return "", fmt.Errorf("journey: the pairing code is %d bytes, and a code is 4 characters of Crockford's base32 in upper case, a hyphen and 4 more", len(code))
	}
	return code, nil
}

// ParseRequestID is the ID, `r-` and 32 hex digits, that `tlmaccess request` printed alone on exactly 1 line of output,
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
