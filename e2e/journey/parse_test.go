package journey

import (
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/join"
)

const (
	// parseSeed is the invite secret of parseToken, which no error may hold.
	parseSeed  = "0101010101010101010101010101010101010101010101010101010101010101"
	parseReqID = "r-0123456789abcdef0123456789abcdef"
	parseCode  = "7K3QW9ZD"
)

var parseToken = strings.Join([]string{
	"tlmaccess-join-v2", "build-agent", testTenant, testURL, testPin, "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f",
	"c1c1d219cf90f047584e73d64972ac013fa66d395950607ecc22efabe065bdfa", parseSeed, "3",
	"sha256:abababababababababababababababababababababababababababababababab",
}, " ")

var parseTokenV1 = strings.Replace(strings.Replace(parseToken, "tlmaccess-join-v2", "tlmaccess-join-v1", 1),
	" c1c1d219cf90f047584e73d64972ac013fa66d395950607ecc22efabe065bdfa", "", 1)

// pairingText is the line that the agent prints, as the terminal writes it. It comes from the code that prints it, so that a
// change to its wording turns the rows red, and not the 1st journey that runs the agent.
func pairingText(code string) string {
	return join.PairingLine(code, "laptop")
}

var parsers = map[string]func([]byte) (string, error){"join token": ParseJoinToken, "pairing code": ParseInviteCode, "request ID": ParseRequestID}

func TestParseReadsTheOneMatchAsTheTerminalWritesIt(t *testing.T) {
	for _, c := range []struct{ name, parser, out, want string }{
		{"a join token among the owner's other lines", "join token", "Sent.\n" + parseToken + "\nOn the agent machine, put this token in a file.\n", parseToken},
		{"a pairing code, as the agent shows it", "pairing code", "Joining.\n" + pairingText(parseCode), "7K3Q-W9ZD"},
		{"a request ID alone on its line, and again inside the sentence of the error", "request ID",
			parseReqID + "\ntilism: your owner approves it with tilism approve " + parseReqID + ". Then run tilism wait " + parseReqID + "\n", parseReqID},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, err := parsers[c.parser]([]byte(c.out)); err != nil || got != c.want {
				t.Errorf("parse = %q, %v, want %q", got, err, c.want)
			}
		})
	}
}

// Each row is output that a parser refuses, and no error holds the token's secret or the output.
func TestParseTakesExactlyOne(t *testing.T) {
	for _, c := range []struct{ name, parser, out, want string }{
		{"no join token", "join token", "Ctrl-C ends the invite.\n", "no join token"},
		{"2 join tokens", "join token", parseToken + "\n" + parseToken + "\n", "more than 1 join token"},
		{"a join token that is not one", "join token", strings.Replace(parseToken, " 3 sha256", " 0 sha256", 1) + "\n", "refused"},
		{"a v1 join token", "join token", parseTokenV1 + "\n", join.ErrTokenVersion.Error()},
		{"no pairing code", "pairing code", "Joining.\n", "no pairing code line"},
		{"2 pairing codes", "pairing code", pairingText(parseCode) + pairingText("AAAAAAAA"), "more than 1 pairing code line"},
		{"a pairing code that is not 8 characters of the alphabet", "pairing code", pairingText("7k3qw9"), "a hyphen and 4 more"},
		{"no request ID", "request ID", "tilism: your owner approves it with tilism approve " + parseReqID + "\n", "no request ID line"},
		{"2 request IDs", "request ID", parseReqID + "\n" + strings.ReplaceAll(parseReqID, "0123", "4567") + "\n", "more than 1 request ID line"},
		{"a request ID with too few digits", "request ID", "r-0123\n", "not one"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := parsers[c.parser]([]byte(c.out))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("parse = %q, %v, want an error that holds %q", got, err, c.want)
			}
			if strings.Contains(err.Error(), parseSeed) || strings.Contains(err.Error(), "build-agent") {
				t.Errorf("the error %q holds the token", err)
			}
		})
	}
}
