package signin

import (
	"io"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

const verified = "(the coordination service says the provider verified this)"

type relay struct{ provider, domain, line string }

var relays = []relay{
	{names.MethodApple, "privaterelay.appleid.com", "This is a relay address that hides the real one. Check it against the relay addresses in your Apple ID settings."},
}

// RelayAddress is the relay line of email for provider, and true, when the part of email after its "@", compared ASCII
// case-insensitively, is a relay domain of provider. Any other address, including one at another provider's relay
// domain, has no line.
func RelayAddress(provider, email string) (string, bool) {
	_, domain, ok := strings.Cut(email, "@")
	if !ok {
		return "", false
	}
	for _, r := range relays {
		if r.provider == provider && asciiEqualFold(domain, r.domain) {
			return r.line, true
		}
	}
	return "", false
}

// asciiEqualFold compares a and b with ASCII letters case-insensitive and every other byte as it is, not by Unicode's
// folding.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

var providerNames = map[string]string{
	names.MethodApple: "Apple", names.MethodGitHub: "GitHub", names.MethodGoogle: "Google", names.MethodPasskey: "passkey",
}

func providerName(provider string) string {
	if n, ok := providerNames[provider]; ok {
		return n
	}
	return provider
}

var opNames = map[string]string{
	readauth.OpAdd: "Add a way to sign in", readauth.OpRemove: "Remove a way to sign in",
	readauth.OpDisableProviders: "Turn off signing in with Google, GitHub and Apple",
	readauth.OpEnableProviders:  "Turn on signing in with Google, GitHub and Apple",
}

// show writes the screen of c, with started and ends, before the touch. A screen that can't be written is an error, so
// that nothing is signed that the owner wasn't shown.
func show(w io.Writer, c readauth.MethodChange, started, ends string) error {
	var b strings.Builder
	b.WriteString("This device is about to sign a change to your Tilism Access sign-in methods.\n  " + opNames[c.Op])
	if c.Provider != "" {
		b.WriteString(": " + providerName(c.Provider))
	}
	b.WriteString("\n")
	for _, a := range []struct{ name, value string }{
		{"Subject", c.Subject}, {"Credential ID", c.Credential}, {"Key hash", c.KeyHash}, {"Email", c.Email}, {"GitHub login", c.Login},
	} {
		if a.value != "" {
			b.WriteString("  " + a.name + ": " + a.value + " " + verified + "\n")
		}
	}
	if line, ok := RelayAddress(c.Provider, c.Email); ok {
		b.WriteString("  " + line + "\n")
	}
	b.WriteString("  " + started + "\n")
	if ends != "" {
		b.WriteString("  " + ends + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
