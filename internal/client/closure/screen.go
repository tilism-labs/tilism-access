package closure

import (
	"fmt"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/names"
)

const warning = "Everything is deleted at once and can't be undone. Each sign-in identity becomes free for a new sign-up. " +
	"Your servers keep the access they have, because nothing tells them, so run tilism host remove SERVER for each server first."

// Screen is what the terminal shows before it asks: the account, its creation time and sign-in methods, what the verified
// head holds, the warning, and what this run signs and what the need lacks after it.
func Screen(r Result) []string {
	lines := []string{
		fmt.Sprintf("This closes your Tilism Access account %s.", names.AccountName(r.Tenant)),
		fmt.Sprintf("Created %s, as the coordination service says.", r.CreatedAt.UTC().Format(time.RFC3339)),
	}
	if len(r.Methods) == 0 {
		lines = append(lines, "The coordination service lists no sign-in methods.")
	} else {
		lines = append(lines, "The sign-in methods, as the coordination service lists them:")
		for _, m := range r.Methods {
			lines = append(lines, fmt.Sprintf("  %s %s", m.Kind, m.Name))
		}
	}
	lines = append(lines, fmt.Sprintf("Your policy holds %d servers, %d agents and %d owner devices.", r.Servers, r.Agents, r.Devices), warning)
	return append(lines, needLine(r))
}

func needLine(r Result) string {
	signed := "no device has signed it yet"
	if len(r.SignedBy) > 0 {
		signed = "it has the signatures of " + strings.Join(r.SignedBy, ", ")
	}
	need := fmt.Sprintf("Closing needs the approval of %d of your devices, and %s.", r.Threshold, signed)
	switch {
	case r.Signs == "":
		return need + " This device adds no signature."
	case r.Closes:
		return need + fmt.Sprintf(" This device signs with %s, which is enough, so the account closes when the coordination service takes it.", r.Signs)
	}
	return need + fmt.Sprintf(" This device signs with %s, and another of your devices then has to sign it within 5 minutes.", r.Signs)
}
