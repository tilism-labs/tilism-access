package approve

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/texts"
)

// detection is what this device knows of whether a 2nd login with a root certificate would raise the reuse alarm on the
// request's host. The zero value is a device that could not ask, so that a value that nothing set never reads as "an alarm
// is raised".
type detection uint8

const (
	// unchecked is that whether the alarm is raised could not be checked, which is all that `approve` knows.
	unchecked detection = iota
	live
	unavailable
)

// reuseSentence is the text of pkg/texts' templates for detection, with until in UTC (HH:MM UTC). The app reads the same
// templates, so the CLI and the app say the same thing.
func reuseSentence(d detection, until time.Time, host string) (string, error) {
	id := cmp.Or(map[detection]string{live: "reuse-live", unavailable: "reuse-unavailable"}[d], "reuse-unchecked")
	templates, err := texts.Templates()
	if err != nil {
		return "", fmt.Errorf("the reuse sentence can't be read, so nothing was signed: %w", err)
	}
	text, ok := templates[id]
	if !ok {
		return "", fmt.Errorf("the strings manifest has no text %q, so nothing was signed", id)
	}
	return strings.NewReplacer(texts.PlaceholderUntil, until.UTC().Format("15:04")+" UTC", texts.PlaceholderHost, policy.Verbatim(host)).Replace(text), nil
}

// show writes what the owner is about to sign, with every value that a document or an agent holds quoted by
// [policy.Verbatim]. The certificate is the one that [approval.BuildOwner] made, and it is signed as it is shown.
func (a Approver) show(d policydoc.Doc, req agentdoc.Request, cert *ssh.Certificate) error {
	q, w := policy.Verbatim, a.Admin.Out
	say(w, "Request %s%s: the agent %s asks to log in as %s on %s for %d seconds.\n", idPrefix, req.ID, q(req.Agent), q(req.Account), q(req.Host), req.TTL)
	say(w, "The agent's reason: %s\n\nThe certificate that your key would sign:\n", q(req.Reason))
	say(w, "  key         %s, the key of the agent %s\n", ssh.FingerprintSHA256(cert.Key), q(cert.KeyId))
	say(w, "  principal   %s\n", quoted(cert.ValidPrincipals))
	say(w, "  command     %s\n", orAbsent(cert.CriticalOptions["force-command"], "any command"))
	say(w, "  from        %s\n", orAbsent(cert.CriticalOptions["source-address"], "any address"))
	say(w, "  valid       %s to %s\n", at(cert.ValidAfter), at(cert.ValidBefore))
	extensions := make([]string, 0, len(cert.Extensions))
	for name := range cert.Extensions {
		extensions = append(extensions, name)
	}
	slices.Sort(extensions)
	say(w, "  extensions  %s\n  serial      %d\n", quoted(extensions), cert.Serial)
	// A root approval is one whose account reaches root by the policy's own walk, so that no account that reaches root goes
	// without the sentence that the reuse alarm needs.
	if !d.ReachesRoot(req.Host, req.Account) {
		return nil
	}
	sentence, err := reuseSentence(unchecked, time.Unix(int64(cert.ValidBefore), 0), req.Host) //nolint:gosec // G115: Make clamps valid_before to the head's expiry, which is a safe integer
	if err != nil {
		return err
	}
	say(w, "\n%s\n", sentence)
	return nil
}

func quoted(list []string) string {
	if len(list) == 0 {
		return "(none)"
	}
	words := make([]string, len(list))
	for i, s := range list {
		words[i] = policy.Verbatim(s)
	}
	return strings.Join(words, ", ")
}

// orAbsent is the quoted text, or absent for a field that holds none. An absent force-command lets the certificate run
// any command and an absent source-address lets it log in from any address, so the screen says what the absence allows
// and never "none".
func orAbsent(text, absent string) string {
	if text == "" {
		return absent
	}
	return policy.Verbatim(text)
}

// at prints a time held as seconds, in UTC. A certificate's time is bounded because Make set it from a safe integer, and a
// request's because [agentdoc.CheckStoredWindow] held it to the window, so no input makes the conversion wrap.
func at(seconds uint64) string {
	return jsondoc.Time(time.Unix(int64(seconds), 0)) //nolint:gosec // G115: bounded by Make for a certificate and by CheckStoredWindow for a request, before this runs
}
