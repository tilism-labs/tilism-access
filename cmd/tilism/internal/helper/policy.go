package helper

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const policyRefused = "the policy document is refused: "

func describePolicy(c *call, m message) (*decoded, error) {
	if c.SealPub != "" {
		return nil, refuse(toSignAnswer, policyRefused+"this helper answers seal-pub, so it signs a policy only in a batch")
	}
	draft, err := policydoc.ParseDraft(m.message)
	if err != nil {
		return nil, refuse(toSignAnswer, policyRefused+"%v", err)
	}
	now := draft.DraftDoc()
	if now.Version == 1 && slices.Contains(c.HeldTenants, now.Tenant) {
		return nil, refuse(toSignAnswer, "this device has held the account %s, and a device whose key that account "+
			"already holds takes its first baseline by a device invite, a recovery or a move", quoted(now.Tenant[:8]))
	}
	was, err := storedPolicy(c.Policy)
	if err != nil {
		return nil, err
	}
	position, err := c.chainPosition(was, now)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(m.message)
	p := policyChange(was, now)
	var d []detail
	if p.whatChanged != "" {
		d = append(d, detail{"what changed", p.whatChanged})
	}
	d = append(d, detail{"what this applies", applies(was, now, position, p.need)})
	d = append(d, policyRows(was, now, sum, p)...)
	// The tenant is open for the owner to check when nothing that this device holds names it.
	open := p.console
	if was == nil && c.Tenant == "" {
		open = "Your account's tenant is " + escape(now.Tenant[:8]) + "."
	}
	lines, reason := order(nil, p.lines)
	out := signed(m, description{Reason: reason, Kind: "Policy", Headlines: lines, Change: open, Details: d})
	out.PolicyHead = &head{Version: now.Version, Hash: sum, Document: m.message}
	out.PolicyTenant, out.AgentKeys = now.Tenant, p.agents
	return out, nil
}

func policyRows(was *policydoc.Doc, now policydoc.Doc, sum [32]byte, p shownPolicy) []detail {
	d := []detail{{"tenant", escape(now.Tenant[:8])}, {"version", strconv.FormatUint(now.Version, 10)}}
	if was != nil {
		d = append(d, detail{"stored version", strconv.FormatUint(was.Version, 10)})
	}
	d = append(d, detail{"expires", moment(now.Expires)}, detail{"routine CA run by", operator(now)},
		detail{"document hash", "sha256:" + hex.EncodeToString(sum[:])})
	if was != nil {
		d = append(d, detail{"signatures needed", p.need.text("")})
	}
	return append(d, p.details...)
}

// chainPosition holds now to the chain of the stored policy was, or, with none, to the device's enrolment and own key, and
// names where now stands against was.
func (c *call) chainPosition(was *policydoc.Doc, now policydoc.Doc) (string, error) {
	position := ""
	switch {
	case was != nil && now.Tenant != was.Tenant:
		return "", refuse(toSignAnswer, policyRefused+"it is for another tenant than the stored policy")
	case was != nil && now.Version < was.Version:
		position = "which is older than the stored version "
	case was != nil && now.Version == was.Version:
		position = "which has the version of the stored policy, "
	case was != nil && now.Version == was.Version+1 && now.Previous == "sha256:"+hex.EncodeToString(c.Policy.Hash[:]):
		position = "which follows the stored version "
	case was != nil:
		return "", refuse(toSignAnswer, policyRefused+"it does not follow the stored policy, the version before it")
	case c.Anchor != nil:
		return "", refuse(toSignAnswer, policyRefused+"this device holds an anchor and no policy, and follow takes its first")
	case c.Tenant != "" && c.Tenant != now.Tenant:
		return "", refuse(toSignAnswer, policyRefused+"it is for another tenant than the one this device is enrolled in")
	case now.Version == 1 && !now.IsAdminKey(c.key):
		return "", refuse(toSignAnswer, "this Mac's key is refused: it is not an admin key of the first policy")
	}
	if now.Expires <= c.Now {
		return "", refuse(toSignAnswer, policyRefused+"it expires at or before the helper's clock")
	}
	return position, nil
}

type need struct {
	signatures, of  int
	recovery, own   bool
	ownSigns, ownOf int
}

func needOf(was, now policydoc.Doc) need {
	keys := func(lines []string) []ssh.PublicKey {
		out := make([]ssh.PublicKey, len(lines))
		for i, l := range lines {
			out[i] = parsedKey(l)
		}
		return out
	}
	wr, nr := keys(was.RecoveryKeys()), keys(now.RecoveryKeys())
	console := was.Services.ConsoleURL != now.Services.ConsoleURL && len(wr)+len(nr) > 0
	return need{
		signatures: policydoc.Need(was, now), of: was.AdminKeys.Len(),
		recovery: console || !bundle.RecoveryQuorum(nil, wr, nr, int(was.AdminThreshold), int(now.AdminThreshold)), //nolint:gosec // G115: a threshold is at most 16
		own:      policydoc.AdminsChange(was, now), ownSigns: int(now.AdminThreshold), ownOf: now.AdminKeys.Len(),  //nolint:gosec // G115: as above
	}
}

func (n need) text(whose string) string {
	s := strconv.Itoa(n.signatures) + " of " + strconv.Itoa(n.of) + " admin keys" + whose
	if n.recovery {
		s += ", a recovery key among them"
	}
	if n.own {
		s += ", and " + strconv.Itoa(n.ownSigns) + " of its own " + strconv.Itoa(n.ownOf) + " admin keys"
	}
	return s
}

func applies(was *policydoc.Doc, now policydoc.Doc, position string, n need) string {
	s := "This applies version " + strconv.FormatUint(now.Version, 10) + " of the policy"
	switch {
	case was != nil:
		return s + ", " + position + strconv.FormatUint(was.Version, 10) + ", and it needs " + n.text(" of the stored policy") +
			" to sign it."
	case now.Version == 1:
		return s + " in full, because no policy is stored here to compare it with, and it needs at least " +
			strconv.FormatUint(now.AdminThreshold, 10) + " of its own " + strconv.Itoa(now.AdminKeys.Len()) +
			" admin keys and the threshold of the keys that the tenant was enrolled with."
	}
	return s + " in full, because no policy is stored here to compare it with, and the signatures it needs are set by a " +
		"version that this device has not seen."
}

type shownPolicy struct {
	lines       []headline
	console     string
	whatChanged string
	details     []detail
	agents      []agentKey
	need        need
}

// policyChange describes now against was, the stored policy or a server's base, which is nil when there is none. Its
// sentence names was as "the stored version N"; a caller that compares with another document words its own.
func policyChange(was *policydoc.Doc, now policydoc.Doc) shownPolicy {
	o := policydoc.Doc{}
	if was != nil {
		o = *was
	}
	r, agents := policyReport(was, now)
	p := shownPolicy{lines: policyLines(o, now, was != nil), details: r.details(), agents: agents}
	flags := r.naming(flagged, " It flags ", " as reaching root.")
	if was == nil {
		var keys string
		if listed := r.texts(added, inList, inRecovery); len(listed) > 0 {
			keys = " It brings in " + counted(r.notedKeys(added), "key", "keys") + ": " + sentenceList(listed) + "."
		}
		if rest := keys + r.told(added) + flags; rest != "" {
			p.whatChanged = "Nothing is stored on this Mac to compare it with, so everything in it is new." + rest
		}
		return p
	}
	p.need = needOf(o, now)
	p.whatChanged = changes(r, "the stored version "+strconv.FormatUint(o.Version, 10)) + " It needs " + p.need.text("") + "."
	if o.Services.ConsoleURL != now.Services.ConsoleURL {
		w, n := o.Services.ConsoleURL, now.Services.ConsoleURL
		s := "The console URL changes from " + escape(w) + " to " + escape(n) + "."
		switch {
		case w == "":
			s = "The console URL is now " + escape(n) + ", where none was named."
		case n == "":
			s = "The console URL " + escape(w) + " is no longer named."
		}
		p.console = warned(s, n)
	}
	return p
}

func changes(r *report, was string) string {
	s := "Nothing differs from " + was + "."
	if !r.isEmpty() {
		s = "Compared with " + was + ", this changes " + sentenceList(r.clauses()) + "."
	}
	s += r.recovery() + r.naming(added, " It adds ", ".") + r.told(added) + r.naming(removed, " It removes ", ".")
	for _, n := range r.notes {
		if n.kind == pkRevokedHostKeys && n.act == removed && n.place == inSentence {
			s += " " + n.text + ", which needs the admin threshold of " + was + "."
		}
	}
	return s + r.naming(changed, " It widens ", ".") + r.told(changed) + r.naming(flagged, " It flags ", " as reaching root.")
}
