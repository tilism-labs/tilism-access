package helper

import (
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// when shows a time of a document, which the canonical decoder holds to at most 2^53 - 1.
func when(ts uint64) string { return moment(int64(ts)) } //nolint:gosec // G115: see above

func signedAt(ts uint64) detail { return detail{"signed at", when(ts)} }

func describeHostKey(_ *call, m message) (*decoded, error) {
	d, err := hostreport.DecodeKeyDoc(m.message)
	if err != nil {
		return nil, malformed(m.namespace, err.Error())
	}
	k := parsedKey(d.Key)
	line := "Trust reports from " + escape(d.Host) + " signed by its host key (" + fingerprint(k) + ")"
	return signed(m, fixed("Host key", line, "", []detail{{"server", escape(d.Host)}, {"key fingerprint", fingerprint(k)},
		{"key type", k.Type()}, {"tenant", accountName(d.Tenant)}, signedAt(d.TS)})), nil
}

// describeInvite describes an agent invite or a device invite, whose fields but the name are the same.
func describeInvite(c *call, m message) (*decoded, error) {
	var name, id, key, tenant string
	var ts, expires uint64
	var commits canon.List[agentdoc.CommitEntry]
	var rows, held []detail
	kind, line := "Agent invite", "Let whoever holds the join token add agent "
	if m.namespace == agentdoc.NamespaceInvite {
		d, err := agentdoc.DecodeInvite(m.message)
		if err != nil {
			return nil, malformed(m.namespace, err.Error())
		}
		name, id, key, tenant, ts, expires = d.Agent, d.InviteID, d.InviteKey, d.Tenant, d.TS, d.Expires
		commits = d.Commits
		rows = []detail{{"agent", escape(name)}}
	} else {
		d, err := agentdoc.DecodeDeviceInvite(m.message)
		if err != nil {
			return nil, malformed(m.namespace, err.Error())
		}
		name, id, key, tenant, ts, expires = d.Label, d.InviteID, d.InviteKey, d.Tenant, d.TS, d.Expires
		commits = d.Commits
		kind, line = "Device invite", "Let whoever holds the device token add a device as "
		head, err := holdInvite(c, name, tenant)
		if err != nil {
			return nil, err
		}
		rows, held = []detail{{"label", escape(name)}}, []detail{{"policy version", strconv.FormatUint(head.Version, 10)}}
	}
	var devices []string
	for _, e := range commits.All() {
		devices = append(devices, escape(e.Device))
	}
	until := when(expires)
	rows = append(append(rows, detail{"valid for", duration(expires - ts)}), held...)
	rows = append(rows, detail{"devices of the invite's seal, as the invite says", strings.Join(devices, ", ")},
		detail{"expires", until}, detail{"invite id", id}, detail{"invite key fingerprint", fingerprint(parsedKey(key))},
		detail{"tenant", accountName(tenant)}, signedAt(ts))
	return signed(m, fixed(kind, line+escape(name)+" until "+until, "", rows)), nil
}

// holdInvite holds a device invite to the policy that this device holds, whose labels and admin keys it adds to, and
// returns that policy.
func holdInvite(c *call, label, tenant string) (*policydoc.Doc, error) {
	head, err := storedPolicy(c.Policy)
	if err != nil {
		return nil, err
	}
	ns := agentdoc.NamespaceDeviceInvite
	switch {
	case head == nil:
		return nil, refuse(toSignAnswer, "the device invite is refused: this device holds no policy to hold it to")
	case tenant != head.Tenant:
		return nil, malformed(ns, "the tenant is not the tenant of the policy that this device holds")
	case head.AdminKeys.Len() >= bundle.MaxAdminKeys:
		return nil, malformed(ns, "the policy that this device holds has the most admin keys that a policy holds")
	}
	for _, a := range head.AdminKeys.All() {
		if a.Label == label {
			return nil, malformed(ns, "the label is the label of an admin key of the policy that this device holds")
		}
	}
	return head, nil
}

const joinAnswer = "refusing to sign this join"

// describeJoin describes a new device's join request or device join, which its own admin key signs before the device
// holds any policy.
func describeJoin(c *call, m message) (*decoded, error) {
	var tenant, key, kind, read, seal, title, line string
	var ts uint64
	var rows []detail
	if m.namespace == agentdoc.NamespaceJoinRequest {
		d, err := agentdoc.DecodeJoinRequest(m.message)
		if err != nil {
			return nil, malformed(m.namespace, err.Error())
		}
		tenant, key, kind, read, seal, ts = d.Tenant, d.Key, d.Kind, d.ReadKey, d.SealKey, d.TS
		title, line = "Join request", "Ask your other device to add this device as "+escape(d.Label)
		rows = []detail{{"request id", d.RequestID}, {"policy version", strconv.FormatUint(d.Version, 10)},
			{"policy hash", d.Head}, {"commitment", d.Commit}}
	} else {
		d, err := agentdoc.DecodeDeviceJoin(m.message)
		if err != nil {
			return nil, malformed(m.namespace, err.Error())
		}
		tenant, key, kind, read, seal, ts = d.Tenant, d.Key, d.Kind, d.ReadKey, d.SealKey, d.TS
		title, line = "Device join", "Join this device to the account that invited it"
		rows = []detail{{"invite id", d.InviteID}}
	}
	switch {
	case !names.LineIsKey(key, c.key):
		return nil, malformed(m.namespace, "the key is not this device's admin key, which signs the join")
	case names.LineIsKey(read, c.key):
		// No approver can add the device, because a policy holds no key in 2 places.
		return nil, malformed(m.namespace, "the read_key is the key, and a policy holds no key in 2 places")
	case c.Policy != nil:
		return nil, refuse(joinAnswer, "this device holds a policy, and a device signs its join only before its first")
	case c.Anchor != nil && c.Anchor.Tenant != tenant:
		return nil, refuse(joinAnswer, "it joins the account %s, and the anchor that this device holds is for %s",
			quoted(tenant[:8]), quoted(c.Anchor.Tenant[:min(8, len(c.Anchor.Tenant))]))
	case c.SealPub != "" && seal != c.SealPub:
		return nil, refuse(joinAnswer, "it gives this device no seal key, or one other than the one that this helper holds")
	}
	sealed := "none, so this device will make and approve no invite"
	if seal != "" {
		sealed = sealFingerprint(seal)
	}
	rows = append(append([]detail{{"tenant", accountName(tenant)}}, rows...),
		detail{"admin key fingerprint", fingerprint(c.key)}, detail{"admin key kind, as this device reports it", escape(kind)},
		detail{"read key fingerprint", fingerprint(parsedKey(read))}, detail{"seal key fingerprint", sealed}, signedAt(ts))
	open := ""
	if c.Anchor == nil {
		open = tenantSentence(tenant)
	}
	return signed(m, fixed(title, line, open, rows)), nil
}

func describeKeyHandle(c *call, m message) (*decoded, error) {
	d, err := policydoc.DecodeHandleDoc(m.message)
	if err != nil {
		return nil, malformed(m.namespace, err.Error())
	}
	head, err := storedPolicy(c.Policy)
	if err != nil {
		return nil, err
	}
	k := parsedKey(d.Key)
	name, _ := keyName(k, head)
	return signed(m, fixed("Key handle", "Keep the key handle of "+name+" at your coordinator", "",
		[]detail{{"label", escape(d.Label)}, {"key fingerprint", fingerprint(k)}, {"tenant", accountName(d.Tenant)},
			signedAt(d.TS)})), nil
}
