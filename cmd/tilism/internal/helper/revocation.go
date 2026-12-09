package helper

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	ownerNamespace = "tlmaccess-revoke-owner"
	tenantScope    = "every server of the tenant"
	namedEntries   = 5
	groupedEnds    = 16
	namedServers   = 8
)

type held struct {
	id  string
	rev bundle.Revocation
}

type entryKind int

const (
	kindKey entryKind = iota
	kindPrincipal
	kindLine
	kindID
	kindSerial
)

var kindNouns = [...][2]string{{"key", "keys"}, {"principal", "principals"}, {"line", "lines"},
	{"certificate ID", "certificate IDs"}, {"certificate serial", "certificate serials"}}

func kindOf(t bundle.Target) entryKind {
	switch {
	case t.Key != "":
		return kindKey
	case t.Serial != 0:
		return kindSerial
	case t.ID != "":
		return kindID
	case t.Command != "":
		return kindLine
	}
	return kindPrincipal
}

// readRecord reads a record of kind, which holds no add beside a retire, because a record that holds a retire is never
// retired, so its entries would stay in force for good.
func readRecord(kind bundle.Kind, raw []byte) (bundle.Revocation, error) {
	d, err := bundle.ParseDraft(kind, raw)
	if err != nil {
		return bundle.Revocation{}, refuse(toSignAnswer, "the revocation record is refused: %v", err)
	}
	rev, _ := d.DraftRevocation()
	if rev.Add.Len() > 0 && rev.Retire.Len() > 0 {
		return rev, refuse(toSignAnswer, "the record adds an entry beside a retire")
	}
	return rev, nil
}

func namedKeyText(line string, head *policydoc.Doc) string {
	k := parsedKey(line)
	if name, _ := keyName(k, head); name != "the key "+fingerprint(k) {
		return keyText(line) + " [" + name + "]"
	}
	return keyText(line)
}

func quoteText(s string) string {
	parts := strings.Split(escape(s), `"`)
	for i, p := range parts {
		var b strings.Builder
		for j, r := range p {
			if r == ' ' && (strings.HasPrefix(p[j:], "  ") || j > 0 && p[j-1] == ' ') {
				b.WriteString(`\u{0020}`)
			} else {
				b.WriteRune(r)
			}
		}
		parts[i] = b.String()
	}
	return `"` + strings.Join(parts, `\"`) + `"`
}

func entryText(t bundle.Target, head *policydoc.Doc) string {
	if t.Key != "" {
		return "the key " + namedKeyText(t.Key, head) + ", wherever a host uses it"
	}
	ca := "the CA " + namedKeyText(t.CA, head)
	ending := ""
	if t.NotAfter != 0 {
		ending = ", the certificate ending " + moment(t.NotAfter)
	}
	switch kindOf(t) {
	case kindSerial:
		return "the certificate with serial " + strconv.FormatUint(t.Serial, 10) + " under " + ca + ending
	case kindID:
		return "every certificate with the key ID " + quoteText(t.ID) + " under " + ca + ending
	case kindPrincipal:
		return "the principal " + escape(t.Principal) + " from every line of " + ca
	case kindKey, kindLine:
	}
	return "the lines of " + ca + " that give the principal " + escape(t.Principal) + " the forced command " +
		quoteText(t.Command)
}

func recordScope(scope string) string {
	if server, ok := strings.CutPrefix(scope, names.ScopeServerPrefix); ok {
		return "the server " + escape(server)
	}
	return tenantScope
}

func recordDetails(rev bundle.Revocation) []detail {
	return []detail{{"tenant", accountName(rev.Tenant)}, {"scope", recordScope(rev.Scope)},
		{"written at", moment(int64(rev.TS))}} //nolint:gosec // G115: moment shows a time past the year 9999 in seconds
}

func signsCerts(d *policydoc.Doc, ca ssh.PublicKey) bool {
	if d.RoutineCA != "" && names.LineIsKey(d.RoutineCA, ca) {
		return true
	}
	id, ok := d.DelegationOf(ca)
	del, _ := d.Delegations.Get(id)
	for _, kind := range del.Scope.Kinds.All() {
		if ok && kind == "cert" {
			return true
		}
	}
	return false
}

// sameSecret is whether line holds a key with the secret of k, so that a key and its FIDO twin are 1 key. An empty
// line, an optional key that the policy leaves out, is no key.
func sameSecret(line string, k ssh.PublicKey) bool {
	return line != "" && sshsig.SecretID(parsedKey(line)) == sshsig.SecretID(k)
}

type judged struct{ admin, caKey bool }

func judgeOwner(t bundle.Target, d *policydoc.Doc) (judged, error) {
	if t.Key != "" {
		k := parsedKey(t.Key)
		for _, a := range d.AdminKeys.All() {
			if sameSecret(a.Key, k) {
				return judged{}, refuse(toSignAnswer, "an owner record may not revoke an admin key, which only a policy removes")
			}
		}
		if d.HoldsBreakGlass(k) {
			return judged{}, refuse(toSignAnswer, "an owner record may not revoke a break-glass key")
		}
		caKey := sameSecret(d.RoutineCA, k)
		for e := range d.Delegations.All() {
			for _, line := range e.Value.Keys.All() {
				caKey = caKey || sameSecret(line, k)
			}
		}
		return judged{caKey: caKey}, nil
	}
	ca := parsedKey(t.CA)
	admin := d.IsAdminKey(ca)
	switch {
	case !admin && !signsCerts(d, ca):
		return judged{}, refuse(toSignAnswer, "an entry under a CA that the stored policy does not hold")
	case admin && t.Command != "":
		return judged{}, refuse(toSignAnswer, "a line under an admin key, which has no bounded line")
	}
	account, _, found := strings.Cut(t.Principal, "@")
	return judged{admin: admin || found && rootNames(d)[account]}, nil
}

func rootNames(d *policydoc.Doc) map[string]bool {
	root := map[string]bool{names.RootAccount: true, names.BSDRootAccount: true}
	for h := range d.Hosts.All() {
		root[h.Value.RootAccount] = h.Value.RootAccount != ""
		if owner := h.Value.OwnerAccount(); owner != "" {
			root[owner] = true
		}
	}
	return root
}

func judgeAgent(t bundle.Target, d *policydoc.Doc) (string, bool) {
	if t.Key != "" {
		k := parsedKey(t.Key)
		for e := range d.Agents.All() {
			if sameSecret(e.Value.Key, k) {
				return e.Name, true
			}
		}
		return "", false
	}
	ca := parsedKey(t.CA)
	_, ok := d.Agents.Get(t.ID)
	return t.ID, ok && kindOf(t) == kindID && signsCerts(d, ca)
}

func checkTenant(rev bundle.Revocation, d *policydoc.Doc) error {
	if d != nil && rev.Tenant != d.Tenant {
		return refuse(toSignAnswer, "the record is for another tenant than the stored policy")
	}
	return nil
}

func describeAgentMessage(c *call, m message) (*decoded, error) {
	rev, err := readRecord(bundle.KindRevokeAgent, m.message)
	if err != nil {
		return nil, err
	}
	head, err := storedPolicy(c.Policy)
	switch {
	case err != nil:
		return nil, err
	case head == nil:
		return nil, refuse(toSignAnswer, "an agent record is signed only against a stored policy, which says who the agents are")
	}
	if err := checkTenant(rev, head); err != nil {
		return nil, err
	}
	details := recordDetails(rev)
	var agents []string
	kinds := map[entryKind]bool{}
	for i, t := range rev.Add.All() {
		agent, ok := judgeAgent(t, head)
		if !ok {
			return nil, refuse(toSignAnswer, "a read key revokes an agent's own key and the certificate IDs of that agent only")
		}
		if !slices.Contains(agents, agent) {
			agents = append(agents, agent)
		}
		kinds[kindOf(t)] = true
		details = append(details, detail{"add " + strconv.Itoa(i), entryText(t, head) + ", for the agent " + escape(agent)})
	}
	var plurals []string
	for _, k := range slices.Sorted(maps.Keys(kinds)) {
		plurals = append(plurals, kindNouns[k][1])
	}
	shown := escaped(agents[:min(namedEntries, len(agents))])
	if len(agents) > namedEntries {
		shown = append(shown, strconv.Itoa(len(agents)-namedEntries)+" more")
	}
	noun := map[bool]string{true: "agent ", false: "agents "}[len(agents) == 1]
	line := "This revokes the " + sentenceList(plurals) + " of the " + noun + sentenceList(shown) +
		", which the read key signs without asking you."
	return signed(m, description{Reason: "revoke the access of " + counted(len(agents), "agent", "agents"),
		Kind: "Agent revocation", Headlines: []string{line}, Details: details}), nil
}

func describeOwnerMessage(c *call, m message) (*decoded, error) {
	rev, err := readRecord(bundle.KindRevokeOwner, m.message)
	if err != nil {
		return nil, err
	}
	if rev.Retire.Len() > 0 {
		return nil, refuse(toSignAnswer, "the record has a retire, which only sign-record, with the records it names, describes")
	}
	head, err := storedPolicy(c.Policy)
	if err != nil {
		return nil, err
	}
	d, err := describeOwner(rev, head, nil)
	if err != nil {
		return nil, err
	}
	return signed(m, d), nil
}

// describeOwner describes the owner record rev against the stored policy head, which is nil when none is stored. It
// refuses an entry that head gives the owner no way to revoke and a retire whose records it does not hold.
func describeOwner(rev bundle.Revocation, head *policydoc.Doc, targets []held) (description, error) {
	if rev.Retire.Len() > 0 && len(targets) == 0 {
		return description{}, refuse(toSignAnswer, "the record has a retire, and none of the records it names is held")
	}
	if err := checkTenant(rev, head); err != nil {
		return description{}, err
	}
	type row struct {
		t    bundle.Target
		text string
		judged
	}
	var rows []row
	details := recordDetails(rev)
	kinds := map[entryKind]int{}
	touches, principal := false, false
	for i, t := range rev.Add.All() {
		r := row{t: t, text: entryText(t, head)}
		if head != nil {
			var err error
			if r.judged, err = judgeOwner(t, head); err != nil {
				return description{}, err
			}
		}
		if r.admin {
			r.text += ", which touches admin access"
		}
		details = append(details, detail{"add " + strconv.Itoa(i), r.text})
		kinds[kindOf(t)]++
		touches, principal = touches || r.admin, principal || t.Principal != ""
		rows = append(rows, r)
	}
	e := endsOf(rev.Scope, targets, head)
	var change []string
	if head == nil {
		change = append(change, "Your account's tenant is "+accountName(rev.Tenant)+".")
	}
	if len(rows) > 0 {
		var counts []string
		for _, k := range slices.Sorted(maps.Keys(kinds)) {
			counts = append(counts, counted(kinds[k], kindNouns[k][0], kindNouns[k][1]))
		}
		order := slices.Clone(rows)
		strong := func(r row) int { return map[bool]int{true: 0, false: 1}[r.admin || r.caKey] }
		slices.SortStableFunc(order, func(a, b row) int {
			return cmp.Or(cmp.Compare(strong(a), strong(b)), cmp.Compare(kindOf(a.t), kindOf(b.t)))
		})
		var listed []string
		caKeys, others := map[string]bool{}, 0
		for _, r := range order {
			if r.caKey {
				k := parsedKey(r.t.Key)
				if caKeys[sshsig.SecretID(k)] {
					continue
				}
				caKeys[sshsig.SecretID(k)] = true
			} else if others++; others > namedEntries {
				continue
			}
			listed = append(listed, r.text)
		}
		if more := len(rows) - len(listed); more > 0 {
			listed = append(listed, fmt.Sprintf("and %d more, which the details list", more))
		}
		change = append(change, "It revokes "+sentenceList(counts)+", the strongest first: "+strings.Join(listed, "; ")+".")
	}
	details = append(details, e.details...)
	change = append(change, e.sentences...)
	if head == nil {
		change = append(change, "No policy is stored on this Mac, so this cannot say how many admin keys the record needs, "+
			"or whether it names an admin key or a break-glass key.")
	} else {
		need := func(admin bool) string {
			return fmt.Sprintf("%d of %d admin keys", map[bool]uint64{true: head.AdminThreshold, false: 1}[admin],
				head.AdminKeys.Len())
		}
		// A retire acts at the price of its target, which this record's own entries don't set.
		floor := len(targets) > 0 && head.AdminThreshold > 1
		signatures := need(touches)
		if floor {
			signatures = "at least " + signatures
		}
		details = slices.Insert(details, 3, detail{"signatures needed", signatures})
		s := "It needs " + signatures + " of the stored policy to sign it."
		if principal && !touches && head.AdminThreshold > 1 {
			s += " A host may need more for a principal that it treats as an admin principal, which the stored policy does not say."
		}
		if floor {
			s += " A retire acts at the price of its target, so a retire of a record that touches admin access acts only once " +
				need(true) + " of the stored policy sign this record."
		}
		change = append(change, s)
	}
	reason := "send a revocation record"
	if len(rows) > 0 {
		reason += " of " + counted(len(rows), "entry", "entries")
	}
	if len(targets) > 0 {
		reason += " that ends " + counted(e.meeting, "record", "records")
		if server, ok := strings.CutPrefix(rev.Scope, names.ScopeServerPrefix); ok {
			reason += " on " + escape(server)
		}
	}
	line := "This signs a revocation record, which applies on " + recordScope(rev.Scope) + "."
	if head == nil {
		line += " No policy is stored on this Mac, so the record's tenant is not checked against one."
	}
	return description{Reason: reason, Kind: "Revocation", Headlines: append(e.headlines, line),
		Change: strings.Join(change, " "), Details: details}, nil
}

type ends struct {
	headlines, sentences []string
	details              []detail
	meeting              int
}

func meet(by, target string) (server string, tenant, ok bool) {
	bs, byServer := strings.CutPrefix(by, names.ScopeServerPrefix)
	ts, targetServer := strings.CutPrefix(target, names.ScopeServerPrefix)
	switch {
	case !byServer && !targetServer:
		return "", true, true
	case byServer && targetServer && bs != ts:
		return "", false, false
	case byServer:
		return bs, false, true
	}
	return ts, false, true
}

type namer struct {
	head   *policydoc.Doc
	shared map[string]bool
}

func lineWhose(t bundle.Target) string {
	return string(parsedKey(t.CA).Marshal()) + "\x00" + t.Principal
}

func newNamer(head *policydoc.Doc, recs []bundle.Revocation) namer {
	commands, shared := map[string]string{}, map[string]bool{}
	for _, rev := range recs {
		for _, t := range rev.Add.All() {
			if kindOf(t) != kindLine {
				continue
			}
			if c, ok := commands[lineWhose(t)]; ok && c != t.Command {
				shared[lineWhose(t)] = true
			}
			commands[lineWhose(t)] = cmp.Or(commands[lineWhose(t)], t.Command)
		}
	}
	return namer{head, shared}
}

func (n namer) whoWhat(t bundle.Target, i, r int) (who, what string) {
	key := func(line string) string { name, _ := keyName(parsedKey(line), n.head); return name }
	placed := fmt.Sprintf("%d of record %d", i+1, r+1)
	switch kindOf(t) {
	case kindKey:
		return key(t.Key), "every login it gives"
	case kindSerial:
		return "certificate " + strconv.FormatUint(t.Serial, 10) + " under " + key(t.CA), "its logins"
	case kindID:
		who = "ID entry " + placed
		if _, ok := agentOf(n.head, t.ID); ok {
			who = escape(t.ID) + "'s certificates"
		}
		return who + " under " + key(t.CA), "their logins"
	case kindPrincipal:
		return escape(t.Principal), "every line of " + key(t.CA)
	case kindLine:
	}
	who = escape(t.Principal) + "'s forced-command line"
	if n.shared[lineWhose(t)] {
		who = "line entry " + placed
	}
	return who + " under " + key(t.CA), "its logins"
}

func retireSentence(h held, head *policydoc.Doc) string {
	holds := "no entry, only " + counted(h.rev.Retire.Len(), "retire", "retires")
	if h.rev.Add.Len() > 0 {
		var named []string
		for _, t := range h.rev.Add.All() {
			named = append(named, entryText(t, head))
		}
		holds = strings.Join(named, "; ")
	}
	return "A retire ends the record " + escape(h.id) + " of the role " + escape(h.rev.Role) + ", which applies on " +
		recordScope(h.rev.Scope) + " and holds " + holds + "."
}

func endsOf(by string, targets []held, head *policydoc.Doc) ends {
	var e ends
	recs := make([]bundle.Revocation, len(targets))
	for i, h := range targets {
		recs[i] = h.rev
	}
	n := newNamer(head, recs)
	var lines []string
	count, entries, servers, later := 0, map[bundle.Target]bool{}, map[string]bool{}, false
	for r, h := range targets {
		e.details = append(e.details, detail{"retire " + strconv.Itoa(r), escape(h.id) + ", a record of the role " +
			escape(h.rev.Role) + " that applies on " + recordScope(h.rev.Scope) + ", with " +
			counted(h.rev.Add.Len(), "entry", "entries")})
		sentence := retireSentence(h, head)
		server, tenant, ok := meet(by, h.rev.Scope)
		switch {
		case !ok:
			sentence += " This record applies only on " + recordScope(by) + ", so the retire ends none of its entries."
		case server != "" && !strings.HasPrefix(h.rev.Scope, names.ScopeServerPrefix):
			sentence += " This record applies only on " + recordScope(by) + ", so the retire ends its entries only on " +
				escape(server) + "."
		}
		e.sentences = append(e.sentences, sentence)
		if !ok {
			continue
		}
		e.meeting++
		on := tenantScope
		if !tenant {
			on, servers[server] = escape(server), true
		}
		later = later || tenant
		for i, t := range h.rev.Add.All() {
			who, what := n.whoWhat(t, i, r)
			lines = append(lines, who+" regains "+what+" on "+on)
			count++
			entries[t] = true
		}
	}
	if count > groupedEnds {
		where := tenantScope
		if !later {
			named := escaped(slices.Sorted(maps.Keys(servers)))
			where = strings.Join(named, ", ")
			if len(named) > namedServers {
				where = strconv.Itoa(len(named)) + " servers"
			}
		}
		e.headlines = append(e.headlines, fmt.Sprintf("%d revocations stop when this record takes effect, giving back "+
			"access that %d revocation entries took away on %s.", count, len(entries), where))
	}
	if len(lines) > 0 {
		e.headlines = append(e.headlines, strings.Join(lines, "; ")+".")
	}
	return e
}

func agentOf(head *policydoc.Doc, name string) (policydoc.Agent, bool) {
	if head == nil {
		return policydoc.Agent{}, false
	}
	return head.Agents.Get(name)
}
