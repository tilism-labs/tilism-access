package publish

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	// maxHeadlines is the most entries that a description lists with no count headline in front of them.
	maxHeadlines = 16
	// maxNamedServers is the most servers that a line names one by one before it counts them.
	maxNamedServers = 8
	// everyServer is what a line says of a revocation of tenant scope: it stops on every server of the tenant, the ones
	// enrolled later included.
	everyServer = "every server of the tenant"
)

// retiredRecord is a record that a retire ends, read from the bytes whose SHA-256 is its ID. Both describers of a
// retire build their text from these, so that no 2 of them word a headline differently.
type retiredRecord struct {
	id  string
	rev bundle.Revocation
	// marked are the servers, by the index of an entry, where the retire gives that entry nothing back: an owner record of the
	// head keeps it revoked there, or the head stops it there as admin access.
	marked  map[int][]string
	servers []string
	on      []string
	// quiet are the entries that the review lists and does not headline: an entry that an owner record of tenant scope keeps
	// revoked everywhere, and an owner record's entry that touches admin access, which the new head stops.
	quiet map[int]bool
}

type headline struct {
	text  string
	entry bundle.Target
	reach serverReach
}

// headlines are the "regains" lines of rec, entry by entry, leaving out each entry that rec.quiet holds and each whose
// servers its marks all take.
func (rec retiredRecord) headlines(n entryNamer, record int) ([]headline, error) {
	var out []headline
	for i, t := range rec.rev.Add.All() {
		reach, ok := rec.reach(i)
		if rec.quiet[i] || !ok {
			continue
		}
		name, what, err := n.words(t, entryPlace{record: record, entry: i})
		if err != nil {
			return nil, fmt.Errorf("%w: the record %s: %w", errNotDescribed, rec.id, err)
		}
		out = append(out, headline{text: name + " (" + rec.rev.Role + " record) regains " + what + " on " + serversText(reach), entry: t, reach: reach})
	}
	return out, nil
}

func namerOf(head *policydoc.Doc, recs []retiredRecord) (entryNamer, error) {
	var targets []bundle.Target
	for _, rec := range recs {
		for _, t := range rec.rev.Add.All() {
			targets = append(targets, t)
		}
	}
	n, err := newEntryNamer(head, targets)
	if err != nil {
		return entryNamer{}, fmt.Errorf("%w: %w", errNotDescribed, err)
	}
	return n, nil
}

// reach is where the retire gives entry i of rec back: its scope's servers less those of rec.marked, and false when that
// leaves none.
func (rec retiredRecord) reach(i int) (serverReach, bool) {
	r, marked := scopeReach(rec.rev.Scope), rec.marked[i]
	if !r.later {
		return r, !slices.Contains(marked, r.named[0])
	}
	named := slices.DeleteFunc(slices.Clone(rec.on), func(s string) bool { return slices.Contains(marked, s) })
	if len(named) == len(rec.servers) {
		return r, true
	}
	return serverReach{named: named, later: true, judged: rec.servers, complement: true}, true
}

// errNotDescribed is a retire that the describer refuses to show an approval for, because the owner would approve an end of
// revocation that they can't see.
var errNotDescribed = errors.New("the retire can't be described, so nothing was signed")

// describeRetires is what an owner reads before a retire of records ends them: "<who> regains <what> on <servers>" for each
// entry, in 1 line joined by `; `, and past 16 entries 1 count headline before it. A target that holds a retire, or that holds
// no entry, is [errNotDescribed].
func describeRetires(head *policydoc.Doc, recs []retiredRecord) (string, error) {
	n, err := namerOf(head, recs)
	if err != nil {
		return "", err
	}
	var all []headline
	for at, rec := range recs {
		if rec.rev.Retire.Len() > 0 || rec.rev.Add.Len() == 0 {
			return "", fmt.Errorf("%w: the record %s holds a retire or no entry", errNotDescribed, rec.id)
		}
		lines, err := rec.headlines(n, at)
		if err != nil {
			return "", err
		}
		all = append(all, lines...)
	}
	texts := make([]string, len(all))
	entries := map[bundle.Target]bool{}
	var (
		everywhere bool
		servers    []string
	)
	for i, h := range all {
		texts[i], entries[h.entry] = h.text, true
		everywhere = everywhere || h.reach.later
		servers = append(servers, h.reach.named...)
	}
	line := strings.Join(texts, "; ")
	if len(all) <= maxHeadlines {
		return line, nil
	}
	slices.Sort(servers)
	servers = slices.Compact(servers)
	count := strconv.Itoa(len(all)) + " revocations stop when this record takes effect" + givingBack(len(entries), serverReach{named: servers, later: everywhere, judged: servers})
	return count + "\n" + line, nil
}

// describeRetireRecord is [describeRetires] for the owner record msg, from the records that it names, which the caller has held
// to their hashes and to the order of the retire. It refuses a retire that is not of tenant scope or that holds an entry of its
// own, and a named record of another tenant than the retire's.
func describeRetireRecord(msg []byte, named [][]byte) (string, error) {
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, msg)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errNotDescribed, err)
	}
	rev, _ := draft.DraftRevocation()
	if rev.Scope != names.ScopeTenant || rev.Add.Len() > 0 {
		return "", fmt.Errorf("%w: it is not a retire of tenant scope alone", errNotDescribed)
	}
	recs := make([]retiredRecord, len(named))
	for i, raw := range named {
		target, err := readNamed(raw)
		if err != nil {
			return "", fmt.Errorf("%w: named record %d: %w", errNotDescribed, i, err)
		}
		if target.Tenant != rev.Tenant {
			return "", fmt.Errorf("%w: named record %d is of another tenant, so its retire never acts", errNotDescribed, i)
		}
		recs[i] = retiredRecord{id: bundle.RecordID(raw), rev: target}
	}
	return describeRetires(nil, recs)
}

// readNamed reads raw as the revocation record of the kind that its role names. Only that kind accepts it, because [bundle.ParseDraft]
// holds the role of a record to its kind.
func readNamed(raw []byte) (bundle.Revocation, error) {
	var err error
	for _, kind := range []bundle.Kind{bundle.KindRevokeAgent, bundle.KindRevokeDelegated, bundle.KindRevokeNarrowing, bundle.KindRevokeOwner} {
		var draft bundle.Draft
		if draft, err = bundle.ParseDraft(kind, raw); err == nil {
			rev, _ := draft.DraftRevocation()
			return rev, nil
		}
	}
	return bundle.Revocation{}, err
}

// scopeReach is the servers that a retire of tenant scope ends a target on: every server of the tenant, the ones enrolled
// later included, for a target of tenant scope, or the 1 server of a target of server scope.
func scopeReach(targetScope string) serverReach {
	if name, ok := strings.CutPrefix(targetScope, names.ScopeServerPrefix); ok {
		return serverReach{named: []string{name}, judged: []string{name}}
	}
	return serverReach{later: true}
}

type serverReach struct {
	named    []string
	later    bool
	judged   []string
	unjudged []string
	// complement is whether form 3 may name the servers that the line leaves out, which only a "regains" headline and a "loses
	// ... again" line of 1 record may do.
	complement bool
}

const enrolledLater = "every server enrolled later"

// serversText names the servers of a line by the first form that fits, so that a line stays within a constant of its entry's
// size at any number of servers.
func serversText(r serverReach) string {
	if r.later && len(r.unjudged) == 0 && len(r.named) == len(r.judged) {
		return everyServer
	}
	if len(r.named) <= maxNamedServers {
		items := slices.Clone(r.named)
		if r.later {
			items = append(items, enrolledLater)
		}
		return strings.Join(items, ", ")
	}
	if text, ok := r.allBut(); ok {
		return text
	}
	text := strconv.Itoa(len(r.named)) + " servers"
	if r.later {
		text += " and " + enrolledLater
	}
	return text
}

// allBut is form 3: every server but the up to 8 that the line does not name. It reports false for a line that takes no
// form 3, and for one whose servers are not all of its scope.
func (r serverReach) allBut() (string, bool) {
	if !r.complement {
		return "", false
	}
	scope, all := r.judged, "every judged server of its scope"
	if r.later {
		scope, all = slices.Concat(r.judged, r.unjudged), everyServer
	}
	left := len(scope) - len(r.named)
	if left < 0 || left > maxNamedServers {
		return "", false
	}
	named := make(map[string]bool, len(r.named))
	for _, s := range r.named {
		named[s] = true
	}
	out := slices.DeleteFunc(slices.Clone(scope), func(s string) bool { return named[s] })
	switch {
	case len(out) != left:
		return "", false
	case left == 0:
		return all, true
	}
	slices.Sort(out)
	return all + " but " + strings.Join(out, ", "), true
}

func givingBack(entries int, r serverReach) string {
	return ", giving back access that " + strconv.Itoa(entries) + " revocation entries took away on " + serversText(r)
}

// entryPlace is where an entry sits among the records of 1 description and among its record's entries, each counted from 0
// here and from 1 in the text.
type entryPlace struct{ record, entry int }

// entryNamer names the revocation entries of 1 description in fixed words that every device writes byte for byte. An ID
// entry's `id` and a line entry's `command` are text that whoever wrote the record chose, so a headline names the entry by
// an agent of head, by its principal or by its place instead.
type entryNamer struct {
	head *policydoc.Doc
	// shared are the CA and the principal of each line entry whose "<who>" another line entry with another command
	// shares, which is then named by its place, because the 2 would read alike.
	shared map[lineName]bool
}

type lineName struct{ ca, principal string }

func newEntryNamer(head *policydoc.Doc, targets []bundle.Target) (entryNamer, error) {
	commands := map[lineName]string{}
	n := entryNamer{head: head, shared: map[lineName]bool{}}
	for _, t := range targets {
		if t.Principal == "" || t.Command == "" {
			continue
		}
		name, err := lineNameOf(t)
		if err != nil {
			return entryNamer{}, err
		}
		if seen, ok := commands[name]; !ok {
			commands[name] = t.Command
		} else if seen != t.Command {
			n.shared[name] = true
		}
	}
	return n, nil
}

func lineNameOf(t bundle.Target) (lineName, error) {
	ca, err := names.KeyLine(t.CA)
	if err != nil {
		return lineName{}, err
	}
	return lineName{ca: string(ca.Marshal()), principal: t.Principal}, nil
}

func (n entryNamer) words(t bundle.Target, at entryPlace) (who, what string, err error) {
	under := func(lead string) (string, error) {
		ca, err := keyName(n.head, t.CA)
		return lead + " under " + ca, err
	}
	placed := func(kind string) string {
		return kind + " " + strconv.Itoa(at.entry+1) + " of record " + strconv.Itoa(at.record+1)
	}
	switch {
	case t.Key != "":
		who, err = keyName(n.head, t.Key)
		return who, "every login it gives", err
	case t.ID != "":
		lead := placed("ID entry")
		if n.head != nil {
			if _, ok := n.head.Agents.Get(t.ID); ok {
				lead = t.ID + "'s certificates"
			}
		}
		who, err = under(lead)
		return who, "their logins", err
	case t.Principal != "" && t.Command != "":
		name, err := lineNameOf(t)
		if err != nil {
			return "", "", err
		}
		lead := t.Principal + "'s forced-command line"
		if n.shared[name] {
			lead = placed("line entry")
		}
		who, err = under(lead)
		return who, "its logins", err
	case t.Principal != "":
		ca, err := keyName(n.head, t.CA)
		return t.Principal, "every line of " + ca, err
	case t.CA != "":
		who, err = under("certificate " + strconv.FormatUint(t.Serial, 10))
		return who, "its logins", err
	}
	return "", "", errors.New("an entry names nothing")
}

// entryFields are the fields of t that a headline leaves out: an ID entry's `id` and a line entry's `command`, each quoted,
// and "" for any other entry.
func entryFields(t bundle.Target) string {
	switch {
	case t.ID != "":
		return ", whose key ID is " + strconv.Quote(t.ID)
	case t.Principal != "" && t.Command != "":
		return ", whose forced command is " + strconv.Quote(t.Command)
	}
	return ""
}

func keyName(head *policydoc.Doc, line string) (string, error) {
	k, err := names.KeyLine(line)
	if err != nil {
		return "", err
	}
	return keyNameOf(head, k), nil
}

// keyNameOf names k by what head holds it as, matched by wire form ([names.SameKey]), and as "the key <fingerprint>" for
// any other key or with a nil head. A key's comment never names it.
func keyNameOf(head *policydoc.Doc, k ssh.PublicKey) string {
	fp := ssh.FingerprintSHA256(k)
	if head == nil {
		return "the key " + fp
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	same := func(other string) bool { return names.SameKey(other, line) }
	for _, a := range head.AdminKeys.All() {
		if same(a.Key) {
			return a.Label + "'s admin key"
		}
	}
	for a := range head.Agents.All() {
		if same(a.Value.Key) {
			return a.Name + "'s key"
		}
	}
	for d := range head.Delegations.All() {
		for _, key := range d.Value.Keys.All() {
			if same(key) {
				return d.Name + "'s key " + fp
			}
		}
	}
	if same(head.NarrowingKey) {
		return "the narrowing key"
	}
	for _, r := range head.ReadKeys.All() {
		if same(r.Key) {
			return r.Device + "'s read key"
		}
	}
	if same(head.RoutineCA) {
		return "the routine CA"
	}
	return "the key " + fp
}

func entryFingerprint(line string) (string, error) {
	k, err := names.KeyLine(line)
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(k), nil
}
