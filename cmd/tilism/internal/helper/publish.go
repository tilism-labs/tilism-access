package helper

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type batch struct {
	name, answer string
	records      bool
}

var (
	firstBatch     = batch{"sign-first-publish", "refusing to sign the first publish", false}
	publishBatch   = batch{"sign-publish", "refusing to sign this publish as a pair", true}
	recoveryBatch  = batch{"sign-recovery-publish", "refusing to sign the recovery publish", false}
	hostCertsBatch = batch{"sign-host-certs", "refusing to sign these host certificates", false}
)

const (
	// grantsChunks is the pair, a bundle pair and a host-key pair for each of a policy's 4,096 servers, and the login.
	grantsChunks = 4 + 2*2*4096 + 1
	// shortestEntry is an entry's 3 length prefixes around the shortest armored signature, which bounds sign-publish.
	shortestEntry = 3*4 + 57
	recordsChunks = 4 + 2*(afterPairBytes/shortestEntry) + 1
	notPreimage   = "a pair does not start with an SSHSIG preimage of sha512 that holds the SHA-512 of its message"
)

// framingError is a batch's "bad <name> framing" refusal, which signHostCerts answers as it is.
type framingError struct{ refusal }

func (e framingError) Unwrap() error { return e.refusal }

func (b batch) framing(format string, args ...any) error {
	return framingError{refusal{"bad " + b.name + " framing: " + fmt.Sprintf(format, args...)}}
}

func (b batch) split(in []byte, limit, most int) ([][]byte, error) {
	if len(in) > limit {
		return nil, b.framing("the request is longer than %d bytes", limit)
	}
	parts, ok := chunks(in, most)
	if !ok {
		return nil, b.framing("a chunk length is cut short or runs past the end of stdin, or there are more than %d chunks", most)
	}
	return parts, nil
}

type entry struct {
	record    []byte
	namespace string
	kind      bundle.Kind
	sigs      [][]byte
	rev       bundle.Revocation
}

type publishReq struct {
	policy, keyList               message
	bundles, hostKeys, owners     []message
	entries                       []entry
	login                         []byte
	misordered, recordsMisordered bool
}

func (b batch) readPublish(parts [][]byte) (*publishReq, error) {
	if len(parts) < 4 {
		return nil, b.framing("there are fewer than the 4 chunks of the policy and its key list")
	}
	p := &publishReq{}
	var ok1, ok2 bool
	p.policy, ok1 = bind(parts[0], parts[1])
	p.keyList, ok2 = bind(parts[2], parts[3])
	if !ok1 || !ok2 {
		return nil, b.framing(notPreimage)
	}
	rest := parts[4:]
	if len(rest)%2 == 1 {
		p.login, rest = rest[len(rest)-1], rest[:len(rest)-1]
	}
	for i := 0; i < len(rest); i += 2 {
		after := len(p.entries)+len(p.owners) > 0
		// A record's bytes start with "{" and every preimage with SSHSIG.
		if b.records && !bytes.HasPrefix(rest[i], []byte("SSHSIG")) {
			e, err := b.readEntry(rest[i], rest[i+1])
			if err != nil {
				return nil, err
			}
			p.recordsMisordered = p.recordsMisordered || len(p.owners) > 0
			p.entries = append(p.entries, e)
			continue
		}
		m, ok := bind(rest[i], rest[i+1])
		switch {
		case !ok:
			return nil, b.framing(notPreimage)
		case m.namespace == bundle.NamespaceGrants:
			p.misordered = p.misordered || len(p.hostKeys) > 0
			p.recordsMisordered = p.recordsMisordered || after
			p.bundles = append(p.bundles, m)
		case m.namespace == hostreport.NamespaceHostKey:
			p.recordsMisordered = p.recordsMisordered || after
			p.hostKeys = append(p.hostKeys, m)
		case b.records && m.namespace == ownerNamespace:
			p.owners = append(p.owners, m)
		default:
			return nil, b.framing("a pair after the first 2 is of the namespace %s, which %s does not take", quoted(m.namespace), b.name)
		}
	}
	return p, nil
}

func signatureList(chunk []byte, most int) ([][]byte, bool) {
	sigs, ok := chunks(chunk, most)
	ok = ok && len(sigs) > 0
	for _, s := range sigs {
		ok = ok && len(s) > 0 && len(s) <= maxSignature
	}
	return sigs, ok
}

func (b batch) readEntry(record, chunk []byte) (entry, error) {
	sigs, ok := signatureList(chunk, sshsig.MaxSignatures)
	if !ok {
		return entry{}, b.framing("an entry's chunk of signatures does not hold 1 to 16 signatures of 1 to 16,384 bytes each")
	}
	e := entry{record: record, sigs: sigs}
	for _, s := range sigs {
		ns, err := sshsig.Namespace(s)
		i := slices.Index(bundle.RecordNamespaces(), ns)
		if err != nil || i < 0 || (e.namespace != "" && ns != e.namespace) {
			return entry{}, b.framing("the signatures of an entry do not all name 1 namespace of a revocation record")
		}
		e.namespace, e.kind = ns, bundle.KindRevokeOwner+bundle.Kind(i) //nolint:gosec // G115: i < 4
	}
	d, err := bundle.ParseDraft(e.kind, record)
	if err != nil {
		return entry{}, b.framing("an entry is no revocation record of its signatures' namespace: %v", err)
	}
	e.rev, _ = d.DraftRevocation()
	return e, nil
}

func (c *call) requireSigners(owners bool) error {
	ns := []string{policydoc.Namespace, policydoc.KeyListNamespace, bundle.NamespaceGrants, hostreport.NamespaceHostKey}
	if owners {
		ns = append(ns, ownerNamespace)
	}
	for _, n := range ns {
		if _, err := c.mayDescribe(n); err != nil {
			return err
		}
	}
	return nil
}

type pair struct {
	doc  policydoc.Doc
	sum  [32]byte
	list policydoc.KeyList
	p    shownPolicy
}

func readPair(r *publishReq) (*pair, error) {
	if r.policy.namespace != policydoc.Namespace || r.keyList.namespace != policydoc.KeyListNamespace {
		return nil, refuse(toSignAnswer, "the first 2 pairs are not a policy and its key list")
	}
	d, err := policydoc.ParseDraft(r.policy.message)
	if err != nil {
		return nil, refuse(toSignAnswer, policyRefused+"%v", err)
	}
	list, err := policydoc.DecodeKeyList(r.keyList.message)
	if err != nil {
		return nil, refuse(toSignAnswer, "the key list is refused: %v", err)
	}
	pr := &pair{doc: d.DraftDoc(), sum: sha256.Sum256(r.policy.message), list: list}
	if !tiedKeyList(pr.doc, r.policy.message, r.keyList.message) {
		return nil, refuse(toSignAnswer, "the key list is not the list of the policy that the request carries")
	}
	return pr, nil
}

func (c *call) ownSeal(d policydoc.Doc) string {
	for _, a := range d.AdminKeys.All() {
		if names.LineIsKey(a.Key, c.key) {
			for _, r := range d.ReadKeys.All() {
				if r.Device == a.Label {
					return r.SealKey
				}
			}
		}
	}
	return ""
}

func (c *call) holdSeal(d policydoc.Doc, kept *policydoc.Doc) error {
	own := c.ownSeal(d)
	if c.SealPub == "" || own == c.SealPub || (kept != nil && own == c.ownSeal(*kept)) {
		return nil
	}
	return refuse(toSignAnswer, "the policy does not give this device's read key the seal key that this helper answers")
}

// holdNotRecovery refuses a policy that lists this call's key as a recovery key, which is the owner's offline key.
func (c *call) holdNotRecovery(d policydoc.Doc) error {
	for _, a := range d.AdminKeys.All() {
		if a.Kind == policydoc.KindRecovery && sameSecret(a.Key, c.key) {
			return refuse(toSignAnswer, "the policy lists this device's key as the recovery key %s, so this device "+
				"alone would meet a recovery count", quoted(a.Label))
		}
	}
	return nil
}

type bundleShown struct {
	g bundle.Grants
	s shownGrants
}

type rest struct {
	bundles  []bundleShown
	hostKeys []hostreport.KeyDoc
	login    *ssh.Certificate
}

func (c *call) checkRest(r *publishReq, now, was *policydoc.Doc, bases bool) (*rest, error) {
	if r.misordered {
		return nil, refuse(toSignAnswer, "a bundle comes after a host key document")
	}
	out := &rest{}
	var err error
	if out.bundles, err = c.checkBundles(r.bundles, now, was, bases); err != nil {
		return nil, err
	}
	for _, b := range out.bundles {
		if err := c.heldToRecord(b.g); err != nil {
			return nil, err
		}
	}
	if out.hostKeys, err = checkHostKeys(r.hostKeys, *now); err != nil {
		return nil, err
	}
	if r.login != nil {
		cert, err := parseToSign(r.login)
		if err != nil {
			return nil, refuse(toSignAnswer, "the login certificate is refused: %v", err)
		}
		if fault := c.publishLoginFault(cert, *now); fault != "" {
			return nil, refuse(toSignAnswer, "the login certificate is refused: %s", fault)
		}
		out.login = cert
	}
	return out, nil
}

func (c *call) checkBundles(msgs []message, now, was *policydoc.Doc, bases bool) ([]bundleShown, error) {
	if len(msgs) > now.Hosts.Len() {
		return nil, refuse(toSignAnswer, "the request carries %d bundles, and the policy has %d servers", len(msgs), now.Hosts.Len())
	}
	out := make([]bundleShown, 0, len(msgs))
	for _, m := range msgs {
		d, err := bundle.ParseDraft(bundle.KindGrants, m.message)
		if err != nil {
			return nil, refuse(toSignAnswer, "a bundle is refused: %v", err)
		}
		g, _ := d.DraftGrants()
		if slices.ContainsFunc(out, func(b bundleShown) bool { return b.g.Server == g.Server }) {
			return nil, refuse(toSignAnswer, "2 bundles are for the server %s", quoted(g.Server))
		}
		var base *head
		if b, ok := c.Bases[g.Server]; ok && bases {
			base = &b
		}
		s, err := grantsShown(g, m.message, now, was, base, c.Now)
		if err != nil {
			return nil, refuse(toSignAnswer, "the grants for %s are refused: %v", quoted(g.Server), err)
		}
		out = append(out, bundleShown{g, s})
	}
	return out, nil
}

// heldToRecord holds a bundle's host certificate to the certificate record of sign-host-certs: recorded by the hash of
// its bytes to sign, signed by this call's key, and with the bundle's server as its key ID.
func (c *call) heldToRecord(g bundle.Grants) error {
	if g.HostCert == "" {
		return nil
	}
	cert, err := bundle.HostCert(g.HostCert)
	if err != nil {
		return refuse(toSignAnswer, "the host certificate of %s does not parse", quoted(g.Server))
	}
	tbs := certToSign(cert)
	switch {
	case !slices.Contains(c.CertificateRecord, hash32(sha256.Sum256(tbs))):
		return refuse(toSignAnswer, "the host certificate of %s is not one that sign-host-certs recorded", quoted(g.Server))
	case !bytes.Equal(cert.SignatureKey.Marshal(), c.key.Marshal()) || c.key.Verify(tbs, cert.Signature) != nil:
		return refuse(toSignAnswer, "the host certificate of %s is not signed by this call's key", quoted(g.Server))
	case cert.KeyId != g.Server:
		return refuse(toSignAnswer, "the host certificate of %s has another key ID", quoted(g.Server))
	}
	return nil
}

func certToSign(cert *ssh.Certificate) []byte {
	whole := cert.Marshal()
	return whole[:len(whole)-4-len(ssh.Marshal(cert.Signature))]
}

func checkHostKeys(msgs []message, now policydoc.Doc) ([]hostreport.KeyDoc, error) {
	out := make([]hostreport.KeyDoc, 0, len(msgs))
	for _, m := range msgs {
		d, err := hostreport.DecodeKeyDoc(m.message)
		switch {
		case err != nil:
			return nil, refuse(toSignAnswer, "a host key document is refused: %v", err)
		case d.Tenant != now.Tenant:
			return nil, refuse(toSignAnswer, "a host key document is for another tenant than the policy")
		case !hasHost(now, d.Host):
			return nil, refuse(toSignAnswer, "a host key document names %s, which is no server of the policy", quoted(d.Host))
		case slices.ContainsFunc(out, func(o hostreport.KeyDoc) bool { return o.Host == d.Host }):
			return nil, refuse(toSignAnswer, "2 host key documents name %s", quoted(d.Host))
		}
		out = append(out, d)
	}
	return out, nil
}

func hasHost(d policydoc.Doc, name string) bool {
	_, ok := byName(d.Hosts)[name]
	return ok
}

type carriedShown struct {
	headlines []dropLine
	change    []string
	details   []detail
}

const noRecords = "This drops a key that signs records and carries none of its records, so its revocations, if it " +
	"signed any, can stop reaching servers enrolled after this change and stop acting on admin access and in their retires."

func (c *call) publishLoginFault(cert *ssh.Certificate, now policydoc.Doc) string {
	want := policydoc.OwnerLogins(now)
	// want is sorted and has no principal twice, so a certificate that lists one twice is longer and differs.
	got := slices.Sorted(slices.Values(cert.ValidPrincipals))
	switch {
	case cert.CertType != ssh.UserCert || cert.KeyId != loginKeyID:
		return "it is not the owner's login certificate"
	case !bytes.Equal(cert.SignatureKey.Marshal(), c.key.Marshal()):
		return "it is not signed by this call's key"
	case len(cert.Extensions) != 1 || !beginsAboutNow(cert, c.Now):
		return "it does not hold exactly permit-pty, or does not begin about now"
	case int64(cert.ValidBefore) > now.Expires: //nolint:gosec // G115: at most maxSeconds
		return "it outlives the policy"
	case !slices.Equal(got, want):
		return "its principals are not the owner's logins of the policy"
	}
	return loginFault(cert, c.key)
}

type shownPublish struct {
	was *policydoc.Doc
	pr  *pair
	*rest
}

func (s shownPublish) documents() [][]headline {
	docs := [][]headline{s.pr.p.lines}
	for _, b := range s.bundles {
		docs = append(docs, b.s.lines)
	}
	for _, h := range s.hostKeys {
		line := "Trust reports from " + escape(h.Host) + " signed by its host key (" + fp(h.Key) + ")"
		docs = append(docs, []headline{newHeadline("key", escape(h.Host), 0, widens, line)})
	}
	if s.login != nil {
		docs = append(docs, []headline{newHeadline("certificate", fingerprint(s.login.Key), 0, widens, reach(s.login, nil))})
	}
	return docs
}

func (s shownPublish) whatChanged(confirms bool) string {
	parts := nonEmpty(s.pr.p.whatChanged)
	if confirms && s.was != nil {
		parts = append(parts, confirmed(*s.was, s.pr.doc))
	}
	for _, b := range s.bundles {
		parts = append(parts, "Grants for server "+escape(b.g.Server)+": "+b.s.whatChanged)
	}
	return strings.Join(parts, " ")
}

func (s shownPublish) carries() []string {
	var out, all, full, hosts []string
	for _, b := range s.bundles {
		all = append(all, escape(b.g.Server))
		if b.s.inFull {
			full = append(full, escape(b.g.Server))
		}
	}
	for _, h := range s.hostKeys {
		hosts = append(hosts, escape(h.Host))
	}
	if len(all) > 0 {
		out = append(out, "It signs the grants of "+counted(len(all), "server", "servers")+": "+strings.Join(all, ", ")+".")
	}
	if len(full) > 0 {
		out = append(out, "It shows the grants of "+strings.Join(full, ", ")+" in full, because nothing stored here is what they follow or replace.")
	}
	if len(hosts) > 0 {
		out = append(out, "It registers the host key of "+counted(len(hosts), "server", "servers")+": "+strings.Join(hosts, ", ")+".")
	}
	return out
}

func (s shownPublish) details() []detail {
	d := append(policyRows(s.was, s.pr.doc, s.pr.sum, s.pr.p), keyListRows(s.pr.list)...)
	for _, b := range s.bundles {
		for _, r := range b.s.details {
			d = append(d, detail{escape(b.g.Server) + " grants " + r.Label, r.Value})
		}
	}
	for _, h := range s.hostKeys {
		d = append(d, detail{"host key of " + escape(h.Host), keyText(h.Key)},
			detail{"host key of " + escape(h.Host) + " signed at", when(h.TS)})
	}
	if s.login != nil {
		d = append(d, detail{"login certificate valid for", escape(duration(lifetime(s.login)))},
			detail{"login principals", nameList(policydoc.OwnerLogins(s.pr.doc))})
	}
	return d
}

func keyListRows(l policydoc.KeyList) []detail {
	return []detail{{"admin keys in the key list", strconv.Itoa(l.AdminKeys.Len())},
		{"read keys in the key list", strconv.Itoa(l.ReadKeys.Len())}}
}

func (s shownPublish) describe(carried *carriedShown) description {
	applies := "This starts a new account with version " + strconv.FormatUint(s.pr.doc.Version, 10) +
		" of its policy, and no policy is stored here before it."
	open := nonEmpty(s.pr.p.console)
	if s.was == nil {
		open = append([]string{tenantSentence(s.pr.doc.Tenant)}, keyListing(s.pr.doc, nil)...)
	} else {
		applies = "This applies version " + strconv.FormatUint(s.pr.doc.Version, 10) +
			" of the policy, which follows the stored version " + strconv.FormatUint(s.was.Version, 10) + "."
	}
	sentences := append([]string{applies}, s.carries()...)
	if s.login != nil {
		sentences = append(sentences, reach(s.login, nil)+".")
	}
	var item1 []dropLine
	rows := append([]detail{{"what changed", s.whatChanged(true)}, {"what this applies", strings.Join(sentences, " ")}},
		s.details()...)
	switch {
	case carried != nil:
		item1, open, rows = carried.headlines, append(open, carried.change...), append(rows, carried.details...)
	case s.was != nil && len(policydoc.DroppedSigningKeys(*s.was, s.pr.doc)) > 0:
		open = append(open, noRecords)
	}
	lines, reason := order(item1, s.documents()...)
	return description{Reason: reason, Kind: "Apply", Headlines: lines, Change: strings.Join(open, " "), Details: rows}
}

func signedPublish(r *publishReq, pr *pair, d description, bundles []bundleShown) *decoded {
	out := &decoded{Description: d, PolicyTenant: pr.doc.Tenant, AgentKeys: pr.p.agents,
		PolicyHead: &head{Version: pr.doc.Version, Hash: pr.sum, Document: r.policy.message}}
	for _, m := range slices.Concat([]message{r.policy, r.keyList}, r.bundles, r.hostKeys, r.owners) {
		out.ToSign = append(out.ToSign, toSign{m.namespace, m.preimage})
	}
	if r.login != nil {
		out.ToSign = append(out.ToSign, toSign{Bytes: r.login})
	}
	for _, b := range bundles {
		h := bundleHead{Server: b.g.Server}
		h.Head.head = b.s.head
		out.Bundles = append(out.Bundles, h)
	}
	return out
}

func (c *call) signFirstPublish() (*decoded, error) {
	b := firstBatch
	parts, err := b.split(c.Stdin, batchLimit, grantsChunks)
	if err != nil {
		return nil, err
	}
	r, err := b.readPublish(parts)
	if err != nil {
		return nil, err
	}
	d, err := c.firstPublish(r)
	return d, reanswer(err, b.answer)
}

func (c *call) firstPublish(r *publishReq) (*decoded, error) {
	if err := c.requireSigners(false); err != nil {
		return nil, err
	}
	if c.Policy != nil {
		return nil, refuse(toSignAnswer, "this machine holds a policy, and a first publish has none before it")
	}
	pr, err := readPair(r)
	if err != nil {
		return nil, err
	}
	now := pr.doc
	switch {
	case now.Version != 1:
		return nil, refuse(toSignAnswer, "the policy is version %d, and a first publish is version 1", now.Version)
	case slices.Contains(c.HeldTenants, now.Tenant):
		return nil, refuse(toSignAnswer, "this device has held the account %s, and a device whose key that account "+
			"already holds takes its first baseline by a device invite, a recovery or a move", quoted(accountName(now.Tenant)))
	}
	if err := c.holdNotRecovery(now); err != nil {
		return nil, err
	}
	if _, err := c.chainPosition(nil, now); err != nil {
		return nil, err
	}
	if err := c.holdSeal(now, nil); err != nil {
		return nil, err
	}
	pr.p = policyChange(nil, now)
	rs, err := c.checkRest(r, &now, nil, false)
	if err != nil {
		return nil, err
	}
	for _, b := range rs.bundles {
		if b.g.Previous != "" {
			return nil, refuse(toSignAnswer, "the grants for %s have a previous, and a server's first grants document has none", quoted(b.g.Server))
		}
	}
	s := shownPublish{pr: pr, rest: rs}
	return signedPublish(r, pr, s.describe(nil), rs.bundles), nil
}

func confirmed(was, now policydoc.Doc) string {
	var in, out, changed []string
	keyMoves(&in, &out, &changed, "admin key", items(was.AdminKeys), items(now.AdminKeys), adminLine, adminShown)
	keyMoves(&in, &out, &changed, "read key", items(was.ReadKeys), items(now.ReadKeys), readLine, readShown)
	var clauses []string
	for i, keys := range [][]string{in, out, changed} {
		if len(keys) > 0 {
			clauses = append(clauses, []string{"adds ", "removes ", "changes "}[i]+sentenceList(keys))
		}
	}
	if len(clauses) == 0 {
		return "The key list confirms the admin keys and the read keys of the stored policy, unchanged."
	}
	return "The key list confirms the keys of the new policy: it " + sentenceList(clauses) + "."
}

func keyMoves[T any](in, out, changed *[]string, label string, was, now []T, key func(T) string, s shown[T]) {
	w, n := bySecret(was, key), bySecret(now, key)
	add, gone, kept := delta(w, n)
	for _, id := range add {
		*in = append(*in, label+" "+fp(key(n[id])))
	}
	for _, id := range gone {
		*out = append(*out, label+" "+fp(key(w[id])))
	}
	for _, id := range kept {
		if d := s.differ(w[id], n[id]); len(d) > 0 {
			*changed = append(*changed, label+" "+fp(key(n[id]))+" ("+strings.Join(d, ", ")+")")
		}
	}
}
