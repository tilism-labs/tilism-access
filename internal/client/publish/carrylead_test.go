package publish

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestACarryPastTheFloorLeadsWithTheFloodHeadline(t *testing.T) {
	t.Parallel()
	w := newHeadlineWorld(t)
	both := []string{"db1", "web1"}
	ca := parsedKey(t, keyLineOf(t))
	rest := func(t *testing.T, docs []policy.HostGrants, certs ...*ssh.Certificate) int {
		t.Helper()
		n, err := requestRest(docs, certs, ca)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	framing := 8 + rest(t, nil)
	big := make([]byte, signer.MaxAfterPair)
	docOf := func(n int) []policy.HostGrants { return []policy.HostGrants{{Server: "db1", Raw: big[:n]}} }
	toFloor := docOf(signer.MaxAfterPair - framing - 1 - (rest(t, docOf(0)) - rest(t, nil)))
	cert := &ssh.Certificate{Key: parsedKey(t, keyLineOf(t)), CertType: ssh.HostCert, KeyId: "db1", ValidPrincipals: []string{"db1"}, ValidBefore: 2_000_000_000}
	tests := []struct {
		name      string
		namespace string
		role      string
		size      int
		grants    []policy.HostGrants
		certs     []*ssh.Certificate
		flood     bool
		narrowing bool
	}{
		{"a read key's records past the floor", bundle.NamespaceRevokeAgent, "agent", signer.MaxAfterPair - framing + 1, nil, nil, true, false},
		{"a read key's records at the floor", bundle.NamespaceRevokeAgent, "agent", signer.MaxAfterPair - framing, nil, nil, false, false},
		{"the narrowing key's records past the floor", bundle.NamespaceRevokeNarrowing, "narrowing", signer.MaxAfterPair, nil, nil, false, true},
		{"grants documents that pass the floor alone", bundle.NamespaceRevokeAgent, "agent", 1, docOf(len(big)), nil, true, false},
		{"grants documents at the floor", bundle.NamespaceRevokeAgent, "agent", 1, toFloor, nil, false, false},
		{"grants documents at the floor with a reissued certificate", bundle.NamespaceRevokeAgent, "agent", 1, toFloor, []*ssh.Certificate{cert}, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := listed("a", "tenant", bundle.CaseNoSigner, both, nil, carriedOn(acting(keyLineOf(t), both...), both...))
			rec.Role = tc.role
			c := &carry{
				change: w.change, plan: planOf(rec), keep: keepEvery(nil), rest: rest(t, tc.grants, tc.certs...),
				records: []bundle.Stored{{ID: "a", Namespace: tc.namespace, Signers: []ssh.PublicKey{w.dropped}}},
				entries: map[string]*commonv1.Entry{"a": {Object: big[:tc.size]}},
			}
			if tc.narrowing {
				c.change.Tenant = tenant
				c.offered = c.carriedItems()
				c.keep = c.keepByDefault(c.offered)
			}
			text, err := c.text(policydoc.Doc{})
			if err != nil {
				t.Fatal(err)
			}
			headline := 0
			if tc.narrowing {
				headline = 1
				if text.lead[0] != narrowingHeadline {
					t.Errorf("the first line is %q, want the headline of the narrowing key's default drop", text.lead[0])
				}
			}
			if tc.flood {
				headline = 1
				if !strings.HasPrefix(text.lead[0], "This change carries more than 16,777,216 bytes after the policy") {
					t.Errorf("the first line is %q, want the floor's headline", text.lead[0])
				}
			}
			if len(text.lead) <= headline || !strings.HasSuffix(text.lead[headline], " when this takes effect.") {
				t.Errorf("the lines are %q, want the entry's headline after %d lines", text.lead, headline)
			}
		})
	}
}

func TestACarrysSizeIsTheBytesThatItsRequestFrames(t *testing.T) {
	t.Parallel()
	readKey, narrowKey := bundle.Target{Key: keyLineOf(t)}, bundle.Target{Key: keyLineOf(t)}
	both := []string{"db1", "web1"}
	read := listed("r", "tenant", bundle.CaseNoSigner, both, nil, acting(readKey.Key, both...))
	narrow := listed("n", "tenant", bundle.CaseNoSigner, both, nil, acting(narrowKey.Key, both...))
	narrow.Role = "narrowing"
	pair := func(rev bundle.Revocation) []byte {
		rev.Tenant, rev.Role, rev.Scope, rev.TS = tenant, "owner", "tenant", 1
		_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, rev)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	framed := func(raw []byte) int { return 8 + len(sshsig.Preimage(bundle.NamespaceRevokeOwner, raw)) + len(raw) }
	const entry = 104 + 92
	tests := []struct {
		name  string
		pairs [][]byte
		want  func(pairs [][]byte) int
	}{
		{"no record pair", nil, func([][]byte) int { return entry }},
		{"a pair of the narrowing key's entry alone", [][]byte{pair(bundle.Revocation{Add: bundle.NewList(narrowKey)})}, func([][]byte) int { return entry }},
		{"a pair of the read key's entry", [][]byte{pair(bundle.Revocation{Add: bundle.NewList(readKey)})}, func(p [][]byte) int { return entry + framed(p[0]) }},
		{"a pair of both keys' entries", [][]byte{pair(bundle.Revocation{Add: bundle.NewList(readKey, narrowKey)})}, func(p [][]byte) int { return entry + framed(p[0]) }},
		{"a pair that holds a retire", [][]byte{pair(bundle.Revocation{Retire: bundle.NewList(bundle.RecordID([]byte("target")))})}, func(p [][]byte) int { return entry + framed(p[0]) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := &carry{
				plan: planOf(read, narrow), pairs: tc.pairs,
				records: []bundle.Stored{{ID: "r", Namespace: bundle.NamespaceRevokeAgent}, {ID: "n", Namespace: bundle.NamespaceRevokeNarrowing}},
				entries: map[string]*commonv1.Entry{
					"r": {Object: make([]byte, 100), Sigs: [][]byte{make([]byte, 50), make([]byte, 30)}},
					"n": {Object: make([]byte, 70)},
				},
			}
			pairs, err := readPairs(c.pairs)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := c.size(pairs), tc.want(tc.pairs); got != want {
				t.Errorf("the size is %d, want %d", got, want)
			}
		})
	}
}

func TestAPlaceholderSignatureIsAsLongAsARealOne(t *testing.T) {
	t.Parallel()
	fromKey := func(t *testing.T, key crypto.Signer, err error) ssh.Signer {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromSigner(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	sk := func(t *testing.T, typ string) ssh.Signer {
		t.Helper()
		s, err := sshsigtest.NewSK(typ, 0x01)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	tests := []struct {
		name  string
		ca    func(t *testing.T) ssh.Signer
		exact bool
	}{
		{"ssh-ed25519", func(t *testing.T) ssh.Signer {
			_, k, err := ed25519.GenerateKey(rand.Reader)
			return fromKey(t, k, err)
		}, true},
		{"sk-ssh-ed25519", func(t *testing.T) ssh.Signer { return sk(t, ssh.KeyAlgoSKED25519) }, true},
		{"ecdsa-sha2-nistp256", func(t *testing.T) ssh.Signer {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			return fromKey(t, k, err)
		}, false},
		{"sk-ecdsa-sha2-nistp256", func(t *testing.T) ssh.Signer { return sk(t, ssh.KeyAlgoSKECDSA256) }, false},
		{"ecdsa-sha2-nistp384", func(t *testing.T) ssh.Signer {
			k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			return fromKey(t, k, err)
		}, false},
		{"ecdsa-sha2-nistp521", func(t *testing.T) ssh.Signer {
			k, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
			return fromKey(t, k, err)
		}, false},
		{"ssh-rsa", func(t *testing.T) ssh.Signer { k, err := rsa.GenerateKey(rand.Reader, 2048); return fromKey(t, k, err) }, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ca := tc.ca(t)
			wireLen := func(s ssh.Signer) int {
				cert := &ssh.Certificate{Key: parsedKey(t, keyLineOf(t)), CertType: ssh.HostCert, KeyId: "db1", ValidPrincipals: []string{"db1"}, ValidBefore: 2_000_000_000}
				if err := cert.SignCert(rand.Reader, s); err != nil {
					t.Fatal(err)
				}
				return len(cert.Marshal())
			}
			signed, placeholder := wireLen(ca), wireLen(placeholderSigner{ca.PublicKey()})
			if signed > placeholder || tc.exact && signed != placeholder {
				t.Errorf("a certificate is %d bytes under a real %s key and %d under the placeholder", signed, tc.name, placeholder)
			}
		})
	}
}

func TestTheCountSaysWhatIsKeptAndWhatLapses(t *testing.T) {
	t.Parallel()
	w := newHeadlineWorld(t)
	head := policydoc.Doc{ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: lineOf(w.dropped), Device: "laptop"})}
	both := []string{"db1", "web1"}
	key := keyLineOf(t)
	retire := bundle.RetireVerdict{Target: "sha256:target", Served: true, Verdict: carriedUnder("", both...).Verdict}
	withRetire := listed("a", "tenant", bundle.CaseNoSigner, both, nil, carriedUnder(key, both...))
	withRetire.Retires = []bundle.RetireVerdict{retire}
	tests := []struct {
		name string
		plan bundle.Plan
		want string
	}{
		{"3 kept and 1 lapsing", planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil,
			carriedUnder(keyLineOf(t), both...), carriedUnder(keyLineOf(t), both...), carriedUnder(keyLineOf(t), both...), acting(keyLineOf(t), both...))),
			"It keeps 3 revocations of laptop's read key, 1 lapses."},
		{"an entry and a retire that are kept", planOf(withRetire), "It keeps 2 revocations of laptop's read key, 0 lapse."},
		{"an entry that is kept and may regain on a server that was not judged", planOf(listed("a", "tenant", bundle.CaseNoSigner, []string{"db1"}, []string{"web1"}, carriedUnder(key, "db1"))),
			"It keeps 0 revocations of laptop's read key, 1 lapses."},
		{"no listed record", planOf(), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			signers := map[string][]ssh.PublicKey{"a": {w.dropped}}
			if got := keptCount(head, w.change, tc.plan, signers, keepingAll(tc.plan, true), nil); got != tc.want {
				t.Errorf("the count is %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTheCountNamesTheAgentsWhoseKeysThePairEnds(t *testing.T) {
	t.Parallel()
	w := newHeadlineWorld(t)
	head := policydoc.Doc{ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: lineOf(w.dropped), Device: "laptop"})}
	both := []string{"db1", "web1"}
	signers := map[string][]ssh.PublicKey{"a": {w.dropped}}
	withItem := planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil, carriedUnder(keyLineOf(t), both...)))
	tests := []struct {
		name   string
		plan   bundle.Plan
		agents []string
		want   string
	}{
		{"beside what the records keep", withItem, []string{"ci", "deploy"},
			"It keeps 1 revocation of laptop's read key, 0 lapse and ends the certificates of the removed keys of 2 agents (ci, deploy)."},
		{"alone", planOf(), []string{"ci"}, "It ends the certificates of the removed keys of 1 agent (ci)."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := keptCount(head, w.change, tc.plan, signers, keepingAll(tc.plan, true), tc.agents); got != tc.want {
				t.Errorf("the count is %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTheRetireHeadlinesFollowTheJoinedLine(t *testing.T) {
	t.Parallel()
	w := newHeadlineWorld(t)
	head := policydoc.Doc{ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: lineOf(w.dropped), Device: "laptop"})}
	both := []string{"db1", "web1"}
	key, ca := keyLineOf(t), keyLineOf(t)
	target := servedTarget(t, key, ca, bundle.KindRevokeAgent, "agent")
	retire := bundle.RetireVerdict{Target: target.id, Served: true, Verdict: carriedUnder("", both...).Verdict}
	retire.LapsesOn, retire.LapsesSomewhere = both, true
	rec := listed("a", "tenant", bundle.CaseNoSigner, both, nil, actingKeys(t, 17, both...)...)
	rec.Retires = []bundle.RetireVerdict{retire}
	c := listedCarry(planOf(rec), map[string]*commonv1.Entry{target.id: {Object: target.raw}, "a": {Object: []byte("x")}})
	c.change, c.keep = w.change, keepEvery(nil)
	c.records = []bundle.Stored{{ID: "a", Namespace: bundle.NamespaceRevokeAgent, Signers: []ssh.PublicKey{w.dropped}}}
	text, err := c.text(head)
	if err != nil {
		t.Fatal(err)
	}
	var joined []string
	for _, e := range rec.Entries {
		joined = append(joined, regains(t, e.Target.Key, "every server of the tenant"))
	}
	want := []string{
		"17 revocations that only laptop's read key signed stop when this takes effect, giving back access that 17 revocation entries took away on every server of the tenant.",
		strings.Join(joined, "; ") + ".",
		"the key " + fingerprint(t, key) + " loses every login it gives again on every server of the tenant; ID entry 2 of record 2 under the key " +
			fingerprint(t, ca) + " loses their logins again on every server of the tenant.",
	}
	if !slices.Equal(text.lead, want) || !strings.HasPrefix(text.kept, "It keeps ") {
		t.Errorf("the lead is\n%s\nand the count %q, want\n%s\nand a count that says \"It keeps\"", strings.Join(text.lead, "\n"), text.kept, strings.Join(want, "\n"))
	}
}

func TestACarryFreeDescriptionPastItsSizeIsShortenedToItsCounts(t *testing.T) {
	t.Parallel()
	w := newHeadlineWorld(t)
	fp := "the key " + ssh.FingerprintSHA256(w.dropped)
	both := []string{"db1", "web1"}
	target := servedTarget(t, keyLineOf(t), keyLineOf(t), bundle.KindRevokeAgent, "agent")
	retire := bundle.RetireVerdict{Target: target.id, Served: true, Verdict: carriedUnder("", both...).Verdict}
	retire.LapsesOn, retire.LapsesSomewhere = both, true
	a, b := listed("a", "tenant", bundle.CaseNoSigner, both, nil, actingKeys(t, 2, both...)...), listed("b", "tenant", bundle.CaseNoSigner, both, nil, actingKeys(t, 1, both...)...)
	a.Retires = []bundle.RetireVerdict{retire}
	_, pair, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{Tenant: tenant, Role: "owner", Scope: "tenant", TS: 1, Add: bundle.NewList(a.Entries[0].Target)})
	if err != nil {
		t.Fatal(err)
	}
	want := carryText{
		lead: []string{"3 revocations that only " + fp + " signed stop when this takes effect, giving back access that 3 revocation entries took away on every server of the tenant."},
		listing: []string{
			"2 records that " + fp + " signed are not listed, and 1 of their retires stop acting when this takes effect.",
			"A dropped key's record has no signer left: no key of its role in the new policy signed it, so it reaches no server enrolled under the new policy, it stops counting at the routine CA, and every entry and retire of it lapses unless a record pair keeps it.",
			"A carried entry of the narrowing key or a read key can act on a server that refused its record for another entry, where it never took effect.",
		},
	}
	size := keys.DescriptionBytes(want.lead) + keys.DescriptionBytes(want.listing[:2])
	build := func(pairs [][]byte, most int) *carry {
		c := listedCarry(planOf(a, b), map[string]*commonv1.Entry{target.id: {Object: target.raw}})
		c.change, c.keep, c.pairs, c.maxLines = w.change, keepEvery(nil), pairs, most
		servingPlan(c)
		c.records = []bundle.Stored{{ID: "a", Signers: []ssh.PublicKey{w.dropped}}, {ID: "b", Signers: []ssh.PublicKey{w.dropped}}}
		return c
	}
	probe, err := build(nil, 1<<30).text(policydoc.Doc{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(probe.kept, "It keeps ") || len(probe.listing) < 2 {
		t.Fatalf("the full description is\n%s\n%s\n%s\nwant a count of what is kept and the note after the records", strings.Join(probe.lead, "\n"), strings.Join(probe.listing, "\n"), probe.kept)
	}
	fullSize := keys.DescriptionBytes(probe.lead) + keys.DescriptionBytes(probe.listing[:len(probe.listing)-1])
	tests := []struct {
		name  string
		pairs [][]byte
		most  int
		short bool
		exact bool
	}{
		{"a change that carries nothing", nil, size, true, true},
		{"a change that carries an entry", [][]byte{pair}, size, false, false},
		{"a full description of exactly the size", nil, fullSize, false, false},
		{"a full description 1 byte past the size", nil, fullSize - 1, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			text, err := build(tc.pairs, tc.most).text(policydoc.Doc{})
			if err != nil {
				t.Fatal(err)
			}
			if tc.short && !tc.exact {
				if len(text.listing) == 0 || !strings.HasPrefix(text.listing[0], "2 records that ") {
					t.Errorf("the description is\n%s\n%s\nwant the short form past %d bytes", strings.Join(text.lead, "\n"), strings.Join(text.listing, "\n"), tc.most)
				}
				return
			}
			if tc.short {
				if !slices.Equal(text.lead, want.lead) || !slices.Equal(text.listing, want.listing) {
					t.Errorf("the description is\n%s\n%s\nwant\n%s\n%s", strings.Join(text.lead, "\n"), strings.Join(text.listing, "\n"), strings.Join(want.lead, "\n"), strings.Join(want.listing, "\n"))
				}
				return
			}
			if len(text.listing) == 0 || !strings.HasPrefix(text.listing[0], "The dropped key's record a has no signer left") {
				t.Errorf("the description is\n%s\n%s\nwant the full listing at %d bytes", strings.Join(text.lead, "\n"), strings.Join(text.listing, "\n"), tc.most)
			}
		})
	}
}

func TestADescriptionOfExactlyItsSizeFitsAndOneByteMoreDoesNot(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		bytes int
		fits  bool
	}{
		{"a description of exactly the size", keys.MaxLinesBytes, true},
		{"a description 1 byte past it", keys.MaxLinesBytes + 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			third := tc.bytes / 3
			d := description{
				floor:     floodHeadline,
				headlines: []string{strings.Repeat("a", third-1), strings.Repeat("b", third-1)},
				kept:      "It keeps 0 revocations of laptop, 1 lapses.",
				records:   []string{strings.Repeat("c", tc.bytes-2*third-1)},
				notes:     []string{"A carried entry of the narrowing key or a read key can act on a server that refused its record for another entry, where it never took effect."},
			}
			if got := d.size() <= keys.MaxLinesBytes; got != tc.fits {
				t.Errorf("a description of %d bytes fits = %t, want %t", tc.bytes, got, tc.fits)
			}
		})
	}
}
