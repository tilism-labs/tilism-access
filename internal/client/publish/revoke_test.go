package publish

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/host/krl"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	botName          = "bot"
	botServer        = "web1"
	entriesPerRecord = 600
)

func lineOf(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func p384Signer(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, lineOf(s.PublicKey())
}

func p384LineOf(t *testing.T) string {
	t.Helper()
	_, line := p384Signer(t)
	return line
}

func ed25519Signer(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, lineOf(s.PublicKey())
}

func entries[V any](t *testing.T, pairs ...policydoc.Entry[V]) policydoc.Entries[V] {
	t.Helper()
	e, err := policydoc.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func adminLine(doc policydoc.Doc, label string) string {
	for _, k := range adminKeys(doc) {
		if k.Label == label {
			return k.Key
		}
	}
	return ""
}

type revokeWorld struct {
	*world
	now      time.Time
	ca       ssh.Signer
	caLine   string
	botLine  string
	ciLine   string
	ci       ssh.Signer
	original string
}

func newRevokeWorld(t *testing.T, edit ...func(*policydoc.Doc)) *revokeWorld {
	t.Helper()
	w := publishedWorld(t)
	ca, caLine := ed25519Signer(t)
	ci, ciLine := ed25519Signer(t)
	rw := &revokeWorld{world: w, now: time.Now().Truncate(time.Second), ca: ca, caLine: caLine, botLine: keyLineOf(t), ci: ci, ciLine: ciLine}
	w.admin.Now = func() time.Time { return rw.now }
	w.co.now = w.admin.Now
	var narrowing string
	w.narrowing, narrowing = ed25519Signer(t)
	sync := p384LineOf(t)
	w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	w.phonePublishes(t, func(d *policydoc.Doc) {
		d.Hosts = entries(t, policydoc.Entry[policydoc.Host]{Name: botServer})
		d.Roles = entries(t, policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy"}})
		d.Agents = entries(t, policydoc.Entry[policydoc.Agent]{Name: botName, Value: policydoc.Agent{Key: rw.botLine}})
		d.Grants = policydoc.NewList(policydoc.Grant{Who: botName, As: "deploy", On: botServer})
		d.Delegations = entries(t, policydoc.Entry[policydoc.Delegation]{Name: "ci", Value: policydoc.Delegation{
			Keys: policydoc.NewList(rw.ciLine), Quorum: 1, Expires: d.Expires,
			Scope: policydoc.Scope{Hosts: policydoc.NewList("*"), Kinds: policydoc.NewList("cert"), Accounts: policydoc.NewList("deploy")}}})
		d.RoutineCA, d.NarrowingKey, d.SyncKeys = caLine, narrowing, policydoc.NewList(sync)
		for _, e := range edit {
			e(d)
		}
	})
	rw.original = "hosts: {" + botServer + ": {}}\nroles:\n  deploy: {account: deploy}\nagents:\n  " + botName + ": {key: " + rw.botLine + "}\ngrants:\n  - {who: " + botName + ", as: deploy, on: " + botServer + "}\n" +
		"delegations:\n  ci:\n    keys: [" + rw.ciLine + "]\n    quorum: 1\n    expires: " + time.Unix(w.headDoc(t).Expires, 0).UTC().Format(time.RFC3339) + "\n    scope: {hosts: [\"*\"], kinds: [cert], accounts: [deploy]}\n"
	w.writePolicy(t, rw.original)
	return rw
}

func (w *world) publisher() Publisher {
	return Publisher{Admin: w.admin, Life: w.life, Verifier: w.verifier, Exe: w.exe, countLifeOverride: w.countLife, sleepOverride: w.slept.Sleep}
}

func (w *world) postedNamespace(t *testing.T, i int) string {
	t.Helper()
	sigs := w.co.posted[i].GetSigs()
	if len(sigs) != 1 {
		t.Fatalf("the posted record %d has %d signatures, want 1", i, len(sigs))
	}
	ns, err := sshsig.Namespace(sigs[0])
	if err != nil {
		t.Fatal(err)
	}
	return ns
}

func (w *world) postedRevocation(t *testing.T, i int, kind bundle.Kind) bundle.Revocation {
	t.Helper()
	d, err := bundle.ParseDraft(kind, w.co.posted[i].GetObject())
	if err != nil {
		t.Fatal(err)
	}
	rev, _ := d.DraftRevocation()
	return rev
}

func targets(rev bundle.Revocation) []bundle.Target {
	var out []bundle.Target
	for _, a := range rev.Add.All() {
		out = append(out, a)
	}
	return out
}

func buildKRL(t *testing.T, l krl.List) string {
	t.Helper()
	data, err := krl.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), render.KRLFile)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func krlRevokes(t *testing.T, list, keyLine string) bool {
	t.Helper()
	file := filepath.Join(t.TempDir(), "key.pub")
	if err := os.WriteFile(file, []byte(keyLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.CommandContext(t.Context(), "ssh-keygen", "-Q", "-f", list, file).CombinedOutput() //nolint:gosec // G204: fixed arguments and test paths
	return strings.Contains(string(out), "REVOKED")
}

func hostGrants(t *testing.T, doc policydoc.Doc) bundle.Grants {
	t.Helper()
	all, err := policy.HeadGrants(doc)
	if err != nil || len(all) != 1 {
		t.Fatalf("HeadGrants = %d documents, %v, want 1", len(all), err)
	}
	return all[0].Grants
}

func TestRevokingAnAgentPutsItsKeyAndNameOnTheRevocationList(t *testing.T) {
	t.Parallel()
	w := newRevokeWorld(t)
	g := hostGrants(t, w.headDoc(t))
	if err := w.publisher().RevokeAgent(t.Context(), botName); err != nil {
		t.Fatalf("RevokeAgent: %v", err)
	}
	if len(w.co.posted) != 1 || w.postedNamespace(t, 0) != bundle.NamespaceRevokeAgent {
		t.Fatalf("the coordinator took %d records, the first in %q, want 1 in the agent namespace", len(w.co.posted), w.postedNamespace(t, 0))
	}
	entry := w.co.posted[0]
	if _, err := w.verifier.VerifyAll(t.Context(), []ssh.PublicKey{w.read.PublicKey()}, bundle.NamespaceRevokeAgent, entry.GetObject(), entry.GetSigs(), 1); err != nil {
		t.Errorf("the record is not the read key's: %v", err)
	}
	if want := slices.Concat(firstAsked, []string{"sign-publish"}); !slices.Equal(w.asked(t), want) {
		t.Errorf("the helper was asked %v, want %v: the publish alone, since the record takes no touch", w.asked(t), want)
	}
	expires := w.now.Unix() + policydoc.UnprovenCertEnd
	got := targets(w.postedRevocation(t, 0, bundle.KindRevokeAgent))
	for _, entry := range got {
		if entry.ID != "" && entry.NotAfter < expires {
			t.Errorf("the ID entry %+v ends before now plus %d seconds, which would stop counting while the agent's newest certificate still logs in", entry, policydoc.UnprovenCertEnd)
		}
	}
	for _, row := range []struct {
		name  string
		entry bundle.Target
	}{
		{"the agent's key", bundle.Target{Key: w.botLine}},
		{"its name under the routine CA", bundle.Target{CA: w.caLine, ID: botName, NotAfter: expires}},
		{"its name under the delegation's key", bundle.Target{CA: w.ciLine, ID: botName, NotAfter: expires}},
	} {
		if !slices.Contains(got, row.entry) {
			t.Errorf("%s: the record holds %+v, want the entry %+v", row.name, got, row.entry)
		}
	}
	verified, err := w.verifier.VerifyAll(t.Context(), []ssh.PublicKey{w.read.PublicKey()}, bundle.NamespaceRevokeAgent, entry.GetObject(), entry.GetSigs(), 1)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := bundle.Parse(verified)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := bundle.Admit(g, nil, parsed, w.now)
	if err != nil {
		t.Fatalf("a host refuses the record: %v", err)
	}
	out, err := render.Render(render.Input{Grants: g, Revoked: bundle.Revoke(g, []bundle.Record{rec}, w.now), Now: w.now, Live: "/etc/tlmaccess/current"})
	if err != nil {
		t.Fatal(err)
	}
	if !krlRevokes(t, buildKRL(t, out.KRL), w.botLine) {
		t.Error("the KRL does not hold the agent's key")
	}
	if file, err := os.ReadFile(filepath.Join(w.paths.Owner, policy.FileName)); err != nil || strings.Contains(string(file), botName+":") || strings.Contains(string(file), "who: "+botName) {
		t.Errorf("policy.yaml still names the agent: %v\n%s", err, file)
	}
	if _, held := w.headDoc(t).Agents.Get(botName); held || w.state(t).Head.Version != 3 {
		t.Errorf("the head at version %d still holds the agent: %v", w.state(t).Head.Version, held)
	}
}

func TestAgentRevocationNamesOnlyAnAgentOfThePolicy(t *testing.T) {
	t.Parallel()
	agent := policydoc.Entry[policydoc.Agent]{Name: botName, Value: policydoc.Agent{Key: newKeyLine(t)}}
	agents, err := policydoc.NewEntries(agent)
	if err != nil {
		t.Fatal(err)
	}
	doc := policydoc.Doc{
		Tenant: tenant, Agents: agents,
		AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: newKeyLine(t), Label: "phone", Kind: "software"}),
	}
	now := time.Unix(1_800_000_000, 0)
	tests := []struct {
		name  string
		agent string
		want  string
	}{
		{"an agent of the policy", botName, ""},
		{"a name that no agent has", "ghost", `no agent "ghost"`},
		{"the label of an admin key", "phone", `no agent "phone"`},
		{"an empty name", "", `no agent ""`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rev, err := agentRevocation(doc, tc.agent, now)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("agentRevocation(%q) = %v, want a refusal that says %q", tc.agent, err, tc.want)
				}
				return
			}
			if err != nil || rev.Role != "agent" || rev.Scope != "tenant" || rev.Tenant != tenant || !slices.Contains(targets(rev), bundle.Target{Key: agent.Value.Key}) {
				t.Errorf("agentRevocation(%q) = %+v, %v, want an agent record of the tenant that revokes the agent's key", tc.agent, rev, err)
			}
		})
	}
}

func TestARevocationThatThePolicyCannotMakeIsRefusedAndNothingIsSent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		agent   string
		lapsed  bool
		wantErr string
	}{
		{"a name that no agent has", "ghost", false, "has no agent"},
		{"a head that has expired", botName, true, "expired at"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newRevokeWorld(t)
			if tc.lapsed {
				err := w.admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
					_, err := w.publisher().openRevocation(t.Context(), paths, s, "")
					return err
				})
				if err != nil {
					t.Fatal(err)
				}
				w.admin.Now = func() time.Time { return w.now.Add(2 * DefaultLife) }
				w.co.now = w.admin.Now
			}
			err := w.publisher().RevokeAgent(t.Context(), tc.agent)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("RevokeAgent(%q) = %v, want an error saying %q", tc.agent, err, tc.wantErr)
			}
			if file, readErr := os.ReadFile(filepath.Join(w.paths.Owner, policy.FileName)); readErr != nil || string(file) != w.original || len(w.co.posted) != 0 {
				t.Errorf("the coordinator took %d records and policy.yaml is %q (%v), want none and the original", len(w.co.posted), file, readErr)
			}
		})
	}
}

func TestAReadKeyRecordForAKeyThatIsNoAgentsIsRefusedBeforeItIsSent(t *testing.T) {
	t.Parallel()
	w := newRevokeWorld(t)
	doc := w.headDoc(t)
	tests := []struct {
		name  string
		entry bundle.Target
	}{
		{"an admin key", bundle.Target{Key: adminLine(doc, "phone")}},
		{"an agent's name under an admin CA", bundle.Target{CA: adminLine(doc, "phone"), ID: botName, NotAfter: w.now.Add(time.Hour).Unix()}},
	}
	// The rows run in turn, because they share the parent's world and each holds its lock.
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := w.admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
				r, err := w.publisher().openRevocation(t.Context(), paths, s, "")
				if err != nil {
					t.Fatal(err)
				}
				rev := bundle.Revocation{Tenant: doc.Tenant, Role: "agent", Scope: "tenant", TS: 1, Add: bundle.NewList(tc.entry)}
				_, err = r.signed(t.Context(), bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent, rev, r.read.SignAgentRecord)
				return err
			})
			if !errors.Is(err, bundle.ErrScope) || len(w.co.posted) != 0 {
				t.Errorf("signing the record = %v with %d records posted, want a refusal with Scope and none sent", err, len(w.co.posted))
			}
		})
	}
}

func storedCert(t *testing.T, serial uint64, now time.Time, validBefore uint64, signer ssh.Signer) *ownerv1.AccessRequest {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyLineOf(t)))
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: pub, Serial: serial, CertType: ssh.UserCert, KeyId: botName, ValidPrincipals: []string{"deploy@" + botServer},
		ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: validBefore} //nolint:gosec // G115: the clock is after 1970
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	return &ownerv1.AccessRequest{Request: &commonv1.Signed{Payload: []byte("{}"), Sig: []byte("x")}, State: ownerv1.RequestState_REQUEST_STATE_APPROVED,
		Approval: &ownerv1.AccessRequest_Cert{Cert: cert.Marshal()}}
}

const noEnd = time.Duration(-1)

type issued struct {
	by     func(w *revokeWorld) ssh.Signer
	forged bool
	life   time.Duration
}

type serialEntry struct {
	ca   string
	life time.Duration
}

func TestACertRevocationHasAnEntryUnderEveryCAOfTheHeadWhateverTheServiceLists(t *testing.T) {
	t.Parallel()
	const serial = 1201
	delegate := func(w *revokeWorld) ssh.Signer { return w.ci }
	admin := func(w *revokeWorld) ssh.Signer { return w.phone }
	stranger := func(*revokeWorld) ssh.Signer { s, _ := ed25519Signer(t); return s }
	atThreshold2 := func(d *policydoc.Doc) { d.AdminThreshold = 2 }
	noRoutineCA := func(d *policydoc.Doc) { d.RoutineCA = "" }
	const past = (policydoc.UnprovenCertEnd + 3600) * time.Second
	tests := []struct {
		name    string
		head    func(*policydoc.Doc)
		certs   []issued
		endless bool
		longer  []serialEntry
		skipped bool
	}{
		{"a list that holds no certificate of the serial", nil, nil, false, nil, false},
		{"a list that holds no certificate of the serial, at a threshold of 2", atThreshold2, nil, false, nil, true},
		{"a head with no routine CA and a list that holds no certificate of the serial", noRoutineCA, nil, false, nil, false},
		{"an admin certificate that ends before the floor", nil, []issued{{admin, false, time.Hour}}, false, nil, false},
		{"an admin certificate that ends after the floor", nil, []issued{{admin, false, past}}, false, []serialEntry{{"phone", past}}, false},
		{"2 certificates of 1 CA, the later listed first", nil, []issued{{admin, false, past + time.Hour}, {admin, false, past}}, false, []serialEntry{{"phone", past + time.Hour}}, false},
		{"2 CAs that signed 1 serial", nil, []issued{{delegate, false, past}, {admin, false, past + time.Hour}}, false, []serialEntry{{"ci", past}, {"phone", past + time.Hour}}, false},
		{"a certificate with no end", nil, []issued{{admin, false, noEnd}}, false, []serialEntry{{"phone", noEnd}}, false},
		{"a list that never ends", nil, []issued{{admin, false, past}}, true, []serialEntry{{"phone", past}}, false},
		{"a certificate of a signer that is no CA of the head", nil, []issued{{stranger, false, past}}, false, nil, false},
		{"a certificate that claims an admin key and another key signed", nil, []issued{{stranger, true, past}}, false, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var edits []func(*policydoc.Doc)
			if tc.head != nil {
				edits = append(edits, tc.head)
			}
			w := newRevokeWorld(t, edits...)
			w.co.endless.Store(tc.endless)
			for _, c := range tc.certs {
				validBefore := uint64(ssh.CertTimeInfinity)
				if c.life != noEnd {
					validBefore = uint64(w.now.Add(c.life).Unix()) //nolint:gosec // G115: the clock is after 1970
				}
				req := storedCert(t, serial, w.now, validBefore, c.by(w))
				if c.forged {
					req = forgedCert(t, req, adminLine(w.headDoc(t), "phone"))
				}
				w.co.approved = append(w.co.approved, req)
			}
			w.out.Reset()
			err := w.publisher().RevokeCert(t.Context(), serial)
			if tc.skipped != errors.Is(err, ErrSkippedUntilQuorum) || (!tc.skipped && err != nil) {
				t.Fatalf("RevokeCert = %v, want skipped = %v", err, tc.skipped)
			}
			doc := w.headDoc(t)
			ends := map[string]int64{w.ciLine: w.now.Unix() + policydoc.UnprovenCertEnd}
			if doc.RoutineCA != "" {
				ends[w.caLine] = ends[w.ciLine]
			}
			for _, k := range adminKeys(doc) {
				ends[k.Key] = ends[w.ciLine]
			}
			for _, e := range tc.longer {
				ca := map[string]string{"routine": w.caLine, "ci": w.ciLine}[e.ca]
				if ca == "" {
					ca = adminLine(doc, e.ca)
				}
				ends[ca] = 0
				if e.life != noEnd {
					ends[ca] = w.now.Add(e.life).Unix()
				}
			}
			var want []bundle.Target
			for _, ca := range slices.Sorted(maps.Keys(ends)) {
				want = append(want, bundle.Target{CA: ca, Serial: serial, NotAfter: ends[ca]})
			}
			if len(w.co.posted) != 1 {
				t.Fatalf("the coordinator took %d records, want 1", len(w.co.posted))
			}
			if got, ns := targets(w.postedRevocation(t, 0, bundle.KindRevokeOwner)), w.postedNamespace(t, 0); !slices.Equal(got, want) || ns != bundle.NamespaceRevokeOwner {
				t.Fatalf("the record holds %+v in %s, want %+v in %s", got, ns, want, bundle.NamespaceRevokeOwner)
			}
			told := w.out.String()
			if !strings.Contains(told, fmt.Sprintf(certWrittenNote, serial, len(want))) || !strings.Contains(told, "tilism agent revoke NAME") {
				t.Errorf("the owner was told %q, want that the posted record has an entry under each of the %d CAs, naming agent revoke", told, len(want))
			}
			if strings.Contains(told, "hosts skip its entries under the admin keys") != tc.skipped {
				t.Errorf("the owner was told %q, want the word that hosts skip the admin keys' entries = %v", told, tc.skipped)
			}
		})
	}
}

func TestACertRevocationThatIsNotPostedNeverTellsTheOwnerWhatThePostedRecordHolds(t *testing.T) {
	t.Parallel()
	w := newRevokeWorld(t)
	fail := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		return nil, errors.New("the store is down")
	}
	w.co.answerRecords.Store(&fail)
	err := w.publisher().RevokeCert(t.Context(), 1201)
	if err == nil || !strings.Contains(err.Error(), "could not be sent") || strings.Contains(w.out.String(), "The posted record") {
		t.Fatalf("RevokeCert = %v and the owner was told %q, want a send that failed and no word of a posted record", err, w.out)
	}
}

func TestAHeldCertRevocationSaysThatHostsSkipAnAdminEntryUntilAQuorumSigns(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		threshold uint64
		wantNote  bool
	}{
		{"a threshold of 2", 2, true},
		{"a threshold of 1", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newRevokeWorld(t, func(d *policydoc.Doc) { d.AdminThreshold = tc.threshold })
			fail := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
				return nil, errors.New("the store is down")
			}
			w.co.answerRecords.Store(&fail)
			w.out.Reset()
			err := w.publisher().RevokeCert(t.Context(), 1201)
			if !errors.Is(err, ErrRecordHeld) || errors.Is(err, ErrSkippedUntilQuorum) {
				t.Fatalf("RevokeCert = %v, want the held record's error", err)
			}
			if told := w.out.String(); strings.Contains(told, "hosts skip its entries") != tc.wantNote || (tc.wantNote && !strings.Contains(told, "is held on this device")) {
				t.Errorf("the owner was told %q, want the word that hosts skip the entries = %v, with the record held", told, tc.wantNote)
			}
		})
	}
}

func forgedCert(t *testing.T, req *ownerv1.AccessRequest, caLine string) *ownerv1.AccessRequest {
	t.Helper()
	pub, err := ssh.ParsePublicKey(req.GetCert())
	if err != nil {
		t.Fatal(err)
	}
	cert := pub.(*ssh.Certificate) //nolint:forcetypeassert // the test built it as one
	ca, _, _, _, err := ssh.ParseAuthorizedKey([]byte(caLine))
	if err != nil {
		t.Fatal(err)
	}
	cert.SignatureKey = ca
	return &ownerv1.AccessRequest{Request: req.GetRequest(), State: req.GetState(), Approval: &ownerv1.AccessRequest_Cert{Cert: cert.Marshal()}}
}
