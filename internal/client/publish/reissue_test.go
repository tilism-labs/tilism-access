package publish

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	reissueFile    = "hosts: {web: {}, db: {}}\nroutine_sync_hours: 24\n"
	reissueChanged = reissueFile + "roles:\n  deploy: {account: deploy}\n"
	// maxCertLife is how long a helper signs a host certificate for, counted from valid_after.
	maxCertLife = 94_608_000
)

func (w *world) hostStore(t *testing.T) hosts.Hosts {
	t.Helper()
	store, err := hosts.Load(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func (w *world) hostsFile(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(w.paths.Owner, hosts.File))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func reissueWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t, "", nil)
	if err := w.publish(t); err != nil {
		t.Fatalf("the first publish: %v", err)
	}
	narrowing, sync := keyLineOf(t), keyLineOf(t)
	w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	store := hosts.Hosts{}
	for host, pin := range map[string]hosts.Pin{"web": hosts.PinKnownHosts, "db": hosts.PinFirstUse, "old": hosts.PinKnownHosts} {
		signer, line := ed25519Signer(t)
		store[host] = hosts.Host{Key: line, ReportKey: keyLineOf(t), Pin: pin, EnrolledAt: 1}
		if host == "old" {
			old := store[host]
			old.HostCert = hostCertLine(t, signer.PublicKey())
			store[host] = old
		}
	}
	if err := hosts.Save(w.paths.Owner, store); err != nil {
		t.Fatal(err)
	}
	if _, err := w.publishFile(t, reissueFile); err != nil {
		t.Fatalf("the publish that sends the first documents: %v", err)
	}
	w.out.Reset()
	return w
}

func TestALaterPublishReissuesOnlyCertificatesItCanCheck(t *testing.T) {
	t.Parallel()
	certifiesReportKey := func(store hosts.Hosts, doc policydoc.Doc, now time.Time) (map[string]*ssh.Certificate, error) {
		swapped := maps.Clone(store)
		web := swapped["web"]
		web.Key, web.ReportKey = web.ReportKey, web.Key
		swapped["web"] = web
		return hosts.BuildCerts(swapped, doc, now)
	}
	noCerts := func(hosts.Hosts, policydoc.Doc, time.Time) (map[string]*ssh.Certificate, error) { return nil, nil }
	tests := []struct {
		name    string
		life    time.Duration
		fault   string
		build   func(hosts.Hosts, policydoc.Doc, time.Time) (map[string]*ssh.Certificate, error)
		wantErr string
		asked   []string
		clamped bool
	}{
		{"a certificate of another key than the pinned one is refused", DefaultLife, "", certifiesReportKey, "certifies another key", []string{"sign-host-certs"}, false},
		{"a failed sign-host-certs ends the publish", DefaultLife, signertest.FaultFail, nil, "signing the host certificates", []string{"sign-host-certs"}, false},
		{"a failed sign-publish with no certificate to reissue ends the publish", DefaultLife, signertest.FaultFail, noCerts, "signing this policy", []string{"sign-publish"}, false},
		{"a certificate ends with the policy", DefaultLife, "", nil, "", []string{"sign-host-certs", "sign-publish"}, false},
		{"a certificate ends at the helper's bound when the policy lasts longer", 4 * 365 * 24 * time.Hour, "", nil, "", []string{"sign-host-certs", "sign-publish"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := reissueWorld(t)
			before, storeBefore := w.hostsFile(t), w.hostStore(t)
			askedBefore, grantsBefore, head := len(w.asked(t)), len(w.co.grants), w.state(t).Head.Version
			approvals := t.TempDir()
			w.helper.set(t, signertest.StateEnv, approvals)
			w.helper.set(t, signertest.FaultEnv, tc.fault)
			w.life = tc.life
			w.writePolicy(t, reissueChanged)
			w.admin.In = strings.NewReader("y\n")
			p := w.publisher()
			p.buildCertsOverride = tc.build
			err := p.Publish(t.Context())
			if asked := w.asked(t)[askedBefore:]; !slices.Equal(asked, tc.asked) {
				t.Errorf("the helper was asked %v, want %v", asked, tc.asked)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("the publish = %v, want an error that says %q", err, tc.wantErr)
				}
				if len(w.co.grants) != grantsBefore || w.state(t).Head.Version != head || !bytes.Equal(w.hostsFile(t), before) {
					t.Errorf("the coordinator took %d documents and the head is version %d, and hosts.json changed: %v, want nothing sent and nothing changed",
						len(w.co.grants)-grantsBefore, w.state(t).Head.Version, !bytes.Equal(w.hostsFile(t), before))
				}
				return
			}
			if err != nil {
				t.Fatalf("the publish: %v", err)
			}
			if got, err := signertest.Approvals(approvals); err != nil || !slices.Equal(got, []string{"sign-host-certs"}) {
				t.Errorf("the owner was asked %v (%v), want 1 approval for the policy, the documents and the certificates", got, err)
			}
			w.checkReissue(t, storeBefore, grantsBefore, tc.clamped)
		})
	}
}

func cutHostCert(t *testing.T, raw []byte) []byte {
	t.Helper()
	draft, err := bundle.ParseDraft(bundle.KindGrants, raw)
	if err != nil {
		t.Fatal(err)
	}
	g, _ := draft.DraftGrants()
	g.HostCert = ""
	_, cut, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	return cut
}

func reissueOf(t *testing.T, w *world, grants []policy.HostGrants) (approval gate.Approval, followOn []policy.HostGrants, reissued bool, g *gate.Gate, state string) {
	t.Helper()
	state = t.TempDir()
	w.helper.set(t, signertest.StateEnv, state)
	s, err := signer.Load(t.Context(), signer.Config{Kind: signer.KindExec, Cmd: w.helper.cmd(), Pub: signertest.Pub()})
	if err != nil {
		t.Fatal(err)
	}
	g = gate.New(s).WithBaseline(gate.Baseline{Published: true})
	doc := w.headDoc(t)
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	keyList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(raw)))
	if err != nil {
		t.Fatal(err)
	}
	approval, followOn, reissued, err = w.publisher().reissueCerts(g, w.hostStore(t), doc, gate.Publish{Policy: raw, KeyList: keyList}, grants)
	if err != nil {
		t.Fatalf("reissueCerts: %v", err)
	}
	return approval, followOn, reissued, g, state
}

func TestTheFollowOnOfAReissueIsTheRequestWithOnlyTheCertificatesAdded(t *testing.T) {
	t.Parallel()
	w := reissueWorld(t)
	doc := w.headDoc(t)
	grants, err := policy.HeadGrants(doc)
	if err != nil {
		t.Fatal(err)
	}
	approval, followOn, reissued, g, state := reissueOf(t, w, grants)
	if !reissued || len(followOn) != len(grants) {
		t.Fatalf("reissued %v with %d documents, want true and %d", reissued, len(followOn), len(grants))
	}
	built, err := hosts.BuildCerts(w.hostStore(t), doc, w.admin.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The request's documents are written out here and not taken from requestGrants, which this test holds.
	request := make([][]byte, len(grants))
	for i, d := range grants {
		request[i] = d.Raw
		if built[d.Server] != nil {
			continue
		}
		bare, err := d.WithHostCert(doc, "")
		if err != nil {
			t.Fatal(err)
		}
		request[i] = bare.Raw
	}
	for i, d := range followOn {
		if got := cutHostCert(t, d.Raw); !bytes.Equal(got, request[i]) {
			t.Errorf("the follow-on document of %s, cut, is not the request's", d.Server)
		}
		if certified := built[d.Server] != nil; certified != (d.Grants.HostCert != "") || certified == bytes.Equal(d.Raw, request[i]) {
			t.Errorf("the follow-on document of %s holds the host certificate %q, want one for a certified host only, and only it changed", d.Server, d.Grants.HostCert)
		}
	}
	if _, err := g.SignApproved(approval, rawOf(followOn)); err != nil {
		t.Fatalf("SignApproved: %v", err)
	}
	if got, err := signertest.Approvals(state); err != nil || !slices.Equal(got, []string{"sign-host-certs"}) {
		t.Errorf("the owner was asked %v (%v), want the 1 approval of the certificates", got, err)
	}
}

func TestAHostWithNoDocumentInThePublishGetsNoCertificate(t *testing.T) {
	t.Parallel()
	w := reissueWorld(t)
	grants, err := policy.HeadGrants(w.headDoc(t))
	if err != nil {
		t.Fatal(err)
	}
	var onlyDB []policy.HostGrants
	for _, d := range grants {
		if d.Server == "db" {
			onlyDB = append(onlyDB, d)
		}
	}
	askedBefore := len(w.asked(t))
	if _, _, reissued, _, _ := reissueOf(t, w, onlyDB); reissued {
		t.Error("a certificate was signed for a host that has no document in the publish")
	}
	if asked := w.asked(t); len(asked) != askedBefore {
		t.Errorf("the helper was asked %v, want nothing beyond the first %d calls", asked, askedBefore)
	}
}

func (w *world) checkReissue(t *testing.T, storeBefore hosts.Hosts, grantsBefore int, clamped bool) {
	t.Helper()
	store, sent := w.hostStore(t), w.sent(t, grantsBefore)
	if _, old := sent["old"]; len(sent) != 2 || old {
		t.Errorf("the coordinator took the documents of %d servers, %v, want web and db only", len(sent), slices.Sorted(maps.Keys(sent)))
	}
	line := store["web"].HostCert
	cert, err := bundle.HostCert(line)
	if err != nil {
		t.Fatalf("web's certificate in hosts.json: %v", err)
	}
	pinned, err := names.KeyLine(storeBefore["web"].Key)
	if err != nil {
		t.Fatal(err)
	}
	expires := w.headDoc(t).Expires
	end := min(expires, int64(cert.ValidAfter)+maxCertLife) //nolint:gosec // G115: the clock is positive
	if sent["web"].HostCert != line || sent["web"].HostCertKeep || string(cert.Key.Marshal()) != string(pinned.Marshal()) ||
		int64(cert.ValidBefore) != end || (end < expires) != clamped { //nolint:gosec // G115: the clock is positive
		t.Errorf("web's document carries %q and keep %v, and hosts.json %q, which ends at %d, want the same certificate of the pinned key, ending at %d (the policy ends at %d, clamped %v)",
			sent["web"].HostCert, sent["web"].HostCertKeep, line, cert.ValidBefore, end, expires, clamped)
	}
	if sent["db"].HostCert != "" || !sent["db"].HostCertKeep || !strings.Contains(w.out.String(), "db keeps its host certificate") {
		t.Errorf("db's document carries %q and keep %v, and the owner was told %q, want no certificate, keep, and a line that names db",
			sent["db"].HostCert, sent["db"].HostCertKeep, w.out.String())
	}
	if !reflect.DeepEqual(store["db"], storeBefore["db"]) || !reflect.DeepEqual(store["old"], storeBefore["old"]) {
		t.Errorf("db is %+v and old %+v in hosts.json, want both as they were", store["db"], store["old"])
	}
}
