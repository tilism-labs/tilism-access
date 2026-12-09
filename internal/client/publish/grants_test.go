package publish

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	serversFile    = "hosts: {web1: {}, web2: {}}\nroutine_sync_hours: 24\n"
	serversChanged = serversFile + "roles:\n  deploy: {account: deploy}\n"
	moreRoles      = "  ops: {account: ops}\n"
	threeServers   = "hosts: {web1: {}, web2: {}, web3: {}}\nroutine_sync_hours: 24\nroles:\n  deploy: {account: deploy}\n"
)

func hostCertLine(t *testing.T, hostPub ssh.PublicKey) string {
	t.Helper()
	ca, _ := ed25519Signer(t)
	cert := &ssh.Certificate{Key: hostPub, CertType: ssh.HostCert, KeyId: "web1", ValidPrincipals: []string{"web1"}, ValidBefore: uint64(time.Now().Add(time.Hour).Unix())} //nolint:gosec // G115: the clock is positive
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return lineOf(cert)
}

func serverWorld(t *testing.T, fault string) (w *world, web1Cert string) {
	t.Helper()
	w = newWorld(t, fault, nil)
	if err := w.publish(t); err != nil {
		t.Fatalf("the first publish: %v", err)
	}
	var narrowing string
	w.narrowing, narrowing = ed25519Signer(t)
	sync := p384LineOf(t)
	w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	hostSigner, hostLine := ed25519Signer(t)
	web1Cert = hostCertLine(t, hostSigner.PublicKey())
	if err := hosts.Save(w.paths.Owner, hosts.Hosts{"web1": {Key: hostLine, ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, HostCert: web1Cert, EnrolledAt: 1}}); err != nil {
		t.Fatal(err)
	}
	w.writePolicy(t, serversFile)
	w.admin.In = strings.NewReader("y\n")
	return w, web1Cert
}

func (w *world) publishFile(t *testing.T, file string) (map[string]string, error) {
	t.Helper()
	w.writePolicy(t, file)
	w.admin.In = strings.NewReader("y\n")
	return w.publisher().PublishWithHashes(t.Context())
}

func (f *coordinatorFake) heldObject(server string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if chain := f.chains[server]; len(chain) > 0 {
		return chain[0].GetObject()
	}
	return nil
}

func (w *world) sent(t *testing.T, from int) map[string]bundle.Grants {
	t.Helper()
	out := map[string]bundle.Grants{}
	for _, req := range w.co.grants[from:] {
		draft, err := bundle.ParseDraft(bundle.KindGrants, req.GetGrants().GetObject())
		if err != nil {
			t.Fatal(err)
		}
		g, _ := draft.DraftGrants()
		out[g.Server] = g
	}
	return out
}

func TestPublishSendsEachServerItsGrantsDocument(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	hashes, err := w.publisher().PublishWithHashes(t.Context())
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	cert := w.hostStore(t)["web1"].HostCert
	first := w.sent(t, 0)
	if len(w.co.grants) != 2 || first["web1"].Version != 1 || first["web2"].Version != 1 || first["web1"].Previous != "" || first["web2"].Previous != "" {
		t.Fatalf("the coordinator took %d documents, %+v, want a first document for each of web1 and web2", len(w.co.grants), first)
	}
	if first["web1"].HostCert != cert || first["web1"].HostCertKeep || first["web2"].HostCert != "" || first["web2"].HostCertKeep {
		t.Errorf("web1 carries the certificate %q and keep %v, and web2 %q and keep %v, want the stored certificate on web1 and nothing on web2",
			first["web1"].HostCert, first["web1"].HostCertKeep, first["web2"].HostCert, first["web2"].HostCertKeep)
	}
	for _, req := range w.co.grants {
		sigs := req.GetGrants().GetSigs()
		if len(sigs) != 1 {
			t.Fatalf("a document carries %d signatures, want 1", len(sigs))
		}
		if _, err := sshsig.Verify([]ssh.PublicKey{signertest.PublicKey()}, bundle.NamespaceGrants, req.GetGrants().GetObject(), sigs[0]); err != nil {
			t.Errorf("a document is not signed by the helper's key: %v", err)
		}
	}
	if want := slices.Concat(firstAsked, []string{"sign-host-certs", "sign-publish"}); !slices.Equal(w.asked(t), want) {
		t.Errorf("the helper was asked %v, want %v: the certificate, the policy and both documents in 1 approval, and no call token, because every token is the read key's", w.asked(t), want)
	}
	s := w.state(t)
	for server, hash := range hashes {
		if s.Grants[server].Hash != hash || s.Grants[server].Version != 1 || hash != bundle.RecordID(w.co.heldObject(server)) {
			t.Errorf("server %s: the published hash is %q and the floor is %+v", server, hash, s.Grants[server])
		}
	}
	later, err := w.publishFile(t, serversChanged)
	if err != nil {
		t.Fatalf("the next publish: %v", err)
	}
	next := w.sent(t, 2)
	cert = w.hostStore(t)["web1"].HostCert
	for _, server := range []string{"web1", "web2"} {
		if next[server].Version != 2 || next[server].Previous != hashes[server] || later[server] == hashes[server] {
			t.Errorf("server %s: version %d after %q, want version 2 after %q", server, next[server].Version, next[server].Previous, hashes[server])
		}
	}
	if next["web1"].HostCert != cert || next["web2"].HostCert != "" || !next["web2"].HostCertKeep || next["web1"].HostCertKeep {
		t.Errorf("web2 says keep = %v, want true because another device may have made its certificate, and web1 its own, %q", next["web2"].HostCertKeep, next["web1"].HostCert)
	}
}

func (w *world) reissueHeld(t *testing.T, by ssh.Signer, edit func(*bundle.Grants)) {
	t.Helper()
	if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.serveReissued(t, by, edit)
	w.writePolicy(t, serversChanged)
}

func (w *world) serveReissued(t *testing.T, by ssh.Signer, edit func(*bundle.Grants)) {
	t.Helper()
	held := w.co.heldObject("web1")
	draft, err := bundle.ParseDraft(bundle.KindGrants, held)
	if err != nil {
		t.Fatal(err)
	}
	g, _ := draft.DraftGrants()
	g.Version, g.Previous = 2, bundle.RecordID(held)
	edit(&g)
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	var sig []byte
	if by == nil {
		sig = w.sign(t, bundle.NamespaceGrants, raw)
	} else if sig, err = sshsig.Sign(by, bundle.NamespaceGrants, raw); err != nil {
		t.Fatal(err)
	}
	w.co.replaceHeld(t, "web1", &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}})
}

func (f *coordinatorFake) replaceHeld(t *testing.T, server string, entry *commonv1.Entry) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.chains[server]) == 0 {
		t.Fatalf("the coordinator holds no document for %s", server)
	}
	f.chains[server][0] = entry
}

func fileWith(n int) string {
	file := serversChanged
	for i := range n {
		file += fmt.Sprintf("  r%c: {account: r%c}\n", 'a'+i, 'a'+i)
	}
	return file
}

func (w *world) publishUpTo(t *testing.T, n int) {
	t.Helper()
	for version := 1; version <= n; version++ {
		file := serversFile
		if version > 1 {
			file = fileWith(version - 2)
		}
		if _, err := w.publishFile(t, file); err != nil {
			t.Fatalf("the documents of version %d: %v", version, err)
		}
	}
	w.writePolicy(t, fileWith(n-1))
}

func (w *world) keepsAnOlderKeyDoc(t *testing.T, host string) {
	t.Helper()
	at := w.admin.Now().Add(-time.Hour)
	w.co.mu.Lock()
	doc, err := w.co.keyDocAt(host, at)
	w.co.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	store := w.hostStore(t)
	record := store[host]
	record.KeyDoc = &hosts.KeptKeyDoc{Doc: string(doc.GetPayload()), Sig: string(doc.GetSig()), Floor: uint64(at.Unix())} //nolint:gosec // G115: the clock is positive
	store[host] = record
	if err := hosts.Save(w.paths.Owner, store); err != nil {
		t.Fatal(err)
	}
}

func publishedTwice(t *testing.T) *world {
	t.Helper()
	w, _ := serverWorld(t, "")
	w.publishUpTo(t, 2)
	return w
}

func (f *coordinatorFake) insertDocument(server string, i int, entry *commonv1.Entry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chains[server] = slices.Insert(f.chains[server], i, entry)
}

func (f *coordinatorFake) chainAt(t *testing.T, server string, i int) (entry *commonv1.Entry, hash string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if i >= len(f.chains[server]) {
		t.Fatalf("the coordinator holds %d documents for %s, want one at index %d", len(f.chains[server]), server, i)
	}
	entry = f.chains[server][i]
	return entry, bundle.RecordID(entry.GetObject())
}

func (f *coordinatorFake) hostRuns(t *testing.T, server string, i int, change func(*hostreport.AppliedReport)) {
	t.Helper()
	entry, hash := f.chainAt(t, server, i)
	version := grantsOf(t, entry).Version
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reports == nil {
		f.reports = map[string]func(*hostreport.AppliedReport){}
	}
	f.reports[server] = func(r *hostreport.AppliedReport) {
		r.Hash, r.Version = hash, version
		if change != nil {
			change(r)
		}
	}
}

func (f *coordinatorFake) rejection(t *testing.T, server string, i int) hostreport.Rejection {
	t.Helper()
	entry, hash := f.chainAt(t, server, i)
	return hostreport.Rejection{Hash: hash, Version: grantsOf(t, entry).Version}
}

func (f *coordinatorFake) rolledBack(t *testing.T, server string, runs, refused int) {
	t.Helper()
	rejected := f.rejection(t, server, refused)
	f.hostRuns(t, server, runs, func(r *hostreport.AppliedReport) { r.RolledBack, r.Rejected = true, rejected })
}

func (w *world) signedEntry(t *testing.T, g bundle.Grants) *commonv1.Entry {
	t.Helper()
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Entry{Object: raw, Sigs: [][]byte{w.sign(t, bundle.NamespaceGrants, raw)}}
}

func (w *world) sibling(t *testing.T, i int, edit func(*bundle.Grants)) *commonv1.Entry {
	t.Helper()
	entry, _ := w.co.chainAt(t, "web1", i)
	g := grantsOf(t, entry)
	edit(&g)
	g.HostCert, g.HostCertKeep = "", g.Previous != ""
	return w.signedEntry(t, g)
}

func TestAPublishChainsAServerOnTheDocumentItsRevertNames(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world)
		follows int
		version uint64
		told    []string
	}{
		{"a host that reverted to the first document and refused the second", func(t *testing.T, w *world) {
			w.co.rolledBack(t, "web1", 0, 1)
		}, 0, 3, []string{"the host of web1 reverted to version 1", "refused or undid version 2", "as version 3"}},
		{"a host that reverted after 1 more publish, and names the head, which comes after the first document's child", func(t *testing.T, w *world) {
			if _, err := w.publishFile(t, fileWith(1)); err != nil {
				t.Fatal(err)
			}
			w.co.rolledBack(t, "web1", 0, 2)
		}, 0, 4, []string{"the host of web1 reverted to version 1", "refused or undid version 3", "as version 4"}},
		{"a head that already moved to a document on the first one, while the host still names the old child", func(t *testing.T, w *world) {
			w.co.rolledBack(t, "web1", 0, 1)
			if _, err := w.publishFile(t, fileWith(1)); err != nil {
				t.Fatal(err)
			}
		}, 2, 4, nil},
		{"a host that refused the document that the head moved to", func(t *testing.T, w *world) {
			w.co.rolledBack(t, "web1", 0, 1)
			if _, err := w.publishFile(t, fileWith(1)); err != nil {
				t.Fatal(err)
			}
			w.co.rolledBack(t, "web1", 0, 2)
		}, 0, 4, []string{"the host of web1 reverted to version 1", "refused or undid version 3", "as version 4"}},
		{"a host that refused the head without applying it, which is no rollback", func(t *testing.T, w *world) {
			rejected := w.co.rejection(t, "web1", 1)
			w.co.hostRuns(t, "web1", 0, func(r *hostreport.AppliedReport) { r.Rejected = rejected })
		}, 1, 3, nil},
		{"a host that has applied none, and says it rolled back", func(t *testing.T, w *world) {
			rejected := w.co.rejection(t, "web1", 1)
			w.co.hostRuns(t, "web1", 0, func(r *hostreport.AppliedReport) {
				r.Hash, r.Version, r.RolledBack, r.Rejected = "", 0, true, rejected
			})
		}, 1, 3, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedTwice(t)
			tc.prepare(t, w)
			w.keepsAnOlderKeyDoc(t, "web1")
			_, wantPrevious := w.co.chainAt(t, "web1", tc.follows)
			web2Head, web2Hash := w.co.chainAt(t, "web2", len(w.co.chains["web2"])-1)
			documents := len(w.co.grants)
			w.out.Reset()
			if _, err := w.publishFile(t, fileWith(3)); err != nil {
				t.Fatalf("the publish: %v", err)
			}
			sent := w.sent(t, documents)
			if got := sent["web1"]; got.Previous != wantPrevious || got.Version != tc.version {
				t.Errorf("web1's document is version %d after %q, want version %d after the document at index %d of its chain, %q", got.Version, got.Previous, tc.version, tc.follows, wantPrevious)
			}
			if got, want := sent["web2"], grantsOf(t, web2Head).Version+1; got.Previous != web2Hash || got.Version != want {
				t.Errorf("web2's document is version %d after %q, want version %d after its head, %q", got.Version, got.Previous, want, web2Hash)
			}
			said := w.out.String()
			if strings.Contains(said, "reverted to version") != (tc.told != nil) || slices.ContainsFunc(tc.told, func(s string) bool { return !strings.Contains(said, s) }) {
				t.Errorf("the owner was told %q, want it to say %q, and nothing of a revert when that is empty", said, tc.told)
			}
			store := w.hostStore(t)
			served := w.co.hostKeys["web1"]
			if got := store["web1"].KeyDoc; got == nil || got.Doc != string(served.GetPayload()) || got.Sig != string(served.GetSig()) || len(store) != 1 {
				t.Errorf("hosts.json holds %+v, want only web1, with the key document that the service served and that its report was read under", store)
			}
		})
	}
}

func TestAPublishFollowsAServersChainThroughDelegatedDocuments(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world, d delegates)
		file    func(d delegates) string
		follows int
		version uint64
		carried int
		told    []string
	}{
		{"a delegated head that the host runs, which adds deploy@web1", func(t *testing.T, w *world, d delegates) {
			w.serveNext(t, bundle.NamespaceGrantsDelegated, d.lead, setDelegated(t, "lead", "deploy@web1"))
		}, nil, 1, 3, 1, nil},
		{"a host that runs the delegated head's parent, which is the owner document", func(t *testing.T, w *world, d delegates) {
			w.serveNext(t, bundle.NamespaceGrantsDelegated, d.lead, setDelegated(t, "lead", "deploy@web1"))
			w.co.hostRuns(t, "web1", 0, nil)
		}, nil, 0, 2, 1, nil},
		{"a host that runs the delegated head's parent, which is a delegated document", func(t *testing.T, w *world, d delegates) {
			w.serveNext(t, bundle.NamespaceGrantsDelegated, d.lead, setDelegated(t, "lead", "deploy@web1"))
			w.serveNext(t, bundle.NamespaceGrantsDelegated, d.lead, noChange)
			w.co.hostRuns(t, "web1", 1, nil)
		}, nil, 1, 3, 1, nil},
		{"a run of 2, the second removing deploy@web1, and a host that runs the head", func(t *testing.T, w *world, d delegates) {
			w.serveNext(t, bundle.NamespaceGrantsDelegated, d.lead, setDelegated(t, "lead", "deploy@web1"))
			w.serveNext(t, bundle.NamespaceGrantsDelegated, d.lead, setDelegated(t, "lead"))
		}, nil, 2, 4, 0, nil},
		{"a delegation that the policy re-keyed after its delegate signed", func(t *testing.T, w *world, d delegates) {
			w.serveNext(t, bundle.NamespaceGrantsDelegated, d.lead, setDelegated(t, "lead", "deploy@web1"))
		}, func(d delegates) string { return d.rekeyed(moreRoles) }, 1, 3, 0, []string{`the keys or the kind of the delegation "lead" changed since its delegate signed them`}},
		{"finding 2: a host 2 documents below a delegated head", func(t *testing.T, w *world, d delegates) {
			w.serveSteps(t, d, 3)
			w.co.hostRuns(t, "web1", 1, nil)
		}, nil, 3, 5, 0, []string{"the host of web1 is unconfirmed", "more than 1 document below"}},
		{"a host that reverted to a delegated document and refused the owner document after it", func(t *testing.T, w *world, d delegates) {
			w.serveNext(t, bundle.NamespaceGrantsDelegated, d.lead, setDelegated(t, "lead", "deploy@web1"))
			if _, err := w.publishFile(t, d.file(moreRoles)); err != nil {
				t.Fatal(err)
			}
			w.co.rolledBack(t, "web1", 1, 2)
		}, func(d delegates) string { return d.file(moreRoles + "  qa: {account: qa}\n") }, 1, 4, 1,
			[]string{"the host of web1 reverted to version 2", "refused or undid version 3", "as version 4"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, d := delegatedWorld(t)
			tc.prepare(t, w, d)
			_, wantPrevious := w.co.chainAt(t, "web1", tc.follows)
			web2Head, web2Hash := w.co.chainAt(t, "web2", len(w.co.chains["web2"])-1)
			documents := len(w.co.grants)
			w.out.Reset()
			file := d.file(moreRoles)
			if tc.file != nil {
				file = tc.file(d)
			}
			if _, err := w.publishFile(t, file); err != nil {
				t.Fatalf("the publish: %v", err)
			}
			sent := w.sent(t, documents)
			deploy, _ := sent["web1"].Accounts.Get("deploy")
			if got := sent["web1"]; got.Previous != wantPrevious || got.Version != tc.version || deploy.Delegated.Len() != tc.carried {
				t.Errorf("web1's document is version %d after %q and carries %d delegated lists, want version %d after the document at index %d of its chain, %q, and %d",
					got.Version, got.Previous, deploy.Delegated.Len(), tc.version, tc.follows, wantPrevious, tc.carried)
			}
			if got, want := sent["web2"], grantsOf(t, web2Head).Version+1; got.Previous != web2Hash || got.Version != want {
				t.Errorf("web2's document is version %d after %q, want version %d after its head, %q", got.Version, got.Previous, want, web2Hash)
			}
			said := w.out.String()
			for _, s := range tc.told {
				if !strings.Contains(said, s) {
					t.Errorf("the owner was told %q, want it to say %q", said, s)
				}
			}
			if len(tc.told) == 0 && (strings.Contains(said, "reverted to version") || strings.Contains(said, "is unconfirmed") || strings.Contains(said, "dropped from the next one")) {
				t.Errorf("the owner was told %q, want nothing of a revert, an unconfirmed host or a drop", said)
			}
		})
	}
}

// TestAHostWithNoFreshReportGetsTheNextDocumentOnTheHead: a host that this device can't confirm still gets the next document
// on the head and is told as unconfirmed, because holding the document back would keep a revocation from every host that is
// slow to report.
func TestAHostWithNoFreshReportGetsTheNextDocumentOnTheHead(t *testing.T) {
	t.Parallel()
	stale := func(r *hostreport.AppliedReport) {
		r.TS = r.TS - uint64(enrol.MaxReportAge/time.Second) - 1
	}
	noReport := func(_ *testing.T, w *world) { w.co.reports = map[string]func(*hostreport.AppliedReport){"web1": nil} }
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world)
		file    string
		removes bool
	}{
		{"a service that holds no report", noReport, fileWith(3), false},
		{"a report from before the freshness bound", func(t *testing.T, w *world) { w.co.hostRuns(t, "web1", 1, stale) }, fileWith(3), false},
		{"a service that holds no key document of the host", func(_ *testing.T, w *world) { w.co.hostKeys = map[string]*commonv1.Signed{"web1": nil} }, fileWith(3), false},
		{"a publish that removes a delegation", func(t *testing.T, w *world) {
			w.withDelegation(t)
			noReport(t, w)
		}, serversChanged, true},
		{"finding 3: a delegated head whose host's report is withheld, which the next document follows and not the owner document under it", func(t *testing.T, w *world) {
			d := w.withDelegation(t)
			w.serveNext(t, bundle.NamespaceGrantsDelegated, d.lead, func(*bundle.Grants) {})
			noReport(t, w)
		}, serversChanged, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedTwice(t)
			w.keepsAnOlderKeyDoc(t, "web1")
			tc.prepare(t, w)
			kept := w.hostStore(t)["web1"].KeyDoc
			head, web1Head := w.co.chainAt(t, "web1", len(w.co.chains["web1"])-1)
			_, had := grantsOf(t, head).Delegations.Get("lead")
			documents := len(w.co.grants)
			w.out.Reset()
			if _, err := w.publishFile(t, tc.file); err != nil {
				t.Fatalf("the publish: %v", err)
			}
			got := w.sent(t, documents)["web1"]
			if _, has := got.Delegations.Get("lead"); got.Previous != web1Head || got.Version != grantsOf(t, head).Version+1 || had != tc.removes || has {
				t.Errorf("web1's document is version %d after %q and has the delegation: %v, want version %d after the head %q, and none (the head's had it: %v, want %v)",
					got.Version, got.Previous, has, grantsOf(t, head).Version+1, web1Head, had, tc.removes)
			}
			said := w.out.String()
			if !strings.Contains(said, "the host of web1 is unconfirmed") || strings.Contains(said, "the host of web2") || strings.Contains(said, "reverted") {
				t.Errorf("the owner was told %q, want it to say that web1 is unconfirmed, and nothing of web2 or a revert", said)
			}
			if store := w.hostStore(t); !reflect.DeepEqual(store["web1"].KeyDoc, kept) {
				t.Errorf("hosts.json holds the key document %+v for web1, want the one before the publish, %+v", store["web1"].KeyDoc, kept)
			}
		})
	}
}

func TestAPublishRefusesWhatAServersChainCannotCarry(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world)
		want    []string
	}{
		{"a current document from before the newest one that this device sent", func(t *testing.T, w *world) {
			if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatal(err)
			}
			w.co.chains["web1"] = w.co.chains["web1"][:1]
			w.writePolicy(t, serversFile+"roles:\n  deploy: {account: deploy}\n  ops: {account: ops}\n")
		}, []string{"older access rules", "server web1", "recorded version 2"}},
		{"a current document of a high version that ties to a policy below the newest one that this device recorded", func(t *testing.T, w *world) {
			if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
				t.Fatal(err)
			}
			w.later(time.Hour)
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatal(err)
			}
			oldExpires := grantsOf(t, w.co.chains["web1"][0]).Expires
			w.serveNext(t, bundle.NamespaceGrants, nil, func(g *bundle.Grants) { g.Version, g.Expires = 9, oldExpires })
			w.writePolicy(t, serversChanged+"  ops: {account: ops}\n")
		}, []string{"server web1", "ties to policy version 2", "ties to version 3"}},
		{"finding 1: a service that serves a shorter delegated run than this device recorded", func(t *testing.T, w *world) {
			d := w.withDelegation(t)
			w.serveSteps(t, d, 2)
			w.recordsRun(t)
			w.co.chains["web1"] = w.co.chains["web1"][:2]
			w.writePolicy(t, d.file(moreRoles))
		}, []string{"server web1", "shorter delegated run"}},
		{"finding 5: a service that serves the owner document under a delegated head that this device recorded", func(t *testing.T, w *world) {
			d := w.withDelegation(t)
			w.serveSteps(t, d, 1)
			w.recordsRun(t)
			w.co.chains["web1"] = w.co.chains["web1"][:1]
			w.writePolicy(t, d.file(moreRoles))
		}, []string{"server web1", "shorter delegated run"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			tc.prepare(t, w)
			w.admin.In = strings.NewReader("y\n")
			w.out.Reset()
			asked, policies, documents, state := w.asked(t), len(w.co.requests), len(w.co.grants), w.state(t)
			_, err := w.publisher().PublishWithHashes(t.Context())
			if err == nil {
				t.Fatal("the publish succeeded")
			}
			said := err.Error() + "\n" + w.out.String()
			for _, s := range tc.want {
				if !strings.Contains(said, s) {
					t.Errorf("the error and the output are %q, want them to say %q", said, s)
				}
			}
			after := w.state(t)
			before := state
			before.Head = after.Head
			switch {
			case !slices.Equal(w.asked(t), asked) || len(w.co.requests) != policies || len(w.co.grants) != documents:
				t.Errorf("the helper was asked %v and the coordinator took %d policies and %d documents, want %v, %d and %d", w.asked(t), len(w.co.requests), len(w.co.grants), asked, policies, documents)
			case !reflect.DeepEqual(after, before):
				t.Errorf("a refusal changed the state from %+v to %+v", before, after)
			}
		})
	}
}

// TestAServerThatCannotBeFollowedDoesNotHoldBackTheOthers: the policy is published and the other servers get their
// documents, so that a removal reaches every server that it can, while web1 gets none, keeps its floor, and the publish
// fails.
func TestAServerThatCannotBeFollowedDoesNotHoldBackTheOthers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world)
		want    []string
		others  []string
	}{
		{"a current document that no admin key of the policy it ties to signed", func(t *testing.T, w *world) {
			w.reissueHeld(t, p256Signer(t), func(*bundle.Grants) {})
		}, []string{`"web1"`, "can't be followed"}, []string{"web2"}},
		{"a current document that ties to no policy of the chain", func(t *testing.T, w *world) {
			w.reissueHeld(t, nil, func(g *bundle.Grants) { g.RoutineSyncHours = 12 })
		}, []string{`"web1"`, "ties to none of the 2 policies"}, []string{"web2"}},
		{"a current document that ties to a policy that the head does not follow, which holds back every server", func(t *testing.T, w *world) {
			if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
				t.Fatal(err)
			}
			w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
			if err := w.tryFollow(t); err != nil {
				t.Fatal(err)
			}
			w.forkPolicy(t, 2)
			w.writePolicy(t, serversChanged)
		}, []string{`"web1"`, "serves another document as version 2"}, nil},
		{"a current document that fewer admin keys signed than the threshold of the policy it ties to, which the head's threshold meets", func(t *testing.T, w *world) {
			if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
				t.Fatal(err)
			}
			w.nextPolicy(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 }, false)
			w.serveNext(t, bundle.NamespaceGrants, nil, func(g *bundle.Grants) { g.AdminThreshold = 2 })
			w.nextPolicy(t, func(d *policydoc.Doc) { d.AdminThreshold = 1 }, true)
			w.writePolicy(t, serversChanged)
		}, []string{`"web1"`, "can't be followed", "signature"}, []string{"web2"}},
		{"an owner document that lists the delegation of another server", func(t *testing.T, w *world) {
			d := w.withDelegation(t)
			first, _ := w.co.chainAt(t, "web2", 0)
			other, _ := grantsOf(t, first).Delegations.Get("other")
			w.co.replaceHeld(t, "web1", w.sibling(t, 0, listsDelegation(t, "other", other)))
			w.serveNext(t, bundle.NamespaceGrantsDelegated, d.other, func(*bundle.Grants) {})
			w.setState(t, func(s *keys.State) { s.Grants = nil })
			w.forgetHeld(t)
			w.writePolicy(t, d.file(moreRoles))
		}, []string{`"web1"`, "ties to none of the 2 policies"}, []string{"web2"}},
		{"a service that serves other bytes for a delegated document's parent", func(t *testing.T, w *world) {
			d := w.withDelegation(t)
			w.serveSteps(t, d, 2)
			_, parent := w.co.chainAt(t, "web1", 1)
			w.co.insteadOf = map[string]*commonv1.Entry{parent: w.sibling(t, 0, func(*bundle.Grants) {})}
			w.writePolicy(t, d.file(moreRoles))
		}, []string{`"web1"`, "serves another document"}, []string{"web2"}},
		{"a host whose report rejects a delegated document on the run", func(t *testing.T, w *world) {
			d := w.withDelegation(t)
			w.serveSteps(t, d, 2)
			w.recordsRun(t)
			rejected := w.co.rejection(t, "web1", 1)
			w.co.hostRuns(t, "web1", 0, func(r *hostreport.AppliedReport) { r.Rejected = rejected })
			w.writePolicy(t, d.file(moreRoles))
		}, []string{`"web1"`, "refused the delegated document at version 2"}, []string{"web2"}},
		{"a host at the delegated head's parent whose report rejects the head", func(t *testing.T, w *world) {
			d := w.withDelegation(t)
			w.serveSteps(t, d, 2)
			w.recordsRun(t)
			rejected := w.co.rejection(t, "web1", 2)
			w.co.hostRuns(t, "web1", 1, func(r *hostreport.AppliedReport) { r.Rejected = rejected })
			w.writePolicy(t, d.file(moreRoles))
		}, []string{`"web1"`, "refused the delegated document at version 3"}, []string{"web2"}},
		{"a signed current document of another server", func(t *testing.T, w *world) {
			w.reissueHeld(t, nil, func(g *bundle.Grants) { g.Server = "web2" })
		}, []string{`"web1"`, `is not a document of server "web1" and tenant`}, []string{"web2"}},
		{"a signed current document of another tenant", func(t *testing.T, w *world) {
			w.reissueHeld(t, nil, func(g *bundle.Grants) { g.Tenant = otherTenant })
		}, []string{`"web1"`, `is not a document of server "web1" and tenant`}, []string{"web2"}},
		{"a revert to a document that branches off the served chain", func(t *testing.T, w *world) {
			w.publishUpTo(t, 3)
			_, first := w.co.chainAt(t, "web1", 0)
			w.co.insertDocument("web1", 1, w.sibling(t, 0, func(g *bundle.Grants) { g.Version, g.Previous = 2, first }))
			w.co.rolledBack(t, "web1", 1, 3)
		}, []string{`"web1"`, "not on the chain that the service holds"}, []string{"web2"}},
		{"a revert to a document that a delegate signed", func(t *testing.T, w *world) {
			w.publishUpTo(t, 2)
			first, _ := w.co.chainAt(t, "web1", 0)
			stranger, _ := ed25519Signer(t)
			sig, err := sshsig.Sign(stranger, bundle.NamespaceGrantsDelegated, first.GetObject())
			if err != nil {
				t.Fatal(err)
			}
			w.co.replaceHeld(t, "web1", &commonv1.Entry{Object: first.GetObject(), Sigs: [][]byte{sig}})
			w.co.rolledBack(t, "web1", 0, 1)
		}, []string{`"web1"`, "the document at version 1 that the host runs can't be followed", "has no owner document below its delegated documents"}, []string{"web2"}},
		{"a service that serves other bytes for an ancestor's hash", func(t *testing.T, w *world) {
			w.publishUpTo(t, 2)
			_, first := w.co.chainAt(t, "web1", 0)
			w.co.insteadOf = map[string]*commonv1.Entry{first: w.sibling(t, 0, func(*bundle.Grants) {})}
			w.co.rolledBack(t, "web1", 0, 1)
		}, []string{`"web1"`, "serves another document"}, []string{"web2"}},
		{"a service that does not serve an ancestor", func(t *testing.T, w *world) {
			w.publishUpTo(t, 2)
			_, first := w.co.chainAt(t, "web1", 0)
			w.co.insteadOf = map[string]*commonv1.Entry{first: nil}
			w.co.rolledBack(t, "web1", 0, 1)
		}, []string{`"web1"`, "holds no access rules"}, []string{"web2"}},
		{"a report of a newer document than the service serves", func(t *testing.T, w *world) {
			w.publishUpTo(t, 2)
			w.co.hostRuns(t, "web1", 0, func(r *hostreport.AppliedReport) { r.Hash, r.Version = "sha256:"+strings.Repeat("b", 64), 3 })
		}, []string{`"web1"`, "withholds the document that the host runs"}, []string{"web2"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			tc.prepare(t, w)
			w.admin.In = strings.NewReader("y\n")
			w.out.Reset()
			policies, documents, floor := len(w.co.requests), len(w.co.grants), w.state(t).Grants["web1"]
			_, err := w.publisher().PublishWithHashes(t.Context())
			if err == nil {
				t.Fatal("the publish succeeded")
			}
			said := err.Error() + "\n" + w.out.String()
			for _, s := range append(tc.want, fmt.Sprintf("%d of its servers got no access rules", 2-len(tc.others))) {
				if !strings.Contains(said, s) {
					t.Errorf("the error and the output are %q, want them to say %q", said, s)
				}
			}
			sent := w.sent(t, documents)
			if got := slices.Sorted(maps.Keys(sent)); !slices.Equal(got, tc.others) || len(w.co.requests) != policies+1 {
				t.Errorf("the coordinator took %d policies and the documents of %v, want 1 policy and the documents of %v", len(w.co.requests)-policies, got, tc.others)
			}
			if after := w.state(t).Grants["web1"]; after != floor {
				t.Errorf("the floor of web1 is %+v, want %+v: a chain that is not followed is not accepted", after, floor)
			}
		})
	}
}

// TestAPublishAfterTheRemovalOfAKeyFollowsTheDocumentsThatKeySigned: the served documents are verified under the keys of
// the policy that they tie to, which still lists the removed key, so the publish does not wedge on a signature that no
// admin key can make again.
func TestAPublishAfterTheRemovalOfAKeyFollowsTheDocumentsThatKeySigned(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		dropFloor bool
	}{{"the device that published the documents", false}, {"a device with no floor", true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			lost := p256Signer(t)
			w.phonePublishes(t, func(d *policydoc.Doc) {
				d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: lineOf(lost.PublicKey()), Label: "lost", Kind: "software"})...)
			})
			first, err := w.publishFile(t, serversFile)
			if err != nil {
				t.Fatalf("the first publish of documents: %v", err)
			}
			for _, server := range []string{"web1", "web2"} {
				held := w.co.heldObject(server)
				sig, err := sshsig.Sign(lost, bundle.NamespaceGrants, held)
				if err != nil {
					t.Fatal(err)
				}
				w.co.replaceHeld(t, server, &commonv1.Entry{Object: held, Sigs: [][]byte{sig}})
			}
			w.phonePublishes(t, func(d *policydoc.Doc) { withoutAdmin(d, "lost") })
			if tc.dropFloor {
				w.setState(t, func(s *keys.State) { s.Grants = nil })
			}
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatalf("the publish after the key's removal: %v", err)
			}
			for server, g := range w.sent(t, 2) {
				if g.Version != 2 || g.Previous != first[server] {
					t.Errorf("server %s: version %d after %q, want version 2 after %q", server, g.Version, g.Previous, first[server])
				}
			}
		})
	}
}

func (w *world) forkPolicy(t *testing.T, version uint64) {
	t.Helper()
	draft, err := policydoc.ParseDraft(w.co.stored[version].GetObject())
	if err != nil {
		t.Fatal(err)
	}
	doc := draft.DraftDoc()
	admin := adminKeys(doc)
	for i := range admin {
		if admin[i].Label == "mac" {
			admin[i].Label = "mac-fork"
		}
	}
	doc.AdminKeys = policydoc.NewList(admin...)
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(w.phone, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	w.co.stored[version] = &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}}
}

// later moves the clock of the owner and the coordinator on by d, so that the next policy has an expiry of its own. The
// expiry is the 1 field that tells a grants document 2 policies of 1 second apart.
func (w *world) later(d time.Duration) {
	at := w.admin.Now().Add(d)
	w.admin.Now = func() time.Time { return at }
	w.co.now = w.admin.Now
}

// TestAPublishRaisesTheFloorToADocumentThatAnotherDevicePublished: the floor holds the newer document, so a service that
// later serves this device's own older one is refused as a rollback.
func TestAPublishRaisesTheFloorToADocumentThatAnotherDevicePublished(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	w.reissueHeld(t, nil, func(*bundle.Grants) {})
	w.admin.In = strings.NewReader("n\n")
	w.helper.withoutBatches(t)
	if _, err := w.publisher().PublishWithHashes(t.Context()); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("the publish that the owner declined = %v, want an error that says it was not confirmed", err)
	}
	held := w.co.heldObject("web1")
	if floor := w.state(t).Grants["web1"]; floor.Version != 2 || floor.Hash != bundle.RecordID(held) {
		t.Errorf("the floor of web1 is %+v, want version 2 and the hash %s of the document that the service serves", floor, bundle.RecordID(held))
	}
}

func TestAnAdoptedPolicyOrAnUnchangedFileNamesEveryServerThatLagsTheHead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world)
		want    []string
		file    string
	}{
		{"a policy that the coordinator stored and this device never recorded", func(t *testing.T, w *world) {
			hook := func() error { return errors.New("the answer is lost") }
			w.co.afterStore.Store(&hook)
			if _, err := w.publishFile(t, serversChanged); err == nil || !strings.Contains(err.Error(), "could not be sent") {
				t.Fatalf("the publish whose answer was lost = %v, want an error that says it could not be sent", err)
			}
			w.co.afterStore.Store(nil)
		}, []string{"web1", "web2", "2 of its servers", "tilism publish --republish", "follow an older policy than your published one"}, ""},
		{"a policy that names a server with no document", func(t *testing.T, w *world) {
			hook := func() error { return errors.New("the answer is lost") }
			w.co.afterStore.Store(&hook)
			if _, err := w.publishFile(t, threeServers); err == nil || !strings.Contains(err.Error(), "could not be sent") {
				t.Fatalf("the publish whose answer was lost = %v, want an error that says it could not be sent", err)
			}
			w.co.afterStore.Store(nil)
		}, []string{"web1", "web2", "3 of its servers", "the coordination service holds no access rules for web3"}, threeServers},
		{"a file that matches a head whose documents the helper declined", func(t *testing.T, w *world) {
			w.helper.set(t, signertest.FaultEnv, signertest.FaultDeclineExtras)
			if _, err := w.publishFile(t, serversChanged); err == nil {
				t.Fatal("the publish whose documents were declined succeeded")
			}
			w.helper.set(t, signertest.FaultEnv, "")
		}, []string{"web1", "web2", "2 of its servers", "tilism publish --republish", "follow an older policy than your published one"}, ""},
		{"a file that matches the head while a server reverted", func(t *testing.T, w *world) {
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatal(err)
			}
			w.co.rolledBack(t, "web1", 0, 1)
		}, []string{"web1", "the host of web1 reverted to version 1", "1 of its servers", "tilism publish --republish"}, ""},
		{"a head whose documents are its own", func(t *testing.T, w *world) {
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatal(err)
			}
		}, nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
				t.Fatal(err)
			}
			w.later(time.Hour)
			tc.prepare(t, w)
			documents := len(w.co.grants)
			w.out.Reset()
			_, err := w.publishFile(t, cmp.Or(tc.file, serversChanged))
			said := w.out.String()
			if err != nil {
				said += "\n" + err.Error()
			}
			if (err == nil) != (tc.want == nil) {
				t.Fatalf("the publish = %v, want an error: %v", err, tc.want != nil)
			}
			for _, s := range tc.want {
				if !strings.Contains(said, s) {
					t.Errorf("the error and the output are %q, want them to say %q", said, s)
				}
			}
			if len(w.co.grants) != documents {
				t.Errorf("the coordinator took %d documents, want %d: nothing is signed or sent", len(w.co.grants), documents)
			}
		})
	}
}

func lookbackChain(t *testing.T) (head policydoc.Doc, fetch policydoc.Fetch, asked *[]uint64, g bundle.Grants) {
	t.Helper()
	line := newKeyLine(t)
	hostsOf, err := policydoc.NewEntries(policydoc.Entry[policydoc.Host]{Name: "web1"})
	if err != nil {
		t.Fatal(err)
	}
	served := map[uint64]policydoc.Signed{}
	var doc policydoc.Doc
	for v, expires := uint64(1), int64(lookbackFirstExpires); v <= 5; v, expires = v+1, expires+1 {
		doc = policydoc.Doc{
			Tenant: tenant, Version: v, Expires: expires, Hosts: hostsOf,
			AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: line, Label: "mac", Kind: "software"}), AdminThreshold: 1,
		}
		if v > 1 {
			doc.Previous = policydoc.Hash(served[v-1].Doc)
		}
		raw, err := policydoc.Encode(&doc)
		if err != nil {
			t.Fatal(err)
		}
		served[v] = policydoc.Signed{Doc: raw}
	}
	asked = new([]uint64)
	fetch = func(_ context.Context, version uint64) (policydoc.Signed, bool, error) {
		*asked = append(*asked, version)
		s, ok := served[version]
		return s, ok, nil
	}
	g = bundle.Grants{
		Tenant: tenant, Server: "web1", Expires: lookbackFirstExpires + 1,
		AdminKeys: bundle.NewList(line), AdminThreshold: 1,
	}
	return doc, fetch, asked, g
}

const lookbackFirstExpires = 2_000_000_000

func TestAGrantsDocumentOlderThanTheLookbackIsNotTrusted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		limit int
		want  string
		asked []uint64
	}{
		{3, "no further back", []uint64{4, 3}},
		{4, "", []uint64{4, 3, 2}},
	} {
		t.Run(fmt.Sprintf("limit %d", tc.limit), func(t *testing.T) {
			t.Parallel()
			head, fetch, asked, g := lookbackChain(t)
			chain := newPolicyChain(fetch, head)
			chain.limit = tc.limit
			tied, err := chain.tying(t.Context(), g)
			switch {
			case tc.want == "" && (err != nil || tied.Version != 2):
				t.Errorf("tying = version %d, %v, want version 2", tied.Version, err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("tying = %v, want an error that says %q", err, tc.want)
			}
			if !slices.Equal(*asked, tc.asked) {
				t.Errorf("the walk fetched versions %v, want %v", *asked, tc.asked)
			}
		})
	}
}

func TestAGrantsUploadThatTheServiceDoesNotTakeStopsThePublish(t *testing.T) {
	t.Parallel()
	refused := func(why ownerv1.Refusal) *ownerv1.PublishGrantsResponse {
		return &ownerv1.PublishGrantsResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}
	}
	wrong := "sha256:" + strings.Repeat("0", 64)
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world)
		answer  *ownerv1.PublishGrantsResponse
		want    []string
	}{
		{"a refusal for the quorum", nil, refused(ownerv1.Refusal_REFUSAL_QUORUM),
			[]string{"refused version 1 of the access rules of web1 with REFUSAL_QUORUM", "lack the signatures of enough admin keys", "removed and enrolled again", "hold no new access rules: web1, web2"}},
		{"a refusal of the chain", nil, refused(ownerv1.Refusal_REFUSAL_CHAIN),
			[]string{"of the access rules of web1 with REFUSAL_CHAIN", "the head moved since this device read it", "Publishing again fetches the head"}},
		{"a refusal of the chain of a reverted server", func(t *testing.T, w *world) {
			w.publishUpTo(t, 2)
			w.co.rolledBack(t, "web1", 0, 1)
		}, refused(ownerv1.Refusal_REFUSAL_CHAIN),
			[]string{"of the access rules of web1 with REFUSAL_CHAIN", "already moved the head of this server for the host's revert", "Publish again after the host's next report"}},
		{"a refusal that names none of them", nil, refused(ownerv1.Refusal_REFUSAL_INVALID),
			[]string{"refused version 1 of the access rules of web1 with REFUSAL_INVALID. The policy is published"}},
		{"a refusal for a server that holds no host key document", nil, refused(ownerv1.Refusal_REFUSAL_SCOPE),
			[]string{"refused version 1 of the access rules of web1 with REFUSAL_SCOPE, which means that it holds no host key document for this server", "Run tilism host add web1"}},
		{"a refusal for the size of the account", nil, refused(ownerv1.Refusal_REFUSAL_LIMIT),
			[]string{"of the access rules of web1 with REFUSAL_LIMIT, which means", "hold no new access rules: web1, web2"}},
		{"a hash that is not the document's", nil, &ownerv1.PublishGrantsResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, Hash: &wrong},
			[]string{"another hash than the one that this device sent", "web1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			if tc.prepare != nil {
				tc.prepare(t, w)
				w.admin.In = strings.NewReader("y\n")
			}
			before, documents := w.state(t), len(w.co.grants)
			answer := func(*ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) { return tc.answer, nil }
			w.co.answerGrants.Store(&answer)
			hashes, err := w.publisher().PublishWithHashes(t.Context())
			if err == nil {
				t.Fatal("the publish succeeded")
			}
			for _, s := range tc.want {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("the error is %q, want it to say %q", err, s)
				}
			}
			if s := w.state(t); s.Head == nil || s.Head.Version != before.Head.Version+1 || !reflect.DeepEqual(s.Grants, before.Grants) || len(hashes) != 0 || len(w.co.grants) != documents+1 {
				t.Errorf("the head is %+v, the floors %v, the hashes %v and the coordinator took %d documents, want the policy recorded, the floors of before (%v) and 1 more document than the %d of before", s.Head, s.Grants, hashes, len(w.co.grants), before.Grants, documents)
			}
		})
	}
}

func TestAHelperThatDeclinesTheGrantsDocumentsPublishesThePolicyAndNamesEachServerBehind(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	first, err := w.publisher().PublishWithHashes(t.Context())
	if err != nil {
		t.Fatalf("the publish before: %v", err)
	}
	w.helper.set(t, signertest.FaultEnv, signertest.FaultDeclineExtras)
	hashes, err := w.publishFile(t, serversChanged)
	if err == nil || !strings.Contains(err.Error(), "2 of its servers got no access rules") {
		t.Fatalf("the declined publish = %v, want an error that counts the servers behind", err)
	}
	for _, server := range []string{"web1", "web2"} {
		if want := "a removal in this policy has not reached " + server + "; revoke for anything urgent"; !strings.Contains(w.out.String(), want) {
			t.Errorf("the owner was told %q, want it to say %q", w.out.String(), want)
		}
	}
	if s := w.state(t); s.Head == nil || s.Head.Version != 3 || len(w.co.grants) != 2 || len(hashes) != 0 || s.Grants["web1"].Hash != first["web1"] {
		t.Errorf("the head is %+v, the coordinator took %d documents and the floor of web1 is %+v, want version 3, the 2 documents of before and the floor of before", s.Head, len(w.co.grants), s.Grants["web1"])
	}
	w.helper.set(t, signertest.FaultEnv, "")
	hashes, err = w.publishFile(t, serversChanged+"  ops: {account: ops}\n")
	if err != nil {
		t.Fatalf("the publish after: %v", err)
	}
	if next := w.sent(t, 2); next["web1"].Version != 2 || next["web1"].Previous != first["web1"] || hashes["web2"] == "" {
		t.Errorf("the documents after are %+v with hashes %v, want version 2 after the one that the service held", next, hashes)
	}
}
