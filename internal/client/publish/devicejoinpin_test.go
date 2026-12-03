package publish

import (
	"context"
	"crypto/rand"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (c *deviceChain) GetGrants(ctx context.Context, req *ownerv1.GetGrantsRequest) (*ownerv1.GetGrantsResponse, error) {
	if c.hosts == nil {
		return c.UnimplementedOwnerServiceHandler.GetGrants(ctx, req)
	}
	return c.hosts.GetGrants(ctx, req)
}

func (c *deviceChain) GetHostKey(ctx context.Context, req *ownerv1.GetHostKeyRequest) (*ownerv1.GetHostKeyResponse, error) {
	if c.hosts == nil {
		return c.UnimplementedOwnerServiceHandler.GetHostKey(ctx, req)
	}
	return c.hosts.GetHostKey(ctx, req)
}

func (c *deviceChain) GetHostReport(ctx context.Context, req *ownerv1.GetHostReportRequest) (*ownerv1.GetHostReportResponse, error) {
	if c.hosts == nil {
		return c.UnimplementedOwnerServiceHandler.GetHostReport(ctx, req)
	}
	return c.hosts.GetHostReport(ctx, req)
}

func (w *walkWorld) withHosts(t *testing.T, head policydoc.Doc, names ...string) policydoc.Doc {
	t.Helper()
	var pairs []policydoc.Entry[policydoc.Host]
	for _, name := range names {
		pairs = append(pairs, policydoc.Entry[policydoc.Host]{Name: name})
	}
	head.Hosts = entries(t, pairs...)
	head.NarrowingKey, head.SyncKeys = keyLineOf(t), policydoc.NewList(keyLineOf(t))
	return head
}

func (w *walkWorld) serveHost(t *testing.T, head policydoc.Doc, name string) {
	t.Helper()
	all, err := policy.HeadGrants(head)
	if err != nil || len(all) == 0 {
		t.Fatalf("HeadGrants = %d documents, %v, want 1 for each host", len(all), err)
	}
	i := slices.IndexFunc(all, func(g policy.HostGrants) bool { return g.Server == name })
	if i < 0 {
		t.Fatalf("the head compiles no grants document for %s", name)
	}
	g := all[i].Grants
	entry, _ := head.Hosts.Get(name)
	keyID, principals := hosts.CertNames(name, entry)
	now := w.now
	hostKey, _ := ed25519Signer(t)
	cert := &ssh.Certificate{
		Key: hostKey.PublicKey(), CertType: ssh.HostCert, KeyId: keyID, ValidPrincipals: principals,
		ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Hour).Unix()), //nolint:gosec // G115: the clock is positive
	}
	if err := cert.SignCert(rand.Reader, w.laptop); err != nil {
		t.Fatal(err)
	}
	g.HostCert = lineOf(cert)
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(w.laptop, bundle.NamespaceGrants, raw)
	if err != nil {
		t.Fatal(err)
	}
	report, _ := ed25519Signer(t)
	keyDoc, err := hostcert.NewKeyDoc(head.Tenant, name, report.PublicKey(), now)
	if err != nil {
		t.Fatal(err)
	}
	docSig, err := sshsig.Sign(w.laptop, hostreport.NamespaceHostKey, keyDoc)
	if err != nil {
		t.Fatal(err)
	}
	chain := w.agent.chain
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if chain.hosts == nil {
		chain.hosts = &coordinatorFake{
			now: func() time.Time { return w.now }, chains: map[string][]*commonv1.Entry{},
			hostKeys: map[string]*commonv1.Signed{}, reportKeys: map[string]ssh.Signer{},
		}
	}
	f := chain.hosts
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chains[name] = []*commonv1.Entry{{Object: raw, Sigs: [][]byte{sig}}}
	f.hostKeys[name] = &commonv1.Signed{Payload: keyDoc, Sig: docSig}
	f.reportKeys[name] = report
}

func (w *joinWorld) pinned(t *testing.T) map[string]hosts.Pin {
	t.Helper()
	store, err := hosts.Load(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]hosts.Pin{}
	for name := range maps.Keys(store) {
		out[name] = store[name].Pin
	}
	return out
}

func (w *joinWorld) wantHeadPolicy(t *testing.T, head policydoc.Doc) {
	t.Helper()
	want, err := policy.Render(head)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(w.paths.Owner, policy.FileName))
	if err != nil || string(got) != string(want) {
		t.Errorf("policy.yaml is %q (%v), want the head's rendering %q", got, err, want)
	}
}

func TestADeviceThatJoinedAsAnOwnerHoldsTheHeadsPolicyAndPinsItsHosts(t *testing.T) {
	w := newWalkWorld(t, exampleTenant)
	head := w.withHosts(t, w.withDevice(w.device()), "web1", "web2")
	w.put(t, head)
	w.serveHost(t, head, "web1")
	if err := w.run(t, nil); err != nil {
		t.Fatalf("the join = %v, want exit 0", err)
	}
	if doc := w.doc(t); doc.End == nil || *doc.End != endJoined {
		t.Fatalf("the join printed %s, want joined", w.out.String())
	}
	w.wantHeadPolicy(t, head)
	if got, want := w.pinned(t), map[string]hosts.Pin{"web1": hosts.PinHostCert}; !maps.Equal(got, want) {
		t.Errorf("the device pinned %v, want %v", got, want)
	}
	config := filepath.Dir(filepath.Dir(w.paths.Mode))
	later := w.publisher
	later.Admin.State = w.paths.Owner
	later.Admin.Getenv = func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return config
		}
		return ""
	}
	ad := &addition{p: later, a: HostAdd{Name: "web1"}}
	if err := ad.readLocally(); err != nil {
		t.Errorf("host add of a server that the head names = %v, want it past its preflight", err)
	}
}
