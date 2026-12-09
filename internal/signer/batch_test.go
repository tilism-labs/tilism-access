package signer

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func keyLine(t testing.TB, n int) string {
	t.Helper()
	seed := sha256.Sum256([]byte("tlmaccess signer batch test key " + strconv.Itoa(n)))
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func p384Line(n int) string {
	s := sshsigtest.P384(fmt.Sprint("tlmaccess signer batch test key ", n))
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func document(ns string, msg []byte) Document {
	return Document{Data: sshsig.Preimage(ns, msg), Msg: msg}
}

const (
	tenantA = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"
	tenantB = "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c"
)

func policyDoc(t testing.TB, tenant string, v uint64) policydoc.Doc {
	t.Helper()
	d := policydoc.Doc{
		Tenant: tenant, Version: v, Expires: 2_000_000_000,
		AdminKeys:      canon.NewList(policydoc.AdminKey{Key: keyLine(t, 1), Label: "laptop", Kind: "software"}),
		AdminThreshold: 1,
	}
	if v > 1 {
		d.Previous = policydoc.Hash([]byte("the earlier policy"))
	}
	hosts, err := policydoc.NewEntries(
		policydoc.Entry[policydoc.Host]{Name: "s1"}, policydoc.Entry[policydoc.Host]{Name: "s2"}, policydoc.Entry[policydoc.Host]{Name: "s3"})
	if err != nil {
		t.Fatal(err)
	}
	d.Hosts = hosts
	return d
}

func policyOf(t testing.TB, d policydoc.Doc) (policy, keyList Document) {
	t.Helper()
	raw, err := policydoc.Encode(&d)
	if err != nil {
		t.Fatal(err)
	}
	kl, err := policydoc.EncodeKeyList(policydoc.NewKeyList(d, policydoc.Hash(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return document(policydoc.Namespace, raw), document(policydoc.KeyListNamespace, kl)
}

func grantsFor(t testing.TB, tenant, server string) bundle.Grants {
	return bundle.Grants{
		Tenant: tenant, Server: server, Version: 1, Expires: 2_000_000_000,
		AdminKeys: canon.NewList(keyLine(t, 1)), AdminThreshold: 1,
	}
}

func entriesOf[V any](t testing.TB, pairs ...canon.Entry[V]) canon.Entries[V] {
	t.Helper()
	e, err := canon.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func bundleOf(t testing.TB, g bundle.Grants) Document {
	t.Helper()
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	return document(bundle.NamespaceGrants, raw)
}

func bundleFor(t testing.TB, tenant, server string) Document {
	t.Helper()
	return bundleOf(t, grantsFor(t, tenant, server))
}

func publishOf(t testing.TB, v uint64, servers ...string) Publish {
	t.Helper()
	p := Publish{LoginCert: []byte("login certificate bytes")}
	p.Policy, p.KeyList = policyOf(t, policyDoc(t, tenantA, v))
	for _, s := range servers {
		p.Bundles = append(p.Bundles, bundleFor(t, tenantA, s))
	}
	return p
}

func withCarry(p Publish) Publish {
	p.LoginCert = nil
	p.Entries = []Entry{
		{Doc: []byte(`{"listed":"record"}`), Sigs: [][]byte{[]byte("armored signature")}},
		{Doc: []byte(`{"named":"record"}`), Sigs: [][]byte{[]byte("armored signature"), []byte("another")}},
	}
	p.Records = []Document{
		document(bundle.NamespaceRevokeOwner, []byte(`{"kept":"entries"}`)),
		document(bundle.NamespaceRevokeOwner, []byte(`{"kept":"retires"}`)),
	}
	return p
}

func hostKeyFor(t testing.TB, tenant, host string) Document {
	t.Helper()
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(p384Line(2)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hostcert.NewKeyDoc(tenant, host, key, time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	return document(hostreport.NamespaceHostKey, raw)
}

func batchCalls(t *testing.T, logPath string) []string {
	t.Helper()
	return slices.DeleteFunc(calls(t, logPath), func(c string) bool { return !strings.HasPrefix(c, "sign") })
}

func loadHelper(t *testing.T, fault string) (ssh.Signer, string) {
	t.Helper()
	cfg, logPath := helperConfig(t, fault)
	s, err := Load(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s, logPath
}

func verifyDoc(t *testing.T, s ssh.Signer, ns string, d Document, sig *ssh.Signature) {
	t.Helper()
	if sig == nil {
		t.Fatalf("no signature for the document in %s", ns)
	}
	if _, err := sshsig.Assemble(s.PublicKey(), ns, d.Msg, sig); err != nil {
		t.Errorf("the signature over the document in %s does not verify: %v", ns, err)
	}
}

func TestAPublishIsSignedInOneHelperCallAndEverySignatureVerifies(t *testing.T) {
	for _, row := range []struct {
		name    string
		first   bool
		servers []string
		hostKey []string
		carry   bool
		noCert  bool
		wantCmd string
	}{
		{name: "the first publish signs the policy and its key list", first: true, servers: nil, noCert: true, wantCmd: "sign-first-publish"},
		{name: "a later publish signs the pair, 2 bundles and the login certificate", servers: []string{"s2", "s1"}, wantCmd: "sign-publish"},
		{name: "a later publish with nothing beside it signs the pair", noCert: true, wantCmd: "sign-publish"},
		{name: "a later publish signs a bundle, a host key document and the login certificate", servers: []string{"s1"}, hostKey: []string{"s2"}, wantCmd: "sign-publish"},
		{name: "a later publish signs its record pairs after the host key document, and none of its entries", servers: []string{"s1"}, hostKey: []string{"s2"}, carry: true, noCert: true, wantCmd: "sign-publish"},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, logPath := loadHelper(t, "")
			v := uint64(2)
			if row.first {
				v = 1
			}
			p := publishOf(t, v, row.servers...)
			if row.noCert {
				p.LoginCert = nil
			}
			for _, h := range row.hostKey {
				p.HostKeys = append(p.HostKeys, hostKeyFor(t, tenantA, h))
			}
			if row.carry {
				p = withCarry(p)
			}
			var got Signatures
			var err error
			if row.first {
				got, err = SignFirstPublish(s, p.Policy, p.KeyList)
			} else {
				got, err = SignPublish(s, p)
			}
			if err != nil {
				t.Fatal(err)
			}
			verifyDoc(t, s, policydoc.Namespace, p.Policy, got.Policy)
			verifyDoc(t, s, policydoc.KeyListNamespace, p.KeyList, got.KeyList)
			if len(got.Bundles) != len(p.Bundles) {
				t.Fatalf("%d bundle signatures for %d bundles", len(got.Bundles), len(p.Bundles))
			}
			for i, b := range p.Bundles {
				verifyDoc(t, s, bundle.NamespaceGrants, b, got.Bundles[i])
			}
			if len(got.HostKeys) != len(p.HostKeys) {
				t.Fatalf("%d host key signatures for %d host key documents", len(got.HostKeys), len(p.HostKeys))
			}
			for i, k := range p.HostKeys {
				verifyDoc(t, s, hostreport.NamespaceHostKey, k, got.HostKeys[i])
			}
			if len(got.Records) != len(p.Records) {
				t.Fatalf("%d record signatures for %d records", len(got.Records), len(p.Records))
			}
			for i, r := range p.Records {
				verifyDoc(t, s, bundle.NamespaceRevokeOwner, r, got.Records[i])
			}
			if row.noCert != (got.LoginCert == nil) {
				t.Fatalf("login certificate signature is %v, and the certificate was given: %v", got.LoginCert, !row.noCert)
			}
			if got.LoginCert != nil {
				if err := s.PublicKey().Verify(p.LoginCert, got.LoginCert); err != nil {
					t.Errorf("the certificate's signature does not verify: %v", err)
				}
			}
			if c := batchCalls(t, logPath); !slices.Equal(c, []string{row.wantCmd}) {
				t.Errorf("the helper was asked %q, want 1 call of %s", c, row.wantCmd)
			}
		})
	}
}

func TestABatchRefusesDocumentsThatAreNotWhatItsOperationSigns(t *testing.T) {
	foreign := func(ns string, d Document) Document { return Document{Data: sshsig.Preimage(ns, d.Msg), Msg: d.Msg} }
	for _, row := range []struct {
		name   string
		first  bool
		change func(t *testing.T, p *Publish)
		want   error
		text   string
	}{
		{name: "a policy that carries another namespace's preimage", change: func(_ *testing.T, p *Publish) { p.Policy = foreign(policydoc.KeyListNamespace, p.Policy) }, want: ErrShape},
		{name: "a key list that carries the policy's namespace", change: func(_ *testing.T, p *Publish) { p.KeyList = foreign(policydoc.Namespace, p.KeyList) }, want: ErrShape},
		{name: "a bundle that carries the key list's namespace", change: func(_ *testing.T, p *Publish) { p.Bundles[0] = foreign(policydoc.KeyListNamespace, p.Bundles[0]) }, want: ErrShape},
		// The message is the policy's own key list, so only the comparison of the preimage with it can refuse this pair.
		{name: "a key list whose preimage hashes another message", text: "not the SSHSIG preimage of its message", change: func(_ *testing.T, p *Publish) {
			p.KeyList.Data = sshsig.Preimage(policydoc.KeyListNamespace, []byte("another message"))
		}, want: ErrShape},
		{name: "a policy whose bytes are not a policy", change: func(_ *testing.T, p *Publish) { p.Policy = document(policydoc.Namespace, []byte(`{"tenant":"x"}`)) }, want: ErrShape},
		{name: "a first publish whose policy is version 2", first: true, change: func(t *testing.T, p *Publish) { p.Policy, p.KeyList = policyOf(t, policyDoc(t, tenantA, 2)) }, want: ErrShape},
		{name: "a later publish whose policy is version 1", change: func(t *testing.T, p *Publish) { p.Policy, p.KeyList = policyOf(t, policyDoc(t, tenantA, 1)) }, want: ErrShape},
		{name: "a key list of another policy", change: func(t *testing.T, p *Publish) { _, p.KeyList = policyOf(t, policyDoc(t, tenantB, 2)) }, want: ErrShape},
		{name: "2 bundles for the same server", change: func(t *testing.T, p *Publish) { p.Bundles[1] = bundleFor(t, tenantA, "s1") }, want: ErrShape},
		{name: "a login certificate that is an SSHSIG preimage", change: func(_ *testing.T, p *Publish) { p.LoginCert = sshsig.Preimage("tlmaccess-policy", []byte("m")) }, want: ErrPlainSSHSIG},
		{name: "a record pair that carries the agent records' namespace", change: func(_ *testing.T, p *Publish) {
			*p = withCarry(*p)
			p.Records[1] = foreign(bundle.NamespaceRevokeAgent, p.Records[1])
		}, want: ErrShape},
		// The helper reads a unit that starts as a preimage as a pair, and would sign it.
		{name: "an entry that is an SSHSIG preimage", change: func(_ *testing.T, p *Publish) {
			*p = withCarry(*p)
			p.Entries[0].Doc = sshsig.Preimage(bundle.NamespaceRevokeOwner, []byte("m"))
		}, want: ErrPlainSSHSIG},
		{name: "record pairs with no entry", text: "no entry", change: func(_ *testing.T, p *Publish) {
			*p = withCarry(*p)
			p.Entries = nil
		}, want: ErrShape},
		{name: "the dropped keys' records beside a login certificate", text: "beside a login certificate", change: func(_ *testing.T, p *Publish) {
			*p = withCarry(*p)
			p.LoginCert = []byte("login certificate bytes")
		}, want: ErrShape},
		{name: "a host key document for a server that the policy does not name", change: func(t *testing.T, p *Publish) {
			p.HostKeys = []Document{hostKeyFor(t, tenantA, "nothere")}
		}, want: ErrShape},
		{name: "a host key document of another tenant", change: func(t *testing.T, p *Publish) {
			p.HostKeys = []Document{hostKeyFor(t, tenantB, "s1")}
		}, want: ErrShape},
		{name: "2 host key documents for the same server", change: func(t *testing.T, p *Publish) {
			p.HostKeys = []Document{hostKeyFor(t, tenantA, "s1"), hostKeyFor(t, tenantA, "s1")}
		}, want: ErrShape},
		{name: "a host key document that carries the grants namespace's preimage", change: func(t *testing.T, p *Publish) {
			p.HostKeys = []Document{foreign(bundle.NamespaceGrants, hostKeyFor(t, tenantA, "s1"))}
		}, want: ErrShape},
		// The policy has 3 servers, so the fourth document would be refused as a second one for s1 were the count not held first.
		{name: "more host key documents than the policy has servers", text: "the policy has 3 servers", change: func(t *testing.T, p *Publish) {
			for _, h := range []string{"s1", "s2", "s3", "s1"} {
				p.HostKeys = append(p.HostKeys, hostKeyFor(t, tenantA, h))
			}
		}, want: ErrShape},
		{name: "a bundle that is not tied to the policy", text: "expires", change: func(t *testing.T, p *Publish) {
			g := grantsFor(t, tenantA, "s1")
			g.Expires++
			p.Bundles[0] = bundleOf(t, g)
		}, want: ErrShape},
		{name: "a bundle that holds a delegation for root that the policy never gave", text: `delegation "evil" is no delegation of the policy`, change: func(t *testing.T, p *Publish) {
			g := grantsFor(t, tenantA, "s1")
			g.Delegations = entriesOf(t, canon.Entry[bundle.Delegation]{Name: "evil", Value: bundle.Delegation{
				Keys: canon.NewList(keyLine(t, 8)), Quorum: 1, Expires: g.Expires,
				Scope: bundle.DelegationScope{Hosts: canon.NewList("s1"), Kinds: canon.NewList("cert"), Accounts: canon.NewList(names.RootAccount)}}})
			p.Bundles[0] = bundleOf(t, g)
		}, want: ErrShape},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, logPath := loadHelper(t, "")
			p := publishOf(t, 2, "s1", "s2")
			if row.first {
				p = publishOf(t, 1)
			}
			row.change(t, &p)
			var err error
			if row.first {
				_, err = SignFirstPublish(s, p.Policy, p.KeyList)
			} else {
				_, err = SignPublish(s, p)
			}
			if !errors.Is(err, row.want) || !strings.Contains(fmt.Sprint(err), row.text) {
				t.Errorf("got %v, want %v and the text %q", err, row.want, row.text)
			}
			if c := batchCalls(t, logPath); len(c) != 0 {
				t.Errorf("the helper was asked %q, and it should not have been run", c)
			}
		})
	}
}

func reissuePublish(t testing.TB) Publish {
	t.Helper()
	p := publishOf(t, 2, "s1", "s2")
	p.LoginCert = nil
	p.HostKeys = []Document{hostKeyFor(t, tenantA, "s1")}
	return p
}

func certifiedBundle(t testing.TB, server string, change func(*bundle.Grants)) Document {
	t.Helper()
	seed := sha256.Sum256([]byte("tlmaccess signer batch test host certificate authority"))
	ca, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	host, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyLine(t, 2)))
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: host, CertType: ssh.HostCert, KeyId: server, ValidPrincipals: []string{server}, ValidBefore: 2_000_000_000}
	if err := cert.SignCert(bytes.NewReader(bytes.Repeat([]byte{9}, 64)), ca); err != nil {
		t.Fatal(err)
	}
	g := grantsFor(t, tenantA, server)
	g.HostCert = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	if change != nil {
		change(&g)
	}
	return bundleOf(t, g)
}

func TestHostCertsAreSignedInOneCallAndTheDigestHasToMatch(t *testing.T) {
	certs := [][]byte{[]byte("host certificate b"), []byte("host certificate a")}
	for _, row := range []struct {
		name   string
		fault  string
		change func(t *testing.T, p *Publish)
		tbs    [][]byte
		want   error
	}{
		{name: "a helper that commits to the set it was sent", tbs: certs},
		{name: "a helper that commits to another set", fault: signertest.FaultOtherDigest, tbs: certs, want: ErrHelperOutput},
		{name: "no certificate", want: ErrShape},
		{name: "a certificate that is an SSHSIG preimage", tbs: [][]byte{sshsig.Preimage("tlmaccess-policy", []byte("m"))}, want: ErrPlainSSHSIG},
		{name: "a bundle that holds a host certificate", tbs: certs, want: ErrShape, change: func(t *testing.T, p *Publish) { p.Bundles[0] = certifiedBundle(t, "s1", nil) }},
		{name: "a bundle that is not tied to the policy", tbs: certs, want: ErrShape, change: func(t *testing.T, p *Publish) {
			p.Bundles[0] = bundleOf(t, func() bundle.Grants { g := grantsFor(t, tenantA, "s1"); g.Expires++; return g }())
		}},
		{name: "2 bundles for the same server", tbs: certs, want: ErrShape, change: func(t *testing.T, p *Publish) { p.Bundles[1] = bundleFor(t, tenantA, "s1") }},
		{name: "a publish with a login certificate", tbs: certs, want: ErrShape, change: func(_ *testing.T, p *Publish) { p.LoginCert = []byte("login certificate bytes") }},
		{name: "a publish whose policy is version 1", tbs: certs, want: ErrShape, change: func(t *testing.T, p *Publish) { p.Policy, p.KeyList = policyOf(t, policyDoc(t, tenantA, 1)) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, logPath := loadHelper(t, row.fault)
			p := reissuePublish(t)
			if row.change != nil {
				row.change(t, &p)
			}
			sigs, err := SignHostCerts(s, p, row.tbs)
			if !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			if row.want != nil {
				if len(sigs) != 0 {
					t.Errorf("%d signatures came back with the error", len(sigs))
				}
				if c := batchCalls(t, logPath); errors.Is(row.want, ErrShape) && len(c) != 0 {
					t.Errorf("the helper was asked %q, and it should not have been run", c)
				}
				return
			}
			for i, c := range row.tbs {
				if err := s.PublicKey().Verify(c, sigs[i]); err != nil {
					t.Errorf("certificate %d: %v", i, err)
				}
			}
			if c := batchCalls(t, logPath); !slices.Equal(c, []string{"sign-host-certs"}) {
				t.Errorf("the helper was asked %q, want 1 call", c)
			}
		})
	}
}

func TestTheRequestOfSignHostCertsCarriesTheBundlesTheFollowOnSigns(t *testing.T) {
	login := func(g *bundle.Grants) {
		accounts, err := canon.NewEntries(canon.Entry[bundle.Account]{Name: "ops", Value: bundle.Account{AdminPrincipals: canon.NewList("ops@s1")}})
		if err != nil {
			t.Fatal(err)
		}
		g.Accounts = accounts
	}
	for _, row := range []struct {
		name      string
		followOn  func(t *testing.T, request Publish) Publish
		wantErr   error
		approvals []string
	}{
		{name: "the request's bundles with the certificate added", followOn: func(t *testing.T, r Publish) Publish {
			r.Bundles = []Document{certifiedBundle(t, "s1", nil), r.Bundles[1]}
			return r
		}, approvals: []string{"sign-host-certs"}},
		{name: "a bundle with a login that the request never carried", followOn: func(t *testing.T, r Publish) Publish {
			r.Bundles = []Document{certifiedBundle(t, "s1", login), r.Bundles[1]}
			return r
		}, wantErr: ErrHelper, approvals: []string{"sign-host-certs"}},
		{name: "the request's bundles in another order", followOn: func(t *testing.T, r Publish) Publish {
			r.Bundles = []Document{r.Bundles[1], certifiedBundle(t, "s1", nil)}
			return r
		}, wantErr: ErrHelper, approvals: []string{"sign-host-certs"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			state := t.TempDir()
			t.Setenv(signertest.StateEnv, state)
			s, _ := loadHelper(t, "")
			request := reissuePublish(t)
			if _, err := SignHostCerts(s, request, [][]byte{[]byte("host certificate")}); err != nil {
				t.Fatalf("the request: %v", err)
			}
			followOn := row.followOn(t, request)
			followOn.HostKeys = request.HostKeys
			_, err := SignPublish(s, followOn)
			if !errors.Is(err, row.wantErr) {
				t.Errorf("the follow-on: got %v, want %v", err, row.wantErr)
			}
			if got, err := signertest.Approvals(state); err != nil || !slices.Equal(got, row.approvals) {
				t.Errorf("the owner was asked %v, %v, want %v", got, err, row.approvals)
			}
		})
	}
}

func certChunksFor(t *testing.T, p Publish, want int) [][]byte {
	t.Helper()
	for k := 1; k <= 4; k++ {
		rest := want - followOnBytes(p, nil) - (k-1)*HostCertMember(1+maxCertSignature)
		n := sort.Search(rest, func(n int) bool { return HostCertMember(n+maxCertSignature) > rest }) - 1
		if n < 0 || HostCertMember(n+maxCertSignature) != rest {
			continue
		}
		tbs := slices.Repeat([][]byte{{'x'}}, k-1)
		tbs = append(tbs, bytes.Repeat([]byte{'x'}, n))
		if got := followOnBytes(p, tbs); got != want {
			t.Fatalf("built chunks that bound the follow-on at %d, want %d", got, want)
		}
		return tbs
	}
	t.Fatalf("no 1 to 4 certificate chunks bound the follow-on at %d", want)
	return nil
}

func TestAPublishOverTheFloorIsNotSentAsASignHostCertsRequest(t *testing.T) {
	p := reissuePublish(t)
	for _, row := range []struct {
		name     string
		followOn int
		want     error
		calls    []string
	}{
		{name: "the follow-on comes to the floor", followOn: MaxAfterPair, calls: []string{"sign-host-certs"}},
		{name: "the follow-on comes to 1 byte over the floor", followOn: MaxAfterPair + 1, want: ErrBatchUnsupported},
	} {
		t.Run(row.name, func(t *testing.T) {
			tbs := certChunksFor(t, p, row.followOn)
			if request := afterPair(slices.Concat(p.hostCertChunks(), tbs)); request > MaxAfterPair {
				t.Fatalf("the request is %d bytes after the pair, which is over the floor and tests nothing of the follow-on", request)
			}
			s, logPath := loadHelper(t, "")
			_, err := SignHostCerts(s, p, tbs)
			if !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
			if c := batchCalls(t, logPath); !slices.Equal(c, row.calls) {
				t.Errorf("the helper was asked %q, want %q", c, row.calls)
			}
		})
	}
}

// largestSigner signs with a P-256 key's public half and returns the largest signature that verifies under such a key
// (R and S both n-1), recording the bytes it was asked to sign.
type largestSigner struct {
	ssh.Signer
	signed []byte
}

func (s *largestSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	s.signed = slices.Clone(data)
	top := new(big.Int).Sub(elliptic.P256().Params().N, big.NewInt(1))
	return &ssh.Signature{Format: ssh.KeyAlgoECDSA256, Blob: ssh.Marshal(struct{ R, S *big.Int }{top, top})}, nil
}

func TestTheFollowOnBoundIsNeverBelowARealFollowOn(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ssh.NewSignerFromKey(p256)
	if err != nil {
		t.Fatal(err)
	}
	hostKeys := map[string]crypto.Signer{}
	for _, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		hostKeys["ecdsa "+c.Params().Name] = k
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKeys["ed25519"] = ed
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	hostKeys["rsa 2048"] = rsaKey
	for name, key := range hostKeys {
		t.Run(name, func(t *testing.T) {
			host, err := ssh.NewPublicKey(key.Public())
			if err != nil {
				t.Fatal(err)
			}
			authority := &largestSigner{Signer: caKey}
			cert := &ssh.Certificate{Key: host, CertType: ssh.HostCert, KeyId: "s1", ValidPrincipals: []string{"s1"}, ValidBefore: 2_000_000_000}
			if err := cert.SignCert(rand.Reader, authority); err != nil {
				t.Fatal(err)
			}
			if got, want := len(cert.Marshal()), len(authority.signed)+maxCertSignature; got != want {
				t.Fatalf("the certificate is %d bytes with the largest signature, and the bound says %d", got, want)
			}
			request := reissuePublish(t)
			g := grantsFor(t, tenantA, "s1")
			g.HostCert = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
			followOn := request
			followOn.Bundles = []Document{bundleOf(t, g), request.Bundles[1]}
			tbs := [][]byte{authority.signed}
			actual, bound := afterPair(followOn.chunks()), followOnBytes(request, tbs)
			if bound < actual {
				t.Errorf("the bound is %d bytes, below the %d of the real follow-on", bound, actual)
			}
			if slack := longestCertType - len(cert.Type()); bound-actual != slack {
				t.Errorf("the bound is %d over the real follow-on, and the key type's slack is %d", bound-actual, slack)
			}
			if asked := afterPair(slices.Concat(request.hostCertChunks(), tbs)); bound < asked {
				t.Errorf("the bound is %d bytes, below the %d of the request", bound, asked)
			}
		})
	}
	t.Run("no certificate type is longer than the longest", func(t *testing.T) {
		for _, typ := range []string{ssh.CertAlgoED25519v01, ssh.CertAlgoSKED25519v01, ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01,
			ssh.CertAlgoECDSA521v01, ssh.CertAlgoSKECDSA256v01, ssh.CertAlgoRSAv01} {
			if len(typ) > longestCertType {
				t.Errorf("%s is %d bytes, over the %d that the bound allows", typ, len(typ), longestCertType)
			}
		}
	})
}

func TestABatchAnswerWithAThirdSignatureIsRefused(t *testing.T) {
	s, _ := loadHelper(t, signertest.FaultExtraSignature)
	p := publishOf(t, 1)
	sigs, err := SignFirstPublish(s, p.Policy, p.KeyList)
	if !errors.Is(err, ErrHelperOutput) || sigs.Policy != nil || sigs.KeyList != nil {
		t.Errorf("got %v and %v, want %v and no signature", sigs, err, ErrHelperOutput)
	}
}

func TestABatchTheHelperDoesNotHaveLeavesTheCallerToSignEachDocument(t *testing.T) {
	for _, first := range []bool{true, false} {
		name := "a helper without sign-publish"
		if first {
			name = "a helper without sign-first-publish"
		}
		t.Run(name, func(t *testing.T) {
			s, _ := loadHelper(t, signertest.FaultNoBatch)
			var err error
			if first {
				p := publishOf(t, 1)
				_, err = SignFirstPublish(s, p.Policy, p.KeyList)
			} else {
				_, err = SignPublish(s, publishOf(t, 2, "s1"))
			}
			assertOnly(t, err, ErrBatchUnsupported)
		})
	}
}

// publishAfterPair is a publish of 1 bundle whose chunks after the pair come to exactly n bytes, the certificate chunk
// making up what the bundle leaves.
func publishAfterPair(t *testing.T, n int) Publish {
	t.Helper()
	p := publishOf(t, 2, "s1")
	p.LoginCert = nil
	cert := n - afterPair(p.chunks()) - 4
	if cert < 1 {
		t.Fatalf("a publish of %d bytes after the pair cannot carry a bundle and a certificate", n)
	}
	p.LoginCert = bytes.Repeat([]byte{'x'}, cert)
	if got := afterPair(p.chunks()); got != n {
		t.Fatalf("built a publish of %d bytes after the pair, want %d", got, n)
	}
	return p
}

func TestAPublishThatAHelperCannotReadStopsAtEverySizeAndNamesTheLimitOverIt(t *testing.T) {
	const over = "16,777,217 bytes after the pair"
	stops := []string{"The helper refused the framing", "nothing was signed or approved", "a helper must take every kind of chunk"}
	for _, row := range []struct {
		name      string
		first     bool
		fault     string
		afterPair int
		wantText  []string
		wantNot   string
	}{
		{name: "a helper that takes the pair of sign-publish alone", fault: signertest.FaultPairOnly, wantNot: "bytes after the pair"},
		{name: "a helper that refuses every sign-publish framing", fault: signertest.FaultBadFraming, wantNot: "bytes after the pair"},
		{name: "a helper that refuses sign-first-publish framing", first: true, fault: signertest.FaultBadFraming, wantNot: "bytes after the pair"},
		{name: "a helper that takes the pair alone, at the floor", fault: signertest.FaultPairOnly, afterPair: MaxAfterPair, wantNot: "bytes after the pair"},
		{name: "a helper that refuses every framing, at the floor", fault: signertest.FaultBadFraming, afterPair: MaxAfterPair, wantNot: "bytes after the pair"},
		{name: "a helper that takes the pair alone, 1 byte over", fault: signertest.FaultPairOnly, afterPair: MaxAfterPair + 1, wantText: []string{over, "16,777,216"}},
		{name: "a helper that refuses every framing, 1 byte over", fault: signertest.FaultBadFraming, afterPair: MaxAfterPair + 1, wantText: []string{over, "16,777,216"}},
		{name: "a helper that takes the request, 1 byte over", afterPair: MaxAfterPair + 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			state := t.TempDir()
			t.Setenv(signertest.StateEnv, state)
			s, logPath := loadHelper(t, row.fault)
			sub := publishCmd
			var err error
			switch {
			case row.first:
				sub = firstPublishCmd
				p := publishOf(t, 1)
				_, err = SignFirstPublish(s, p.Policy, p.KeyList)
			case row.afterPair == 0:
				_, err = SignPublish(s, publishOf(t, 2, "s1"))
			default:
				_, err = SignPublish(s, publishAfterPair(t, row.afterPair))
			}
			if row.fault == "" {
				if err != nil {
					t.Errorf("got %v, want a signature", err)
				}
				return
			}
			assertOnly(t, err, ErrFramingRefused)
			for _, text := range slices.Concat(stops, []string{"bad " + sub + " framing"}, row.wantText) {
				if !strings.Contains(err.Error(), text) {
					t.Errorf("the error %v does not say %q", err, text)
				}
			}
			if row.wantNot != "" && strings.Contains(err.Error(), row.wantNot) {
				t.Errorf("the error %v names a size, and the request is within the floor", err)
			}
			if c := batchCalls(t, logPath); !slices.Equal(c, []string{sub}) {
				t.Errorf("the helper was asked %q, want 1 %s and no request for the pair alone", c, sub)
			}
			if got, err := signertest.Approvals(state); err != nil || len(got) != 0 {
				t.Errorf("the owner was asked %v, %v, want no approval", got, err)
			}
		})
	}
}

func TestASignerThatIsNotAnExecHelperSignsNoBatch(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	p := publishOf(t, 1)
	_, err = SignFirstPublish(s, p.Policy, p.KeyList)
	assertOnly(t, err, ErrBatchUnsupported)
}

// A helper's decline is no invitation to sign the documents on their own: a `sign` among the calls would be a document
// signed singly.
func TestAHelperThatDeclinesIsNeverFollowedByASingleSignature(t *testing.T) {
	for _, row := range []struct {
		name      string
		fault     string
		first     bool
		carry     func(Publish) Publish
		want      error
		wantCalls []string
		wantPair  bool
	}{
		// The pair alone would let lapse what the owner kept, so the decline stops the publish.
		{name: "a publish with record pairs whose extras are declined is not asked for the pair alone", fault: signertest.FaultDeclineExtras, carry: withCarry, want: ErrDeclined, wantCalls: []string{"sign-publish"}},
		// A change whose owner keeps nothing carries only entries, and the pair alone keeps nothing from lapsing.
		{name: "a publish with entries and no record pair whose extras are declined has its pair signed", fault: signertest.FaultDeclineExtras, carry: func(p Publish) Publish {
			p = withCarry(p)
			p.Records = nil
			return p
		}, want: ErrExtrasDeclined, wantCalls: []string{"sign-publish", "sign-publish"}, wantPair: true},
		{name: "a first publish that the helper declines", fault: signertest.FaultDecline, first: true, want: ErrDeclined, wantCalls: []string{"sign-first-publish"}},
		{name: "a publish with extras that is declined, and so is the pair alone", fault: signertest.FaultDecline, want: ErrDeclined, wantCalls: []string{"sign-publish", "sign-publish"}},
		{name: "a publish whose extras are declined and whose pair is signed", fault: signertest.FaultDeclineExtras, want: ErrExtrasDeclined, wantCalls: []string{"sign-publish", "sign-publish"}, wantPair: true},
		{name: "a publish that is declined and whose pair alone gets unknown command", fault: signertest.FaultDeclineThenUnknown, want: ErrDeclined, wantCalls: []string{"sign-publish", "sign-publish"}},
		{name: "a helper that fails after the prompt, which is no decline", fault: signertest.FaultFail, want: ErrHelper, wantCalls: []string{"sign-publish"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, logPath := loadHelper(t, row.fault)
			p := publishOf(t, 2, "s1", "s2")
			if row.carry != nil {
				p = row.carry(p)
			}
			var got Signatures
			var err error
			if row.first {
				p = publishOf(t, 1)
				got, err = SignFirstPublish(s, p.Policy, p.KeyList)
			} else {
				got, err = SignPublish(s, p)
			}
			assertOnly(t, err, row.want)
			if c := batchCalls(t, logPath); !slices.Equal(c, row.wantCalls) {
				t.Errorf("the helper was asked %q, want %q", c, row.wantCalls)
			}
			if (got.Policy != nil) != row.wantPair || len(got.Bundles) != 0 || len(got.Records) != 0 || got.LoginCert != nil {
				t.Errorf("got the signatures %+v, and only the pair's are wanted: %v", got, row.wantPair)
			}
			if row.wantPair {
				verifyDoc(t, s, policydoc.Namespace, p.Policy, got.Policy)
				verifyDoc(t, s, policydoc.KeyListNamespace, p.KeyList, got.KeyList)
			}
		})
	}
}

// Only the protocol's own answers send a caller elsewhere. A helper that fails in its own words, as when the owner
// cancels, is a plain error.
func TestAFailureThatIsNoAnswerOfTheProtocolIsAPlainHelperError(t *testing.T) {
	for _, row := range []struct {
		name  string
		fault string
		do    func(s ssh.Signer, p Publish) error
	}{
		{name: "sign-host-certs that fails", fault: signertest.FaultFail, do: func(s ssh.Signer, p Publish) error {
			p.Bundles, p.LoginCert = nil, nil
			_, err := SignHostCerts(s, p, [][]byte{[]byte("host certificate")})
			return err
		}},
		{name: "sign-publish of the pair alone that says its framing is bad", fault: signertest.FaultBadFraming, do: func(s ssh.Signer, p Publish) error {
			p.Bundles, p.LoginCert = nil, nil
			_, err := SignPublish(s, p)
			return err
		}},
		{name: "sign-host-certs that says its framing is bad", fault: signertest.FaultBadFraming, do: func(s ssh.Signer, p Publish) error {
			p.Bundles, p.LoginCert = nil, nil
			_, err := SignHostCerts(s, p, [][]byte{[]byte("host certificate")})
			return err
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _ := loadHelper(t, row.fault)
			assertOnly(t, row.do(s, publishOf(t, 2, "s1")), ErrHelper)
		})
	}
}

func assertOnly(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("got %v, want %v", err, want)
	}
	for _, other := range []error{ErrBatchUnsupported, ErrDeclined, ErrExtrasDeclined, ErrFramingRefused} {
		if !errors.Is(want, other) && errors.Is(err, other) {
			t.Errorf("got %v, which is %v, and want only %v", err, other, want)
		}
	}
}

func TestABatchAnswerWithCarriageReturnsIsRefused(t *testing.T) {
	s, _ := loadHelper(t, signertest.FaultCRLF)
	p := publishOf(t, 1)
	if _, err := SignFirstPublish(s, p.Policy, p.KeyList); !errors.Is(err, ErrHelperOutput) {
		t.Errorf("got %v, want %v", err, ErrHelperOutput)
	}
}

func TestASignHostCertsRefusalNamesTheClocks(t *testing.T) {
	for _, row := range []struct {
		name     string
		fault    string
		wantHint bool
	}{
		{name: "a helper that refuses the request", fault: signertest.FaultFail, wantHint: true},
		{name: "a helper without the subcommand", fault: signertest.FaultNoBatch},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _ := loadHelper(t, row.fault)
			_, err := SignHostCerts(s, reissuePublish(t), [][]byte{[]byte("host certificate")})
			if got := err != nil && strings.Contains(err.Error(), hostCertClockHint); got != row.wantHint {
				t.Errorf("got %v, and the hint is wanted: %v", err, row.wantHint)
			}
		})
	}
}
