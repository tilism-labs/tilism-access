package gate

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func grantsFor(t *testing.T, policy []byte, server string) []byte {
	t.Helper()
	draft, err := policydoc.ParseDraft(policy)
	if err != nil {
		t.Fatal(err)
	}
	d := draft.DraftDoc()
	var keys []string
	for _, k := range d.AdminKeys.All() {
		keys = append(keys, k.Key)
	}
	_, raw, err := bundle.NewGrantsDraft(bundle.Grants{
		Tenant: d.Tenant, Server: server, Version: 1, Expires: d.Expires,
		AdminKeys: canon.NewList(keys...), AdminThreshold: d.AdminThreshold,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func grantsOf(t *testing.T, policy []byte, server string, cert *ssh.Certificate, change func(*bundle.Grants)) []byte {
	t.Helper()
	draft, err := bundle.ParseDraft(bundle.KindGrants, grantsFor(t, policy, server))
	if err != nil {
		t.Fatal(err)
	}
	g, _ := draft.DraftGrants()
	if cert != nil {
		g.HostCert = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	}
	if change != nil {
		change(&g)
	}
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signedByAnother(t *testing.T, server string) *ssh.Certificate {
	t.Helper()
	c := newHostCert(t, server)
	if err := c.SignCert(rand.Reader, testSigner(t)); err != nil {
		t.Fatal(err)
	}
	return c
}

func withLogin(t *testing.T) func(*bundle.Grants) {
	t.Helper()
	accounts, err := bundle.NewEntries(bundle.Entry[bundle.Account]{Name: "ops", Value: bundle.Account{AdminPrincipals: bundle.NewList("ops@s1")}})
	if err != nil {
		t.Fatal(err)
	}
	return func(g *bundle.Grants) { g.Accounts = accounts }
}

var hostCertClock = time.Unix(1_500, 0)

func newHostCert(t *testing.T, name string) *ssh.Certificate {
	t.Helper()
	return &ssh.Certificate{
		Key: testSigner(t).PublicKey(), KeyId: name, CertType: ssh.HostCert, ValidPrincipals: []string{name},
		ValidAfter: 1_000, ValidBefore: 2_000,
	}
}

func helperGate(t *testing.T, fault string, b Baseline) (*Gate, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "calls")
	t.Setenv(helperEnv, "1")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	t.Setenv(signertest.FaultEnv, fault)
	t.Setenv(signertest.LogEnv, logPath)
	s, err := signer.Load(context.Background(), signer.Config{Kind: signer.KindExec, Cmd: []string{os.Args[0], "--"}, Pub: signertest.Pub()})
	if err != nil {
		t.Fatal(err)
	}
	return New(s).WithBaseline(b), logPath
}

func TestSignCertLeavesHostCertificatesToSignHostCerts(t *testing.T) {
	g := New(testSigner(t)).WithBaseline(Baseline{Published: true})
	cert := newHostCert(t, "a")
	if err := g.SignCert(cert); !errors.Is(err, ErrUseSignHostCerts) {
		t.Fatalf("SignCert of a host certificate = %v, want %v", err, ErrUseSignHostCerts)
	}
	if cert.Signature != nil || cert.Nonce != nil || cert.SignatureKey != nil {
		t.Error("the refused certificate was changed")
	}
}

func TestAReissuingPublishIsOneApproval(t *testing.T) {
	policy, keyList := policyWithHosts(t, "s1", "s2")
	hostKey := hostKeyDoc(t, "s1")
	tests := []struct {
		name      string
		zero      bool
		replaced  bool
		want      error
		asked     []string
		approvals []string
	}{
		{"the certificates and the publish take 1 approval", false, false, nil, []string{"sign-host-certs", "sign-publish"}, []string{"sign-host-certs"}},
		{"the zero approval signs nothing", true, false, ErrNoApproval, nil, nil},
		{"an approval that a later one replaced is refused once", false, true, signer.ErrHelper,
			[]string{"sign-host-certs", "sign-host-certs", "sign-publish"}, []string{"sign-host-certs", "sign-host-certs"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			t.Setenv(signertest.StateEnv, state)
			g, logPath := helperGate(t, "", Baseline{Published: true})
			approve := func(policy, keyList []byte) (Approval, [][]byte) {
				certs := []*ssh.Certificate{newHostCert(t, "s1"), newHostCert(t, "s2")}
				request := Publish{Policy: policy, KeyList: keyList, Grants: [][]byte{grantsFor(t, policy, "s1"), grantsFor(t, policy, "s2")}, HostKeys: [][]byte{hostKey}}
				a, err := g.SignHostCerts(certs, request)
				if err != nil {
					t.Fatal(err)
				}
				return a, [][]byte{grantsOf(t, policy, "s1", certs[0], nil), grantsOf(t, policy, "s2", certs[1], nil)}
			}
			approval, grants := Approval{}, [][]byte{grantsFor(t, policy, "s1"), grantsFor(t, policy, "s2")}
			if !tc.zero {
				approval, grants = approve(policy, keyList)
			}
			if tc.replaced {
				approve(policyWithHosts(t, "s1", "s2"))
			}
			signed, err := g.SignApproved(approval, grants)
			if !errors.Is(err, tc.want) {
				t.Fatalf("SignApproved = %v, want %v", err, tc.want)
			}
			if err == nil {
				if len(signed.Grants) != 2 || len(signed.HostKeys) != 1 {
					t.Fatalf("%d grants signatures and %d host key signatures, want 2 and 1", len(signed.Grants), len(signed.HostKeys))
				}
				for _, d := range []struct {
					namespace string
					msg, sig  []byte
				}{
					{policydoc.Namespace, policy, signed.Policy}, {policydoc.KeyListNamespace, keyList, signed.KeyList},
					{bundle.NamespaceGrants, grants[0], signed.Grants[0]}, {bundle.NamespaceGrants, grants[1], signed.Grants[1]},
					{hostreport.NamespaceHostKey, hostKey, signed.HostKeys[0]},
				} {
					if _, err := sshsig.Verify([]ssh.PublicKey{g.PublicKey()}, d.namespace, d.msg, d.sig); err != nil {
						t.Errorf("the signature in %s does not verify: %v", d.namespace, err)
					}
				}
			}
			if got, err := signertest.Signing(logPath); err != nil || !slices.Equal(got, tc.asked) {
				t.Errorf("the helper was asked %v, %v, want %v", got, err, tc.asked)
			}
			if got, err := signertest.Approvals(state); err != nil || !slices.Equal(got, tc.approvals) {
				t.Errorf("the owner was asked %v, %v, want %v", got, err, tc.approvals)
			}
		})
	}
}

func TestSignHostCertsSignsOnlyWhatItWasGiven(t *testing.T) {
	published, newAccount := Baseline{Published: true}, Baseline{NewAccount: true}
	policy, keyList := policyWithHosts(t, "a", "b")
	p := Publish{Policy: policy, KeyList: keyList, Grants: [][]byte{grantsFor(t, policy, "a"), grantsFor(t, policy, "b")}}
	two := func(t *testing.T) []*ssh.Certificate {
		return []*ssh.Certificate{newHostCert(t, "a"), newHostCert(t, "b")}
	}
	tests := []struct {
		name     string
		fault    string
		baseline Baseline
		certs    func(t *testing.T) []*ssh.Certificate
		want     error
		asked    []string
	}{
		{"a batch of 2 is 1 call", "", published, two, nil, []string{"sign-host-certs"}},
		{"a helper with no batch signs each on its own", signertest.FaultNoBatch, published, two, nil, []string{"sign-host-certs", "sign", "sign"}},
		{"a request over what a helper takes signs each certificate on its own", "", published, func(t *testing.T) []*ssh.Certificate {
			big := newHostCert(t, "a")
			big.ValidPrincipals = append(big.ValidPrincipals, strings.Repeat("x", 16<<20))
			return []*ssh.Certificate{big}
		}, nil, []string{"sign"}},
		{"a new account's baseline signs no host certificate", "", newAccount, two, ErrNoBaseline, nil},
		{"a signature by another key is refused", signertest.FaultOtherKey, published, two, ErrBadSignature, []string{"sign-host-certs"}},
		{"a user certificate among 2 is refused before the helper runs", "", published, func(t *testing.T) []*ssh.Certificate {
			return []*ssh.Certificate{newHostCert(t, "a"), newUserCert(testSigner(t).PublicKey())}
		}, ErrNotHostCert, nil},
		{"a nil certificate is refused before the helper runs", "", published, func(t *testing.T) []*ssh.Certificate {
			return []*ssh.Certificate{newHostCert(t, "a"), nil}
		}, ErrNotHostCert, nil},
		{"a certificate with no key is refused before the helper runs", "", published, func(t *testing.T) []*ssh.Certificate {
			keyless := newHostCert(t, "b")
			keyless.Key = nil
			return []*ssh.Certificate{newHostCert(t, "a"), keyless}
		}, ErrNotHostCert, nil},
		{"no certificate is refused before the helper runs", "", published, func(*testing.T) []*ssh.Certificate { return nil }, ErrNoCertificate, nil},
		{"no baseline never reaches the helper", "", Baseline{}, two, ErrNoBaseline, nil},
		{"a helper's refusal is no fallback", signertest.FaultFail, published, two, signer.ErrHelper, []string{"sign-host-certs"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g, logPath := helperGate(t, tc.fault, tc.baseline)
			certs := tc.certs(t)
			if _, err := g.SignHostCerts(certs, p); !errors.Is(err, tc.want) {
				t.Fatalf("SignHostCerts = %v, want %v", err, tc.want)
			}
			if got, err := signertest.Signing(logPath); err != nil || !slices.Equal(got, tc.asked) {
				t.Errorf("the helper was asked %v, %v, want %v", got, err, tc.asked)
			}
			checker := ssh.CertChecker{
				Clock: func() time.Time { return hostCertClock },
				IsHostAuthority: func(auth ssh.PublicKey, _ string) bool {
					return string(auth.Marshal()) == string(g.PublicKey().Marshal())
				},
			}
			for _, c := range certs {
				switch {
				case c == nil:
				case tc.want != nil:
					if c.Signature != nil || c.Nonce != nil || c.SignatureKey != nil {
						t.Errorf("certificate %q was changed although the call failed", c.KeyId)
					}
				default:
					if err := checker.CheckHostKey(c.KeyId+":22", nil, c); err != nil {
						t.Errorf("certificate %q does not verify under the gate's key: %v", c.KeyId, err)
					}
				}
			}
		})
	}
}

func TestSignHostCertsHoldsItsCertificatesToTheGrantsOfTheRequest(t *testing.T) {
	policy, keyList := policyWithHosts(t, "s1", "s2")
	grants := func(change func(*bundle.Grants)) [][]byte {
		return [][]byte{grantsOf(t, policy, "s1", nil, change), grantsFor(t, policy, "s2")}
	}
	keep := func(g *bundle.Grants) {
		g.Version, g.Previous, g.HostCertKeep = 2, "sha256:"+strings.Repeat("ab", 32), true
	}
	for _, tc := range []struct {
		name   string
		grants [][]byte
		certs  []string
	}{
		{"a certificate for a server that no grants document is for", grants(nil), []string{"s1", "s3"}},
		{"2 certificates for 1 server", grants(nil), []string{"s1", "s1"}},
		{"a certified server whose grants document says host_cert_keep", grants(keep), []string{"s1"}},
		{"a grants document that holds a host certificate", [][]byte{grantsOf(t, policy, "s1", signedByAnother(t, "s1"), nil), grantsFor(t, policy, "s2")}, []string{"s1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, logPath := helperGate(t, "", Baseline{Published: true})
			var certs []*ssh.Certificate
			for _, id := range tc.certs {
				certs = append(certs, newHostCert(t, id))
			}
			_, err := g.SignHostCerts(certs, Publish{Policy: policy, KeyList: keyList, Grants: tc.grants})
			if !errors.Is(err, signer.ErrShape) {
				t.Fatalf("SignHostCerts = %v, want %v", err, signer.ErrShape)
			}
			if got, err := signertest.Signing(logPath); err != nil || len(got) != 0 {
				t.Errorf("the helper was asked %v, %v, want nothing", got, err)
			}
			for _, c := range certs {
				if c.Signature != nil || c.Nonce != nil || c.SignatureKey != nil {
					t.Errorf("certificate %q was changed although the call failed", c.KeyId)
				}
			}
		})
	}
}

func TestSignApprovedSignsOnlyTheGrantsOfTheApproval(t *testing.T) {
	policy, keyList := policyWithHosts(t, "s1", "s2", "s3")
	hostKey := hostKeyDoc(t, "s1")
	request := Publish{
		Policy: policy, KeyList: keyList, HostKeys: [][]byte{hostKey},
		Grants: [][]byte{grantsFor(t, policy, "s1"), grantsFor(t, policy, "s2"), grantsFor(t, policy, "s3")},
	}
	for _, tc := range []struct {
		name     string
		followOn func(s1, s2, other *ssh.Certificate) [][]byte
		want     error
	}{
		{"the request's grants documents with the certificates added", func(s1, s2, _ *ssh.Certificate) [][]byte {
			return [][]byte{grantsOf(t, policy, "s1", s1, nil), grantsOf(t, policy, "s2", s2, nil), grantsFor(t, policy, "s3")}
		}, nil},
		{"a login added to 1 grants document", func(s1, s2, _ *ssh.Certificate) [][]byte {
			return [][]byte{grantsOf(t, policy, "s1", s1, withLogin(t)), grantsOf(t, policy, "s2", s2, nil), grantsFor(t, policy, "s3")}
		}, ErrNotApproved},
		{"a login added to the grants document of a server with no certificate", func(s1, s2, _ *ssh.Certificate) [][]byte {
			return [][]byte{grantsOf(t, policy, "s1", s1, nil), grantsOf(t, policy, "s2", s2, nil), grantsOf(t, policy, "s3", nil, withLogin(t))}
		}, ErrNotApproved},
		{"a certificate missing from the grants document of a certified server", func(s1, _, _ *ssh.Certificate) [][]byte {
			return [][]byte{grantsOf(t, policy, "s1", s1, nil), grantsFor(t, policy, "s2"), grantsFor(t, policy, "s3")}
		}, ErrNotApproved},
		{"host_cert_keep in place of the certificate of a certified server", func(_, s2, _ *ssh.Certificate) [][]byte {
			keep := func(g *bundle.Grants) { g.HostCertKeep = true }
			return [][]byte{grantsOf(t, policy, "s1", nil, keep), grantsOf(t, policy, "s2", s2, nil), grantsFor(t, policy, "s3")}
		}, ErrNotApproved},
		{"a certificate that was not the one signed for its server", func(s1, _, other *ssh.Certificate) [][]byte {
			return [][]byte{grantsOf(t, policy, "s1", s1, nil), grantsOf(t, policy, "s2", other, nil), grantsFor(t, policy, "s3")}
		}, ErrNotApproved},
		{"a certificate of 1 server in the grants document of another", func(s1, s2, _ *ssh.Certificate) [][]byte {
			return [][]byte{grantsOf(t, policy, "s1", s2, nil), grantsOf(t, policy, "s2", s1, nil), grantsFor(t, policy, "s3")}
		}, ErrNotApproved},
		{"a certificate in the grants document of a server that got none", func(s1, s2, other *ssh.Certificate) [][]byte {
			return [][]byte{grantsOf(t, policy, "s1", s1, nil), grantsOf(t, policy, "s2", s2, nil), grantsOf(t, policy, "s3", other, nil)}
		}, ErrNotApproved},
		{"a grants document more", func(s1, s2, _ *ssh.Certificate) [][]byte {
			return [][]byte{grantsOf(t, policy, "s1", s1, nil), grantsOf(t, policy, "s2", s2, nil), grantsFor(t, policy, "s3"), grantsFor(t, policy, "s4")}
		}, ErrNotApproved},
		{"a grants document less", func(s1, s2, _ *ssh.Certificate) [][]byte {
			return [][]byte{grantsOf(t, policy, "s1", s1, nil), grantsOf(t, policy, "s2", s2, nil)}
		}, ErrNotApproved},
		{"2 grants documents in another order", func(s1, s2, _ *ssh.Certificate) [][]byte {
			return [][]byte{grantsOf(t, policy, "s2", s2, nil), grantsOf(t, policy, "s1", s1, nil), grantsFor(t, policy, "s3")}
		}, ErrNotApproved},
		{"a grants document that does not decode", func(s1, s2, _ *ssh.Certificate) [][]byte {
			return [][]byte{grantsOf(t, policy, "s1", s1, nil), grantsOf(t, policy, "s2", s2, nil), []byte("not a grants document")}
		}, ErrNotApproved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			t.Setenv(signertest.StateEnv, state)
			g, logPath := helperGate(t, "", Baseline{Published: true})
			s1, s2 := newHostCert(t, "s1"), newHostCert(t, "s2")
			approval, err := g.SignHostCerts([]*ssh.Certificate{s1, s2}, request)
			if err != nil {
				t.Fatal(err)
			}
			other := signedByAnother(t, "s2")
			_, err = g.SignApproved(approval, tc.followOn(s1, s2, other))
			if !errors.Is(err, tc.want) {
				t.Fatalf("SignApproved = %v, want %v", err, tc.want)
			}
			wantAsked := []string{"sign-host-certs"}
			if tc.want == nil {
				wantAsked = append(wantAsked, "sign-publish")
			}
			if got, err := signertest.Signing(logPath); err != nil || !slices.Equal(got, wantAsked) {
				t.Errorf("the helper was asked %v, %v, want %v", got, err, wantAsked)
			}
		})
	}
}
