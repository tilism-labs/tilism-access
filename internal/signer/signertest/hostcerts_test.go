package signertest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func hostCertsRequest(version, n, k int) []byte {
	return fmt.Appendf(nil, "tlmaccess-host-certs %d %x %d %d %d", version, bytes.Repeat([]byte{7}, 32), time.Now().Add(time.Minute).Unix(), n, k)
}

func keyOf(t testing.TB, n byte) (ssh.Signer, string) {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func grantsFor(t testing.TB, server string, change func(*bundle.Grants)) []byte {
	t.Helper()
	_, admin := keyOf(t, 1)
	g := bundle.Grants{Tenant: "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74", Server: server, Version: 1, Expires: 2_000_000_000, AdminKeys: canon.NewList(admin), AdminThreshold: 1}
	if change != nil {
		change(&g)
	}
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func withCert(t testing.TB, server string) func(*bundle.Grants) {
	t.Helper()
	ca, _ := keyOf(t, 3)
	host, _ := keyOf(t, 4)
	cert := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, KeyId: server, ValidPrincipals: []string{server}, ValidBefore: 2_000_000_000}
	if err := cert.SignCert(bytes.NewReader(bytes.Repeat([]byte{9}, 64)), ca); err != nil {
		t.Fatal(err)
	}
	return func(g *bundle.Grants) { g.HostCert = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))) }
}

func withLogin(t testing.TB) func(*bundle.Grants) {
	t.Helper()
	accounts, err := bundle.NewEntries(bundle.Entry[bundle.Account]{Name: "ops", Value: bundle.Account{AdminPrincipals: bundle.NewList("ops@s1")}})
	if err != nil {
		t.Fatal(err)
	}
	return func(g *bundle.Grants) { g.Accounts = accounts }
}

func bundlePair(msg []byte) [][]byte { return pairOf(bundle.NamespaceGrants, string(msg)) }

func TestAnApprovedPublishIsSignedOnceAndOnlyAsApproved(t *testing.T) {
	policy, keyList := pairOf(policydoc.Namespace, "the policy"), pairOf(policydoc.KeyListNamespace, "the key list")
	hostKey := func(host string) [][]byte { return pairOf(hostreport.NamespaceHostKey, "the host key of "+host) }
	s1, s2 := grantsFor(t, "s1", nil), grantsFor(t, "s2", nil)
	s1Certified := grantsFor(t, "s1", withCert(t, "s1"))
	cert := []byte("a host certificate")
	follow := func(pair [][]byte, bundles [][]byte, hosts ...string) [][]byte {
		chunks := slices.Concat(pair, keyList)
		for _, b := range bundles {
			chunks = append(chunks, bundlePair(b)...)
		}
		for _, h := range hosts {
			chunks = append(chunks, hostKey(h)...)
		}
		return chunks
	}
	request := func(n, k int) [][]byte {
		return slices.Concat([][]byte{hostCertsRequest(3, n, k)}, policy, keyList, [][]byte{s1, s2}, hostKey("s1"), [][]byte{cert})
	}
	type followOn struct {
		chunks  [][]byte
		refused bool
	}
	for _, row := range []struct {
		name        string
		request     [][]byte
		wantRequest string
		age         time.Duration
		followOns   []followOn
		wantAsked   []string
	}{
		{name: "a follow-on of the approved bundles with only a certificate added is signed with no second approval",
			request: request(2, 1), followOns: []followOn{{chunks: follow(policy, [][]byte{s1Certified, s2}, "s1")}}, wantAsked: []string{"sign-host-certs"}},
		{name: "a follow-on of the approved bundles with no certificate added is signed with no second approval",
			request: request(2, 1), followOns: []followOn{{chunks: follow(policy, [][]byte{s1, s2}, "s1")}}, wantAsked: []string{"sign-host-certs"}},
		{name: "a follow-on after 121 seconds shows its own approval", request: request(2, 1), age: 121 * time.Second,
			followOns: []followOn{{chunks: follow(policy, [][]byte{s1Certified, s2}, "s1")}}, wantAsked: []string{"sign-host-certs", "sign-publish"}},
		{name: "the second of 2 matching follow-ons shows its own approval", request: request(2, 1),
			followOns: []followOn{{chunks: follow(policy, [][]byte{s1Certified, s2}, "s1")}, {chunks: follow(policy, [][]byte{s1Certified, s2}, "s1")}},
			wantAsked: []string{"sign-host-certs", "sign-publish"}},
		{name: "a refused follow-on spends the record, so the matching one that comes next shows its own approval", request: request(2, 1),
			followOns: []followOn{{chunks: follow(pairOf(policydoc.Namespace, "another policy"), [][]byte{s1Certified, s2}, "s1"), refused: true}, {chunks: follow(policy, [][]byte{s1Certified, s2}, "s1")}},
			wantAsked: []string{"sign-host-certs", "sign-publish"}},
		{name: "a policy that differs by 1 byte is refused", request: request(2, 1),
			followOns: []followOn{{chunks: follow(pairOf(policydoc.Namespace, "the policy!"), [][]byte{s1Certified, s2}, "s1"), refused: true}}, wantAsked: []string{"sign-host-certs"}},
		{name: "a host key document that was not approved is refused", request: request(2, 1),
			followOns: []followOn{{chunks: follow(policy, [][]byte{s1Certified, s2}, "s1", "s2"), refused: true}}, wantAsked: []string{"sign-host-certs"}},
		{name: "a follow-on with a login certificate is refused", request: request(2, 1),
			followOns: []followOn{{chunks: append(follow(policy, [][]byte{s1Certified, s2}, "s1"), cert), refused: true}}, wantAsked: []string{"sign-host-certs"}},
		{name: "a bundle with a login that the approval never showed is refused", request: request(2, 1),
			followOns: []followOn{{chunks: follow(policy, [][]byte{s1Certified, grantsFor(t, "s2", withLogin(t))}, "s1"), refused: true}}, wantAsked: []string{"sign-host-certs"}},
		{name: "a bundle with a login added beside its certificate is refused", request: request(2, 1),
			followOns: []followOn{{chunks: follow(policy, [][]byte{grantsFor(t, "s1", func(g *bundle.Grants) { withCert(t, "s1")(g); withLogin(t)(g) }), s2}, "s1"), refused: true}}, wantAsked: []string{"sign-host-certs"}},
		{name: "a bundle dropped is refused", request: request(2, 1),
			followOns: []followOn{{chunks: follow(policy, [][]byte{s1Certified}, "s1"), refused: true}}, wantAsked: []string{"sign-host-certs"}},
		{name: "a bundle added is refused", request: request(2, 1),
			followOns: []followOn{{chunks: follow(policy, [][]byte{s1Certified, s2, grantsFor(t, "s3", nil)}, "s1"), refused: true}}, wantAsked: []string{"sign-host-certs"}},
		{name: "bundles in another order are refused", request: request(2, 1),
			followOns: []followOn{{chunks: follow(policy, [][]byte{s2, s1Certified}, "s1"), refused: true}}, wantAsked: []string{"sign-host-certs"}},
		{name: "a request that announces more bundles than it carries is refused and records nothing",
			request: request(3, 1), wantRequest: "bad sign-host-certs framing",
			followOns: []followOn{{chunks: follow(policy, [][]byte{s1Certified, s2}, "s1")}}, wantAsked: []string{"sign-publish"}},
		{name: "a request that announces more host key pairs than it carries is refused and records nothing",
			request: request(2, 3), wantRequest: "bad sign-host-certs framing",
			followOns: []followOn{{chunks: follow(policy, [][]byte{s1Certified, s2}, "s1")}}, wantAsked: []string{"sign-publish"}},
		{name: "a request whose bundle holds a host certificate is refused and records nothing",
			request: slices.Concat([][]byte{hostCertsRequest(3, 1, 0)}, policy, keyList, [][]byte{s1Certified}, [][]byte{cert}), wantRequest: "refusing to sign",
			followOns: []followOn{{chunks: follow(policy, [][]byte{s1Certified}), refused: false}}, wantAsked: []string{"sign-publish"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(StateEnv, dir)
			status, _, stderr := serve([]string{"sign-host-certs"}, chunked(row.request...))
			if (status != 0) != (row.wantRequest != "") || !strings.HasPrefix(stderr, row.wantRequest) {
				t.Fatalf("the request: status %d, stderr %q, want a refusal that starts %q: %v", status, stderr, row.wantRequest, row.wantRequest != "")
			}
			if row.age > 0 {
				if err := AgeApproval(dir, row.age); err != nil {
					t.Fatal(err)
				}
			}
			for i, f := range row.followOns {
				status, stdout, stderr := serve([]string{"sign-publish"}, chunked(f.chunks...))
				lines := len(f.chunks) / 2
				switch {
				case f.refused && (status != 1 || stdout != "" || !strings.HasPrefix(stderr, notApproved)):
					t.Errorf("follow-on %d: status %d, stdout %q, stderr %q, want a refusal that starts %q and signs nothing", i, status, stdout, stderr, notApproved)
				case !f.refused && (status != 0 || strings.Count(stdout, "\n") != lines):
					t.Errorf("follow-on %d: status %d with %d signature lines and stderr %q, want %d lines (the pairs of the policy, the key list, the bundles and the host keys)", i, status, strings.Count(stdout, "\n"), stderr, lines)
				}
			}
			if got, err := Approvals(dir); err != nil || !slices.Equal(got, row.wantAsked) {
				t.Errorf("the owner was asked %v, %v, want %v", got, err, row.wantAsked)
			}
		})
	}
}

func TestAHostCertsRequestOfAnotherVersionIsUnknown(t *testing.T) {
	policy, keyList := pairOf(policydoc.Namespace, "the policy"), pairOf(policydoc.KeyListNamespace, "the key list")
	for _, version := range []int{1, 2, 4} {
		t.Run(fmt.Sprint("version ", version), func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(StateEnv, dir)
			in := chunked(slices.Concat([][]byte{hostCertsRequest(version, 1, 0)}, policy, keyList, [][]byte{grantsFor(t, "s1", nil)}, [][]byte{[]byte("a host certificate")})...)
			status, stdout, stderr := serve([]string{"sign-host-certs"}, in)
			if status != 2 || stdout != "" || !strings.HasPrefix(stderr, "unknown command") {
				t.Errorf("status %d, stdout %q, stderr %q, want status 2, nothing signed and unknown command", status, stdout, stderr)
			}
			if got, err := Approvals(dir); err != nil || len(got) != 0 {
				t.Errorf("the owner was asked %v, %v, want nothing", got, err)
			}
		})
	}
}

func TestEveryBatchRefusesAPairWhoseMessageIsNotWhatItsPreimageHashes(t *testing.T) {
	policy, keyList := pairOf(policydoc.Namespace, "the policy"), pairOf(policydoc.KeyListNamespace, "the key list")
	tampered := func(pair [][]byte) [][]byte { return [][]byte{pair[0], append(bytes.Clone(pair[1]), '!')} }
	hostKey := pairOf(hostreport.NamespaceHostKey, "the host key")
	bundleMsg := grantsFor(t, "s1", nil)
	for _, row := range []struct {
		name  string
		batch string
		in    [][]byte
	}{
		{"the policy of a first publish", "sign-first-publish", slices.Concat(tampered(policy), keyList)},
		{"the key list of a first publish", "sign-first-publish", slices.Concat(policy, tampered(keyList))},
		{"the policy of a publish", "sign-publish", slices.Concat(tampered(policy), keyList)},
		{"a bundle of a publish", "sign-publish", slices.Concat(policy, keyList, tampered(bundlePair(bundleMsg)))},
		{"a host key document of a publish", "sign-publish", slices.Concat(policy, keyList, tampered(hostKey))},
		{"the policy of a host certificate request", "sign-host-certs", slices.Concat([][]byte{hostCertsRequest(3, 1, 0)}, tampered(policy), keyList, [][]byte{bundleMsg, []byte("a host certificate")})},
		{"the key list of a host certificate request", "sign-host-certs", slices.Concat([][]byte{hostCertsRequest(3, 1, 0)}, policy, tampered(keyList), [][]byte{bundleMsg, []byte("a host certificate")})},
		{"a host key document of a host certificate request", "sign-host-certs", slices.Concat([][]byte{hostCertsRequest(3, 1, 1)}, policy, keyList, [][]byte{bundleMsg}, tampered(hostKey), [][]byte{[]byte("a host certificate")})},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(StateEnv, dir)
			status, stdout, stderr := serve([]string{row.batch}, chunked(row.in...))
			if status != 1 || stdout != "" || !strings.HasPrefix(stderr, "bad "+row.batch+" framing") {
				t.Errorf("status %d, stdout %q, stderr %q, want status 1, nothing signed and %q", status, stdout, stderr, "bad "+row.batch+" framing")
			}
			if got, err := Approvals(dir); err != nil || len(got) != 0 {
				t.Errorf("the owner was asked %v, %v, want nothing", got, err)
			}
		})
	}
}

func TestTheRecordHashesTheBundlesAsTheRequestFramedThem(t *testing.T) {
	policy, keyList := pairOf(policydoc.Namespace, "the policy"), pairOf(policydoc.KeyListNamespace, "the key list")
	s1, s2 := grantsFor(t, "s1", nil), grantsFor(t, "s2", nil)
	publish := slices.Concat(policy, keyList, [][]byte{s1, s2})
	dir := t.TempDir()
	t.Setenv(StateEnv, dir)
	if status, _, stderr := serve([]string{"sign-host-certs"}, chunked(slices.Concat([][]byte{hostCertsRequest(3, 2, 0)}, publish, [][]byte{[]byte("a host certificate")})...)); status != 0 {
		t.Fatalf("the request: status %d, stderr %q", status, stderr)
	}
	got, err := readRecord(state(dir).recordPath())
	if err != nil {
		t.Fatal(err)
	}
	if want := sha256.Sum256(chunked(publish...)); got.sum != want {
		t.Errorf("the record holds %x, want the SHA-256 %x of the framed chunks", got.sum, want)
	}
}
