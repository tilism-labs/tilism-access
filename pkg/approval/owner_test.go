package approval

import (
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const adminSigner = 6

func signedByOwner(t *testing.T, req agentdoc.Request, key int, edit func(*ssh.Certificate)) *ssh.Certificate {
	t.Helper()
	cert, err := BuildOwner(head(), tenant, signerN(adminSigner).PublicKey(), req, issued)
	if err != nil {
		t.Fatalf("BuildOwner: %v", err)
	}
	if edit != nil {
		edit(cert)
	}
	if err := cert.SignCert(rand.Reader, signerN(key)); err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestOwnerCertificateHasTheDelegatesShapeAndNoScope(t *testing.T) {
	covered := request()
	fromDelegate, err := Build(head(), tenant, signerN(3).PublicKey(), covered, issued)
	if err != nil {
		t.Fatal(err)
	}
	fromOwner, err := BuildOwner(head(), tenant, signerN(adminSigner).PublicKey(), covered, issued)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fromDelegate, fromOwner) {
		t.Errorf("BuildOwner = %+v; want what Build makes, %+v", fromOwner, fromDelegate)
	}
	for _, row := range []struct {
		name string
		edit func(*agentdoc.Request)
	}{
		{"a host outside the delegation's scope", func(r *agentdoc.Request) { r.Host = "s2" }},
		{"a root login with no command, which a delegate may not sign", func(r *agentdoc.Request) { r.Account, r.Command = "root", "" }},
		{"a life past the delegation's end", func(r *agentdoc.Request) { r.TTL = 7200 }},
	} {
		t.Run(row.name, func(t *testing.T) {
			req := request()
			row.edit(&req)
			if err := CheckOwnerCert(head(), tenant, req, signedByOwner(t, req, adminSigner, nil), issued.Add(5*time.Second)); err != nil {
				t.Errorf("CheckOwnerCert = %v; want nil", err)
			}
		})
	}
}

func fidoTwinOf(t *testing.T, k ssh.PublicKey) ssh.PublicKey {
	t.Helper()
	var plain struct {
		Name  string
		Point []byte
	}
	if err := ssh.Unmarshal(k.Marshal(), &plain); err != nil {
		t.Fatal(err)
	}
	twin, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name        string
		Point       []byte
		Application string
	}{ssh.KeyAlgoSKED25519, plain.Point, "ssh:"}))
	if err != nil {
		t.Fatal(err)
	}
	return twin
}

func TestBuildOwnerRefusesWhatNoCertificateCanBe(t *testing.T) {
	with := func(edit func(*agentdoc.Request)) agentdoc.Request {
		r := request()
		edit(&r)
		return r
	}
	admin := signerN(adminSigner).PublicKey()
	for _, row := range []struct {
		name   string
		signer ssh.PublicKey
		req    agentdoc.Request
		at     time.Time
		is     error
	}{
		{"a key that the head holds nowhere", signerN(5).PublicKey(), request(), time.Time{}, ErrUntrustedKey},
		{"a key of a delegation", signerN(3).PublicKey(), request(), time.Time{}, ErrUntrustedKey},
		{"the key of an agent", signerN(1).PublicKey(), request(), time.Time{}, ErrUntrustedKey},
		{"the FIDO twin of the admin key", fidoTwinOf(t, admin), request(), time.Time{}, ErrUntrustedKey},
		{"no key", nil, request(), time.Time{}, ErrUntrustedKey},
		{"a lifetime over the longest that a policy may name", admin, with(func(r *agentdoc.Request) { r.TTL = policydoc.MaxTTL + 1 }), time.Time{}, policydoc.ErrScope},
		{"a lifetime of 0", admin, with(func(r *agentdoc.Request) { r.TTL = 0 }), time.Time{}, ErrInvalid},
		{"an account that is no account name", admin, with(func(r *agentdoc.Request) { r.Account = "deploy@s2" }), time.Time{}, ErrInvalid},
		{"a clock at the end of the head", admin, request(), time.Unix(head().Expires, 0), policydoc.ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			at := row.at
			if at.IsZero() {
				at = issued
			}
			if _, err := BuildOwner(head(), tenant, row.signer, row.req, at); !errors.Is(err, row.is) {
				t.Errorf("BuildOwner error = %v; want %v", err, row.is)
			}
		})
	}
}

func TestCertificateEndsWithTheHead(t *testing.T) {
	d := headEndingAt(issued.Unix() + 600)
	for _, row := range []struct {
		name  string
		key   int
		build func(ssh.PublicKey) (*ssh.Certificate, error)
		check func(*ssh.Certificate) error
	}{
		{"a delegate's", 3,
			func(k ssh.PublicKey) (*ssh.Certificate, error) { return Build(d, tenant, k, request(), issued) },
			func(c *ssh.Certificate) error {
				return CheckDelegateCert(d, tenant, "ops", request(), c, issued.Add(5*time.Second))
			}},
		{"the owner's", adminSigner,
			func(k ssh.PublicKey) (*ssh.Certificate, error) { return BuildOwner(d, tenant, k, request(), issued) },
			func(c *ssh.Certificate) error {
				return CheckOwnerCert(d, tenant, request(), c, issued.Add(5*time.Second))
			}},
	} {
		t.Run(row.name, func(t *testing.T) {
			cert, err := row.build(signerN(row.key).PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			if cert.ValidBefore != uint64(d.Expires) { //nolint:gosec // fixed positive time
				t.Errorf("valid_before = %d; want the head's expires, %d", cert.ValidBefore, d.Expires)
			}
			if err := cert.SignCert(rand.Reader, signerN(row.key)); err != nil {
				t.Fatal(err)
			}
			if err := row.check(cert); err != nil {
				t.Errorf("the check = %v; want nil", err)
			}
		})
	}
}

func TestCheckOwnerCertRefusesACertificateIssuedAtTheEndOfTheHead(t *testing.T) {
	later := headEndingAt(head().Expires + 1000)
	at := time.Unix(head().Expires, 0)
	cert, err := BuildOwner(later, tenant, signerN(adminSigner).PublicKey(), request(), at)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.SignCert(rand.Reader, signerN(adminSigner)); err != nil {
		t.Fatal(err)
	}
	if err := CheckOwnerCert(head(), tenant, request(), cert, at.Add(5*time.Second)); !errors.Is(err, policydoc.ErrScope) {
		t.Errorf("CheckOwnerCert error = %v; want %v", err, policydoc.ErrScope)
	}
}

func TestCheckOwnerCertRefusesACertificateBuildOwnerWouldNotMake(t *testing.T) {
	for _, row := range []struct {
		name  string
		key   int
		edit  func(*ssh.Certificate)
		post  func(*ssh.Certificate) *ssh.Certificate
		tweak func(*agentdoc.Request)
		is    error
	}{
		{name: "a certificate from a key that is no admin key", key: 5, is: ErrUntrustedKey},
		{name: "another serial", edit: func(c *ssh.Certificate) { c.Serial++ }},
		{name: "a permit-port-forwarding extension", edit: func(c *ssh.Certificate) { c.Extensions["permit-port-forwarding"] = "" }},
		{
			name:  "a life over the longest that a policy may name",
			edit:  func(c *ssh.Certificate) { c.ValidBefore = uint64(issued.Unix() + policydoc.MaxTTL + 1) }, //nolint:gosec // fixed positive time
			tweak: func(r *agentdoc.Request) { r.TTL = policydoc.MaxTTL + 1 }, is: policydoc.ErrScope,
		},
		{name: "no certificate", post: func(*ssh.Certificate) *ssh.Certificate { return nil }},
	} {
		t.Run(row.name, func(t *testing.T) {
			key := row.key
			if key == 0 {
				key = adminSigner
			}
			cert := signedByOwner(t, request(), key, row.edit)
			if row.post != nil {
				cert = row.post(cert)
			}
			req := request()
			if row.tweak != nil {
				row.tweak(&req)
			}
			is := row.is
			if is == nil {
				is = ErrInvalid
			}
			if err := CheckOwnerCert(head(), tenant, req, cert, issued.Add(5*time.Second)); !errors.Is(err, is) {
				t.Errorf("CheckOwnerCert error = %v; want %v", err, is)
			}
		})
	}
}

func TestCheckOwnerCertHoldsTheRequestToTheCallersTenant(t *testing.T) {
	other, unnamed := request(), request()
	other.Tenant = otherTenant
	unnamed.Tenant = ""
	foreign := head()
	foreign.Tenant = otherTenant
	cert := signedByOwner(t, request(), adminSigner, nil)
	for _, row := range []struct {
		name   string
		head   policydoc.Doc
		req    agentdoc.Request
		tenant string
		is     error
	}{
		{"a request that names the caller's tenant", head(), request(), tenant, nil},
		{"a request that names another tenant's ID", head(), other, tenant, ErrInvalid},
		{"a request with no tenant, for a caller with none", head(), unnamed, "", ErrInvalid},
		{"a head that names another tenant's ID", foreign, request(), tenant, ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := CheckOwnerCert(row.head, row.tenant, row.req, cert, issued.Add(5*time.Second)); !errors.Is(err, row.is) {
				t.Errorf("CheckOwnerCert error = %v; want %v", err, row.is)
			}
		})
	}
}
