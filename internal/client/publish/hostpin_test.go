package publish

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type certWorld struct {
	*world
	host     ssh.PublicKey
	hostLine string
	report   ssh.PublicKey
}

func newCertWorld(t *testing.T) *certWorld {
	t.Helper()
	w, _ := serverWorld(t, "")
	if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
		t.Fatalf("the first publish: %v", err)
	}
	hostSigner, hostLine := ed25519Signer(t)
	report, _ := p384Signer(t)
	w.co.mu.Lock()
	if w.co.reportKeys == nil {
		w.co.reportKeys = map[string]ssh.Signer{}
	}
	w.co.reportKeys["web1"] = report
	w.co.mu.Unlock()
	return &certWorld{world: w, host: hostSigner.PublicKey(), hostLine: hostLine, report: report.PublicKey()}
}

func (c *certWorld) certFor(t *testing.T, ca ssh.Signer, keyID string, principals ...string) string {
	t.Helper()
	now := c.admin.Now()
	cert := &ssh.Certificate{
		Key: c.host, CertType: ssh.HostCert, KeyId: keyID, ValidPrincipals: principals,
		ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Hour).Unix()), //nolint:gosec // G115: the clock is positive
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return lineOf(cert)
}

// serveCert has the coordinator serve a next document of web1 that carries cert, signed by by, or by the helper's admin key
// when by is nil, and that edit then changes.
func (c *certWorld) serveCert(t *testing.T, by ssh.Signer, cert string, edit func(*bundle.Grants)) {
	t.Helper()
	c.serveNext(t, bundle.NamespaceGrants, by, func(g *bundle.Grants) {
		g.HostCert = cert
		if edit != nil {
			edit(g)
		}
	})
}

func (c *certWorld) serveKeyDoc(t *testing.T) (served *commonv1.Signed, ts int64) {
	t.Helper()
	now := c.admin.Now()
	doc, err := hostcert.NewKeyDoc(tenant, "web1", c.report, now)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(c.phone, hostreport.NamespaceHostKey, doc)
	if err != nil {
		t.Fatal(err)
	}
	c.co.mu.Lock()
	defer c.co.mu.Unlock()
	served = &commonv1.Signed{Payload: doc, Sig: sig}
	c.co.hostKeys = map[string]*commonv1.Signed{"web1": served}
	return served, now.Unix()
}

func (c *certWorld) pin(t *testing.T, name string) (hosts.Host, error) {
	t.Helper()
	return c.pinExpecting(t, name, c.host)
}

func (c *certWorld) pinExpecting(t *testing.T, name string, expect ssh.PublicKey) (hosts.Host, error) {
	t.Helper()
	s := c.state(t)
	service, err := s.Service()
	if err != nil {
		t.Fatal(err)
	}
	read, err := c.admin.OpenReadKey(t.Context(), c.paths.Owner, s)
	if err != nil {
		t.Fatal(err)
	}
	return c.publisher().PinFromHostCert(t.Context(), c.paths, service, &s, read.Read, name, expect)
}

// pinUnprobed is [Publisher.pinFromCert] for name with no probe key, as a recovery calls it: the head is followed once and no
// key is distrusted.
func (c *certWorld) pinUnprobed(t *testing.T, name string) (hosts.Host, error) {
	t.Helper()
	s := c.state(t)
	service, err := s.Service()
	if err != nil {
		t.Fatal(err)
	}
	read, err := c.admin.OpenReadKey(t.Context(), c.paths.Owner, s)
	if err != nil {
		t.Fatal(err)
	}
	p := c.publisher()
	head, verifier, err := p.FollowHead(t.Context(), c.paths, service, &s, read.Read)
	if err != nil {
		t.Fatal(err)
	}
	return p.pinFromCert(t.Context(), pinCall{paths: c.paths, service: service, s: &s, read: read.Read, head: head, verifier: verifier, name: name})
}

func (c *certWorld) store(t *testing.T, store hosts.Hosts) []byte {
	t.Helper()
	if err := hosts.Save(c.paths.Owner, store); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(c.paths.Owner, hosts.File))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestADeviceWithNoPinTakesOnlyACertificateTheHeadVouchesFor(t *testing.T) {
	t.Parallel()
	outsider := p256Signer(t)
	keep := func(g *bundle.Grants) { g.HostCert, g.HostCertKeep = "", true }
	adminCert := func(c *certWorld, t *testing.T) string { return c.certFor(t, c.phone, "web1", "web1") }
	for _, tc := range []struct {
		name    string
		host    string
		store   func(t *testing.T, c *certWorld) hosts.Hosts
		by      ssh.Signer
		cert    func(c *certWorld, t *testing.T) string
		edit    func(*bundle.Grants)
		after   func(t *testing.T, c *certWorld)
		noDoc   bool
		revoked bool
		other   bool
		// probe is empty for a probe that read the certified key, "nil" for a probe with no key, which PinFromHostCert refuses,
		// and "none" for a recovery, which has no probe.
		probe string
		want  error
	}{
		{name: "a host that this device pins already, with another key", want: ErrPinned, store: func(t *testing.T, _ *certWorld) hosts.Hosts {
			return hosts.Hosts{"web1": {Key: keyLineOf(t), ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}}
		}},
		{name: "a served document that a key outside the head signed", by: outsider, want: ErrUnfollowed},
		{name: "a served delegated document that a key outside every delegation signed", want: ErrUnfollowed, after: func(t *testing.T, c *certWorld) {
			c.serveNext(t, bundle.NamespaceGrantsDelegated, outsider, func(*bundle.Grants) {})
		}},
		{name: "a head published after the served document", want: ErrNotHeadGrants, after: func(t *testing.T, c *certWorld) {
			c.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
		}},
		{name: "a document that says to keep the host's certificate", edit: keep, want: ErrNoHostCert},
		{name: "a certificate that a throwaway CA signed", cert: func(c *certWorld, t *testing.T) string { return hostCertLine(t, c.host) }, want: hostcert.ErrHostCert},
		// The certificate of each of the next 2 rows names web1 in 1 field and web2 in the other, so that deleting either half of
		// the comparison turns a row green.
		{name: "a certificate with web1's key ID and web2's principals", cert: func(c *certWorld, t *testing.T) string { return c.certFor(t, c.phone, "web1", "web2") }, want: ErrCertNames},
		{name: "a certificate with web2's key ID and web1's principals", cert: func(c *certWorld, t *testing.T) string { return c.certFor(t, c.phone, "web2", "web1") }, want: ErrCertNames},
		{name: "a host that the head policy lacks", host: "web3", want: ErrNotHeadHost},
		{name: "a key that web2 holds", want: hosts.ErrHeldByOther, store: func(t *testing.T, c *certWorld) hosts.Hosts {
			return hosts.Hosts{"web2": {Key: c.hostLine, ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}}
		}},
		{name: "a host with no key document", noDoc: true, want: enrol.ErrNoKeyDoc},
		{name: "a certificate of an admin key for a host key that the head revokes", revoked: true, want: ErrHostKeyRevoked},
		{name: "a certificate of key A when the probe read key B", other: true, want: ErrCertNotProbed},
		{name: "a probe that read no key", probe: "nil", want: ErrCertNotProbed},
		// The next 4 rows: the pin needs the host's fresh report, under its key document, that it runs the served document.
		{name: "a host that has never reported", want: enrol.ErrNoReport, after: func(_ *testing.T, c *certWorld) { c.co.reportsAs("web1", nil) }},
		{name: "a fresh report of the served document signed by another key than the key document's", want: sshsig.ErrUntrustedKey,
			after: func(t *testing.T, c *certWorld) { c.co.reportsUnderAnotherKey(t, "web1") }},
		{name: "a report of the served document that is too old", want: enrol.ErrStale, after: func(_ *testing.T, c *certWorld) {
			c.co.reportsAs("web1", older(enrol.MaxReportAge+time.Second))
		}},
		{name: "a fresh report of another document than the served one", want: ErrNoHeadReport, after: func(t *testing.T, c *certWorld) {
			c.co.hostRuns(t, "web1", 0, nil)
		}},
		// A recovery pins with no probe, so only step 9 is skipped: another host's names in this host's certificate still refuse.
		{name: "a certificate with web1's key ID and web2's principals, pinned with no probe", probe: "none",
			cert: func(c *certWorld, t *testing.T) string { return c.certFor(t, c.phone, "web1", "web2") }, want: ErrCertNames},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newCertWorld(t)
			if tc.revoked {
				c.phonePublishes(t, func(d *policydoc.Doc) { d.RevokedHostKeys = policydoc.NewList(c.hostLine) })
			}
			var store hosts.Hosts
			if tc.store != nil {
				store = tc.store(t, c)
			}
			before := c.store(t, store)
			cert := adminCert
			if tc.cert != nil {
				cert = tc.cert
			}
			c.serveCert(t, tc.by, cert(c, t), tc.edit)
			if tc.after != nil {
				tc.after(t, c)
			}
			if tc.noDoc {
				c.co.hostKeys = map[string]*commonv1.Signed{"web1": nil}
			} else {
				c.serveKeyDoc(t)
			}
			host := cmp.Or(tc.host, "web1")
			probed := c.host
			if tc.other {
				probed = c.report
			}
			var got hosts.Host
			var err error
			switch tc.probe {
			case "nil":
				got, err = c.pinExpecting(t, host, nil)
			case "none":
				got, err = c.pinUnprobed(t, host)
			default:
				got, err = c.pinExpecting(t, host, probed)
			}
			if !errors.Is(err, tc.want) || !reflect.DeepEqual(got, hosts.Host{}) {
				t.Fatalf("the pin of probe %q = %+v, %v, want no record and %v", tc.probe, got, err, tc.want)
			}
			after, readErr := os.ReadFile(filepath.Join(c.paths.Owner, hosts.File))
			if readErr != nil || !bytes.Equal(after, before) {
				t.Errorf("hosts.json changed on a refusal, or can't be read: %v", readErr)
			}
		})
	}
}

func TestADeviceWithNoPinPinsTheKeyOfTheHeadsCertificate(t *testing.T) {
	t.Parallel()
	c := newCertWorld(t)
	c.store(t, nil)
	cert := c.certFor(t, c.phone, "web1", "web1")
	c.serveCert(t, nil, cert, nil)
	older, _ := c.serveKeyDoc(t)
	if err := c.keepsKeyDocBeside(older); err != nil {
		t.Fatal(err)
	}
	c.later(time.Minute)
	served, ts := c.serveKeyDoc(t)
	got, err := c.pin(t, "web1")
	if err != nil {
		t.Fatalf("PinFromHostCert: %v", err)
	}
	stored, err := hosts.Load(c.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	want := hosts.Host{
		Key: c.hostLine, ReportKey: lineOf(c.report), Pin: hosts.PinHostCert, HostCert: cert, EnrolledAt: ts,
		KeyDoc: &hosts.KeptKeyDoc{Doc: string(served.GetPayload()), Sig: string(served.GetSig()), Floor: uint64(ts), HeadVersion: c.state(t).Head.Version}, //nolint:gosec // G115: ts is a clock reading
	}
	if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(stored["web1"], want) || !got.Pin.Vouches() {
		t.Errorf("PinFromHostCert = %+v and the store holds %+v, want %+v, which vouches and is enrolled at the key document's ts", got, stored["web1"], want)
	}
	if kept := c.state(t).HostKeyDocs; len(kept) != 0 {
		t.Errorf("the state keeps %v beside hosts.json, want nothing once the record keeps the document", kept)
	}
}
