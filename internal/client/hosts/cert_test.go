package hosts

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/certshape"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var issued = time.Unix(1_800_000_000, 0)

const (
	day  = 24 * time.Hour
	year = 365 * day
)

func unix(t time.Time) uint64 { return uint64(t.Unix()) } //nolint:gosec // G115: the times of these tests are after 1970

const testTenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

func policyOf(t *testing.T, expires time.Time, hosts map[string]policydoc.Host) policydoc.Doc {
	t.Helper()
	var pairs []policydoc.Entry[policydoc.Host]
	for name, h := range hosts {
		pairs = append(pairs, policydoc.Entry[policydoc.Host]{Name: name, Value: h})
	}
	entries, err := policydoc.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return policydoc.Doc{Tenant: testTenant, Version: 1, Expires: expires.Unix(), Hosts: entries}
}

func storeOf(t *testing.T, pins map[string]Pin) Hosts {
	t.Helper()
	h := Hosts{}
	for i, name := range slices.Sorted(maps.Keys(pins)) {
		h[name] = Host{Key: ed25519Line(t, byte(i+1)), ReportKey: ed25519Line(t, byte(i+101)), Pin: pins[name], EnrolledAt: 1}
	}
	if err := h.validate(); err != nil {
		t.Fatal(err)
	}
	return h
}

var plain = policydoc.Host{}

func TestBuildCertsCertifiesOnlyVouchedPins(t *testing.T) {
	rows := []struct {
		name   string
		pins   map[string]Pin
		policy []string
		want   []string
	}{
		{"a known-hosts pin", map[string]Pin{"web": PinKnownHosts}, []string{"web"}, []string{"web"}},
		{"a fingerprint pin", map[string]Pin{"web": PinFingerprint}, []string{"web"}, []string{"web"}},
		{"a host-cert pin", map[string]Pin{"web": PinHostCert}, []string{"web"}, []string{"web"}},
		{"a first-use pin", map[string]Pin{"web": PinKnownHosts, "api": PinFirstUse}, []string{"web", "api"}, []string{"web"}},
		{"a host that left the policy", map[string]Pin{"web": PinKnownHosts, "db": PinKnownHosts}, []string{"web"}, []string{"web"}},
		{"a host that was never enrolled", map[string]Pin{"web": PinKnownHosts}, []string{"web", "ops"}, []string{"web"}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			hosts := map[string]policydoc.Host{}
			for _, n := range r.policy {
				hosts[n] = plain
			}
			store := storeOf(t, r.pins)
			certs, err := BuildCerts(store, policyOf(t, issued.Add(day), hosts), issued)
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Sorted(maps.Keys(certs)); !slices.Equal(got, r.want) {
				t.Fatalf("BuildCerts certified %v, want %v", got, r.want)
			}
		})
	}
}

func TestBuildCertsMakesTheCertificateOfAVouchedHost(t *testing.T) {
	expires := issued.Add(day)
	policy := policyOf(t, expires, map[string]policydoc.Host{
		"web": {Names: policydoc.NewList("www", "web.example"), Addrs: policydoc.NewList("192.0.2.10", "2001:db8::10")},
	})
	store := storeOf(t, map[string]Pin{"web": PinKnownHosts})
	certs, err := BuildCerts(store, policy, issued)
	cert, ok := certs["web"]
	if err != nil || len(certs) != 1 || !ok {
		t.Fatalf("BuildCerts = %v, %v, want web's certificate alone", certs, err)
	}
	pinned, err := names.KeyLine(store["web"].Key)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		field string
		ok    bool
	}{
		{"key", cert.Key != nil && bytes.Equal(cert.Key.Marshal(), pinned.Marshal())},
		{"type", cert.CertType == ssh.HostCert},
		{"key id", cert.KeyId == "web"},
		{"principals", slices.Equal(cert.ValidPrincipals, []string{"web", "www", "web.example", "192.0.2.10", "2001:db8::10"})},
		{"serial", cert.Serial == 0},
		{"valid after", cert.ValidAfter == unix(issued.Add(-certshape.Leeway))},
		{"valid before", cert.ValidBefore == unix(expires)},
		{"critical options", len(cert.CriticalOptions) == 0},
		{"extensions", len(cert.Extensions) == 0},
		{"unsigned", cert.Signature == nil && cert.SignatureKey == nil},
	} {
		if !f.ok {
			t.Errorf("the certificate's %s is not the one the policy and the pin give: %+v", f.field, cert)
		}
	}
}

const helperMaxSeconds = 94_608_000

func TestBuildCertsEndsWithThePolicyOrAtTheMostThatAHelperSigns(t *testing.T) {
	edge := issued.Add(-certshape.Leeway).Unix() + helperMaxSeconds
	rows := []struct {
		name    string
		expires int64
		want    int64
	}{
		{"a policy that ends within a year", issued.Add(year).Unix(), issued.Add(year).Unix()},
		{"a policy that ends 1 second before the edge", edge - 1, edge - 1},
		{"a policy that ends at the edge", edge, edge},
		{"a policy that ends 1 second after the edge", edge + 1, edge},
		{"a policy that ends after 10 years", issued.Add(10 * year).Unix(), edge},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			policy := policyOf(t, time.Unix(r.expires, 0), map[string]policydoc.Host{"web": plain})
			certs, err := BuildCerts(storeOf(t, map[string]Pin{"web": PinKnownHosts}), policy, issued)
			cert, ok := certs["web"]
			if err != nil || !ok {
				t.Fatalf("BuildCerts = %v, %v, want web's certificate", certs, err)
			}
			if cert.ValidBefore != unix(time.Unix(r.want, 0)) || cert.ValidBefore-cert.ValidAfter > helperMaxSeconds {
				t.Fatalf("valid before = %d after %d, want %d and no more than %d seconds", cert.ValidBefore, cert.ValidAfter, r.want, helperMaxSeconds)
			}
		})
	}
}

func TestBuildCertsRefuses(t *testing.T) {
	sharedKey := storeOf(t, map[string]Pin{"web": PinKnownHosts, "db": PinKnownHosts})
	sharedKey["db"] = Host{Key: sharedKey["web"].Key, ReportKey: sharedKey["db"].ReportKey, Pin: PinKnownHosts}
	rows := []struct {
		name  string
		store Hosts
		now   time.Time
		want  error
	}{
		{"an issue time at the end of the policy", storeOf(t, map[string]Pin{"web": PinKnownHosts}), issued.Add(day), ErrIssueTime},
		{"an issue time before 1970", storeOf(t, map[string]Pin{"web": PinKnownHosts}), time.Unix(30, 0), ErrIssueTime},
		{"2 hosts that share a key", sharedKey, issued, ErrInvalid},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			policy := policyOf(t, issued.Add(day), map[string]policydoc.Host{"web": plain, "db": plain})
			certs, err := BuildCerts(r.store, policy, r.now)
			if !errors.Is(err, r.want) || certs != nil {
				t.Fatalf("BuildCerts = %v, %v, want no certificates and %v", certs, err, r.want)
			}
		})
	}
}

func TestBuildCertRefuses(t *testing.T) {
	store := storeOf(t, map[string]Pin{"web": PinFirstUse})
	notAKey := Host{Key: "not a key", Pin: PinKnownHosts}
	rows := []struct {
		name string
		host Host
		want error
	}{
		{"a pin that does not vouch", store["web"], ErrNoVouch},
		{"a pinned key that is not a key", notAKey, names.ErrKey},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			cert, err := buildCert("web", r.host, plain, issued.Add(day).Unix(), issued)
			if !errors.Is(err, r.want) || cert != nil {
				t.Fatalf("buildCert = %v, %v, want no certificate and %v", cert, err, r.want)
			}
		})
	}
}

func TestValidSSHHostTakesANameOrAnAddressInItsOneSpellingAndNothingElse(t *testing.T) {
	for host, want := range map[string]bool{
		"web1": true, "Web1.example.test": true, "10.0.0.5": true, "2001:db8::5": true,
		"": false, "-oProxyCommand=x": false, "web1\n": false, "10.0.0.05": false, "2001:DB8::5": false, "fe80::1%eth0": false, "web1:22": false,
	} {
		if got := ValidSSHHost(host); got != want {
			t.Errorf("ValidSSHHost(%q) = %v, want %v", host, got, want)
		}
	}
}
