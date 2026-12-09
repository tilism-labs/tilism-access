package publish

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var joinAddrs = []string{"10.0.0.12", "2001:db8::12"}

func (a *addWorld) joinOf(t *testing.T) HostJoin {
	t.Helper()
	version, err := a.enrolVersion(t, "web1")
	if err != nil {
		t.Fatal(err)
	}
	var anchor hostanchor.Anchor
	err = a.admin.LockedState(func(_ localstate.Paths, s *keys.State) error {
		service, err := s.Service()
		if err != nil {
			return err
		}
		anchor, err = enrol.NewAnchor(a.headDoc(t), service, "web1", version, "")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	hostKey, _ := ed25519Signer(t)
	offer := hostanchor.Offer{Addrs: joinAddrs, Arch: "amd64", OS: "linux", Build: "v0.2.0@3f2a9c1", HostPub: hostKey.PublicKey(),
		ReportPub: a.report.PublicKey(), KRLListing: true, RootLogin: hostanchor.RootDirect}
	return HostJoin{Name: "web1", Offer: offer, Addrs: slices.Clone(joinAddrs), Anchor: anchor}
}

func (a *addWorld) joinHost(t *testing.T, j HostJoin) error {
	t.Helper()
	p := a.publisher()
	p.reportWaitOverride = 90 * time.Millisecond
	published, err := p.JoinHost(t.Context(), j)
	if err != nil {
		return err
	}
	return published.AwaitReport(t.Context())
}

func TestJoinHostPublishesTheServerPinnedByItsCode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, policy, rootAccount, target string
		root                              hostanchor.RootLogin
		oldRecord, noInstallUser          bool
	}{
		{name: "a server whose sshd lets root in", root: hostanchor.RootDirect, target: "root@" + joinAddrs[0]},
		{name: "a server that this device holds an old record of under another key", root: hostanchor.RootDirect, oldRecord: true,
			target: "root@" + joinAddrs[0]},
		{name: "a server that only Tilism Access's root account reaches, with break-glass keys", root: hostanchor.RootAccount,
			policy: "break_glass", rootAccount: names.TilismRootAccount, target: "aarajh@" + joinAddrs[0]},
		{name: "a server that only Tilism Access's root account reaches, with no break-glass keys", root: hostanchor.RootAccount,
			rootAccount: names.TilismRootAccount, target: "aarajh@" + joinAddrs[0]},
		{name: "a server that only Tilism Access's root account reaches, with no install user and no break-glass keys",
			root: hostanchor.RootAccount, rootAccount: names.TilismRootAccount, noInstallUser: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAddWorld(t)
			a.admin.Terminal = false
			if tc.policy != "" {
				// The head holds the break-glass key before the join, because a join that adds one is ErrAdminChange.
				breakGlass := "break_glass: [" + emergencyKey(t) + "]\n"
				if _, err := a.publishFile(t, "hosts: {}\n"+breakGlass); err != nil {
					t.Fatalf("publishing the break-glass key: %v\n%s", err, a.out)
				}
				a.writePolicy(t, addPolicy+breakGlass)
			}
			var replaced string
			if tc.oldRecord {
				oldKey, _ := ed25519Signer(t)
				a.saveStore(t, hosts.Hosts{"web1": {Key: lineOf(oldKey.PublicKey()), ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}})
				replaced = "This replaces this device's old record of web1, which pinned " + ssh.FingerprintSHA256(oldKey.PublicKey()) + "."
			}
			j := a.joinOf(t)
			j.Offer.RootLogin, j.Offer.InstallUser = tc.root, "aarajh"
			if tc.noInstallUser {
				j.Offer.InstallUser = ""
			}
			if err := a.joinHost(t, j); err != nil {
				t.Fatalf("JoinHost: %v\n%s", err, a.out)
			}
			if !strings.Contains(a.out.String(), replaced) {
				t.Errorf("the run did not say %q:\n%s", replaced, a.out)
			}
			record := a.hostStore(t)["web1"]
			if record.Pin != hosts.PinCode || record.Key != lineOf(j.Offer.HostPub) || record.KeyDoc == nil {
				t.Fatalf("the record of web1 is %+v, want the offer's host key pinned by code, with its key document", record)
			}
			parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(record.HostCert))
			cert, isCert := parsed.(*ssh.Certificate)
			if err != nil || !isCert {
				t.Fatalf("the record holds no host certificate: %q, %v", record.HostCert, err)
			}
			if want := append([]string{"web1"}, joinAddrs...); !slices.Equal(cert.ValidPrincipals, want) || !bytes.Equal(cert.Key.Marshal(), j.Offer.HostPub.Marshal()) {
				t.Errorf("the host certificate names %v for %s, want %v for the offer's host key", cert.ValidPrincipals, ssh.FingerprintSHA256(cert.Key), want)
			}
			entry, ok := a.headDoc(t).Hosts.Get("web1")
			if !ok || entry.RootAccount != tc.rootAccount || entry.Target != tc.target || entry.Names.Len() != 0 {
				t.Errorf("the published policy holds %+v for web1 (%v), want root account %q and target %q", entry, ok, tc.rootAccount, tc.target)
			}
		})
	}
}

func TestJoinHostRefusesBeforeTheApproval(t *testing.T) {
	t.Parallel()
	breakGlass := func(t *testing.T, a *addWorld) { a.writePolicy(t, addPolicy+"break_glass: ["+emergencyKey(t)+"]\n") }
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, a *addWorld)
		change  func(j *HostJoin)
		want    error
	}{
		{name: "an offer whose ssh-keygen lists no KRL", change: func(j *HostJoin) { j.Offer.KRLListing = false }, want: enrol.ErrNoKRLListing},
		{name: "an offer whose root login is blocked", want: ErrRootBlocked, change: func(j *HostJoin) {
			j.Offer.RootLogin, j.Offer.RootLoginWhy = hostanchor.RootBlocked, "AllowUsers lists only aarajh"
		}},
		{name: "Tilism Access's root account and break-glass keys, with no install user", prepare: breakGlass, want: ErrBreakGlassAccount,
			change: func(j *HostJoin) { j.Offer.RootLogin = hostanchor.RootAccount }},
		{name: "Tilism Access's root account and break-glass keys, with root as the install user", prepare: breakGlass, want: ErrBreakGlassAccount,
			change: func(j *HostJoin) { j.Offer.RootLogin, j.Offer.InstallUser = hostanchor.RootAccount, "root" }},
		{name: "Tilism Access's root account and break-glass keys, with no confirmed address", prepare: breakGlass, want: ErrBreakGlassAccount,
			change: func(j *HostJoin) {
				j.Offer.RootLogin, j.Offer.InstallUser, j.Addrs = hostanchor.RootAccount, "aarajh", nil
			}},
		{name: "a build below the floor", change: func(j *HostJoin) { j.Offer.Build = "v0.0.9@3f2a9c1" }, want: ErrOldBuild},
		{name: "a name that policy.yaml has", want: ErrNameTaken,
			prepare: func(t *testing.T, a *addWorld) { a.writePolicy(t, "hosts:\n  web1: {}\nroutine_sync_hours: 24\n") }},
		{name: "a name that the published policy has", want: ErrNameTaken,
			prepare: func(t *testing.T, a *addWorld) {
				a.phonePublishes(t, func(d *policydoc.Doc) { d.Hosts = entries(t, policydoc.Entry[policydoc.Host]{Name: "web1"}) })
			}},
		{name: "an anchor at another version than the one this device would send", want: ErrJoinAnchor,
			change: func(j *HostJoin) { j.Anchor.Version++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAddWorld(t)
			if tc.prepare != nil {
				tc.prepare(t, a)
			}
			j := a.joinOf(t)
			if tc.change != nil {
				tc.change(&j)
			}
			policyBefore, hostsBefore, requests := a.policyBytes(t), a.hostsBytes(t), len(a.co.requests)
			if err := a.joinHost(t, j); !errors.Is(err, tc.want) {
				t.Fatalf("JoinHost = %v, want %v", err, tc.want)
			}
			if len(a.co.requests) != requests || !bytes.Equal(a.policyBytes(t), policyBefore) || !bytes.Equal(a.hostsBytes(t), hostsBefore) {
				t.Errorf("a refusal published or changed policy.yaml or hosts.json:\n%s", a.policyBytes(t))
			}
		})
	}
}

func TestAJoinsRefusalAfterTheEnrolNamesANewJoinOnTheServer(t *testing.T) {
	t.Parallel()
	ad := &addition{a: HostAdd{Name: "web1"}, join: &HostJoin{Name: "web1"}, rootAccount: names.TilismRootAccount}
	for _, tc := range []struct {
		name   string
		refuse func() error
	}{
		{name: "a busy lock at the publish", refuse: func() error { return ad.afterEnrol(localstate.ErrBusy) }},
		{name: "break-glass keys that policy.yaml gained after the join read it", refuse: func() error {
			return ad.breakGlassAccount([]byte("hosts:\n  web1: {root_account: " + names.TilismRootAccount + "}\nbreak_glass: [" + emergencyKey(t) + "]\nroutine_sync_hours: 24\n"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.refuse()
			if err == nil || !strings.Contains(err.Error(), "sudo tlmaccess-apply join on web1 again for a new code") || strings.Contains(err.Error(), "tilism host") {
				t.Errorf("the refusal is %v, want it to name the join on the server and no tilism host command", err)
			}
		})
	}
}

func TestBuildAtLeastComparesBySemanticVersioning(t *testing.T) {
	for _, tc := range []struct {
		build, floor string
		want         bool
	}{
		{"v1.4.0+3f2a9c1@3f2a9c1", "1.4.0", true},
		{"1.4.0", "1.4.0", true},
		{"v0.1.1-0.20261124003000-3f2a9c1e5b7d@3f2a9c1", "0.1.0", true},
		{"v10.0.0", "9.0.0", true},
		{"v1.0.0-alpha.1", "1.0.0-alpha", true},
		{"v1.0.0-alpha.beta", "1.0.0-alpha.1", true},
		{"v1.0.0", "1.0.0-rc.1", true},
		{"v1.0.0-rc.1", "1.0.0", false},
		{"v1.0.0-alpha.2", "1.0.0-alpha.10", false},
		{"v1.3.9", "1.4.0", false},
		{"(devel)", "0.0.0", false},
		{"v1.4", "0.0.0", false},
		{"v01.4.0", "0.0.0", false},
		{"v1.4.0-01", "0.0.0", false},
		{"v1.4.0+", "0.0.0", false},
		{"v1.4.0", "1.4", false},
	} {
		if got := buildAtLeast(tc.build, tc.floor); got != tc.want {
			t.Errorf("buildAtLeast(%q, %q) = %v, want %v", tc.build, tc.floor, got, tc.want)
		}
	}
}
