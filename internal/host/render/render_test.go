package render

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/krl"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const testTenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

const hostNow = 1_800_000_000

func timeAt(sec int64) time.Time { return time.Unix(sec, 0) }

func signer(n byte) ssh.Signer {
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)))
	if err != nil {
		panic(err)
	}
	return s
}

func pubKey(n byte) ssh.PublicKey { return signer(n).PublicKey() }

func key(n byte) string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pubKey(n))), "\n") + " k" + strconv.Itoa(int(n))
}

func ents[V any](t testing.TB, pairs ...bundle.Entry[V]) bundle.Entries[V] {
	t.Helper()
	e, err := bundle.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func delegation(expires int64, kind string, keys ...string) bundle.Delegation {
	return bundle.Delegation{Keys: bundle.NewList(keys...), Quorum: 1, Expires: expires,
		Scope: bundle.DelegationScope{Hosts: bundle.NewList("s2"), Kinds: bundle.NewList(kind), Accounts: bundle.NewList("deploy")}}
}

// fixture is a document with 1 line of each kind on the account deploy, and the emergency key on root. Each kind has a
// principal of its own, so a test can look for what a mode keeps.
func fixture(t testing.TB, edit ...func(*bundle.Grants)) bundle.Grants {
	g := bundle.Grants{
		Tenant: testTenant, Server: "s2", Version: 7, Expires: 2_000_000_000,
		AdminKeys: bundle.NewList(key(1), key(2)), AdminThreshold: 1,
		RoutineCA: key(3), RoutineCAOperator: names.OperatorCustomer,
		BreakGlass: bundle.NewList(key(7)),
		Delegations: ents(t,
			bundle.Entry[bundle.Delegation]{Name: "dev", Value: delegation(1_900_000_000, "cert", key(4), key(5))},
			bundle.Entry[bundle.Delegation]{Name: "docs", Value: delegation(1_900_000_000, "policy", key(6))}),
		Accounts: ents(t,
			bundle.Entry[bundle.Account]{Name: "deploy", Value: bundle.Account{
				AdminPrincipals:   bundle.NewList("adm@s2"),
				RoutinePrincipals: bundle.NewList("rt@s2"),
				Delegated:         ents(t, bundle.Entry[bundle.List[string]]{Name: "docs", Value: bundle.NewList("dg@s2")}),
				Bounded: bundle.NewList(
					bundle.Line{CA: "routine", Principal: "rb@s2", Command: "/bin/rb", From: "192.0.2.0/24"},
					bundle.Line{CA: "dev", Principal: "db@s2", Command: "/bin/db"}),
			}},
			bundle.Entry[bundle.Account]{Name: "root", Value: bundle.Account{AdminPrincipals: bundle.NewList("root@s2")}}),
	}
	for _, e := range edit {
		e(&g)
	}
	return g
}

func input(g bundle.Grants, edit ...func(*Input)) Input {
	in := Input{Grants: g, Now: timeAt(hostNow), Zone: time.UTC, Live: "/etc/tlmaccess/current", RoutineAccounts: map[string]bool{"deploy": true}}
	for _, e := range edit {
		e(&in)
	}
	return in
}

// newVerifier needs a scratch directory whose every parent is closed to other users, which the build container gives in
// TLMACCESS_TEST_SCRATCH. Outside the image the test is skipped without it, and inside the image it fails, so that a
// change to the container cannot drop these tests unnoticed.
func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real revocation records cannot be made")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "render-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) }) //nolint:gosec // scratch is the directory MkdirTemp just made
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatalf("NewOpenSSHVerifier: %v", err)
	}
	return v
}

func revoked(t *testing.T, g bundle.Grants, add ...bundle.Target) bundle.Revoked {
	t.Helper()
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: g.Tenant, Role: "owner", Scope: "server:" + g.Server, TS: 1, Add: bundle.NewList(add...)})
	if err != nil {
		t.Fatal(err)
	}
	armored, err := sshsig.Sign(signer(1), bundle.NamespaceRevokeOwner, raw)
	if err != nil {
		t.Fatal(err)
	}
	ver, err := newVerifier(t).VerifyAll(context.WithoutCancel(t.Context()), []ssh.PublicKey{pubKey(1)}, bundle.NamespaceRevokeOwner, raw, [][]byte{armored}, 1)
	if err != nil {
		t.Fatalf("VerifyAll: %v", err)
	}
	p, err := bundle.Parse(ver)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	rec, err := bundle.Admit(g, nil, p, timeAt(hostNow))
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	return bundle.Revoke(g, []bundle.Record{rec}, timeAt(hostNow))
}

func dump(o Output) string {
	var b strings.Builder
	for _, p := range slices.Sorted(maps.Keys(o.Files)) {
		fmt.Fprintf(&b, "== %s %04o\n%s", p, o.Files[p].Mode, o.Files[p].Data)
	}
	fmt.Fprintf(&b, "== KRL %s version %d generated %d\n", KRLFile, o.KRL.Version, o.KRL.Generated)
	for _, h := range o.KRL.KeyHashes {
		fmt.Fprintf(&b, "hash: %s\n", h)
	}
	for _, ca := range o.KRL.CAs {
		fmt.Fprintf(&b, "-- CA %s", ssh.MarshalAuthorizedKey(ca.Key))
		for _, r := range ca.Serials {
			if r.Lo == r.Hi {
				fmt.Fprintf(&b, "serial: %d\n", r.Lo)
			} else {
				fmt.Fprintf(&b, "serial: %d-%d\n", r.Lo, r.Hi)
			}
		}
		for _, id := range ca.IDs {
			fmt.Fprintf(&b, "id: %s\n", id)
		}
	}
	for _, c := range o.KRLChecks {
		fmt.Fprintf(&b, "-- check revoked=%v %s", c.Revoked, ssh.MarshalAuthorizedKey(c.Key))
	}
	for _, d := range o.Dangers {
		fmt.Fprintf(&b, "!! %s\n", d)
	}
	return b.String()
}

func mustRender(t *testing.T, in Input) Output {
	t.Helper()
	out, err := Render(in)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	return out
}

func TestRenderMatchesItsGoldenFile(t *testing.T) {
	g := fixture(t)
	narrowed := revoked(t, g,
		bundle.Target{Key: key(8)}, bundle.Target{Key: key(9)},
		bundle.Target{Key: key(5)},
		bundle.Target{CA: key(3), Serial: 1201}, bundle.Target{CA: key(3), Serial: 1202}, bundle.Target{CA: key(4), Serial: 5},
		bundle.Target{CA: key(3), ID: "agent-m"},
		bundle.Target{CA: key(3), Principal: "rt@s2"})
	rootHost := func(g *bundle.Grants) {
		g.RootAccount, g.BreakGlassAccount = "admin", "owner"
		g.HostCert = "ssh-ed25519-cert-v01@openssh.com AAAAhostcert host\n"
		g.Accounts = ents(t, bundle.Entry[bundle.Account]{Name: "admin", Value: bundle.Account{AdminPrincipals: bundle.NewList("root@s2")}})
	}
	for _, row := range []struct {
		name string
		in   Input
	}{
		{"every kind of line", input(g)},
		{"a narrowed document with a KRL of keys, serials and IDs", input(g, func(in *Input) { in.Revoked = narrowed })},
		{"a host with a root account, and a host certificate", input(fixture(t, rootHost), func(in *Input) {
			in.HostCert = []byte("ssh-ed25519-cert-v01@openssh.com AAAAhostcert host\n")
		})},
		{"a host that keeps its key files and its host certificate", input(fixture(t, func(g *bundle.Grants) {
			g.HostCertKeep = true
		}), func(in *Input) {
			in.Static, in.HostCert = []string{".ssh/authorized_keys", "%h/.ssh/authorized_keys2"}, []byte("ssh-ed25519-cert-v01@openssh.com AAAAkept\n")
		})},
	} {
		t.Run(row.name, func(t *testing.T) {
			runnertest.Golden(t, strings.NewReplacer(" ", "-", ",", "").Replace(row.name), dump(mustRender(t, row.in)))
		})
	}
}

func TestEachModeKeepsExactlyTheKindsOfLineThatItShould(t *testing.T) {
	kinds := []string{"adm@s2", "rt@s2", "dg@s2", "rb@s2", "db@s2", " k7"}
	for _, row := range []struct {
		name    string
		edit    func(*Input)
		keep    []string
		expired bool
	}{
		{"nothing dropped", func(*Input) {}, kinds, false},
		{"the sync stopped", func(in *Input) { in.SyncDropped = true }, []string{"adm@s2", "db@s2", " k7"}, false},
		{"the document expired", func(in *Input) { in.Now = timeAt(2_000_000_000) }, []string{"adm@s2", " k7"}, true},
		{"the delegation lapsed", func(in *Input) { in.Now = timeAt(1_900_000_000) }, []string{"adm@s2", "rt@s2", "rb@s2", " k7"}, false},
		{"the account is not one Tilism Access created", func(in *Input) { in.RoutineAccounts = nil }, []string{"adm@s2", "db@s2", " k7"}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			rendered := mustRender(t, input(fixture(t), row.edit))
			if rendered.Expired != row.expired {
				t.Errorf("Output.Expired = %v; want %v", rendered.Expired, row.expired)
			}
			out := dump(rendered)
			for _, kind := range kinds {
				if got, want := strings.Contains(out, kind), slices.Contains(row.keep, kind); got != want {
					t.Errorf("%q is in the files: %v; want %v\n%s", kind, got, want, out)
				}
			}
		})
	}
}

func TestALineThatItsAccountOrItsCAMayNotHaveIsLeftOutAndListed(t *testing.T) {
	seeded := func(in *Input) {
		in.Seeds = []names.Seed{{Account: "deploy", Reason: "it joins group \"docker\", which reaches root"}}
	}
	withDeploy := func(edit func(*bundle.Account)) func(*bundle.Grants) {
		return func(g *bundle.Grants) {
			a, _ := g.Accounts.Get("deploy")
			edit(&a)
			root, _ := g.Accounts.Get("root")
			g.Accounts = ents(t, bundle.Entry[bundle.Account]{Name: "deploy", Value: a}, bundle.Entry[bundle.Account]{Name: "root", Value: root})
		}
	}
	noCommand := withDeploy(func(a *bundle.Account) { a.Bounded = bundle.NewList(bundle.Line{CA: "dev", Principal: "db@s2"}) })
	adminOnly := withDeploy(func(a *bundle.Account) { *a = bundle.Account{AdminPrincipals: a.AdminPrincipals} })
	vendor := func(g *bundle.Grants) { g.RoutineCAOperator = "" }
	onRoot := func(g *bundle.Grants) {
		root, _ := g.Accounts.Get("root")
		root.RoutinePrincipals = bundle.NewList("rp@s2")
		root.Bounded = bundle.NewList(bundle.Line{CA: "routine", Principal: "rr@s2", Command: "/bin/rr"})
		g.Accounts = ents(t, bundle.Entry[bundle.Account]{Name: "root", Value: root})
	}
	for _, row := range []struct {
		name    string
		g       bundle.Grants
		edit    func(*Input)
		file    string
		gone    []string
		kept    []string
		dangers []string
	}{
		{"a line with no command on a seeded account", fixture(t, noCommand), seeded, "deploy", []string{"db@s2"}, []string{"adm@s2"},
			[]string{"policy delegation may not name", "forces no command"}},
		{"a line with a command on a seeded account", fixture(t), seeded, "deploy", nil, []string{"adm@s2", "db@s2", "rb@s2"},
			[]string{"policy delegation may not name"}},
		{"a line with no command on an account that is not seeded", fixture(t, noCommand), func(*Input) {}, "deploy", nil, []string{"adm@s2", "dg@s2"}, nil},
		{"a line with no command on an account that Tilism Access did not create", fixture(t, noCommand), func(in *Input) { in.RoutineAccounts = nil }, "deploy", []string{"db@s2"}, []string{"adm@s2"},
			[]string{"forces no command and Tilism Access did not create the account"}},
		{"the vendor's routine CA on a seeded account", fixture(t, vendor), seeded, "deploy", []string{"rt@s2", "rb@s2", "dg@s2"}, []string{"adm@s2", "db@s2"},
			[]string{"no routine principals, since the vendor", "no line of the routine CA for rb@s2, since the vendor"}},
		{"the vendor's routine CA on a seeded account with no routine grant", fixture(t, vendor, adminOnly), seeded, "deploy", nil, []string{"adm@s2"}, nil},
		{"a policy delegate's principal on a seeded account", fixture(t), seeded, "deploy", []string{"dg@s2"}, []string{"adm@s2", "rt@s2"},
			[]string{"policy delegation may not name"}},
		{"a routine line, and no routine principal, on root, which Tilism Access did not create", fixture(t, onRoot), func(*Input) {}, "root", []string{"rp@s2"}, []string{"root@s2", "rr@s2"}, nil},
		{"the vendor's routine line on root", fixture(t, vendor, onRoot), func(*Input) {}, "root", []string{"rp@s2", "rr@s2"}, []string{"root@s2"},
			[]string{"no line of the routine CA for rr@s2, since the vendor"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			out := mustRender(t, input(row.g, row.edit))
			file := string(out.Files["keys/"+row.file].Data)
			for _, p := range row.gone {
				if strings.Contains(file, p) {
					t.Errorf("the keys file has %q:\n%s", p, file)
				}
			}
			for _, p := range row.kept {
				if !strings.Contains(file, p) {
					t.Errorf("the keys file lacks %q:\n%s", p, file)
				}
			}
			if len(out.Dangers) != len(row.dangers) {
				t.Fatalf("dangers = %q; want %d, saying %q", out.Dangers, len(row.dangers), row.dangers)
			}
			for i, d := range row.dangers {
				if !strings.Contains(out.Dangers[i], d) {
					t.Errorf("danger %d is %q; want it to say %q", i, out.Dangers[i], d)
				}
			}
		})
	}
}

func TestTheKRLRevokesEachIDUnderItsOwnCA(t *testing.T) {
	g := fixture(t)
	out := mustRender(t, input(g, func(in *Input) {
		in.Revoked = revoked(t, g, bundle.Target{CA: key(3), ID: "ok"}, bundle.Target{CA: key(4), ID: "fine"})
	}))
	want := krl.List{Version: out.KRL.Version, Generated: out.KRL.Generated, CAs: []krl.CA{{Key: pubKey(3), IDs: []string{"ok"}}, {Key: pubKey(4), IDs: []string{"fine"}}}}
	if !out.KRL.Equal(want) {
		t.Errorf("KRL = %+v; want %+v", out.KRL, want)
	}
}

func TestAHostCertificateReachesSshdOnlyAsTheDocumentAndApplyBothSayIt(t *testing.T) {
	cert := []byte("ssh-ed25519-cert-v01@openssh.com AAAAcert host\n")
	for _, row := range []struct {
		name    string
		g       func(*bundle.Grants)
		cert    []byte
		dangers int
	}{
		{"a document that keeps the certificate, and none that apply checked", func(g *bundle.Grants) { g.HostCertKeep = true }, nil, 1},
		{"a document with no certificate, and one that apply checked", func(*bundle.Grants) {}, cert, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			out := mustRender(t, input(fixture(t, row.g), func(in *Input) { in.HostCert = row.cert }))
			if _, served := out.Files[HostCertFile]; served || len(out.Dangers) != row.dangers || strings.Contains(string(out.Files[DropInFile].Data), "HostCertificate") {
				t.Errorf("want no certificate file, no HostCertificate line and %d dangers:\n%s", row.dangers, dump(out))
			}
		})
	}
}
