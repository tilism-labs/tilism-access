package publish

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hostjoin"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func caKeysOf(t *testing.T, custody string) hostreport.CAKeys {
	t.Helper()
	ca := p256Signer(t).PublicKey()
	if custody == hostreport.CustodyFile {
		s, _ := ed25519Signer(t)
		ca = s.PublicKey()
	}
	relay, _ := ed25519Signer(t)
	return hostreport.CAKeys{Custody: custody, Pub: ca, RelayPub: relay.PublicKey()}
}

func heldCAKeys(t *testing.T, a *addWorld) hostreport.CAKeys {
	t.Helper()
	head, err := a.tryHeadDoc()
	if err != nil {
		t.Fatal(err)
	}
	admins := adminKeys(head)
	if len(admins) == 0 {
		t.Fatal("the head has no admin key")
	}
	admin, err := names.KeyLine(admins[0].Key)
	if err != nil {
		t.Fatal(err)
	}
	k := caKeysOf(t, hostreport.CustodyTPM)
	switch admin.Type() {
	case ssh.KeyAlgoED25519:
		k.RelayPub = admin
	case ssh.KeyAlgoECDSA256:
		k.Pub = admin
	default:
		t.Fatalf("the head's first admin key is a %s key, which no routine CA key is", admin.Type())
	}
	return k
}

type addAs struct {
	name  string
	setup func(t *testing.T, a *addWorld, k hostreport.CAKeys)
	run   func(t *testing.T, a *addWorld, k hostreport.CAKeys, c CAChoice) error
}

var addWays = []addAs{
	{"host add", func(t *testing.T, a *addWorld, k hostreport.CAKeys) {
		a.vouch(t)
		a.answerEnrolled(hostanchor.Enrolled{HostPub: a.host.HostKey.PublicKey(), CA: k, RootLogin: hostanchor.RootDirect, KRLListing: true})
		a.writePolicy(t, fmt.Sprintf("hosts:\n  web1: {target: %s, port: %d}\nroutine_sync_hours: 24\n", addTarget, a.host.Port))
	}, func(t *testing.T, a *addWorld, _ hostreport.CAKeys, c CAChoice) error {
		h := a.args(t)
		h.Target, h.CAChoice = "", c
		return a.add(t, h)
	}},
	{"host join", func(_ *testing.T, a *addWorld, _ hostreport.CAKeys) { a.admin.Terminal = false }, func(t *testing.T, a *addWorld, k hostreport.CAKeys, c CAChoice) error {
		j := a.joinOf(t)
		j.Offer.CA, j.CAChoice = k, c
		return a.joinHost(t, j)
	}},
}

func (w addAs) add(t *testing.T, a *addWorld, k hostreport.CAKeys, c CAChoice) error {
	t.Helper()
	w.setup(t, a, k)
	return w.run(t, a, k, c)
}

func TestAddingAServerIsOnePublishWithItsRootLoginAndCA(t *testing.T) {
	t.Parallel()
	for _, way := range addWays {
		for _, tc := range []struct {
			name    string
			custody string
			choice  CAChoice
		}{
			{name: "no --ca", custody: hostreport.CustodyTPM},
			{name: "--ca and a TPM key", custody: hostreport.CustodyTPM, choice: CAChoice{CA: true}},
			{name: "--ca --no-tpm and a file key", custody: hostreport.CustodyFile, choice: CAChoice{CA: true, NoTPM: true}},
			{name: "--ca --no-tpm and a TPM key", custody: hostreport.CustodyTPM, choice: CAChoice{CA: true, NoTPM: true}},
		} {
			t.Run(way.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				a := newAddWorld(t)
				k := caKeysOf(t, tc.custody)
				approvals := t.TempDir()
				a.helper.set(t, signertest.StateEnv, approvals)
				policies := len(a.co.requests)
				if err := way.add(t, a, k, tc.choice); err != nil {
					t.Fatalf("adding web1: %v\n%s", err, a.out)
				}
				if got, err := signertest.Approvals(approvals); err != nil || !slices.Equal(got, []string{"sign-host-certs"}) || len(a.co.requests)-policies != 1 {
					t.Errorf("the owner was asked %v (%v) and %d policies went out, want 1 approval of sign-host-certs and 1 policy", got, err, len(a.co.requests)-policies)
				}
				head := a.headDoc(t)
				if _, named := head.Hosts.Get("web1"); !named || !slices.Contains(policydoc.OwnerLogins(head), "root@web1") {
					t.Errorf("the head names web1: %v, and gives the owner logins %v, want web1 with root@web1", named, policydoc.OwnerLogins(head))
				}
				move := CAMove{CA: k.Pub, Relay: k.RelayPub, Name: "web1"}
				if got := holdsMove(head.RoutineCA, head.RoutineCAOperator, head.CAHost, move); (got == "") != tc.choice.CA {
					t.Errorf("the head's routine CA is %q at %q, want the server's keys: %v", head.RoutineCA, head.CAHost.Name, tc.choice.CA)
				}
				if said := strings.Contains(a.out.String(), "Signing this makes web1 your routine CA (key "); said != tc.choice.CA && way.name == "host add" {
					t.Errorf("the run said that web1 becomes the CA: %v, want %v:\n%s", said, tc.choice.CA, a.out)
				}
			})
		}
	}
}

func TestAnAddWithCAWhosePublishWasNotSentIsSentByTilismPublish(t *testing.T) {
	t.Parallel()
	a := newAddWorld(t)
	k := caKeysOf(t, hostreport.CustodyTPM)
	addWays[0].setup(t, a, k)
	a.co.downPublish.Store(true)
	if err := addWays[0].run(t, a, k, CAChoice{CA: true}); !errors.Is(err, ErrPairWaits) {
		t.Fatalf("host add --ca against a coordinator that is down = %v, want %v", err, ErrPairWaits)
	}
	a.co.downPublish.Store(false)
	asked := len(a.asked(t))
	if err := a.publish(t); !strings.Contains(fmt.Sprint(err), "REFUSAL_SCOPE") || len(a.asked(t)) != asked {
		t.Fatalf("tilism publish = %v after %d more helper calls, want the kept pair sent with none and its grants of web1 refused", err, len(a.asked(t))-asked)
	}
	if doc := a.headDoc(t); holdsMove(doc.RoutineCA, doc.RoutineCAOperator, doc.CAHost, CAMove{CA: k.Pub, Relay: k.RelayPub, Name: "web1"}) != "" {
		t.Errorf("the head names the CA %q at %q, want web1's keys", doc.RoutineCA, doc.CAHost.Name)
	}
	// The server offers other CA keys on the run again, which host add never takes: only ca host moves a CA key.
	a.admin.In = strings.NewReader("y\n")
	a.answerEnrolled(hostanchor.Enrolled{HostPub: a.host.HostKey.PublicKey(), CA: caKeysOf(t, hostreport.CustodyTPM), RootLogin: hostanchor.RootDirect, KRLListing: true})
	if err := addWays[0].run(t, a, k, CAChoice{CA: true}); err != nil {
		t.Errorf("host add --ca again, as the kept pair's words say, = %v, want the key document sent\n%s", err, a.out)
	}
	if doc := a.headDoc(t); holdsMove(doc.RoutineCA, doc.RoutineCAOperator, doc.CAHost, CAMove{CA: k.Pub, Relay: k.RelayPub, Name: "web1"}) != "" {
		t.Errorf("after host add --ca again the head names the CA %q at %q, want web1's first keys", doc.RoutineCA, doc.CAHost.Name)
	}
}

func TestAddingAServerAsTheCARefusesKeysThatTheOwnerDidNotChoose(t *testing.T) {
	t.Parallel()
	ca := CAChoice{CA: true}
	type row struct {
		name    string
		prepare func(t *testing.T, a *addWorld)
		run     func(t *testing.T, a *addWorld) error
		wantErr error
		usage   bool
	}
	var rows []row
	for _, way := range addWays {
		for _, k := range []struct {
			name string
			keys func(t *testing.T, a *addWorld) hostreport.CAKeys
			want error
		}{
			{"a server with no routine CA key", func(*testing.T, *addWorld) hostreport.CAKeys { return hostreport.CAKeys{} }, ErrCAKey},
			{"a key in a file and no --no-tpm", func(t *testing.T, _ *addWorld) hostreport.CAKeys { return caKeysOf(t, hostreport.CustodyFile) }, ErrCACustody},
			{"a key that the head holds", heldCAKeys, ErrCAKeyHeld},
		} {
			var keys hostreport.CAKeys
			rows = append(rows, row{name: way.name + "/" + k.name, wantErr: k.want,
				prepare: func(t *testing.T, a *addWorld) { keys = k.keys(t, a); way.setup(t, a, keys) },
				run:     func(t *testing.T, a *addWorld) error { return way.run(t, a, keys, ca) },
			})
		}
	}
	rows = append(rows,
		row{name: "host add/a pin that nothing but an answer vouches for", wantErr: ErrCAPinUnconfirmed, run: func(t *testing.T, a *addWorld) error {
			a.admin.In = strings.NewReader("\n")
			a.answerEnrolled(hostanchor.Enrolled{HostPub: a.host.HostKey.PublicKey(), CA: caKeysOf(t, hostreport.CustodyTPM), RootLogin: hostanchor.RootDirect, KRLListing: true})
			h := a.args(t)
			h.CAChoice = ca
			err := a.add(t, h)
			if ran := a.ranOnHost(); slices.ContainsFunc(ran, func(c string) bool { return strings.Contains(c, "tlmaccess-apply enroll") }) {
				t.Errorf("the host was enrolled before the refusal: %q", ran)
			}
			return err
		}},
		row{name: "host add/a host that the head names already", wantErr: ErrCAOfKnownHost, prepare: func(t *testing.T, a *addWorld) {
			a.vouch(t)
			if err := a.addNamed(t); err != nil {
				t.Fatalf("the first host add: %v\n%s", err, a.out)
			}
		}, run: func(t *testing.T, a *addWorld) error {
			h := a.args(t)
			h.Target, h.CAChoice = "", ca
			return a.add(t, h)
		}},
		row{name: "host add/--no-tpm without --ca", usage: true, run: func(t *testing.T, a *addWorld) error {
			h := a.args(t)
			h.NoTPM = true
			return a.add(t, h)
		}},
	)
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAddWorld(t)
			if tc.prepare != nil {
				tc.prepare(t, a)
			}
			policyBefore, policies := a.policyBytes(t), len(a.co.requests)
			err := tc.run(t, a)
			var usage *UsageError
			if err == nil || tc.usage != errors.As(err, &usage) || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) {
				t.Fatalf("adding web1 = %v, want %v (usage: %v)", err, tc.wantErr, tc.usage)
			}
			if after := a.policyBytes(t); !bytes.Equal(after, policyBefore) || len(a.co.requests) != policies {
				t.Errorf("a refusal edited policy.yaml or published:\n%s", after)
			}
		})
	}
}

func TestTheRootLoginRidesInTheAddUnlessTheFileGivesItAlready(t *testing.T) {
	t.Parallel()
	const entry = "hosts:\n  web1: {target: " + addTarget + "}\nroutine_sync_hours: 24\n"
	for _, tc := range []struct {
		name, file  string
		wantAccount string
		wantGrant   bool
	}{
		{name: "a server that root logs in to", file: entry, wantAccount: names.RootAccount, wantGrant: true},
		{name: "a server with Tilism Access's root account", wantAccount: names.TilismRootAccount, wantGrant: true,
			file: "hosts:\n  web1: {target: " + addTarget + ", root_account: " + names.TilismRootAccount + "}\nroutine_sync_hours: 24\n"},
		{name: "a file whose grant on every server gives the login already", wantAccount: names.RootAccount,
			file: entry + "grants:\n  - {who: owner, as: root, on: \"*\"}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ad := &addition{a: HostAdd{Name: "web1"}}
			next, err := ad.withRootLogin([]byte(tc.file))
			if err != nil {
				t.Fatal(err)
			}
			f, _ := policy.Decode(next)
			granted := false
			for _, g := range f.Grants.All() {
				granted = granted || (g.Kind() == policydoc.OwnerGrant && g.As == tc.wantAccount && g.On == "web1")
			}
			if ad.rootLogin != tc.wantAccount || granted != tc.wantGrant || bytes.Equal(next, []byte(tc.file)) == tc.wantGrant {
				t.Errorf("the edit gives the login %q with a grant: %v, want %q and a grant: %v:\n%s", ad.rootLogin, granted, tc.wantAccount, tc.wantGrant, next)
			}
		})
	}
}

func TestAJoinsGetsSayWhatItsApprovalSigns(t *testing.T) {
	t.Parallel()
	ownCA := policydoc.Doc{AdminThreshold: 1, RoutineCA: keyLineOf(t), RoutineCAOperator: names.OperatorCustomer, CAHost: policydoc.CAHost{Name: "ca1", RelayKey: keyLineOf(t)}}
	for _, tc := range []struct {
		name      string
		head      policydoc.Doc
		root      hostanchor.RootLogin
		ca        bool
		wantLogin string
		wantFrom  string
	}{
		{name: "a server that root logs in to", head: policydoc.Doc{AdminThreshold: 1}, root: hostanchor.RootDirect, wantLogin: names.RootAccount},
		{name: "a server that only Tilism Access's root account reaches", head: policydoc.Doc{AdminThreshold: 1}, root: hostanchor.RootAccount, wantLogin: names.TilismRootAccount},
		{name: "a blocked root login", head: policydoc.Doc{AdminThreshold: 1}, root: hostanchor.RootBlocked},
		{name: "--ca under the owner's CA on ca1", head: ownCA, root: hostanchor.RootDirect, ca: true, wantLogin: names.RootAccount, wantFrom: "ca1"},
		{name: "--ca with a blocked root login under the owner's CA on ca1", head: ownCA, root: hostanchor.RootBlocked, ca: true, wantFrom: "ca1"},
		{name: "--ca under the vendor's CA", head: policydoc.Doc{AdminThreshold: 1, RoutineCA: keyLineOf(t)}, root: hostanchor.RootDirect, ca: true,
			wantLogin: names.RootAccount, wantFrom: HostedCA},
		{name: "no --ca under the owner's CA on ca1", head: ownCA, root: hostanchor.RootDirect, wantLogin: names.RootAccount},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			j := &joinRun{args: JoinArgs{Name: "web1", CAChoice: CAChoice{CA: tc.ca}}, owner: &joinOwner{head: &hostjoin.Head{Doc: tc.head}}}
			g := j.gets(hostanchor.Offer{RootLogin: tc.root}, hostjoin.Approval{})
			if g.RootLogin != tc.wantLogin || g.RoutineCA != tc.ca || g.CAMovesFrom != tc.wantFrom {
				t.Errorf("gets is %+v, want the root login %q, routine_ca %v and ca_moves_from %q", g, tc.wantLogin, tc.ca, tc.wantFrom)
			}
		})
	}
}
