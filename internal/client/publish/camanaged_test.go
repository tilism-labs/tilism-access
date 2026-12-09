package publish

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/relaypin"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/hostedca"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

type hostedCA struct {
	relay, key         ssh.Signer
	relayLine, keyLine string
	tenant             string
}

const hostedKeyComment = "text-the-vendor-chose"

func newHostedCA(t *testing.T, tenant string) hostedCA {
	t.Helper()
	relay, relayLine := ed25519Signer(t)
	key, keyLine := ed25519Signer(t)
	return hostedCA{relay: relay, key: key, relayLine: relayLine, keyLine: keyLine + " " + hostedKeyComment, tenant: tenant}
}

func (h hostedCA) answer(t *testing.T, req *ownerv1.BindHostedCARequest, edit func(*hostedca.Binding), signers ...ssh.Signer) (*ownerv1.BindHostedCAResponse, error) {
	t.Helper()
	b := hostedca.Binding{
		AdminKeys: canon.NewList(req.GetAdminKeys()...), AdminThreshold: uint64(req.GetThreshold()), Nonce: hostedca.NonceText([hostedca.NonceLen]byte(req.GetNonce())),
		RelayKey: h.relayLine, RoutineCA: h.keyLine, Tenant: h.tenant,
	}
	if edit != nil {
		edit(&b)
	}
	payload, err := hostedca.Encode(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(signers) == 0 {
		signers = []ssh.Signer{h.key, h.relay}
	}
	entry := &commonv1.Entry{Object: payload}
	for _, s := range signers {
		sig, err := sshsig.Sign(s, hostedca.Namespace, payload)
		if err != nil {
			t.Fatal(err)
		}
		entry.Sigs = append(entry.Sigs, sig)
	}
	return &ownerv1.BindHostedCAResponse{Result: &ownerv1.BindHostedCAResponse_Binding{Binding: entry}}, nil
}

func managedWorld(t *testing.T) (*world, hostedCA) {
	t.Helper()
	w := serversPublished(t)
	h := newHostedCA(t, w.state(t).Tenant)
	w.bindsWith(func(req *ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
		return h.answer(t, req, nil)
	})
	return w, h
}

func (w *world) bindsWith(f func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error)) {
	w.co.onBind.Store(&f)
}

func pinned(t *testing.T, s *svc.Service, relay string) relaypin.Table {
	t.Helper()
	table, err := relaypin.NewTable([]relaypin.Row{{URL: s.URL(), Pin: s.Pin().String(), Key: relay}})
	if err != nil {
		t.Fatal(err)
	}
	return table
}

func (w *world) managed(t *testing.T, table relaypin.Table) error {
	t.Helper()
	return w.managedUnder(t, t.Context(), table)
}

func (w *world) managedUnder(t *testing.T, ctx context.Context, table relaypin.Table) error {
	t.Helper()
	w.admin.In = strings.NewReader("y\n")
	p := w.publisher()
	p.RelayPins = table
	return p.ManagedCA(ctx)
}

func TestManagedCAMakesNothingSignedForABindingThatIsNotTheHostedCAs(t *testing.T) {
	t.Parallel()
	rogue, rogueLine := ed25519Signer(t)
	stranger := keyLineOf(t)
	tests := []struct {
		name    string
		edit    func(h hostedCA, b *hostedca.Binding)
		signers func(h hostedCA) []ssh.Signer
		want    error
	}{
		{name: "a binding signed only by the new tenant key",
			signers: func(h hostedCA) []ssh.Signer { return []ssh.Signer{h.key, h.key} }, want: sshsig.ErrUntrustedKey},
		{name: "a second signature under a key that the coordinator reported",
			edit:    func(_ hostedCA, b *hostedca.Binding) { b.RelayKey = rogueLine + " reported" },
			signers: func(h hostedCA) []ssh.Signer { return []ssh.Signer{h.key, rogue} }, want: sshsig.ErrUntrustedKey},
		{name: "a nonce from an earlier run",
			edit: func(_ hostedCA, b *hostedca.Binding) { b.Nonce = strings.Repeat("ab", hostedca.NonceLen) }, want: hostedca.ErrNonce},
		{name: "admin keys that are not the head's",
			edit: func(_ hostedCA, b *hostedca.Binding) { b.AdminKeys, b.AdminThreshold = canon.NewList(stranger), 1 }, want: hostedca.ErrAnchor},
		{name: "another tenant", edit: func(_ hostedCA, b *hostedca.Binding) { b.Tenant = otherTenant }, want: hostedca.ErrTenant},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, h := managedWorld(t)
			w.bindsWith(func(req *ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
				var signers []ssh.Signer
				if tc.signers != nil {
					signers = tc.signers(h)
				}
				return h.answer(t, req, func(b *hostedca.Binding) {
					if tc.edit != nil {
						tc.edit(h, b)
					}
				}, signers...)
			})
			before := len(w.co.requests)
			err := w.managed(t, pinned(t, w.co.service, h.relayLine))
			if !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			if n := len(w.co.requests); n != before {
				t.Errorf("%d policies were sent, want none", n-before)
			}
		})
	}
}

func TestManagedCAEndsBeforeOrAtTheBindWhenTheServiceCannotBindAHostedCA(t *testing.T) {
	t.Parallel()
	unavailable := connect.NewError(connect.CodeUnavailable, "no result yet")
	tests := []struct {
		name      string
		unpinned  bool
		answer    func(h hostedCA, t *testing.T, calls *int) func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error)
		deadline  time.Duration
		want      error
		wantBinds int64
	}{
		{name: "a service that the release has no key for", unpinned: true, want: hostedca.ErrUnpinned},
		{name: "a service that hosts no CA", want: ErrCANotHosted, wantBinds: 1,
			answer: func(hostedCA, *testing.T, *int) func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
				return func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
					return nil, connect.NewError(connect.CodeUnimplemented, "no CA here")
				}
			}},
		{name: "the hosted CA's refusal", want: ErrCAHostedRefused, wantBinds: 1,
			answer: func(hostedCA, *testing.T, *int) func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
				return func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
					return &ownerv1.BindHostedCAResponse{Result: &ownerv1.BindHostedCAResponse_Refusal{Refusal: ownerv1.Refusal_REFUSAL_INVALID}}, nil
				}
			}},
		{name: "a call that is never answered", want: ErrCABindUnanswered, wantBinds: maxBindCalls,
			answer: func(hostedCA, *testing.T, *int) func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
				return func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) { return nil, unavailable }
			}},
		{name: "a call that is held until the run's deadline is near", want: ErrCABindUnanswered, wantBinds: 1, deadline: 5 * time.Second,
			answer: func(_ hostedCA, t *testing.T, _ *int) func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
				return func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
					<-t.Context().Done()
					return nil, unavailable
				}
			}},
		{name: "a call that is answered at the 3rd try", wantBinds: 3,
			answer: func(h hostedCA, t *testing.T, calls *int) func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
				var first *ownerv1.BindHostedCARequest
				return func(req *ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
					if *calls++; first == nil {
						first = req
					}
					if *calls < 3 {
						return nil, unavailable
					}
					if string(req.GetNonce()) != string(first.GetNonce()) || strings.Join(req.GetAdminKeys(), ",") != strings.Join(first.GetAdminKeys(), ",") {
						t.Error("the retry did not send the same request")
					}
					return h.answer(t, req, nil)
				}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, h := managedWorld(t)
			if tc.answer != nil {
				var calls int
				w.bindsWith(tc.answer(h, t, &calls))
			}
			table := pinned(t, w.co.service, h.relayLine)
			if tc.unpinned {
				table = relaypin.Table{}
			}
			before := len(w.co.requests)
			ctx := t.Context()
			if tc.deadline > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.deadline)
				defer cancel()
			}
			err := w.managedUnder(t, ctx, table)
			if !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			if ctx.Err() != nil {
				t.Errorf("the run's deadline had passed when it ended with %v, which leaves the caller no time to answer", err)
			}
			if n := w.co.binds.Load(); n != tc.wantBinds {
				t.Errorf("%d calls of BindHostedCA, want %d", n, tc.wantBinds)
			}
			if sent := len(w.co.requests) - before; (tc.want == nil) != (sent == 1) {
				t.Errorf("%d policies were sent, for the error %v", sent, err)
			}
		})
	}
}

func TestManagedCAPublishesTheHostedFormAndSaysWhatTheKeyCanSign(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setUp func(t *testing.T, w *world)
		says  string
		warns bool
	}{
		{name: "a policy with no routine CA", says: "Signing this gives your routine CA to Tilism Access. It will hold a key ("},
		{name: "a policy whose routine CA is on a server", says: "Your routine CA is on ca1 now. Once this publish is out ca1 signs nothing, and tilism ca uninstall ca1 removes its key.",
			setUp: func(t *testing.T, w *world) {
				t.Helper()
				if err := w.moveCA(t, caMove(t)); err != nil {
					t.Fatalf("moving the CA to a server: %v", err)
				}
				w.out.Reset()
			}},
		{name: "a policy with a routine grant that opens a plain shell", says: "Your routine CA is on ca1 now.", warns: true,
			setUp: func(t *testing.T, w *world) {
				t.Helper()
				if err := w.moveCA(t, caMove(t)); err != nil {
					t.Fatalf("moving the CA to a server: %v", err)
				}
				file := serversChanged + "agents:\n  bot: {key: " + keyLineOf(t) + "}\ngrants:\n  - {who: bot, as: deploy, on: web1}\n"
				if _, err := w.publishFile(t, file); err != nil {
					t.Fatalf("publishing the grant: %v", err)
				}
				w.out.Reset()
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, h := managedWorld(t)
			if tc.setUp != nil {
				tc.setUp(t, w)
			}
			before := len(w.co.requests)
			if err := w.managed(t, pinned(t, w.co.service, h.relayLine)); err != nil {
				t.Fatalf("ca managed: %v\n%s", err, w.out)
			}
			if sent := len(w.co.requests) - before; sent != 1 {
				t.Fatalf("%d policies were sent, want 1", sent)
			}
			doc := w.lastPolicy(t)
			wantCA := strings.TrimSuffix(h.keyLine, " "+hostedKeyComment) + " " + names.HostedCAHost
			if doc.RoutineCA != wantCA || doc.RoutineCAOperator != "" || doc.CAHost != (policydoc.CAHost{Name: names.HostedCAHost, RelayKey: strings.TrimSuffix(h.relayLine, " "+hostedKeyComment)}) {
				t.Errorf("the policy's CA is %q run by %q at %+v, want the hosted form with the fixed comment", doc.RoutineCA, doc.RoutineCAOperator, doc.CAHost)
			}
			out := w.out.String()
			for _, want := range []string{tc.says, "can sign routine certificates on the accounts that your routine grants open, and never root.", "Tilism Access's hosted CA runs the routine CA"} {
				if !strings.Contains(out, want) {
					t.Errorf("the output lacks %q:\n%s", want, out)
				}
			}
			if warned := strings.Contains(out, `"bot" as "deploy" on "web1" opens a plain shell`); warned != tc.warns {
				t.Errorf("the output warns of a plain shell = %v, want %v:\n%s", warned, tc.warns, out)
			}
			if strings.Contains(out, "the machine \""+names.HostedCAHost) || strings.Contains(out, hostedKeyComment) {
				t.Errorf("the output shows the hosted CA as a machine or shows the vendor's comment:\n%s", out)
			}
		})
	}
}

func TestManagedCAListsEveryGrantThatTheVendorCANotHoldAndAsksNothing(t *testing.T) {
	t.Parallel()
	w, h := managedWorld(t)
	w.writePolicy(t, serversFile+"agents:\n  bot: {key: "+keyLineOf(t)+"}\nroles:\n  deploy: {account: deploy}\n  ops: {account: ops, sudo: [\"/usr/bin/id -un\"]}\ngrants:\n"+
		"  - {who: bot, as: deploy, on: web1, ttl: 2h}\n  - {who: bot, as: ops, on: web1}\n  - {who: bot, as: root, on: web1, envelope: true, ttl: 15m, commands: [/usr/bin/id]}\n")
	before := len(w.co.requests)
	err := w.managed(t, pinned(t, w.co.service, h.relayLine))
	if err == nil || !errors.Is(err, ErrCAManagedGrants) {
		t.Fatalf("error = %v, want %v", err, ErrCAManagedGrants)
	}
	for _, line := range []string{"policy.yaml:9:", "policy.yaml:10:", "policy.yaml:11:"} {
		if !strings.Contains(err.Error(), line) {
			t.Errorf("the refusal does not list %s:\n%v", line, err)
		}
	}
	if w.co.binds.Load() != 0 || len(w.co.requests) != before {
		t.Errorf("%d binds and %d policies, want none", w.co.binds.Load(), len(w.co.requests)-before)
	}
	var stop CAGrantsStop
	if !errors.As(err, &stop) || len(stop.Found) != 3 {
		t.Errorf("the refusal holds %+v, want the CAGrantsStop with its 3 findings", stop)
	}
}

func TestACAGrantsStopListsAtMostMaxListedFindingsAndCountsTheRest(t *testing.T) {
	t.Parallel()
	found := make([]policy.Finding, maxListed+3)
	for _, n := range []int{maxListed - 1, maxListed, maxListed + 3} {
		shown, more := CAGrantsStop{Found: found[:n]}.Listed()
		if want := min(n, maxListed); len(shown) != want || more != n-want {
			t.Errorf("%d findings list %d and count %d more, want %d and %d", n, len(shown), more, want, n-want)
		}
	}
}

func TestManagedCAAppStopsAtTheGrantsThatOpenAPlainShellUntilTheOwnerSawThem(t *testing.T) {
	t.Parallel()
	const plainGrant = "agents:\n  bot: {key: %s}\ngrants:\n  - {who: bot, as: deploy, on: web1}\n"
	other := hostedConfirmHash("sha256:"+strings.Repeat("0", 64), []string{"another line"})
	tests := []struct {
		name    string
		plain   bool
		confirm string
		stops   bool
	}{
		{name: "no grant opens a plain shell", confirm: other},
		{name: "a plain grant and no hash", plain: true, stops: true},
		{name: "a plain grant and the hash of other lines", plain: true, confirm: other, stops: true},
		{name: "a plain grant and the hash of the stop", plain: true, confirm: "stop"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, h := managedWorld(t)
			if tc.plain {
				if err := w.moveCA(t, caMove(t)); err != nil {
					t.Fatalf("moving the CA to a server: %v", err)
				}
				if _, err := w.publishFile(t, serversChanged+fmt.Sprintf(plainGrant, keyLineOf(t))); err != nil {
					t.Fatalf("publishing the grant: %v", err)
				}
			}
			before := len(w.co.requests)
			p := w.publisher()
			p.RelayPins = pinned(t, w.co.service, h.relayLine)
			confirm := tc.confirm
			if confirm == "stop" {
				var first CAConfirmStop
				if _, err := p.ManagedCAApp(t.Context(), ""); !errors.As(err, &first) {
					t.Fatalf("the run with no hash = %v, want the CAConfirmStop whose hash the owner's yes carries", err)
				}
				confirm = first.Hash
			}
			approvals := t.TempDir()
			w.helper.set(t, signertest.StateEnv, approvals)
			head, err := p.ManagedCAApp(t.Context(), confirm)
			var stop CAConfirmStop
			if tc.stops {
				if !errors.As(err, &stop) || !errors.Is(err, ErrCAConfirm) || len(stop.Warnings) != 1 || !strings.Contains(stop.Warnings[0], `"bot" as "deploy" on "web1" opens a plain shell`) || head != nil {
					t.Fatalf("ManagedCAApp = %v, %v, want the stop for the 1 plain grant", head, err)
				}
				if got := w.co.binds.Load(); got != 0 || len(w.co.requests) != before {
					t.Errorf("%d binds and %d policies before the owner's yes, want none", got, len(w.co.requests)-before)
				}
				return
			}
			if err != nil || head == nil || len(w.co.requests)-before != 1 {
				t.Fatalf("ManagedCAApp = %v, %v with %d policies, want the new head and 1 policy", head, err, len(w.co.requests)-before)
			}
			if got, err := signertest.Approvals(approvals); err != nil || len(got) != 1 {
				t.Errorf("the owner was asked %v (%v), want the helper's 1 approval and no question at a terminal", got, err)
			}
		})
	}
}

func TestManagedCARefusesAFileThatDiffersFromTheHeadBeforeTheBind(t *testing.T) {
	t.Parallel()
	w, h := managedWorld(t)
	w.writePolicy(t, serversFile+"agents:\n  bot: {key: "+keyLineOf(t)+"}\n")
	before := len(w.co.requests)
	if err := w.managed(t, pinned(t, w.co.service, h.relayLine)); !errors.Is(err, ErrCAMoveDiffers) {
		t.Errorf("error = %v, want %v", err, ErrCAMoveDiffers)
	}
	if w.co.binds.Load() != 0 || len(w.co.requests) != before {
		t.Errorf("%d binds and %d policies, want none", w.co.binds.Load(), len(w.co.requests)-before)
	}
}

func TestManagedCARefusesAHeadWhoseAdminKeysMovedAfterTheBind(t *testing.T) {
	t.Parallel()
	w, h := managedWorld(t)
	w.bindsWith(func(req *ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
		_, err := w.tryNextPolicy(func(d *policydoc.Doc) {
			admins := []policydoc.AdminKey{{Key: keyLineOf(t), Label: "tablet", Kind: "software"}}
			for _, k := range d.AdminKeys.All() {
				admins = append(admins, k)
			}
			d.AdminKeys = policydoc.NewList(admins...)
		}, nil)
		if err != nil {
			t.Errorf("the other device's publish: %v", err)
		}
		return h.answer(t, req, nil)
	})
	before := len(w.co.requests)
	err := w.managed(t, pinned(t, w.co.service, h.relayLine))
	if !errors.Is(err, ErrCAAnchorMoved) {
		t.Errorf("error = %v, want %v", err, ErrCAAnchorMoved)
	}
	if sent := len(w.co.requests) - before; sent != 0 {
		t.Errorf("%d policies were sent by this device, want none", sent)
	}
}
