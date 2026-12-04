package publish

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestARetireListsOnlyTheRecordsThatADroppedKeyAloneSigned(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		list    func(t *testing.T, dw *dropWorld) (want []*commonv1.Entry)
		says    string
		answer  string
		shownOn []string
		admin   bool
		atOne   bool
		serve   bool
		root    bool
		kept    bool
	}{
		{name: "a record that the dropped key alone signed", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			return []*commonv1.Entry{dw.record(t, "agent", "", dw.k)}
		}, says: "regains"},
		{name: "a record that a key of the head also signed", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.record(t, "agent", "", dw.k, dw.read)
			return nil
		}, says: "was also signed by a read key of the policy, so no retire is offered for it", kept: true},
		{name: "a signature of the dropped key over other bytes, which the key did not make for this record", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			forged := dw.record(t, "agent", "", dw.k)
			dw.co.listed = dw.co.listed[:len(dw.co.listed)-1]
			other := dw.record(t, "agent", "", dw.k)
			dw.co.listed = dw.co.listed[:len(dw.co.listed)-1]
			forged.Sigs = other.Sigs
			dw.co.listed = append(dw.co.listed, forged)
			return nil
		}},
		{name: "a record that a key that was never dropped signed", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			stranger, _ := ed25519Signer(t)
			dw.record(t, "agent", "", stranger)
			return nil
		}},
		{name: "a record that the dropped read key signed in the owner namespace", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.co.listed = append(dw.co.listed, dw.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner,
				bundle.Revocation{Tenant: tenant, Role: "owner", Scope: "tenant", TS: 1, Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)})}, dw.k))
			return nil
		}},
		{name: "a record of delegation d2 that a dropped key of d1 signed", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.record(t, "delegated:d2", "", dw.d1a)
			return nil
		}},
		{name: "a record of delegation d1 that its dropped key and a kept key of d2 signed", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			return []*commonv1.Entry{dw.record(t, "delegated:d1", "", dw.d1a, dw.d2a)}
		}, says: "regains"},
		{name: "a record of another tenant that the dropped key signed", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.record(t, "agent", dw.otherTenant, dw.k)
			return nil
		}, says: "1 records that the coordination service lists could not be judged"},
		{name: "a record that the device's clock has spent", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.recordOf(t, "agent", names.ScopeTenant, bundle.Target{CA: dw.caLine, ID: "old", NotAfter: dw.now.Add(-90 * 24 * time.Hour).Unix()}, "", dw.k)
			return nil
		}},
		{name: "a read key's record with an entry that counts, at an admin_threshold of 1", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			return []*commonv1.Entry{dw.record(t, "agent", "", dw.k)}
		}, says: "regains", atOne: true},
		{name: "an owner record that only the dropped admin key signed", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			return []*commonv1.Entry{dw.ownerRecord(t, nil, dw.lost)}
		}, says: "(owner record) regains", admin: true},
		{name: "an owner record of the dropped admin key that holds a retire", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.ownerRecord(t, []string{bundle.RecordID(dw.record(t, "agent", "", dw.read).GetObject())}, dw.lost)
			return nil
		}, says: "you give the access back by issuing it again", admin: true},
		{name: "a tenant record that a retire of db1's scope names, which is taken on web1 alone", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			target := dw.record(t, "agent", "", dw.k)
			dw.co.listed = append(dw.co.listed, dw.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner,
				bundle.Revocation{Tenant: tenant, Role: "owner", Scope: "server:db1", TS: 1, Retire: bundle.NewList(bundle.RecordID(target.GetObject()))}, dw.phone))
			return nil
		}, says: "regains every login it gives on " + botServer + ", every server enrolled later", answer: "n\n", shownOn: []string{botServer}, atOne: true, serve: true},
		{name: "an entry that an owner record of the head keeps on web1, which is not headlined there", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			return []*commonv1.Entry{dw.keptBy(t, "server:"+botServer, "")}
		}, says: "regains every login it gives on db1, every server enrolled later", atOne: true, serve: true},
		{name: "an entry that a tenant owner record keeps, which a retire of db1's scope ends on db1, headlined there", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			return []*commonv1.Entry{dw.keptBy(t, names.ScopeTenant, "server:db1")}
		}, says: "regains every login it gives on db1, every server enrolled later", atOne: true, serve: true},
		{name: "an entry that an owner record keeps on a server whose document the tool lacks, headlined there", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			return []*commonv1.Entry{dw.keptBy(t, "server:"+botServer, "")}
		}, says: "regains every login it gives on every server of the tenant", atOne: true},
		{name: "an owner record's entry for db1's root account, which only db1's document makes admin access, not headlined there", list: func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			rev := bundle.Revocation{Tenant: tenant, Role: "owner", Scope: names.ScopeTenant, TS: 1, Add: bundle.NewList(bundle.Target{CA: dw.caLine, Principal: "rescue@db1"})}
			e := dw.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, dw.lost)
			dw.co.listed = append(dw.co.listed, e)
			return []*commonv1.Entry{e}
		}, says: " on " + botServer + ", every server enrolled later", admin: true, atOne: true, serve: true, root: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			newWorld := newDropWorld
			if tc.atOne {
				newWorld = newDropWorldAt1
			}
			dw := newWorld(t)
			if tc.admin {
				dw.addAdmin(t)
			}
			if tc.serve {
				var db1 policydoc.Host
				if tc.root {
					db1.RootAccount = "rescue"
				}
				dw.phonePublishes(t, func(d *policydoc.Doc) {
					d.Hosts = entries(t, policydoc.Entry[policydoc.Host]{Name: "db1", Value: db1}, policydoc.Entry[policydoc.Host]{Name: botServer})
				})
				dw.follow(t)
			}
			want := tc.list(t, dw)
			dw.drop(t)
			dw.follow(t)
			if tc.serve {
				dw.serveHead(t)
			}
			if got, drops := len(dw.owed(t).Owed), 2+boolInt(tc.admin); got != drops {
				t.Fatalf("the device owes %+v, want %d drops", dw.owed(t), drops)
			}
			signs := len(dw.asked(t))
			if err := dw.retire(t, cmp.Or(tc.answer, "a\n")); err != nil {
				t.Fatalf("the review: %v", err)
			}
			if got := dw.retiredIDs(t); !slices.Equal(got, idsOf(want...)) {
				t.Errorf("the retires name %v, want %v", got, idsOf(want...))
			}
			if tc.kept && !keptHolds(t, dw.paths.Owner, dw.co.listed[len(dw.co.listed)-1]) {
				t.Error("the record that the review's pass listed is not in the kept set")
			}
			told := dw.out.String()
			if asked := strings.Contains(told, "Retire all"); asked != (len(want) > 0 || tc.shownOn != nil) || !strings.Contains(told, tc.says) {
				t.Errorf("the owner was told:\n%s\nwant %q, and a question only for an offered record", told, tc.says)
			}
			if len(want) == 0 && len(dw.signedSince(t, signs)) != 0 {
				t.Errorf("the helper was asked %v for a review that offered nothing it retired", dw.signedSince(t, signs))
			}
			if tc.shownOn != nil {
				if shown := dw.owed(t).Shown; len(shown) != 1 || !slices.Equal(shown[0].Servers, tc.shownOn) {
					t.Errorf("the record is shown on %+v, want on %v alone", shown, tc.shownOn)
				}
			}
		})
	}
}

func TestASecondRunAfterAStoredRetireSignsNothing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		threshold int
		scopes    []string
	}{{1, []string{"tenant"}}, {2, []string{"tenant"}}, {2, []string{"tenant", "server:gone", "server:web1", "server:web2"}}}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("admin_threshold %d, scopes %v", tc.threshold, tc.scopes), func(t *testing.T) {
			t.Parallel()
			dw := newDropWorldAt1(t)
			role, signer := "delegated:d1", dw.d1a
			if tc.threshold == 2 {
				dw.requireTwo(t)
				role, signer = "agent", dw.k
			}
			dw.nextPolicy(t, func(d *policydoc.Doc) {
				d.Hosts = entries(t, policydoc.Entry[policydoc.Host]{Name: botServer}, policydoc.Entry[policydoc.Host]{Name: "web2"})
			}, dw.cosigned)
			dw.follow(t)
			var taken []*commonv1.Entry
			for _, scope := range tc.scopes {
				e := dw.recordOf(t, role, scope, bundle.Target{Key: keyLineOf(t)}, "", signer)
				if scope != "server:gone" {
					taken = append(taken, e)
				}
			}
			dw.drop(t)
			dw.follow(t)
			dw.serveHead(t)
			if err := dw.retire(t, "a\n"); err != nil {
				t.Fatalf("the first run: %v", err)
			}
			if got := dw.retiredIDs(t); !slices.Equal(got, idsOf(taken...)) {
				t.Fatalf("the first run retired %v, want %v", got, idsOf(taken...))
			}
			dw.store()
			posted, signs := len(dw.co.posted), len(dw.asked(t))
			if err := dw.retire(t, "a\n"); err != nil {
				t.Fatalf("the second run: %v", err)
			}
			if len(dw.co.posted) != posted || len(dw.signedSince(t, signs)) != 0 {
				t.Errorf("the second run posted %d records and asked the helper %v, want none: the coordinator stores the retire", len(dw.co.posted)-posted, dw.signedSince(t, signs))
			}
		})
	}
}

func TestARunPastItsCapRetiresTheCapAndSaysHowManyWait(t *testing.T) {
	t.Parallel()
	dw := newDropWorld(t)
	var all []*commonv1.Entry
	for range 257 {
		all = append(all, dw.record(t, "agent", "", dw.k))
	}
	dw.drop(t)
	dw.follow(t)
	dw.serveHead(t)
	capAt1 := func(p *Publisher) { p.retireRecordsOverride = 1 }
	offer, err := dw.reviewJSON(t, ReviewAnswer{}, capAt1)
	if err != nil || offer.Offer == nil {
		t.Fatalf("the first run = %+v, %v, want an offer", offer, err)
	}
	doc, err := dw.reviewJSON(t, ReviewAnswer{Offer: *offer.Offer, Retire: []string{"all"}}, capAt1)
	if err != nil {
		t.Fatalf("the run: %v", err)
	}
	if got := len(dw.co.posted); got != 1 {
		t.Fatalf("the run posted %d owner records, want 1", got)
	}
	if got := len(dw.retiredIDs(t)); got != 256 {
		t.Errorf("the owner record retires %d records, want 256", got)
	}
	if doc.Waiting != 1 || !slices.Equal(doc.WaitingFor, []string{waitChoice}) || len(dw.owed(t).Shown) != len(all) {
		t.Errorf("the run's document = %+v and %d records are shown, want 1 waiting for the choice and all %d shown", doc, len(dw.owed(t).Shown), len(all))
	}
	if told := dw.out.String(); !strings.Contains(told, "1 more records wait for the next tilism key review") {
		t.Errorf("the owner was told:\n%s\nwant how many records wait", told)
	}
	dw.store()
	if err := dw.retire(t, "a\n", capAt1); err != nil {
		t.Fatalf("the second run: %v", err)
	}
	if got := dw.retiredIDs(t); !slices.Equal(got, idsOf(all...)) {
		t.Errorf("the 2 runs retire %d records, want the 257 that were listed, each once", len(got))
	}
}

func TestARetireThatTheCoordinatorDoesNotStoreLeavesTheDropOwed(t *testing.T) {
	t.Parallel()
	refuse := func(entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		full := ownerv1.Refusal_REFUSAL_CAP
		return &ownerv1.OwnerServicePostRecordsResponse{Results: []*ownerv1.RecordResult{{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &full}}}, nil
	}
	tests := []struct {
		name    string
		inject  func(t *testing.T, dw *dropWorld)
		kept    int
		signing int
		stop    string
	}{
		{"a follow whose walk fails", func(t *testing.T, dw *dropWorld) {
			dw.co.getPolicyFailsAt.Store(dw.nextPolicy(t, func(*policydoc.Doc) {}, dw.cosigned).Version)
		}, 0, 0, stopService},
		{"a list that fails", func(_ *testing.T, dw *dropWorld) { dw.co.listFails.Store(true) }, 0, 0, stopService},
		{"a post that fails after the signature", func(_ *testing.T, dw *dropWorld) { dw.co.answerRecords.Store(&serviceDown) }, 1, 1, stopService},
		{"a refusal for the cap", func(_ *testing.T, dw *dropWorld) { dw.co.answerRecords.Store(&refuse) }, 0, 1, stopService},
		{"a helper that signs with another key", func(t *testing.T, dw *dropWorld) { dw.helper.set(t, signertest.FaultEnv, signertest.FaultOtherKey) }, 0, 1, stopOther},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dw := newDropWorld(t)
			dw.record(t, "agent", "", dw.k)
			dw.drop(t)
			dw.follow(t)
			tc.inject(t, dw)
			signs := len(dw.asked(t))
			err := dw.retire(t, "a\n")
			if err == nil {
				t.Fatal("the retire reported success for a record that the service never stored")
			}
			if got := stopOf(err); got != tc.stop {
				t.Errorf("the stop of %v is %q, want %q", err, got, tc.stop)
			}
			if got := dw.owed(t).Owed; !slices.ContainsFunc(got, func(o owedDrop) bool { return o.Role == "agent" }) {
				t.Errorf("the device owes %+v, want the drop of K still owed", got)
			}
			if got := len(dw.unposted(t)); got != tc.kept {
				t.Errorf("%d records are held unposted, want %d", got, tc.kept)
			}
			if got := len(dw.signedSince(t, signs)); got != tc.signing {
				t.Errorf("the helper was asked %d times, want %d", got, tc.signing)
			}
		})
	}
}

func TestASignedRetireIsPostedAgainAndNeverSignedAgain(t *testing.T) {
	t.Parallel()
	dw := newDropWorldAt1(t)
	e := dw.record(t, "delegated:d1", "", dw.d1a)
	dw.drop(t)
	dw.follow(t)
	dw.co.answerRecords.Store(&serviceDown)
	_ = dw.retire(t, "a\n")
	signs := len(dw.asked(t))
	_ = dw.retire(t, "a\n")
	if got := dw.signedSince(t, signs); slices.Contains(got, "sign-record") || len(dw.unposted(t)) != 1 {
		t.Errorf("a review while the retire is unposted asked the helper %v and holds %d records, want no new signature and the 1 held", got, len(dw.unposted(t)))
	}
	dw.co.answerRecords.Store(nil)
	dw.co.posted = nil
	if err := dw.retire(t, ""); err != nil {
		t.Fatalf("the review: %v", err)
	}
	if got := dw.retiredIDs(t); !slices.Equal(got, idsOf(e)) {
		t.Errorf("the review posted retires of %v, want the kept record's %v", got, idsOf(e))
	}
	if got := dw.signedSince(t, signs); slices.Contains(got, "sign-record") {
		t.Errorf("the helper was asked %v, want no new signature of the kept retire", got)
	}
}

type noVerdict struct {
	sigdoc.Verifier
	namespace string
}

func (v noVerdict) VerifyAll(ctx context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error) {
	if namespace == v.namespace {
		return sshsig.Verified{}, fmt.Errorf("%w: no ssh-keygen", sshsig.ErrCannotVerify)
	}
	return v.Verifier.VerifyAll(ctx, keys, namespace, msg, armored, need)
}

func TestARetireWhoseSignaturesCannotBeCheckedSignsNothingAndKeepsTheDrop(t *testing.T) {
	t.Parallel()
	dw := newDropWorld(t)
	dw.record(t, "agent", "", dw.k)
	dw.drop(t)
	dw.follow(t)
	signs := len(dw.asked(t))
	err := dw.retire(t, "a\n", func(p *Publisher) { p.Verifier = noVerdict{p.Verifier, bundle.NamespaceRevokeAgent} })
	if !errors.Is(err, sshsig.ErrCannotVerify) || !strings.Contains(err.Error(), "so nothing was retired") {
		t.Fatalf("the run = %v, want it to stop with %v and say that nothing was retired", err, sshsig.ErrCannotVerify)
	}
	if len(dw.co.posted) != 0 || len(dw.signedSince(t, signs)) != 0 || len(dw.owed(t).Owed) != 2 {
		t.Errorf("the run posted %d records, asked the helper %v and left %+v owed, want nothing signed and both drops owed", len(dw.co.posted), dw.signedSince(t, signs), dw.owed(t).Owed)
	}
}

func TestAServiceWhoseListCannotBeTrustedStopsTheRunAndKeepsTheDrop(t *testing.T) {
	t.Parallel()
	faults := map[string]struct {
		fault func(t *testing.T, dw *dropWorld)
		says  string
	}{
		"a page served again":  {func(_ *testing.T, dw *dropWorld) { dw.co.repeats.Store(true) }, "not above the last record before it"},
		"a page that descends": {func(_ *testing.T, dw *dropWorld) { dw.co.descends.Store(true) }, "not above the last record before it"},
	}
	for name, tc := range faults {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dw := newDropWorld(t)
			dw.record(t, "agent", "", dw.k)
			dw.record(t, "agent", "", dw.k)
			dw.drop(t)
			dw.follow(t)
			tc.fault(t, dw)
			signs := len(dw.asked(t))
			err := dw.retire(t, "a\n")
			if err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("the run = %v, want an error that says %q", err, tc.says)
			}
			if len(dw.co.posted) != 0 || len(dw.signedSince(t, signs)) != 0 || len(dw.owed(t).Owed) != 2 {
				t.Errorf("the run posted %d records, asked the helper %v and left %+v owed, want nothing signed and both drops owed", len(dw.co.posted), dw.signedSince(t, signs), dw.owed(t).Owed)
			}
		})
	}
}

func TestAFollowThatCannotOweTheDropsLeavesTheStateBehindAndTheNextRunStillOwesThem(t *testing.T) {
	t.Parallel()
	dw := newDropWorld(t)
	dw.drop(t)
	recorded := dw.state(t).Head.Version
	owedFile := filepath.Join(dw.paths.Owner, localstate.OwedRetiresFile)
	if err := os.WriteFile(owedFile, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := dw.tryFollow(t)
	if err == nil || !strings.Contains(err.Error(), localstate.OwedRetiresFile) || !strings.Contains(err.Error(), "nothing was signed") {
		t.Fatalf("the follow = %v, want an error that names %s and says that nothing was signed", err, localstate.OwedRetiresFile)
	}
	if got := dw.state(t).Head.Version; got != recorded {
		t.Fatalf("the state follows version %d after a follow that failed, want it left at %d", got, recorded)
	}
	if err := os.Remove(owedFile); err != nil {
		t.Fatal(err)
	}
	dw.follow(t)
	if got := dw.owed(t).Owed; len(got) != 2 {
		t.Errorf("the device owes %+v after the next run, want K and d1a", got)
	}
}

func TestAServiceThatServesTheRecordedVersionOtherwiseLaterCannotEraseTheDrops(t *testing.T) {
	t.Parallel()
	dw := newDropWorld(t)
	dw.drop(t)
	recorded := dw.state(t).Head.Version
	var fetches atomic.Int32
	forkLater := func(version uint64) {
		if version == recorded && fetches.Add(1) == 2 {
			dw.co.mu.Lock()
			defer dw.co.mu.Unlock()
			dw.co.stored[recorded] = dw.co.stored[recorded-1]
		}
	}
	dw.co.onGetPolicy.Store(&forkLater)
	if err := dw.tryFollow(t); err == nil && len(dw.owed(t).Owed) != 2 {
		t.Errorf("the follow passed and the device owes %+v, want K and d1a", dw.owed(t).Owed)
	}
}

func TestNoRetireIsSignedWithoutTheOwnersYes(t *testing.T) {
	t.Parallel()
	offerOf := func(t *testing.T, dw *dropWorld) *ReviewDoc {
		t.Helper()
		doc, err := dw.reviewJSON(t, ReviewAnswer{})
		if err != nil || doc.Offer == nil {
			t.Fatalf("the first run = %+v, %v, want an offer", doc, err)
		}
		return doc
	}
	tests := []struct {
		name   string
		run    func(t *testing.T, dw *dropWorld)
		posted int
	}{
		{name: "a --retire of 1 ID of the offer", run: func(t *testing.T, dw *dropWorld) {
			dw.record(t, "agent", "", dw.k)
			before := offerOf(t, dw)
			id := before.Records[0].ID
			after, err := dw.reviewJSON(t, ReviewAnswer{Offer: *before.Offer, Retire: []string{id}})
			if err != nil || after.Offer != nil || len(after.Records) != 1 || after.Records[0].ID == id || !slices.Equal(after.WaitingFor, []string{waitHosts}) {
				t.Errorf("the answer = %+v, %v, want the other record alone in records, no offer, and waiting for the hosts", after, err)
			}
			if got := dw.retiredIDs(t); !slices.Equal(got, []string{id}) {
				t.Errorf("the retire names %v, want %s alone", got, id)
			}
		}, posted: 1},
		{name: "a --retire of an ID outside the offer", run: func(t *testing.T, dw *dropWorld) {
			before := offerOf(t, dw)
			after, err := dw.reviewJSON(t, ReviewAnswer{Offer: *before.Offer, Retire: []string{"sha256:" + strings.Repeat("0", 64)}})
			if err == nil || after == nil || after.Stop == nil || *after.Stop != stopOther {
				t.Errorf("the answer = %+v, %v, want the other stop", after, err)
			}
		}},
		{name: "no terminal", run: func(t *testing.T, dw *dropWorld) {
			dw.admin.Terminal = false
			_ = dw.retire(t, "a\n")
		}},
		{name: "a publish with no terminal", run: func(t *testing.T, dw *dropWorld) {
			dw.admin.Terminal = false
			dw.endOfPublish(t, "a\n", nil)
			if told := dw.out.String(); !strings.Contains(told, "Run tilism key review") {
				t.Errorf("the owner was told %q, want the line that names tilism key review", told)
			}
		}},
		{name: "an answer of no", run: func(t *testing.T, dw *dropWorld) { _ = dw.retire(t, "n\n") }},
		{name: "key review --json with no --offer", run: func(t *testing.T, dw *dropWorld) {
			if _, err := dw.reviewJSON(t, ReviewAnswer{}); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "an --offer of an earlier document after a new record arrived", run: func(t *testing.T, dw *dropWorld) {
			before := offerOf(t, dw)
			dw.record(t, "agent", "", dw.k)
			after, err := dw.reviewJSON(t, ReviewAnswer{Offer: *before.Offer, Retire: []string{"all"}})
			if err != nil || after.Offer == nil || *after.Offer == *before.Offer || !slices.Equal(after.WaitingFor, []string{waitChoice}) {
				t.Errorf("the answer to the earlier offer = %+v, %v, want the new offer, waiting for the choice", after, err)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dw := newDropWorld(t)
			dw.record(t, "agent", "", dw.k)
			dw.drop(t)
			dw.follow(t)
			signs := len(dw.asked(t))
			tc.run(t, dw)
			if len(dw.co.posted) != tc.posted || tc.posted == 0 && len(dw.signedSince(t, signs)) != 0 {
				t.Errorf("%d records were posted and the helper was asked %v, want %d posted and nothing signed without a yes", len(dw.co.posted), dw.signedSince(t, signs), tc.posted)
			}
			if owed := dw.owed(t).Owed; len(owed) != 2 {
				t.Errorf("the device owes %+v, want both drops still owed", owed)
			}
		})
	}
}

func TestAReviewStaysOpenUntilTheHostReportsADocumentWithoutTheKey(t *testing.T) {
	t.Parallel()
	t.Run("an empty pass while web1 has not reported", func(t *testing.T) {
		t.Parallel()
		dw := newDropWorld(t)
		dw.drop(t)
		dw.follow(t)
		if err := dw.retire(t, ""); err != nil || len(dw.owed(t).Owed) != 2 || dw.waits(t) {
			t.Fatalf("the review = %v and the device owes %+v, want both drops owed while web1 has not reported, and no restore item for hosts alone", err, dw.owed(t).Owed)
		}
		dw.serveHead(t)
		if err := dw.retire(t, ""); err != nil || len(dw.owed(t).Owed) != 0 {
			t.Errorf("the review = %v and the device owes %+v once web1 reports the head, want nothing", err, dw.owed(t).Owed)
		}
	})
	t.Run("a done review whose final pass offers a record and takes no answer", func(t *testing.T) {
		t.Parallel()
		dw := newDropWorld(t)
		dw.record(t, "agent", "", dw.k)
		dw.drop(t)
		dw.follow(t)
		dw.serveHead(t)
		if !dw.waits(t) {
			t.Error("the restore item's test says that the review waits for nothing, want the choice of the offered record")
		}
		doc, err := dw.reviewJSON(t, ReviewAnswer{})
		if err != nil || len(doc.Reviews) != 0 || len(dw.owed(t).Owed) != 2 {
			t.Errorf("the review = %+v, %v and the device owes %+v, want no review open and both drops owed", doc, err, dw.owed(t).Owed)
		}
	})
	t.Run("a done review whose signed retire waits to post", func(t *testing.T) {
		t.Parallel()
		dw := newDropWorld(t)
		dw.record(t, "agent", "", dw.k)
		dw.drop(t)
		dw.follow(t)
		dw.serveHead(t)
		dw.co.answerRecords.Store(&serviceDown)
		_ = dw.retire(t, "a\n")
		doc, err := dw.reviewJSON(t, ReviewAnswer{})
		if err != nil || !slices.Equal(doc.WaitingFor, []string{waitPosting}) || len(dw.owed(t).Owed) != 2 {
			t.Errorf("the review = %+v, %v and the device owes %+v, want it waiting to post and both drops owed", doc, err, dw.owed(t).Owed)
		}
	})
}

func TestAShownRecordComesBackOnlyInTheEarlierLine(t *testing.T) {
	t.Parallel()
	for _, overCap := range []bool{false, true} {
		t.Run(fmt.Sprintf("past the cap %v", overCap), func(t *testing.T) {
			t.Parallel()
			dw := newDropWorld(t)
			dw.record(t, "agent", "", dw.k)
			dw.drop(t)
			dw.follow(t)
			var lowered func(*Publisher)
			if info, err := os.Stat(filepath.Join(dw.paths.Owner, localstate.OwedRetiresFile)); err != nil {
				t.Fatal(err)
			} else if overCap {
				lowered = func(p *Publisher) { p.owedFileOverride = int(info.Size()) + 16 }
			} else {
				lowered = func(*Publisher) {}
			}
			if err := dw.retire(t, "n\n", lowered); err != nil {
				t.Fatal(err)
			}
			dw.endOfPublish(t, "n\n", nil, lowered)
			told := dw.out.String()
			if asked := strings.Count(told, "Retire all"); asked != 1+boolInt(overCap) || len(dw.co.posted) != 0 {
				t.Errorf("the owner was asked %d times and %d records were posted, told:\n%s\nwant %d questions and nothing posted", asked, len(dw.co.posted), told, 1+boolInt(overCap))
			}
			if !overCap && !strings.Contains(told, "Run tilism key review to retire them") {
				t.Errorf("the owner was told:\n%s\nwant the earlier line that names tilism key review", told)
			}
		})
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestTheChangesApprovalRetiresOnlyRecordsWhoseActingEntriesWereCarriedOrDropped(t *testing.T) {
	t.Parallel()
	dw := newDropWorld(t)
	carried, left := dw.record(t, "agent", "", dw.k), dw.record(t, "agent", "", dw.k)
	dw.drop(t)
	dw.follow(t)
	acted := func(rec *commonv1.Entry, isCarried bool) bundle.DroppedRecord {
		return bundle.DroppedRecord{ID: bundle.RecordID(rec.GetObject()), Role: "agent", Entries: []bundle.EntryVerdict{
			{Verdict: bundle.Verdict{ActedOn: []string{botServer}, Carried: isCarried}, Counts: true},
		}}
	}
	c := &carry{plan: bundle.Plan{Records: []bundle.DroppedRecord{acted(carried, true), acted(left, false)}}}
	dw.endOfPublish(t, "", approvedByChange(c))
	if got := dw.retiredIDs(t); !slices.Equal(got, idsOf(carried)) {
		t.Errorf("the review retired %v, want only the carried record %v", got, idsOf(carried))
	}
	if told := dw.out.String(); !strings.Contains(told, "Retire all 1 records?") {
		t.Errorf("the owner was told:\n%s\nwant the record whose acting entry was not carried offered", told)
	}
}

func TestEachPlaceThatRecordsAHeadOwesTheKeysThatItDrops(t *testing.T) {
	t.Parallel()
	t.Run("this device's own publish", func(t *testing.T) {
		t.Parallel()
		w := newRevokeWorld(t)
		w.record(t, "delegated:ci", w.ci)
		_, newLine := ed25519Signer(t)
		w.writePolicy(t, strings.Replace(w.original, w.ciLine, newLine, 1))
		w.admin.In = strings.NewReader("y\n")
		if err := w.publish(t); err != nil {
			t.Fatalf("the publish: %v", err)
		}
		got := w.owedFile(t)
		if len(got) != 1 || got[0].Role != "delegated:ci" || got[0].Key != w.ciLine {
			t.Errorf("the device owes %+v, want the key of delegation ci that its own publish dropped", got)
		}
	})
	t.Run("a head that another device published", func(t *testing.T) {
		t.Parallel()
		dw := newDropWorld(t)
		dw.drop(t)
		dw.follow(t)
		var owed []string
		for _, o := range dw.owed(t).Owed {
			owed = append(owed, o.Role+" "+o.Key)
		}
		if want := []string{"agent " + dw.kLine, "delegated:d1 " + dw.d1aLine}; !slices.Equal(owed, want) {
			t.Errorf("the device owes %v, want %v", owed, want)
		}
	})
	t.Run("a head whose line of the key holds a comment", func(t *testing.T) {
		t.Parallel()
		k, line := ed25519Signer(t)
		head := policydoc.Doc{ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: line + " me@phone.example.test", Device: "phone"})}
		owed := owedRetires{}.withDrops(policydoc.DroppedSigningKeys(head, policydoc.Doc{}), head, policydoc.Doc{Version: 2}).Owed
		if len(owed) != 1 || owed[0].Key != lineOf(k.PublicKey()) || owed[0].Label != "phone" {
			t.Errorf("the device owes %+v, want the read key labelled phone, the device that the head names it by", owed)
		}
	})
	t.Run("a head that drops no such key", func(t *testing.T) {
		t.Parallel()
		dw := newDropWorld(t)
		dw.follow(t)
		if got := dw.owed(t).Owed; len(got) != 0 {
			t.Errorf("the device owes %+v after a head that drops nothing", got)
		}
	})
}

func (w *revokeWorld) owedFile(t *testing.T) []owedDrop {
	t.Helper()
	f, err := loadOwed(w.paths.Owner, maxOwedFile)
	if err != nil {
		t.Fatal(err)
	}
	return f.Owed
}

func (w *revokeWorld) record(t *testing.T, role string, signer ssh.Signer) *commonv1.Entry {
	t.Helper()
	dw := &dropWorld{revokeWorld: w}
	return dw.record(t, role, "", signer)
}

func TestAKeyThatALaterHeadAddsBackIsNoLongerOwed(t *testing.T) {
	t.Parallel()
	dw := newDropWorld(t)
	dw.record(t, "agent", "", dw.k)
	dw.drop(t)
	dw.follow(t)
	dw.nextPolicy(t, func(d *policydoc.Doc) {
		other := otherDevice(t, *d)
		other.Key = dw.kLine
		d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...)
	}, dw.cosigned)
	dw.follow(t)
	if err := dw.retire(t, "a\n"); err != nil {
		t.Fatal(err)
	}
	for _, o := range dw.owed(t).Owed {
		if o.Role == "agent" {
			t.Errorf("the device still owes %+v, want K's drop cleared by the head that added it back", o)
		}
	}
	if len(dw.co.posted) != 0 {
		t.Errorf("%d records were posted, want none for a key that the head holds again", len(dw.co.posted))
	}
}

func TestAReviewReadsTheListAtMostTwice(t *testing.T) {
	t.Parallel()
	dw := newDropWorldAt1(t)
	dw.phonePublishes(t, func(d *policydoc.Doc) {
		d.Hosts = entries(t, policydoc.Entry[policydoc.Host]{Name: botServer}, policydoc.Entry[policydoc.Host]{Name: "web2"}, policydoc.Entry[policydoc.Host]{Name: "web3"})
	})
	dw.follow(t)
	var all []*commonv1.Entry
	for _, server := range []string{botServer, "web2", "web3"} {
		all = append(all, dw.recordOf(t, "agent", "server:"+server, bundle.Target{Key: keyLineOf(t)}, "", dw.k))
	}
	dw.drop(t)
	dw.follow(t)
	dw.serveHead(t)
	var lists atomic.Int32
	count := func() { lists.Add(1) }
	dw.co.onList.Store(&count)
	if err := dw.retire(t, "a\n"); err != nil {
		t.Fatal(err)
	}
	if got := lists.Load(); got > 2 {
		t.Errorf("the run listed the records %d times, want at most 2 at 3 servers", got)
	}
	if got := dw.retiredIDs(t); !slices.Equal(got, idsOf(all...)) {
		t.Errorf("the retires name %v, want the records of the 3 servers %v", got, idsOf(all...))
	}
}

func TestADeviceThatOwesNothingReadsNoListAndADamagedFileRetiresNothing(t *testing.T) {
	t.Parallel()
	t.Run("no file", func(t *testing.T) {
		t.Parallel()
		dw := newDropWorld(t)
		var lists atomic.Int32
		count := func() { lists.Add(1) }
		dw.co.onList.Store(&count)
		if err := dw.retire(t, "a\n"); err != nil || lists.Load() != 0 {
			t.Errorf("the run = %v after %d reads of the list, want none", err, lists.Load())
		}
		if _, err := os.Lstat(filepath.Join(dw.paths.Owner, localstate.OwedRetiresFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a run that owed nothing wrote the file: %v", err)
		}
	})
	damaged := map[string]func(dw *dropWorld) string{
		"a file that does not decode": func(*dropWorld) string { return `{"owed":[{"role":"agent","nope":1}]}` },
		"a file of an earlier build, which names an admin_threshold": func(dw *dropWorld) string {
			return fmt.Sprintf(`{"owed":[{"role":"agent","key":%q,"version":9,"admin_threshold":1}]}`, dw.kLine)
		},
	}
	for name, file := range damaged {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dw := newDropWorld(t)
			dw.record(t, "agent", "", dw.k)
			if err := os.WriteFile(filepath.Join(dw.paths.Owner, localstate.OwedRetiresFile), []byte(file(dw)), 0o600); err != nil {
				t.Fatal(err)
			}
			err := dw.retire(t, "a\n")
			if err == nil || !strings.Contains(err.Error(), localstate.OwedRetiresFile) || len(dw.co.posted) != 0 {
				t.Errorf("the run = %v with %d records posted, want an error that names %s and nothing retired", err, len(dw.co.posted), localstate.OwedRetiresFile)
			}
		})
	}
}

func TestAHelperWithoutSignRecordGetsTheRetireShownAndSignedOnlyOnAYes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		answers string
		asked   []string
		posted  int
		want    error
	}{
		{"a yes to the run and to the record", "a\ny\n", []string{"sign-record", "sign"}, 1, nil},
		{"a no to the record", "a\nn\n", []string{"sign-record"}, 0, errRetireNotConfirmed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dw := newDropWorld(t)
			dw.helper.set(t, signertest.FaultEnv, signertest.FaultNoRecord)
			dw.record(t, "agent", "", dw.k)
			dw.drop(t)
			dw.follow(t)
			signs := len(dw.asked(t))
			err := dw.retire(t, tc.answers)
			if !errors.Is(err, tc.want) {
				t.Fatalf("the run = %v, want %v", err, tc.want)
			}
			if err != nil && stopOf(err) != stopDeclined {
				t.Errorf("the stop of %v is %q, want %q (rule 10)", err, stopOf(err), stopDeclined)
			}
			if got := dw.signedSince(t, signs); !slices.Equal(got, tc.asked) {
				t.Errorf("the helper was asked %v, want %v", got, tc.asked)
			}
			if len(dw.co.posted) != tc.posted || strings.Count(dw.out.String(), "Sign this retire?") != 1 || strings.Count(dw.out.String(), "regains") < 2 {
				t.Errorf("%d records were posted and the owner was told:\n%s\nwant %d records, the description in the run and again before the signature, and 1 question for the record", len(dw.co.posted), dw.out, tc.posted)
			}
		})
	}
}
