package publish

import (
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
		name  string
		list  func(t *testing.T, dw *dropWorld) (want []*commonv1.Entry)
		says  string
		stays []string
		atOne bool
	}{
		{"a record that the dropped key alone signed", func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			return []*commonv1.Entry{dw.record(t, "agent", "", dw.k)}
		}, "shows no signature by a key of the policy", []string{"agent"}, false},
		{"a record that a key of the head also signed", func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.record(t, "agent", "", dw.k, dw.read)
			return nil
		}, "", nil, false},
		{"a signature of the dropped key over other bytes, which the key did not make for this record", func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			forged := dw.record(t, "agent", "", dw.k)
			dw.co.listed = dw.co.listed[:len(dw.co.listed)-1]
			other := dw.record(t, "agent", "", dw.k)
			dw.co.listed = dw.co.listed[:len(dw.co.listed)-1]
			forged.Sigs = other.Sigs
			dw.co.listed = append(dw.co.listed, forged)
			return nil
		}, "", nil, false},
		{"a record that a key that was never dropped signed", func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			stranger, _ := ed25519Signer(t)
			dw.record(t, "agent", "", stranger)
			return nil
		}, "", nil, false},
		{"a record that the dropped key signed in the owner namespace", func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.co.listed = append(dw.co.listed, dw.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner,
				bundle.Revocation{Tenant: tenant, Role: "owner", Scope: "tenant", TS: 1, Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)})}, dw.k))
			return nil
		}, "", nil, false},
		{"a record of delegation d2 that a dropped key of d1 signed", func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.record(t, "delegated:d2", "", dw.d1a)
			return nil
		}, "", nil, false},
		{"a record of delegation d1 that its dropped key and a kept key of d2 signed", func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			return []*commonv1.Entry{dw.record(t, "delegated:d1", "", dw.d1a, dw.d2a)}
		}, "regains", []string{"delegated:d1"}, false},
		{"a record of another tenant that the dropped key signed", func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.record(t, "agent", dw.otherTenant, dw.k)
			return nil
		}, "1 records that the coordination service lists could not be judged", []string{"agent", "delegated:d1"}, false},
		{"a record that the device's clock has spent", func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.recordOf(t, "agent", names.ScopeTenant, bundle.Target{CA: dw.caLine, ID: "old", NotAfter: dw.now.Add(-90 * 24 * time.Hour).Unix()}, "", dw.k)
			return nil
		}, "", nil, false},
		{"a read key's record with an entry that counts, at an admin_threshold of 1", func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			dw.record(t, "agent", "", dw.k)
			return nil
		}, "1 records of a dropped read key were kept back, because", []string{"agent"}, true},
		{"a delegate's record with an entry that counts, at an admin_threshold of 1", func(t *testing.T, dw *dropWorld) []*commonv1.Entry {
			return []*commonv1.Entry{dw.record(t, "delegated:d1", "", dw.d1a)}
		}, "regains", []string{"delegated:d1"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			newWorld := newDropWorld
			if tc.atOne {
				newWorld = newDropWorldAt1
			}
			dw := newWorld(t)
			want := tc.list(t, dw)
			dw.drop(t)
			dw.follow(t)
			if got := len(dw.owed(t).Owed); got != 2 {
				t.Fatalf("the device owes %+v, want K and d1a", dw.owed(t))
			}
			signs := len(dw.asked(t))
			if err := dw.retire(t, "y\n"); err != nil {
				t.Fatalf("the retire: %v", err)
			}
			if got := dw.retiredIDs(t); !slices.Equal(got, idsOf(want...)) {
				t.Errorf("the retires name %v, want %v", got, idsOf(want...))
			}
			told := dw.out.String()
			if asked := strings.Contains(told, "Retire these"); asked != (len(want) > 0) || !strings.Contains(told, tc.says) {
				t.Errorf("the owner was told:\n%s\nwant %q, and a question only for a listed record", told, tc.says)
			}
			if len(want) == 0 && len(dw.signedSince(t, signs)) != 0 {
				t.Errorf("the helper was asked %v for a listing that found nothing", dw.signedSince(t, signs))
			}
			var stays []string
			for _, o := range dw.owed(t).Owed {
				stays = append(stays, o.Role)
				k, _ := o.dropped()
				if named := fmt.Sprintf("%s, dropped by policy version %d", ssh.FingerprintSHA256(k.Key), o.Version); len(want) > 0 && !strings.Contains(told, named) {
					t.Errorf("the owner was told:\n%s\nwant it to name the drop as %q", told, named)
				}
			}
			if !slices.Equal(stays, tc.stays) {
				t.Errorf("the device still owes the roles %v, want %v: a drop stays owed until a listing finds nothing for it", stays, tc.stays)
			}
		})
	}
}

func TestASecondRunAfterAStoredRetireSignsNothingAndClearsTheDrop(t *testing.T) {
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
			var all []*commonv1.Entry
			for _, scope := range tc.scopes {
				all = append(all, dw.recordOf(t, role, scope, bundle.Target{Key: keyLineOf(t)}, "", signer))
			}
			dw.drop(t)
			dw.follow(t)
			if err := dw.retire(t, "y\n"); err != nil {
				t.Fatalf("the first run: %v", err)
			}
			if got := dw.retiredIDs(t); !slices.Equal(got, idsOf(all...)) {
				t.Fatalf("the first run retired %v, want %v", got, idsOf(all...))
			}
			dw.store()
			posted, signs := len(dw.co.posted), len(dw.asked(t))
			if err := dw.retire(t, "y\n"); err != nil {
				t.Fatalf("the second run: %v", err)
			}
			if len(dw.co.posted) != posted || len(dw.signedSince(t, signs)) != 0 {
				t.Errorf("the second run posted %d records and asked the helper %v, want none: the coordinator stores the retire", len(dw.co.posted)-posted, dw.signedSince(t, signs))
			}
			if left := dw.owed(t).Owed; len(left) != 0 {
				t.Errorf("the device still owes %+v after a run that listed nothing", left)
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
	if err := dw.retire(t, "y\n", func(p *Publisher) { p.retireRecordsOverride = 1 }); err != nil {
		t.Fatalf("the run: %v", err)
	}
	if got := len(dw.co.posted); got != 1 {
		t.Fatalf("the run posted %d owner records, want 1", got)
	}
	if got := len(dw.retiredIDs(t)); got != 256 {
		t.Errorf("the owner record retires %d records, want 256", got)
	}
	if told := dw.out.String(); !strings.Contains(told, "1 more records wait for the next tilism publish") {
		t.Errorf("the owner was told:\n%s\nwant how many records wait", told)
	}
	dw.store()
	if err := dw.retire(t, "y\n", func(p *Publisher) { p.retireRecordsOverride = 1 }); err != nil {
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
	down := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		return nil, errors.New("the service is down")
	}
	tests := []struct {
		name    string
		inject  func(t *testing.T, dw *dropWorld)
		kept    int
		signing int
	}{
		{"a post that fails after the signature", func(_ *testing.T, dw *dropWorld) { dw.co.answerRecords.Store(&down) }, 1, 1},
		{"a refusal for the cap", func(_ *testing.T, dw *dropWorld) { dw.co.answerRecords.Store(&refuse) }, 0, 1},
		{"a helper that signs with another key", func(t *testing.T, dw *dropWorld) { dw.helper.set(t, signertest.FaultEnv, signertest.FaultOtherKey) }, 0, 1},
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
			if err := dw.retire(t, "y\n"); err == nil && tc.kept > 0 {
				t.Fatal("the retire reported success for a record that the service never stored")
			}
			if got := dw.owed(t).Owed; len(got) != 1 || got[0].Role != "agent" || got[0].Declined {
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

func TestAKeptRetireIsPostedByTheNextPublishWithNoNewSignature(t *testing.T) {
	t.Parallel()
	dw := newDropWorldAt1(t)
	e := dw.record(t, "delegated:d1", "", dw.d1a)
	dw.drop(t)
	dw.follow(t)
	down := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		return nil, errors.New("the service is down")
	}
	dw.co.answerRecords.Store(&down)
	_ = dw.retire(t, "y\n")
	dw.co.answerRecords.Store(nil)
	dw.co.posted = nil
	signs := len(dw.asked(t))
	dw.admin.In = strings.NewReader("")
	if err := dw.publish(t); err != nil {
		t.Fatalf("the publish: %v", err)
	}
	if got := dw.retiredIDs(t); !slices.Equal(got, idsOf(e)) {
		t.Errorf("the publish posted retires of %v, want the kept record's %v", got, idsOf(e))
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
	err := dw.retire(t, "y\n", func(p *Publisher) { p.Verifier = noVerdict{p.Verifier, bundle.NamespaceRevokeAgent} })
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
			err := dw.retire(t, "y\n")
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
	tests := []struct {
		name     string
		terminal bool
		answer   string
		owed     int
		declined bool
	}{
		{"no terminal", false, "y\n", 2, false},
		{"an answer of no", true, "n\n", 1, true},
		{"no answer", true, "", 1, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dw := newDropWorld(t)
			dw.record(t, "agent", "", dw.k)
			dw.drop(t)
			dw.follow(t)
			dw.admin.Terminal = tc.terminal
			signs := len(dw.asked(t))
			_ = dw.retire(t, tc.answer)
			if len(dw.co.posted) != 0 || len(dw.signedSince(t, signs)) != 0 {
				t.Errorf("%d records were posted and the helper was asked %v, want nothing signed", len(dw.co.posted), dw.signedSince(t, signs))
			}
			owed := dw.owed(t).Owed
			if len(owed) != tc.owed || owed[0].Role != "agent" || owed[0].Declined != tc.declined {
				t.Errorf("the device owes %+v, want %d drops with K's owed, declined %v", owed, tc.owed, tc.declined)
			}
			if tc.declined {
				dw.admin.Terminal = true
				if err := dw.retire(t, "y\n"); err != nil || len(dw.co.posted) != 0 || strings.Count(dw.out.String(), "Retire these") != 1 {
					t.Errorf("a run after a no = %v with %d records posted, want no second question", err, len(dw.co.posted))
				}
			}
		})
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
	f, err := loadOwed(w.paths.Owner)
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
	if err := dw.retire(t, "y\n"); err != nil {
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

func TestARecordKeptBackAtItsDropsThresholdStaysBackWhenALaterHeadRaisesIt(t *testing.T) {
	t.Parallel()
	for _, apart := range []bool{true, false} {
		t.Run(fmt.Sprintf("followed apart %v", apart), func(t *testing.T) {
			t.Parallel()
			dw := newDropWorldAt1(t)
			dw.record(t, "agent", "", dw.k)
			dw.drop(t)
			if apart {
				dw.follow(t)
			}
			dw.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
			dw.follow(t)
			if err := dw.retire(t, "y\n"); err != nil {
				t.Fatal(err)
			}
			if told := dw.out.String(); len(dw.co.posted) != 0 || !strings.Contains(told, "1 records of a dropped read key were kept back") {
				t.Errorf("%d records were posted and the owner was told:\n%s\nwant K's record kept back", len(dw.co.posted), told)
			}
		})
	}
}

func TestRecordsOfUnnamedServersPastTheCapAreSkippedAndCostListingsOfTheHeadOnly(t *testing.T) {
	t.Parallel()
	dw := newDropWorld(t)
	var all []*commonv1.Entry
	for i := range 5 {
		all = append(all, dw.recordOf(t, "agent", fmt.Sprintf("server:ghost%d", i), bundle.Target{Key: keyLineOf(t)}, "", dw.k))
	}
	dw.drop(t)
	dw.follow(t)
	var lists atomic.Int32
	count := func() { lists.Add(1) }
	dw.co.onList.Store(&count)
	if err := dw.retire(t, "y\n"); err != nil {
		t.Fatal(err)
	}
	hosts := dw.headDoc(t).Hosts.Len()
	if got, most := int(lists.Load()), 1+3*(2*hosts+2); got > most {
		t.Errorf("the run listed the records %d times, want at most %d for 5 records of servers that the head does not name", got, most)
	}
	if got, want := dw.retiredIDs(t), idsOf(all...)[:hosts+1]; !slices.Equal(got, want) {
		t.Errorf("the retires name %v, want the %v of the first %d servers", got, want, hosts+1)
	}
	if told := dw.out.String(); !strings.Contains(told, "3 records that the coordination service lists could not be judged") {
		t.Errorf("the owner was told:\n%s\nwant the 3 records past the cap said", told)
	}
	var stays []string
	for _, o := range dw.owed(t).Owed {
		stays = append(stays, o.Role)
	}
	if want := []string{"agent", "delegated:d1"}; !slices.Equal(stays, want) {
		t.Errorf("the device still owes the roles %v, want %v: a run that skipped a record clears no drop", stays, want)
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
		if err := dw.retire(t, "y\n"); err != nil || lists.Load() != 0 {
			t.Errorf("the run = %v after %d reads of the list, want none", err, lists.Load())
		}
		if _, err := os.Lstat(filepath.Join(dw.paths.Owner, localstate.OwedRetiresFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a run that owed nothing wrote the file: %v", err)
		}
	})
	damaged := map[string]func(dw *dropWorld) string{
		"a file that does not decode": func(*dropWorld) string { return `{"owed":[{"role":"agent","nope":1}]}` },
		"an entry with no admin_threshold, which no run makes": func(dw *dropWorld) string {
			return fmt.Sprintf(`{"owed":[{"role":"agent","key":%q,"version":9}]}`, dw.kLine)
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
			err := dw.retire(t, "y\n")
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
		{"a yes to the run and to the record", "y\ny\n", []string{"sign-record", "sign"}, 1, nil},
		{"a no to the record", "y\nn\n", []string{"sign-record"}, 0, errRetireNotConfirmed},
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
			if err := dw.retire(t, tc.answers); !errors.Is(err, tc.want) {
				t.Fatalf("the run = %v, want %v", err, tc.want)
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
