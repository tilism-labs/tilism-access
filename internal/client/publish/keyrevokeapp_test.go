package publish

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/recovery"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (w *keyWorld) removal(t *testing.T, fn func(*Removal) error) error {
	t.Helper()
	return w.admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		m, err := w.publisher().OpenRemoval(t.Context(), paths, s)
		if err != nil {
			return err
		}
		return fn(m)
	})
}

func (w *keyWorld) build(t *testing.T, p Publisher) RemovalDrops {
	t.Helper()
	var built RemovalDrops
	if err := w.admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		m, err := p.OpenRemoval(t.Context(), paths, s)
		if err != nil {
			return err
		}
		built, err = m.Build(t.Context(), "phone", w.phoneLine, false)
		return err
	}); err != nil {
		t.Fatalf("the build of the drops: %v", err)
	}
	return built
}

func (w *keyWorld) confirm(t *testing.T, built RemovalDrops) error {
	t.Helper()
	return w.removal(t, func(m *Removal) error { return m.Confirm(t.Context(), "phone", built.Policy) })
}

func (w *keyWorld) servesBases(t *testing.T) {
	t.Helper()
	f, findings := policy.Decode([]byte(w.original))
	if len(findings) != 0 {
		t.Fatalf("policy.yaml decodes with %v", findings)
	}
	docs, findings := policy.CompileGrants(f, w.headDoc(t), nil)
	if len(findings) != 0 || len(docs) != 1 {
		t.Fatalf("the head compiles to %d grants documents with %v, want web1's", len(docs), findings)
	}
	sig, err := sshsig.Sign(w.phone, bundle.NamespaceGrants, docs[0].Raw)
	if err != nil {
		t.Fatal(err)
	}
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	if w.co.chains == nil {
		w.co.chains = map[string][]*commonv1.Entry{}
	}
	w.co.chains[docs[0].Server] = append(w.co.chains[docs[0].Server], &commonv1.Entry{Object: docs[0].Raw, Sigs: [][]byte{sig}})
}

func (w *keyWorld) phoneRecord(t *testing.T) {
	t.Helper()
	dw := &dropWorld{revokeWorld: w.revokeWorld}
	rev := bundle.Revocation{Tenant: tenant, Role: "owner", Scope: "tenant", TS: uint64(w.now.Unix()), Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)})} //nolint:gosec // G115: the clock is after 1970
	e := dw.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, w.phone)
	w.co.mu.Lock()
	w.co.listed = append(w.co.listed, e)
	w.co.mu.Unlock()
}

func (w *keyWorld) keepsPhoneKeyDoc(t *testing.T, notNewer bool) []byte {
	t.Helper()
	report, _ := ed25519Signer(t)
	payload, err := hostcert.NewKeyDoc(tenant, botServer, report.PublicKey(), w.now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(w.phone, hostreport.NamespaceHostKey, payload)
	if err != nil {
		t.Fatal(err)
	}
	head := w.headDoc(t)
	w.setState(t, func(s *keys.State) {
		s.KeepHostKeyDoc(botServer, &hosts.KeptKeyDoc{Doc: string(payload), Sig: string(sig), Floor: uint64(w.now.Unix()), HeadVersion: head.Version}) //nolint:gosec // G115: the clock is after 1970
		if notNewer {
			s.MarkNotNewer(botServer)
		}
	})
	return payload
}

func (w *keyWorld) unfollowable(t *testing.T) {
	t.Helper()
	other, _ := ed25519Signer(t)
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	for _, chain := range w.co.chains {
		for _, e := range chain {
			sig, err := sshsig.Sign(other, bundle.NamespaceGrants, e.GetObject())
			if err != nil {
				t.Fatal(err)
			}
			e.Sigs = [][]byte{sig}
		}
	}
}

func (w *keyWorld) recordsAgain(t *testing.T, edit func(*policydoc.Doc)) string {
	t.Helper()
	var hash string
	w.setState(t, func(s *keys.State) {
		d := s.Recovery.Drops
		_, next, err := keys.RecoveryPolicy(w.paths.Owner, d.Version, d.Hash)
		if err != nil {
			t.Fatal(err)
		}
		keyList, err := keys.RecoveryEntry(w.paths.Owner, d.KeyList, keys.KeyListEntry)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := keys.RecoveryLines(w.paths.Owner, d.Lines)
		if err != nil {
			t.Fatal(err)
		}
		facts, err := keys.RecoveryFacts(w.paths.Owner, d.Facts)
		if err != nil {
			t.Fatal(err)
		}
		edit(&next)
		raw, err := policydoc.Encode(&next)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SaveWaitingDrops(w.paths.Owner, keys.WaitingDrops{Policy: raw, KeyList: keyList.GetObject(), Lines: lines, Facts: facts}); err != nil {
			t.Fatal(err)
		}
		hash = s.Recovery.Drops.Hash
	})
	return hash
}

func (w *keyWorld) wantBuildAgain(t *testing.T, asked int, err error) {
	t.Helper()
	if n := w.signPublishes(t) - asked; !errors.Is(err, ErrRemovalBuildAgain) || n != 0 {
		t.Errorf("Confirm = %v after %d sign-publish calls, want step 4 again with none", err, n)
	}
}

func facts(t *testing.T, built RemovalDrops) dropsFacts {
	t.Helper()
	f, err := decodeDropsFacts(built.Facts)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (w *keyWorld) signPublishes(t *testing.T) int {
	t.Helper()
	n := 0
	for _, sub := range w.asked(t) {
		if sub == "sign-publish" {
			n++
		}
	}
	return n
}

func TestARemovalSignsOnlyWhatItsDropsShow(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		bare   bool
		setup  func(t *testing.T, w *keyWorld, p *Publisher)
		before func(t *testing.T, w *keyWorld)
		yes    func(t *testing.T, m *Removal, built RemovalDrops) error
		check  func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error)
	}{
		{
			name: "the yes signs the carry's pair and then the agents pair, records them and keeps the pair alone",
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if err != nil {
					t.Fatalf("Confirm = %v", err)
				}
				if !containsSub(built.Lines, "ends the certificates of the removed keys of 1 agent (bot)") {
					t.Errorf("the lines are %q, and the owner was told %q, want the approval's count of the agents pair", built.Lines, w.told())
				}
				s := w.state(t)
				d := s.Recovery.Drops
				if s.Removal == nil || s.Removal.Label != "phone" || !d.Signed || d.Carried != 1 || d.Cuts != 1 {
					t.Fatalf("the state holds the removal %+v and drops %+v, want the record of phone and signed drops with the carry's pair and the agents pair as their cut", s.Removal, d)
				}
				if kept := w.keptChange(t); kept.Hash() != built.Policy || len(kept.Records) != 1 {
					t.Errorf("the pending file holds the pair %s with %d records, want the drops' %s with the carry's 1", kept.Hash(), len(kept.Records), built.Policy)
				}
				if len(s.Removing) != 0 {
					t.Errorf("the state marks %q, want no mark: the removal stages none", s.Removing)
				}
				if n := w.signPublishes(t) - asked; n != 1 {
					t.Errorf("the yes took %d sign-publish calls, want the 1 approval", n)
				}
			},
		},
		{
			name: "the helper's checks 4 and 5 sign no owner record of the request that revokes an admin or break-glass key",
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if err != nil {
					t.Fatalf("Confirm = %v", err)
				}
				head, d := w.headDoc(t), w.state(t).Recovery.Drops
				if len(d.Records) != d.Carried+d.Cuts || d.Cuts != 1 {
					t.Fatalf("the drops hold %d records, %d carried and %d cuts, want the carry's pair and the agents pair alone", len(d.Records), d.Carried, d.Cuts)
				}
				signers := adminLines(head)
				for _, line := range head.BreakGlass.All() {
					signers = append(signers, line)
				}
				for _, id := range d.Records {
					e, err := keys.RecoveryEntry(w.paths.Owner, id, keys.RecordEntry)
					if err != nil {
						t.Fatal(err)
					}
					draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, e.GetObject())
					if err != nil {
						t.Fatal(err)
					}
					rev, _ := draft.DraftRevocation()
					for _, target := range rev.Add.All() {
						if slices.ContainsFunc(signers, func(l string) bool { return names.SameKey(l, target.Key) }) {
							t.Errorf("the record %s revokes %s, a key of the head's admin_keys or break_glass", id, target.Key)
						}
					}
				}
			},
		},
		{
			name: "a device with no policy.yaml, as the iPhone, signs, sends and finishes the removal",
			setup: func(t *testing.T, w *keyWorld, _ *Publisher) {
				if err := os.Remove(filepath.Join(w.paths.Owner, policy.FileName)); err != nil {
					t.Fatal(err)
				}
			},
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if err != nil {
					t.Fatalf("Confirm = %v", err)
				}
				err = w.removal(t, func(m *Removal) error {
					_, err := m.Resend(t.Context())
					return err
				})
				if s := w.state(t); err != nil || s.Removal != nil || s.Head.Hash != built.Policy {
					t.Errorf("Resend = %v with the removal %+v at the head %s, want the removal finished on the drops' %s", err, s.Removal, s.Head.Hash, built.Policy)
				}
			},
		},
		{
			name: "an agents pair that the helper would refuse is left out with 1 line, and the removal goes on",
			bare: true,
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if err != nil {
					t.Fatalf("Confirm = %v, want the removal to go on without the agents pair", err)
				}
				if d := w.state(t).Recovery.Drops; !d.Signed || d.Cuts != 0 {
					t.Errorf("the drops are %+v, want them signed with no agents pair", d)
				}
				if told := w.told(); len(told) != 1 || !strings.Contains(told[0], "1 agent (bot)") || !strings.Contains(told[0], "certificates end at their own expiry") {
					t.Errorf("the owner was told %q, want 1 line that names bot and its certificates' expiry", told)
				}
			},
		},
		{
			name:  "an agents pair past the helper's floor is left out with 1 line, and the removal goes on",
			setup: func(_ *testing.T, _ *keyWorld, p *Publisher) { p.maxAfterPairOverride = 1 },
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if d := w.state(t).Recovery.Drops; err != nil || d.Cuts != 0 || !containsSub(w.told(), "past its 16,777,216 bytes") {
					t.Errorf("Confirm = %v, the drops are %+v, and the owner was told %q, want signed drops with no agents pair and the floor's line", err, d, w.told())
				}
			},
		},
		{
			name: "a kept pair of another change whose send fails is the service stop before the helper is asked",
			before: func(t *testing.T, w *keyWorld) {
				w.waitingPair(t)
				w.co.downPublish.Store(true)
			},
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if !errors.Is(err, ErrRemovalService) {
					t.Fatalf("Confirm = %v, want the service stop", err)
				}
				if kept := w.keptChange(t); kept.Hash() == built.Policy {
					t.Error("the pending file holds the removal's pair, want the earlier change's")
				}
				if n := w.signPublishes(t) - asked; n != 0 {
					t.Errorf("the yes took %d sign-publish calls, want none", n)
				}
			},
		},
		{
			name: "a stop between the record and the pending file is written again from the record with no new approval",
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if err != nil {
					t.Fatalf("Confirm = %v", err)
				}
				if err := os.Remove(w.storeFile()); err != nil {
					t.Fatal(err)
				}
				if err := w.removal(t, func(m *Removal) error { return m.KeepPair(t.Context()) }); err != nil {
					t.Fatalf("KeepPair = %v", err)
				}
				if kept, n := w.keptChange(t), w.signPublishes(t)-asked; kept.Hash() != built.Policy || len(kept.Records) != 1 || n != 1 {
					t.Errorf("the pending file holds %s with %d records after %d approvals, want the drops' %s with the carry's 1 after the 1", kept.Hash(), len(kept.Records), n, built.Policy)
				}
			},
		},
		{
			name:  "a kept key document that only the lost key signed is re-vouched from the walk's chain and base, and the helper signs it",
			setup: func(t *testing.T, w *keyWorld, _ *Publisher) { w.keepsPhoneKeyDoc(t, false) },
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				f := facts(t, built)
				if len(f.Revouched) != 1 || f.Revouched[0].Server != botServer || f.Revouched[0].ListedAfterBase == nil {
					t.Fatalf("the drops re-vouch %+v and leave out %q, want %s, listed after the base", f.Revouched, f.NotRevouched, botServer)
				}
				if d := w.state(t).Recovery.Drops; err != nil || len(d.HostKeys) != 1 || !d.Signed {
					t.Errorf("Confirm = %v with the drops %+v, want them signed with the 1 copy", err, d)
				}
			},
		},
		{
			name:  "a host whose upload was refused as not newer is not re-vouched",
			setup: func(t *testing.T, w *keyWorld, _ *Publisher) { w.keepsPhoneKeyDoc(t, true) },
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if f, d := facts(t, built), w.state(t).Recovery.Drops; len(f.Revouched) != 0 || !slices.Equal(f.NotRevouched, []string{botServer}) || len(d.HostKeys) != 0 {
					t.Errorf("the drops re-vouch %+v, leave out %q and carry %d copies, want %s left out and none", f.Revouched, f.NotRevouched, len(d.HostKeys), botServer)
				}
			},
		},
		{
			name:   "a helper that signs the pair alone and declines what comes with it keeps the pair, which lands without the host key document",
			bare:   true,
			setup:  func(t *testing.T, w *keyWorld, _ *Publisher) { w.keepsPhoneKeyDoc(t, false) },
			before: func(t *testing.T, w *keyWorld) { w.helper.set(t, signertest.FaultEnv, signertest.FaultDeclineExtras) },
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if len(facts(t, built).Revouched) != 1 {
					t.Fatalf("the drops re-vouch %+v, want %s, whose document the helper then declines", facts(t, built).Revouched, botServer)
				}
				if err != nil {
					t.Fatalf("Confirm = %v, want the pair kept", err)
				}
				if s := w.state(t); s.Removal == nil || !s.Recovery.Drops.Signed || len(s.Recovery.Drops.HostKeys) != 0 || !containsSub(w.told(), "host key documents of "+botServer) {
					t.Errorf("the state holds the removal %+v and drops %+v, and the owner was told %q, want signed drops without the host key document and 1 line that names %s", s.Removal, s.Recovery.Drops, w.told(), botServer)
				}
				raw, err := keys.RecoveryFacts(w.paths.Owner, w.state(t).Recovery.Drops.Facts)
				if err != nil {
					t.Fatal(err)
				}
				if f, err := decodeDropsFacts(raw); err != nil || len(f.Revouched) != 0 || !slices.Equal(f.NotRevouched, []string{botServer}) {
					t.Errorf("the recorded facts re-vouch %+v and leave out %q (%v), want %s left out and none re-vouched", f.Revouched, f.NotRevouched, err, botServer)
				}
				w.helper.set(t, signertest.FaultEnv, "")
				if err := w.publish(t); w.state(t).Head.Hash != built.Policy {
					t.Errorf("the publish of the kept pair = %v, want the drops' %s as the head", err, built.Policy)
				}
			},
		},
		{
			name: "a kept pair that is not the removal's, beside its record, is held to the state and refused",
			bare: true,
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if err != nil {
					t.Fatalf("Confirm = %v", err)
				}
				s := w.state(t)
				next := w.headDoc(t)
				next.Version, next.Previous, next.Expires = next.Version+1, s.Head.Hash, next.Expires+60
				next.ReadKeys = policydoc.NewList(slices.DeleteFunc(readKeysSlice(next), func(r policydoc.ReadKey) bool { return r.Device == "phone" })...)
				w.keepPair(t, w.signedPair(t, next))
				if err := w.publish(t); err == nil || w.state(t).Head.Hash != s.Head.Hash {
					t.Errorf("the publish of another pair that drops the phone's read key = %v, want a refusal with the head as it was", err)
				}
			},
		},
		{
			name: "the app's publish of the removal's pair lists the key-remove of the lost device, which no mark stages",
			bare: true,
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if err != nil {
					t.Fatalf("Confirm = %v", err)
				}
				res, err := w.publishApp(t, "")
				if err != nil {
					t.Fatalf("the app's publish of the removal's pair: %v", err)
				}
				removes := func(c keys.StagedChange) bool { return c.Label == "phone" && c.Kind == keys.KindKeyRemove }
				if res.Waiting != "" || !slices.ContainsFunc(res.Changes, removes) || !slices.ContainsFunc(res.Changes, func(c keys.StagedChange) bool { return c.ID == keys.PolicyEditID }) {
					t.Errorf("the publish ends at %q with %+v, want the key-remove of phone and the policy-edit of the agent", res.Waiting, res.Changes)
				}
			},
		},
		{
			name: "a publish sends the removal's pair, whose read key and agent no staged change drops, held to its record alone",
			bare: true,
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if err != nil {
					t.Fatalf("Confirm = %v", err)
				}
				if err := w.publish(t); err != nil {
					t.Fatalf("the publish of the removal's pair: %v", err)
				}
				if s := w.state(t); s.Head.Hash != built.Policy {
					t.Errorf("the head is %s, want the drops' %s", s.Head.Hash, built.Policy)
				}
			},
		},
		{
			name: "a publish while the record is held and no pair is kept signs nothing and names the removal",
			bare: true,
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if err != nil {
					t.Fatalf("Confirm = %v", err)
				}
				if err := os.Remove(w.storeFile()); err != nil {
					t.Fatal(err)
				}
				head := w.state(t).Head.Hash
				w.answer("y")
				err = w.publish(t)
				if n := w.signPublishes(t) - asked; !errors.Is(err, ErrRemovalHold) || !strings.Contains(err.Error(), "tilism key revoke phone") || n != 1 || w.state(t).Head.Hash != head {
					t.Errorf("the publish = %v after %d sign-publish calls, want the removal's refusal after the yes's 1 with the head as it was", err, n)
				}
			},
		},
		{
			name:   "drops with the agents pair whose server can't be followed at the yes take step 4 again",
			before: func(t *testing.T, w *keyWorld) { w.unfollowable(t) },
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				w.wantBuildAgain(t, asked, err)
			},
		},
		{
			name: "a pending file that holds another change's pair is never written over by the removal's",
			bare: true,
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if err != nil {
					t.Fatalf("Confirm = %v", err)
				}
				next := w.headDoc(t)
				next.Version, next.Previous, next.Expires = next.Version+1, w.state(t).Head.Hash, next.Expires+60
				other := w.signedPair(t, next)
				w.keepPair(t, other)
				err = w.removal(t, func(m *Removal) error { return m.KeepPair(t.Context()) })
				if kept := w.keptChange(t); !errors.Is(err, ErrRemovalKeptChange) || kept.Hash() == built.Policy {
					t.Errorf("KeepPair = %v and the pending file holds %s, want the kept-change stop and the other pair", err, kept.Hash())
				}
			},
		},
		{
			name: "a yes to another hash takes step 4 again",
			bare: true,
			yes: func(t *testing.T, m *Removal, _ RemovalDrops) error {
				return m.Confirm(t.Context(), "phone", "sha256:"+strings.Repeat("0", 64))
			},
			check: func(t *testing.T, w *keyWorld, _ RemovalDrops, asked int, err error) { w.wantBuildAgain(t, asked, err) },
		},
		{
			name:   "a yes on a head that moved since the build takes step 4 again",
			bare:   true,
			before: func(t *testing.T, w *keyWorld) { w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ }) },
			check:  func(t *testing.T, w *keyWorld, _ RemovalDrops, asked int, err error) { w.wantBuildAgain(t, asked, err) },
		},
		{
			name: "a yes under another label than the choice's takes step 4 again",
			bare: true,
			yes: func(t *testing.T, m *Removal, built RemovalDrops) error {
				return m.Confirm(t.Context(), "laptop", built.Policy)
			},
			check: func(t *testing.T, w *keyWorld, _ RemovalDrops, asked int, err error) { w.wantBuildAgain(t, asked, err) },
		},
		{
			name: "recorded drops whose policy the compile at the yes does not give again take step 4 again",
			bare: true,
			yes: func(t *testing.T, m *Removal, _ RemovalDrops) error {
				return m.Confirm(t.Context(), "phone", m.r.s.Recovery.Drops.Hash)
			},
			before: func(t *testing.T, w *keyWorld) {
				w.recordsAgain(t, func(d *policydoc.Doc) { d.RevokedHostKeys = policydoc.NewList(keyLineOf(t)) })
			},
			check: func(t *testing.T, w *keyWorld, _ RemovalDrops, asked int, err error) { w.wantBuildAgain(t, asked, err) },
		},
		{
			name: "a pending file that can't be read is an error before the helper is asked, and never no pair",
			bare: true,
			before: func(t *testing.T, w *keyWorld) {
				if err := os.WriteFile(w.storeFile(), []byte("not a change"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			check: func(t *testing.T, w *keyWorld, _ RemovalDrops, asked int, err error) {
				if n := w.signPublishes(t) - asked; err == nil || !strings.Contains(err.Error(), "is not a change") || n != 0 {
					t.Errorf("Confirm = %v after %d sign-publish calls, want the file's error with none", err, n)
				}
			},
		},
		{
			name: "a kept document that fits the floor alone and not the room that the request leaves is not re-vouched",
			setup: func(t *testing.T, w *keyWorld, p *Publisher) {
				p.maxAfterPairOverride = recovery.HostKeyPairBytes(w.keepsPhoneKeyDoc(t, false))
			},
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if f := facts(t, built); len(f.Revouched) != 0 || !slices.Equal(f.NotRevouched, []string{botServer}) {
					t.Errorf("the drops re-vouch %+v and leave out %q, want %s left out", f.Revouched, f.NotRevouched, botServer)
				}
			},
		},
		{
			name: "a kept pair of another change that the service refuses and that stays kept is the kept-change stop",
			before: func(t *testing.T, w *keyWorld) {
				w.waitingPair(t)
				w.co.refuse.Store(true)
				w.co.refusal.Store(int32(ownerv1.Refusal_REFUSAL_LIMIT))
			},
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if n := w.signPublishes(t) - asked; !errors.Is(err, ErrRemovalKeptChange) || n != 0 || w.keptChange(t).Hash() == built.Policy {
					t.Errorf("Confirm = %v after %d sign-publish calls, want the kept-change stop with none and the earlier pair kept", err, n)
				}
			},
		},
		{
			name: "a kept pair of another change that a final refusal removes leaves the yes to go on",
			before: func(t *testing.T, w *keyWorld) {
				w.waitingPair(t)
				w.co.refuse.Store(true)
			},
			check: func(t *testing.T, w *keyWorld, built RemovalDrops, asked int, err error) {
				if kept := w.keptChange(t); err != nil || kept.Hash() != built.Policy {
					t.Errorf("Confirm = %v and the pending file holds %s, want the removal's %s", err, kept.Hash(), built.Policy)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newKeyWorld(t, false)
			if !tc.bare {
				w.servesBases(t)
				w.phoneRecord(t)
			}
			p := w.publisher()
			if tc.setup != nil {
				tc.setup(t, w, &p)
			}
			built := w.build(t, p)
			if tc.before != nil {
				tc.before(t, w)
			}
			asked := w.signPublishes(t)
			var err error
			if tc.yes == nil {
				err = w.confirm(t, built)
			} else {
				err = w.removal(t, func(m *Removal) error { return tc.yes(t, m, built) })
			}
			tc.check(t, w, built, asked, err)
		})
	}
}

func TestARemovalBuildsNoDropsOverARecoverysSignedDrops(t *testing.T) {
	t.Parallel()
	w := newKeyWorld(t, false)
	h := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	signed := &keys.RecordedDrops{Version: w.headDoc(t).Version + 1, Hash: h("a"), KeyList: h("b"), Lines: h("c"), Facts: h("d"), Signed: true}
	w.setState(t, func(s *keys.State) { s.Recovery = &keys.Recovery{Drops: signed} })
	err := w.removal(t, func(m *Removal) error {
		_, err := m.Build(t.Context(), "phone", w.phoneLine, false)
		return err
	})
	if d := w.state(t).Recovery.Drops; !errors.Is(err, keys.ErrRecordHeld) || d == nil || d.Hash != signed.Hash || !d.Signed {
		t.Errorf("Build = %v with the record's drops %+v, want the held record's refusal and its signed drops", err, d)
	}
}

func TestTheAgentsPairLeavesOutAKeyThatThePolicyHolds(t *testing.T) {
	t.Parallel()
	ci, deploy := keyLineOf(t), keyLineOf(t)
	head := policydoc.Doc{Tenant: tenant, Agents: entries(t,
		policydoc.Entry[policydoc.Agent]{Name: "ci", Value: policydoc.Agent{Key: ci}},
		policydoc.Entry[policydoc.Agent]{Name: "deploy", Value: policydoc.Agent{Key: deploy}})}
	next := policydoc.Doc{Tenant: tenant, ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: ci, Device: "mac"})}
	tests := []struct {
		name string
		next policydoc.Doc
		want []string
	}{
		{"a dropped agent whose key next holds is left out", next, []string{"deploy"}},
		{"no agent left is no pair", func() policydoc.Doc {
			n := next
			n.Agents = entries(t, policydoc.Entry[policydoc.Agent]{Name: "deploy", Value: policydoc.Agent{Key: deploy}})
			return n
		}(), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rev, agents := agentsPairOf(head, tc.next, time.Unix(1, 0))
			if !slices.Equal(agents, tc.want) || rev.Add.Len() != len(tc.want) {
				t.Errorf("the pair names %q with %d entries, want %q", agents, rev.Add.Len(), tc.want)
			}
		})
	}
}

func (w *keyWorld) told() []string {
	var lines []string
	for line := range strings.Lines(w.out.String()) {
		if strings.HasPrefix(line, "tilism: ") {
			lines = append(lines, strings.TrimSuffix(line, "\n"))
		}
	}
	return lines
}

func containsSub(lines []string, sub string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, sub) })
}
