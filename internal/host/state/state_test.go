package state

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type reader struct {
	name string
	call func(*env, *Store) error
}

func recordsWalk(ctx context.Context, s *Store) error {
	for st, err := range s.Records(ctx) {
		if err != nil {
			return err
		}
		if _, err := st.Load(); err != nil {
			return err
		}
	}
	return nil
}

var readers = []reader{
	{"Applied", plain(func(ctx context.Context, s *Store) error { _, _, err := s.Applied(ctx); return err })},
	{"Enrolment", plain(func(ctx context.Context, s *Store) error {
		if _, err := s.Enrolment(ctx); !errors.Is(err, ErrNotEnrolled) {
			return err
		}
		return nil
	})},
	{"ThresholdFloor", plain(func(ctx context.Context, s *Store) error { _, err := s.ThresholdFloor(ctx); return err })},
	{"Replaced", plain(func(ctx context.Context, s *Store) error { _, err := s.Replaced(ctx); return err })},
	{"TimeMark", plain(func(ctx context.Context, s *Store) error { _, err := s.TimeMark(ctx); return err })},
	{"LastVerifiedSync", plain(func(ctx context.Context, s *Store) error { _, _, err := s.LastVerifiedSync(ctx); return err })},
	{"FirstSyncApply", plain(func(ctx context.Context, s *Store) error { _, err := s.FirstSyncApply(ctx); return err })},
	{"Accounts", plain(func(ctx context.Context, s *Store) error { _, err := s.Accounts(ctx); return err })},
	{"DelegateKeys", plain(func(ctx context.Context, s *Store) error { _, _, err := s.DelegateKeys(ctx); return err })},
	{"Follower", plain(func(ctx context.Context, s *Store) error { _, _, err := s.Follower().Load(ctx); return err })},
	{"PolicyMarker", plain(func(ctx context.Context, s *Store) error { _, _, err := s.PolicyMarker(ctx); return err })},
	{"Signed", plain(func(ctx context.Context, s *Store) error { _, err := s.Signed(ctx); return err })},
	{"Records", plain(recordsWalk)},
	{"Confirmed", func(e *env, s *Store) error { _, err := s.Confirmed(e.t.Context(), e.hash); return err }},
	{"ConfirmedHash", plain(func(ctx context.Context, s *Store) error { _, _, err := s.ConfirmedHash(ctx); return err })},
	{"Staged", plain(func(ctx context.Context, s *Store) error { _, _, err := s.Staged(ctx); return err })},
}

var readsThenWrites = []reader{
	{"KeepConfirmed", func(e *env, s *Store) error { return s.KeepConfirmed(e.t.Context(), e.hash) }},
	{"Land", func(e *env, s *Store) error { return s.Land(e.t.Context(), e.hash, undoneHashes) }},
}

func plain(call func(context.Context, *Store) error) func(*env, *Store) error {
	return func(e *env, s *Store) error { return call(e.t.Context(), s) }
}

func reading(name string) func(*env) error {
	i := slices.IndexFunc(readers, func(r reader) bool { return r.name == name })
	return func(e *env) error { return readers[i].call(e, e.open()) }
}

func TestAFileThatCannotBeBelievedIsDamageAndNeverADefault(t *testing.T) {
	rewrite := func(name, content string) func(*env) {
		return func(e *env) { e.write(name, []byte(content)) }
	}
	garbage := func(name string) func(*env) { return rewrite(name, "{") }
	edit := func(file func(*env) string, old, replacement string) func(*env) {
		return func(e *env) {
			e.write(file(e), []byte(strings.Replace(string(e.read(file(e))), old, replacement, 1)))
		}
	}
	applied := func(*env) string { return "applied.json" }
	recordFile := func(e *env, n string) string {
		in, _ := e.rec(n)
		return "records/" + bundle.RecordID(in.Raw) + ".json"
	}
	record1 := func(e *env) string { return recordFile(e, "1") }
	render := func(e *env) error {
		_, doc := e.doc(1, e.a)
		g, _ := doc.Grants()
		_, err := bundle.RevokeFrom(g, e.open().Records(e.t.Context()), now)
		return err
	}
	for _, row := range []struct {
		name   string
		damage func(*env)
		call   func(*env) error
	}{
		{"applied.json does not decode", garbage("applied.json"), reading("Applied")},
		{"applied.json states a hash that its bytes do not have", edit(applied, `"hash":"sha256:`, `"hash":"sha256:0`), reading("Applied")},
		{"applied.json holds signatures that do not verify under its signers", func(e *env) {
			in, doc := e.doc(1, e.a)
			in.Sigs = e.sign(in.Raw, e.f)
			b, err := verify.EncodeApplied(in, doc, bundle.Step{})
			e.must(err)
			e.write("applied.json", b)
		}, reading("Applied")},
		{"applied.json states another version than its document has", edit(applied, `"version":"1"`, `"version":"9"`), reading("Applied")},
		{"confirmed.json does not decode", garbage("confirmed.json"), reading("Confirmed")},
		{"applying.json does not decode", garbage("applying.json"), reading("Staged")},
		{"applying.json names a generation that Install would refuse", func(e *env) {
			e.must(e.store.Stage(e.t.Context(), e.staging()))
			edit(func(*env) string { return "applying.json" }, `"generation":"apply-2"`, `"generation":"apply-2.staging"`)(e)
		}, reading("Staged")},
		{"applying.json names a replaced document by a string that is no hash", func(e *env) {
			a := e.staging()
			a.Step.Replaces = replacedHash
			e.must(e.store.Stage(e.t.Context(), a))
			edit(func(*env) string { return "applying.json" }, `"replaces":"sha256:`, `"replaces":"sha256:x`)(e)
		}, reading("Staged")},
		{"confirmed.json is gone while a revert needs it", func(e *env) { e.must(os.Remove(e.path("confirmed.json"))) }, reading("Confirmed")},
		{"confirmed.json holds another document than the hash that was asked for", func(*env) {}, func(e *env) error {
			_, err := e.open().Confirmed(e.t.Context(), bundle.RecordID([]byte("another document")))
			return err
		}},
		{"applied.json is gone while floor.json is there", func(e *env) { e.must(os.Remove(e.path("applied.json"))) }, reading("Applied")},
		{"floor.json is gone while applied.json is there", func(e *env) { e.must(os.Remove(e.path("floor.json"))) }, reading("ThresholdFloor")},
		{"floor.json is gone while a document other than the applied one is staged", func(e *env) {
			e.must(e.store.Stage(e.t.Context(), e.staging()))
			e.must(os.Remove(e.path("floor.json")))
		}, reading("ThresholdFloor")},
		{"replaced.json is gone while applied.json is there", func(e *env) { e.must(os.Remove(e.path("replaced.json"))) }, reading("Replaced")},
		{"mark.json is gone while applied.json is there", func(e *env) { e.must(os.Remove(e.path("mark.json"))) }, reading("TimeMark")},
		{"accounts.json is gone while applied.json is there", func(e *env) { e.must(os.Remove(e.path("accounts.json"))) }, reading("Accounts")},
		{"enrolment.json does not decode", garbage("enrolment.json"), reading("Enrolment")},
		{"enrolment.json names an admin key that is no key", rewrite("enrolment.json", `{"admin_keys":["x"],"server":"s1","tenant":"0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74","threshold":1,"version":"1"}`), reading("Enrolment")},
		{"floor.json does not decode", garbage("floor.json"), reading("ThresholdFloor")},
		{"floor.json holds a threshold that no document names", rewrite("floor.json", `{"threshold":17}`), reading("ThresholdFloor")},
		{"replaced.json does not decode", garbage("replaced.json"), reading("Replaced")},
		{"replaced.json holds a string that is no document hash", rewrite("replaced.json", `{"hashes":["x"]}`), reading("Replaced")},
		{"mark.json does not decode", garbage("mark.json"), reading("TimeMark")},
		{"mark.json holds proof_ts", rewrite("mark.json", `{"proof_ts":1900000000,"time":1900000000}`), reading("LastVerifiedSync")},
		{"accounts.json does not decode", garbage("accounts.json"), reading("Accounts")},
		{"delegate-keys.json does not decode", garbage("delegate-keys.json"), reading("DelegateKeys")},
		{"follower.json does not decode", garbage("follower.json"), reading("Follower")},
		{"policy-marker.json does not decode", garbage("policy-marker.json"), reading("PolicyMarker")},
		{"policy-marker.json is gone beside a head", rewrite("policy-marker.json", `{"gone":true,"head":3}`), reading("PolicyMarker")},
		{"delegate-signed.json does not decode", garbage("delegate-signed.json"), reading("Signed")},
		{"accounts.json names an account that is no account", rewrite("accounts.json", `{"applied":[{"account":"Not An Account","group":"www-data"}]}`), reading("Accounts")},
		{"a record file does not decode", func(e *env) { e.write(recordFile(e, "1"), []byte("{")) }, render},
		{"a record file is in a namespace that holds no record", edit(record1, `"namespace":"`+bundle.NamespaceRevokeOwner+`"`, `"namespace":"`+bundle.NamespaceGrants+`"`), render},
		{"a record file holds a Scope refusal on a record that is not refused", func(e *env) {
			b := e.read(record1(e))
			e.write(record1(e), append(b[:len(b)-1], `,"scope":"`+strings.Repeat("a", 64)+`"}`...))
		}, render},
		{"a record file holds a Scope refusal whose basis is no digest", func(e *env) {
			in, v := e.rec("3")
			v.Outcome = verify.Refused
			e.must(e.store.KeepRecord(e.t.Context(), in, v))
			edit(func(e *env) string { return recordFile(e, "3") }, `"refused":true}`, `"refused":true,"scope":"x"}`)(e)
		}, render},
		{"a record file is named for another ID than its bytes have", func(e *env) {
			in, _ := e.rec("3")
			e.write("records/"+bundle.RecordID(in.Raw)+".json", e.read(recordFile(e, "1")))
		}, render},
		{"the records directory holds an entry that is no record file", func(e *env) { e.write("records/notes.txt", []byte("x")) }, func(e *env) error {
			for _, err := range e.open().Records(e.t.Context()) {
				if err != nil {
					return err
				}
			}
			return nil
		}},
		{"a path that someone other than root could replace", func(e *env) {
			e.must(os.Chmod(e.dir, 0o770)) //nolint:gosec // G302: the group-writable directory is the fixture
		}, reading("ThresholdFloor")},
		{"floor.json is a FIFO", func(e *env) {
			e.must(os.Remove(e.path("floor.json")))
			e.must(unix.Mkfifo(e.path("floor.json"), 0o600))
		}, reading("ThresholdFloor")},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := newEnv(t)
			e.populate()
			row.damage(e)
			done := make(chan error, 1)
			go func() { done <- row.call(e) }()
			select {
			case err := <-done:
				if !errors.Is(err, ErrDamaged) {
					t.Errorf("got %v, want ErrDamaged", err)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the read waits on what is not a regular file")
			}
		})
	}
}

func TestWhatApplyRecordsIsWhatTheNextRunReads(t *testing.T) {
	e := newEnv(t)
	e.populate()
	s, ctx := e.open(), t.Context()
	_, want := e.doc(1, e.a)
	got, ok, err := s.Applied(ctx)
	if err != nil || !ok || got.Hash() != want.Hash() {
		t.Fatalf("Applied = %v, %v, %v; want the document %s", got, ok, err, want.Hash())
	}
	enrol, err := s.Enrolment(ctx)
	same := slices.EqualFunc(enrol.AdminKeys, e.enrolment().AdminKeys, func(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) })
	if err != nil || enrol.Tenant != testTenant || enrol.Server != "s1" || enrol.Threshold != 1 || enrol.Version != 4 || !same {
		t.Errorf("Enrolment = %+v, %v", enrol, err)
	}
	keyed := e.enrolment()
	keyed.BreakGlass, keyed.RecoveryKeys = []ssh.PublicKey{e.f.pub()}, []ssh.PublicKey{e.a.pub()}
	e.must(s.SetEnrolment(ctx, keyed))
	back, err := e.open().Enrolment(ctx)
	sameKeys := func(a, b []ssh.PublicKey) bool {
		return slices.EqualFunc(a, b, func(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) })
	}
	if err != nil || !sameKeys(back.BreakGlass, keyed.BreakGlass) || !sameKeys(back.RecoveryKeys, keyed.RecoveryKeys) {
		t.Errorf("an enrolment with break-glass and recovery keys reads back as %+v, %v", back, err)
	}
	if n, err := s.ThresholdFloor(ctx); err != nil || n != 1 {
		t.Errorf("ThresholdFloor = %d, %v; want 1", n, err)
	}
	if h, err := s.Replaced(ctx); err != nil || !slices.Equal(h, []string{replacedHash}) {
		t.Errorf("Replaced = %v, %v", h, err)
	}
	if m, err := s.TimeMark(ctx); err != nil || m != nowUnix {
		t.Errorf("TimeMark = %d, %v", m, err)
	}
	if ts, ok, err := s.LastVerifiedSync(ctx); err != nil || !ok || ts != nowUnix-5 {
		t.Errorf("LastVerifiedSync = %d, %v, %v", ts, ok, err)
	}
	if at, err := s.FirstSyncApply(ctx); err != nil || at != nowUnix {
		t.Errorf("FirstSyncApply = %d, %v", at, err)
	}
	if r, err := s.Accounts(ctx); err != nil || !reflect.DeepEqual(r, accountsRecord) {
		t.Errorf("Accounts = %+v, %v", r, err)
	}
	if h, ok, err := s.ConfirmedHash(ctx); err != nil || !ok || h != e.hash {
		t.Errorf("ConfirmedHash = %s, %v, %v; want %s", h, ok, err, e.hash)
	}
	staged := e.staging()
	staged.Step = bundle.Step{Replaces: replacedHash, OwnerVersion: 2}
	e.must(s.Stage(ctx, staged))
	if a, ok, err := e.open().Staged(ctx); err != nil || !ok || a.Doc.Hash() != staged.Doc.Hash() || !bytes.Equal(a.Raw, staged.Raw) ||
		len(a.Sigs) != 1 || a.Step != staged.Step || a.Generation != staged.Generation {
		t.Errorf("Staged = %+v, %v, %v; want what was staged", a, ok, err)
	}
	for range 2 {
		var ids []string
		for st, err := range s.Records(ctx) {
			raw, lerr := st.Load()
			if err != nil || lerr != nil || bundle.RecordID(raw) != st.ID || st.Namespace != bundle.NamespaceRevokeOwner || len(st.Signers) != 1 {
				t.Fatalf("record %q: %v, %v", st.ID, err, lerr)
			}
			ids = append(ids, st.ID)
		}
		if len(ids) != 2 {
			t.Fatalf("Records gave %v, want 2", ids)
		}
	}
}

func TestTheFloorIsTheThresholdOfTheLastDocumentThatAppliedForward(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	for _, row := range []struct {
		threshold uint64
		by        []keyPair
		floor     int
	}{{2, []keyPair{e.a, e.b}, 2}, {1, []keyPair{e.a}, 1}} {
		in, doc := e.doc(row.threshold, row.by...)
		e.must(e.store.RecordApplied(ctx, in, doc, bundle.Step{}))
		if n, err := e.store.ThresholdFloor(ctx); err != nil || n != row.floor {
			t.Fatalf("after a document at threshold %d the floor is %d, %v; want %d", row.threshold, n, err, row.floor)
		}
	}
	if h, err := e.store.Replaced(ctx); err != nil || len(h) != 0 {
		t.Errorf("Replaced = %v, %v; want none", h, err)
	}
}

func TestARevertLandsTheConfirmedDocumentAtTheFloorOfTheChangeItUndoes(t *testing.T) {
	e := newEnv(t)
	e.populate()
	ctx := t.Context()
	in, doc := e.doc(2, e.a, e.b)
	e.must(e.store.RecordApplied(ctx, in, doc, bundle.Step{}))

	got, err := e.open().Confirmed(ctx, e.hash)
	if err != nil || got.AdminThreshold != 1 {
		t.Fatalf("Confirmed = threshold %d, %v; want the document at threshold 1", got.AdminThreshold, err)
	}
	e.must(e.open().Land(ctx, e.hash, []string{doc.Hash()}))
	applied, _, err := e.open().Applied(ctx)
	if err != nil || applied.Hash() != e.hash {
		t.Fatalf("after Land the applied document is %s, %v; want %s", applied.Hash(), err, e.hash)
	}
	if n, err := e.open().ThresholdFloor(ctx); err != nil || n != 2 {
		t.Errorf("after Land the floor is %d, %v; want 2, the floor of the change that was undone", n, err)
	}
	e.must(e.store.DropConfirmed(ctx))
	e.must(e.store.DropConfirmed(ctx))
	if _, err := e.open().Confirmed(ctx, e.hash); !errors.Is(err, ErrDamaged) {
		t.Errorf("Confirmed after DropConfirmed = %v, want ErrDamaged", err)
	}
}

// Only a missing enrolment is an error, since an anchor with no keys would verify nothing and look like one that does.
func TestAHostWithNoFilesHasTheEmptyStateAndNoEnrolment(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	if _, ok, err := e.store.Applied(ctx); ok || err != nil {
		t.Errorf("Applied = %v, %v", ok, err)
	}
	if n, err := e.store.ThresholdFloor(ctx); n != 0 || err != nil {
		t.Errorf("ThresholdFloor = %d, %v", n, err)
	}
	if _, err := e.store.Enrolment(ctx); !errors.Is(err, ErrNotEnrolled) {
		t.Errorf("Enrolment = %v, want ErrNotEnrolled", err)
	}
	if err := recordsWalk(ctx, e.store); err != nil {
		t.Errorf("Records: %v", err)
	}
}

func TestASecondRunFailsFastWhileTheStateLockIsHeld(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	unlock, err := e.store.Lock(ctx)
	e.must(err)
	if _, err := e.open().Lock(ctx); !errors.Is(err, ErrLocked) {
		t.Fatalf("a second run got %v, want ErrLocked", err)
	}
	e.must(unlock())
	unlock, err = e.open().Lock(ctx)
	if err != nil {
		t.Fatalf("the lock was not free after unlock: %v", err)
	}
	e.must(unlock())
}

type countingVerifier struct {
	*sshsig.OpenSSHVerifier
	calls int
}

func (c *countingVerifier) VerifyAll(ctx context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error) {
	c.calls++
	return c.OpenSSHVerifier.VerifyAll(ctx, keys, namespace, msg, armored, need)
}

func TestThresholdFloorVerifiesTheAppliedDocumentOnceWhileTheRunHoldsTheLock(t *testing.T) {
	e := newEnv(t)
	e.populate()
	v := &countingVerifier{OpenSSHVerifier: e.verifier}
	s, err := Open(e.dir, e.run, v)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	unlock, err := s.Lock(ctx)
	e.must(err)
	for range 20 {
		if n, err := s.ThresholdFloor(ctx); err != nil || n != 1 {
			t.Fatalf("ThresholdFloor = %d, %v; want 1", n, err)
		}
	}
	if v.calls != 1 {
		t.Errorf("20 calls under the lock verified the applied document %d times, want 1", v.calls)
	}
	e.must(unlock())
	if _, err := s.ThresholdFloor(ctx); err != nil || v.calls != 2 {
		t.Errorf("a call after the lock ended gave %v with %d verifications in all, want 2", err, v.calls)
	}
}

func TestARecordedDocumentReplacesTheOneThatTheRunHadCached(t *testing.T) {
	e := newEnv(t)
	e.populate()
	applyThresholdTwo(e)
	s, ctx := e.open(), t.Context()
	unlock, err := s.Lock(ctx)
	e.must(err)
	if n, err := s.ThresholdFloor(ctx); err != nil || n != 2 {
		t.Fatalf("ThresholdFloor = %d, %v; want 2", n, err)
	}
	in, doc := e.docAfter(2, "", 1, e.a)
	e.must(s.RecordApplied(ctx, in, doc, bundle.Step{}))
	if n, err := s.ThresholdFloor(ctx); err != nil || n != 1 {
		t.Errorf("after a lowering the floor is %d, %v; want 1", n, err)
	}
	e.must(unlock())
}
