package state

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

type faultFS struct {
	fs.FS
	failAt, calls int
}

func (f *faultFS) hit() bool { f.calls++; return f.calls == f.failAt }

func (f *faultFS) Open(name string) (fs.File, error) {
	if f.hit() {
		return nil, errBoom
	}
	file, err := f.FS.Open(name)
	return faultFile{file, f}, err
}

type faultFile struct {
	fs.File
	f *faultFS
}

func (c faultFile) Read(p []byte) (int, error) {
	if c.f.hit() {
		return 0, errBoom
	}
	return c.File.Read(p)
}

func (c faultFile) ReadDir(n int) ([]fs.DirEntry, error) {
	if c.f.hit() {
		return nil, errBoom
	}
	dir, ok := c.File.(fs.ReadDirFile)
	if !ok {
		return nil, errors.New("the file is no directory")
	}
	return dir.ReadDir(n)
}

func (c faultFile) Stat() (fs.FileInfo, error) {
	if c.f.hit() {
		return nil, errBoom
	}
	return c.File.Stat()
}

func TestAFailedReadIsAnErrorAndNeverAnEmptyState(t *testing.T) {
	for _, r := range slices.Concat(readers, readsThenWrites) {
		t.Run(r.name, func(t *testing.T) {
			e := newEnv(t)
			e.populate()
			faults := &faultFS{FS: e.store.fsys}
			e.store.fsys = faults
			if err := r.call(e, e.store); err != nil {
				t.Fatalf("a healthy read failed: %v", err)
			}
			reads := faults.calls
			if reads == 0 {
				t.Fatal("the call made no read")
			}
			for k := 1; k <= reads; k++ {
				faults.failAt, faults.calls = k, 0
				if err := r.call(e, e.store); err == nil {
					t.Errorf("read %d of %d failed and the caller got no error", k, reads)
				}
			}
		})
	}
}

type faultRunner struct {
	Runner
	failAt, calls int
	paths         []string
}

func (r *faultRunner) hit(path string) bool {
	r.calls++
	if r.calls == r.failAt {
		return true
	}
	r.paths = append(r.paths, filepath.Base(path))
	return false
}

func (r *faultRunner) WriteFile(path string, data []byte, mode os.FileMode) error {
	if r.hit(path) {
		return errBoom
	}
	return r.Runner.WriteFile(path, data, mode)
}

func (r *faultRunner) Remove(path string) error {
	if r.hit(path) {
		return errBoom
	}
	return r.Runner.Remove(path)
}

func (r *faultRunner) Mkdir(path string, mode os.FileMode) error {
	if r.hit(path) {
		return errBoom
	}
	return r.Runner.Mkdir(path, mode)
}

type writer struct {
	name       string
	one, fresh bool
	appliedAt  int
	prep       func(*env)
	call       func(*env) error
}

func confirmThresholdTwo(e *env) {
	in, doc := e.doc(2, e.a, e.b)
	b, err := verify.EncodeApplied(in, doc, bundle.Step{})
	e.must(err)
	e.write("confirmed.json", b)
	e.hash = doc.Hash()
}

func applyThresholdTwo(e *env) {
	in, doc := e.doc(2, e.a, e.b)
	e.must(e.store.RecordApplied(e.t.Context(), in, doc, bundle.Step{}))
}

func keepRefused(e *env) {
	in, v := e.rec("3")
	v.Outcome = verify.Refused
	e.must(e.store.KeepRecord(e.t.Context(), in, v))
	e.must(e.store.Rendered(e.t.Context()))
}

func floorTwoUnderThresholdOne(e *env) {
	b, err := verify.EncodeFloor(2)
	e.must(err)
	e.write("floor.json", b)
}

var writers = []writer{
	{"SetEnrolment", true, false, 0, nil, func(e *env) error { return e.store.SetEnrolment(e.t.Context(), e.enrolment()) }},
	{"RecordApplied", false, false, 2, nil, func(e *env) error {
		in, doc := e.doc(2, e.a, e.b)
		return e.store.RecordApplied(e.t.Context(), in, doc, bundle.Step{Replaces: bundle.RecordID([]byte("another delegated document"))})
	}},
	{"KeepRecord, the first", false, true, 0, nil, func(e *env) error { in, v := e.rec("3"); return e.store.KeepRecord(e.t.Context(), in, v) }},
	{"KeepRecord, a later one", false, false, 0, nil, func(e *env) error { in, v := e.rec("3"); return e.store.KeepRecord(e.t.Context(), in, v) }},
	{"Admit", false, false, 0, keepRefused, func(e *env) error { return e.store.Admit(e.t.Context(), bundle.RecordID([]byte("record 3"))) }},
	{"Refuse", true, false, 0, keepRefused, func(e *env) error { return e.store.Refuse(e.t.Context(), bundle.RecordID([]byte("record 3")), "") }},
	{"SetTimeMark", true, false, 0, nil, func(e *env) error { return e.store.SetTimeMark(e.t.Context(), nowUnix+60) }},
	{"RecordSync", true, false, 0, nil, func(e *env) error { return e.store.RecordSync(e.t.Context(), nowUnix+60) }},
	{"SetAccounts", true, false, 0, nil, func(e *env) error { return e.store.SetAccounts(e.t.Context(), accountsRecord) }},
	{"KeepConfirmed", true, false, 0, applyThresholdTwo, func(e *env) error {
		_, doc := e.doc(2, e.a, e.b)
		return e.store.KeepConfirmed(e.t.Context(), doc.Hash())
	}},
	{"Land", false, false, 2, confirmThresholdTwo, func(e *env) error { return e.store.Land(e.t.Context(), e.hash, undoneHashes) }},
	{"DropConfirmed", true, false, 0, nil, func(e *env) error { return e.store.DropConfirmed(e.t.Context()) }},
	{"Stage", true, false, 0, nil, func(e *env) error { return e.store.Stage(e.t.Context(), e.staging()) }},
	{"Unstage", true, false, 0, func(e *env) { e.must(e.store.Stage(e.t.Context(), e.staging())) }, func(e *env) error { return e.store.Unstage(e.t.Context()) }},
}

func changedRecord(before, after map[string]string) bool {
	for name, b := range after {
		if strings.HasPrefix(name, recordsDir+string(filepath.Separator)) && before[name] != b {
			return true
		}
	}
	return false
}

func TestAFailedWriteLeavesTheStateAsItWas(t *testing.T) {
	setup := func(t *testing.T, w writer) (*env, *faultRunner) {
		e := newEnv(t)
		if !w.fresh {
			e.populate()
		}
		if w.prep != nil {
			w.prep(e)
		}
		fault := &faultRunner{Runner: e.run}
		e.store.run = fault
		return e, fault
	}
	for _, w := range writers {
		t.Run(w.name, func(t *testing.T) {
			probe, fault := setup(t, w)
			if err := w.call(probe); err != nil {
				t.Fatalf("a healthy write failed: %v", err)
			}
			changes := fault.calls
			for k := 1; k <= changes; k++ {
				e, fault := setup(t, w)
				fault.failAt = k
				before := e.snapshot()
				if err := w.call(e); !errors.Is(err, errBoom) {
					t.Fatalf("change %d of %d failed and the caller got %v", k, changes, err)
				}
				after := e.snapshot()
				if changedRecord(before, after) && after[unrenderedName] == "" {
					t.Errorf("change %d left a changed record and no unrendered marker, so no render would read it", k)
				}
				delete(after, unrenderedName)
				delete(before, unrenderedName)
				if !slices.Equal(slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after))) {
					t.Errorf("change %d left other files than before: %v, then %v", k, slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
				}
				if w.one && !maps.Equal(before, after) || (w.appliedAt == 0 || k < w.appliedAt) && before["applied.json"] != after["applied.json"] {
					t.Errorf("change %d of %d altered what was there", k, changes)
				}
				for _, r := range readers {
					if w.fresh && r.name == "Confirmed" {
						continue
					}
					if err := r.call(e, e.open()); err != nil {
						t.Errorf("after change %d the next run cannot read: %s: %v", k, r.name, err)
					}
				}
			}
		})
	}
}

func TestACrashAtAnyWriteLeavesTheFloorAtTheThresholdOfTheLiveDocument(t *testing.T) {
	for _, row := range []struct {
		name  string
		prep  func(*env)
		call  func(*env) error
		floor func(live int, done bool) int
	}{
		{"a document that raises the threshold from 1 to 2", func(*env) {}, func(e *env) error {
			in, doc := e.doc(2, e.a, e.b)
			return e.store.RecordApplied(e.t.Context(), in, doc, bundle.Step{})
		}, func(live int, _ bool) int { return live }},
		{"a document that lowers the threshold from 2 to 1", applyThresholdTwo, func(e *env) error {
			in, doc := e.docAfter(2, "", 1, e.a)
			return e.store.RecordApplied(e.t.Context(), in, doc, bundle.Step{})
		}, func(live int, _ bool) int { return live }},
		{"a document that lowers the threshold below a floor that a revert kept", floorTwoUnderThresholdOne, func(e *env) error {
			in, doc := e.docAfter(2, "", 1, e.a)
			return e.store.RecordApplied(e.t.Context(), in, doc, bundle.Step{})
		}, func(live int, done bool) int {
			if done {
				return live
			}
			return 2
		}},
		{"a revert of a change whose own floor write was lost", func(e *env) {
			in, doc := e.doc(2, e.a, e.b)
			b, err := verify.EncodeApplied(in, doc, bundle.Step{})
			e.must(err)
			e.write("applied.json", b)
		}, func(e *env) error { return e.store.Land(e.t.Context(), e.hash, undoneHashes) }, func(int, bool) int { return 2 }},
	} {
		t.Run(row.name, func(t *testing.T) {
			setup := func(failAt int) (*env, *faultRunner) {
				e := newEnv(t)
				e.populate()
				row.prep(e)
				fault := &faultRunner{Runner: e.run, failAt: failAt}
				e.store.run = fault
				return e, fault
			}
			probe, fault := setup(0)
			if err := row.call(probe); err != nil {
				t.Fatalf("a healthy change failed: %v", err)
			}
			for k := 1; k <= fault.calls+1; k++ {
				e, _ := setup(k)
				if err := row.call(e); k <= fault.calls != errors.Is(err, errBoom) {
					t.Fatalf("write %d of %d: got %v", k, fault.calls, err)
				}
				applied, _, err := e.open().Applied(t.Context())
				e.must(err)
				g, _ := applied.Grants()
				if n, err := e.open().ThresholdFloor(t.Context()); err != nil || n != row.floor(int(g.AdminThreshold), k > fault.calls) { //nolint:gosec // G115: at most 15
					t.Errorf("after write %d the document that runs is at threshold %d and the floor is %d, %v", k, g.AdminThreshold, n, err)
				}
			}
		})
	}
}

func TestAFirstDocumentThatACrashCutShortIsRecordedAgainFromItsStage(t *testing.T) {
	setup := func(fault *faultRunner) (*env, verify.Applying) {
		e := newEnv(t)
		e.must(e.store.SetEnrolment(t.Context(), e.enrolment()))
		in, doc := e.doc(1, e.a)
		a := verify.Applying{Signed: in, Doc: doc, Generation: "apply-1"}
		e.must(e.store.Stage(t.Context(), a))
		fault.Runner, e.store.run = e.run, fault
		return e, a
	}
	fault := &faultRunner{}
	probe, a := setup(fault)
	probe.must(probe.store.RecordApplied(t.Context(), a.Signed, a.Doc, a.Step))
	if want := []string{"replaced.json", "mark.json", "accounts.json", "applied.json", "floor.json"}; !slices.Equal(fault.paths, want) {
		t.Fatalf("a first document wrote %v, want %v", fault.paths, want)
	}
	for k := 1; k <= fault.calls; k++ {
		e, _ := setup(&faultRunner{failAt: k})
		if err := e.store.RecordApplied(t.Context(), a.Signed, a.Doc, a.Step); !errors.Is(err, errBoom) {
			t.Fatalf("write %d: got %v", k, err)
		}
		next := e.open()
		staged, ok, err := next.Staged(t.Context())
		if err != nil || !ok {
			t.Fatalf("after write %d the stage reads %v, %v", k, ok, err)
		}
		e.must(next.RecordApplied(t.Context(), staged.Signed, staged.Doc, staged.Step))
		e.must(next.Unstage(t.Context()))
		if n, err := e.open().ThresholdFloor(t.Context()); err != nil || n != 1 {
			t.Errorf("after a crash at write %d and the next run the floor is %d, %v; want 1", k, n, err)
		}
	}
}

func TestTheFirstDocumentMakesTheFilesThatALaterLossIsToldBy(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	e.must(e.store.SetTimeMark(ctx, nowUnix))
	in, doc := e.doc(1, e.a)
	e.must(e.store.RecordApplied(ctx, in, doc, bundle.Step{}))
	for _, name := range []string{"floor.json", "replaced.json", "mark.json", "accounts.json"} {
		if _, err := os.Stat(e.path(name)); err != nil {
			t.Errorf("the first document left no %s: %v", name, err)
		}
	}
	if m, err := e.open().TimeMark(ctx); err != nil || m != nowUnix {
		t.Errorf("TimeMark = %d, %v; want the mark that was there", m, err)
	}
	if r, err := e.open().Accounts(ctx); err != nil || !reflect.DeepEqual(r, accounts.Record{}) {
		t.Errorf("Accounts = %+v, %v; want the empty record", r, err)
	}
}

func TestEveryDocumentThatARevertUndidIsDroppedWhenSyncSendsItAgain(t *testing.T) {
	e := newEnv(t)
	e.populate()
	ctx := t.Context()
	checker := verify.New(e.verifier, e.store, nil)
	first, firstDoc := e.docAfter(2, e.hash, 1, e.a)
	second, secondDoc := e.docAfter(3, firstDoc.Hash(), 1, e.a)
	for _, c := range []struct {
		in  verify.Signed
		doc bundle.Parsed
	}{{first, firstDoc}, {second, secondDoc}} {
		v, err := checker.Grants(ctx, c.in.Raw, c.in.Sigs, now)
		if err != nil || v.Outcome != verify.Accepted {
			t.Fatalf("the change was not accepted: %v, %v, %v", v.Outcome, v.Reason, err)
		}
		e.must(e.store.RecordApplied(ctx, c.in, c.doc, v.Step))
	}
	e.must(e.store.Land(ctx, e.hash, []string{firstDoc.Hash(), secondDoc.Hash()}))
	if h, err := e.open().Replaced(ctx); err != nil || !slices.Equal(h, []string{replacedHash, firstDoc.Hash(), secondDoc.Hash()}) {
		t.Errorf("Replaced = %v, %v; want the delegated document and both undone ones, oldest first", h, err)
	}
	v, err := checker.Grants(ctx, first.Raw, first.Sigs, now)
	if err != nil || v.Outcome != verify.Stale || !errors.Is(v.Reason, bundle.ErrReplaced) {
		t.Errorf("the first undone document came again and got %v, %v, %v; want it dropped as stale, since it is replaced", v.Outcome, v.Reason, err)
	}
}

func TestAWriteThatItsReaderWouldRefuseChangesNothing(t *testing.T) {
	for _, row := range []struct {
		name string
		call func(*env) error
	}{
		{"RecordApplied with bytes that are not the verified document", func(e *env) error {
			in, doc := e.doc(1, e.a)
			in.Raw = append(in.Raw, ' ')
			return e.store.RecordApplied(e.t.Context(), in, doc, bundle.Step{})
		}},
		{"KeepRecord of a record that the verdict does not keep", func(e *env) error {
			in, v := e.rec("3")
			v.Kept = false
			return e.store.KeepRecord(e.t.Context(), in, v)
		}},
		{"KeepRecord of a refusal with Scope or Quorum that has no basis", func(e *env) error {
			in, v := e.rec("3")
			v.Outcome, v.Reason = verify.Refused, bundle.ErrScope
			return e.store.KeepRecord(e.t.Context(), in, v)
		}},
		{"KeepRecord of a record in a namespace that holds no record", func(e *env) error {
			in, v := e.rec("3")
			v.Namespace = bundle.NamespaceGrants
			return e.store.KeepRecord(e.t.Context(), in, v)
		}},
		{"SetEnrolment with a threshold that no document names", func(e *env) error {
			en := e.enrolment()
			en.Threshold = 17
			return e.store.SetEnrolment(e.t.Context(), en)
		}},
		{"SetAccounts with an account that is no account", func(e *env) error {
			r := accountsRecord
			r.Created = []string{"Not An Account"}
			return e.store.SetAccounts(e.t.Context(), r)
		}},
		{"Stage under a generation name that Install would refuse", func(e *env) error {
			a := e.staging()
			a.Generation = "apply-2.staging"
			return e.store.Stage(e.t.Context(), a)
		}},
		{"KeepConfirmed of a document that is not the applied one", func(e *env) error {
			return e.store.KeepConfirmed(e.t.Context(), undoneHash)
		}},
		{"Land with no reverted document, which would leave the rollback guard without it", func(e *env) error {
			return e.store.Land(e.t.Context(), e.hash, nil)
		}},
		{"Land with a reverted string that is no hash after one that is", func(e *env) error {
			return e.store.Land(e.t.Context(), e.hash, []string{undoneHash, "x"})
		}},
		{"SetReadmitting after a record ID that is no ID", func(e *env) error {
			return e.store.SetReadmitting(e.t.Context(), Readmission{Doc: e.hash, After: "x"})
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := newEnv(t)
			e.populate()
			fault := &faultRunner{Runner: e.run}
			e.store.run = fault
			before := e.snapshot()
			if err := row.call(e); err == nil || fault.calls != 0 || !maps.Equal(before, e.snapshot()) {
				t.Errorf("got %v after %d changes", err, fault.calls)
			}
		})
	}
}
