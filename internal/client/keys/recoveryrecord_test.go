package keys

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

type recordWorld struct {
	dir string
	s   State
}

func newRecordWorld(t *testing.T) *recordWorld { return &recordWorld{dir: t.TempDir()} }

func (w *recordWorld) drops() *RecordedDrops { return w.s.Recovery.Drops }

func policyAt(t *testing.T, version uint64) []byte {
	t.Helper()
	_, line := newPubFile(t)
	d := policydoc.Doc{
		Tenant: recoveredAccount.Tenant, Version: version, Expires: 2_000_000_000,
		AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: line, Label: "laptop", Kind: "software"}), AdminThreshold: 1,
	}
	if version > 1 {
		d.Previous = "sha256:" + strings.Repeat("ab", 32)
	}
	raw, err := policydoc.Encode(&d)
	if err != nil {
		t.Fatalf("the test's policy does not encode: %v", err)
	}
	return raw
}

func grantsFor(t *testing.T, server string) *ownerv1.PublishGrantsRequest {
	t.Helper()
	_, line := newPubFile(t)
	g := bundle.Grants{Tenant: recoveredAccount.Tenant, Server: server, Version: 1, Expires: 2_000_000_000, AdminKeys: canon.NewList(line), AdminThreshold: 1}
	_, raw, err := bundle.NewGrantsDraft(g)
	if err != nil {
		t.Fatalf("the test's grants document does not encode: %v", err)
	}
	return &ownerv1.PublishGrantsRequest{Grants: &commonv1.Entry{Object: raw, Sigs: [][]byte{[]byte("a signature")}}}
}

func (w *recordWorld) waiting(t *testing.T) {
	t.Helper()
	if err := w.s.SaveWaitingDrops(w.dir, WaitingDrops{Policy: policyAt(t, 3), KeyList: []byte("the drops' key list"), Records: [][]byte{[]byte("a record")}, Cuts: [][]byte{[]byte("a cut")}, Lines: dropsLines, Facts: dropsFacts}); err != nil {
		t.Fatal(err)
	}
}

var dropsLines = []string{"The drops revoke phone."}

var dropsFacts = []byte(`{"short":false}`)

var (
	dropsSigned      = DropsSignatures{Policy: []byte("p"), KeyList: []byte("k"), Records: [][]byte{[]byte("r1"), []byte("r2")}}
	dropsSignedAgain = DropsSignatures{Policy: []byte("p2"), KeyList: []byte("k2"), Records: [][]byte{[]byte("r1b"), []byte("r2b")}}
)

func (w *recordWorld) blockSecondGrants(t *testing.T) (grants []*ownerv1.PublishGrantsRequest, taken string) {
	t.Helper()
	second := grantsFor(t, "web2")
	taken = filepath.Join(w.dir, localstate.RecoveryDir, fileName(hashOf(second.GetGrants().GetObject())))
	if err := os.Mkdir(taken, 0o700); err != nil {
		t.Fatal(err)
	}
	return []*ownerv1.PublishGrantsRequest{grantsFor(t, "web1"), second}, taken
}

func (w *recordWorld) wantOnlySignatures(t *testing.T, sigs DropsSignatures) {
	t.Helper()
	d := w.drops()
	for i, f := range []struct {
		kind EntryKind
		hash string
		sig  []byte
	}{
		{PolicyEntry, d.Hash, sigs.Policy}, {KeyListEntry, d.KeyList, sigs.KeyList},
		{RecordEntry, d.Records[0], sigs.Records[0]}, {RecordEntry, d.Records[1], sigs.Records[1]},
	} {
		e, err := RecoveryEntry(w.dir, f.hash, f.kind)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.GetSigs(); len(got) != 1 || !bytes.Equal(got[0], f.sig) {
			t.Errorf("file %d holds the signatures %q, want only %q", i, got, f.sig)
		}
	}
}

func (w *recordWorld) index(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(w.s.Recovery)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func (w *recordWorld) signed(t *testing.T) {
	t.Helper()
	w.waiting(t)
	if err := w.s.SaveSignedDrops(w.dir, dropsSigned, []*ownerv1.PublishGrantsRequest{grantsFor(t, "web1"), grantsFor(t, "web2")}); err != nil {
		t.Fatal(err)
	}
}

func recoveryPair(t *testing.T) *ownerv1.PublishPolicyRequest { return recoveryPairAt(t, 4) }

func recoveryPairAt(t *testing.T, version uint64) *ownerv1.PublishPolicyRequest {
	t.Helper()
	return &ownerv1.PublishPolicyRequest{
		Policy:  &commonv1.Entry{Object: policyAt(t, version), Sigs: [][]byte{[]byte("the recovery key's"), []byte("the helper's")}},
		Keylist: &commonv1.Entry{Object: []byte("the publish's key list"), Sigs: [][]byte{[]byte("the recovery key's")}},
	}
}

func (w *recordWorld) published(t *testing.T) {
	t.Helper()
	w.signed(t)
	if err := w.s.SaveRecoveryPublish(w.dir, recoveryPair(t), []*ownerv1.PublishGrantsRequest{grantsFor(t, "web1"), grantsFor(t, "web2")}, false); err != nil {
		t.Fatal(err)
	}
}

func (w *recordWorld) files(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(w.dir, localstate.RecoveryDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func (w *recordWorld) stateBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(w.dir, localstate.StateFile))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (w *recordWorld) moveToLink(t *testing.T, path, target string) {
	t.Helper()
	if err := os.Rename(path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func TestARecoveryFileIsReadOnlyAsTheDocumentItIsNamedFor(t *testing.T) {
	tests := []struct {
		name  string
		read  func(t *testing.T, w *recordWorld) error
		want  string
		named bool
	}{
		{"the file of the drops' policy", func(_ *testing.T, w *recordWorld) error {
			_, _, err := RecoveryPolicy(w.dir, w.drops().Version, w.drops().Hash)
			return err
		}, "", false},
		{"a file whose object is another document", func(t *testing.T, w *recordWorld) error {
			other, err := os.ReadFile(filepath.Join(w.dir, localstate.RecoveryDir, fileName(w.drops().KeyList)))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(w.dir, localstate.RecoveryDir, fileName(w.drops().Hash)), other, 0o600); err != nil { //nolint:gosec // G703: the test's own temporary directory
				t.Fatal(err)
			}
			_, err = RecoveryEntry(w.dir, w.drops().Hash, PolicyEntry)
			return err
		}, "holds an object that is not the document it is named for", true},
		{"a policy of another version than the index", func(_ *testing.T, w *recordWorld) error {
			_, _, err := RecoveryPolicy(w.dir, w.drops().Version+1, w.drops().Hash)
			return err
		}, "holds a policy of version 3, and the record holds version 4", true},
		{"a name that is no hash", func(_ *testing.T, w *recordWorld) error {
			_, err := RecoveryEntry(w.dir, "../state", PolicyEntry)
			return err
		}, "is not the hash of a recovery document", false},
		{"a file that is a link to the right bytes", func(t *testing.T, w *recordWorld) error {
			path := filepath.Join(w.dir, localstate.RecoveryDir, fileName(w.drops().Hash))
			w.moveToLink(t, path, filepath.Join(t.TempDir(), "elsewhere.json"))
			_, err := RecoveryEntry(w.dir, w.drops().Hash, PolicyEntry)
			return err
		}, "a link or not a regular file", true},
		{"a file that is a pipe", func(t *testing.T, w *recordWorld) error {
			path := filepath.Join(w.dir, localstate.RecoveryDir, fileName(w.drops().Hash))
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := RecoveryEntry(w.dir, w.drops().Hash, PolicyEntry)
			return err
		}, "a link or not a regular file", true},
		{"a request's entry of a record that the drops keep too, which is a file of its own", func(t *testing.T, w *recordWorld) error {
			record := []byte("a record")
			served := &commonv1.Entry{Object: record, Sigs: [][]byte{[]byte("the served signature")}}
			if err := w.s.SaveWaitingDrops(w.dir, WaitingDrops{Policy: policyAt(t, 3), KeyList: []byte("the drops' key list"), Records: [][]byte{record}, Lines: dropsLines, Facts: dropsFacts, Entries: []*commonv1.Entry{served}}); err != nil {
				t.Fatal(err)
			}
			kept, err := RecoveryEntry(w.dir, hashOf(record), RecordEntry)
			if err != nil {
				return err
			}
			entry, err := RecoveryEntry(w.dir, hashOf(record), RequestEntry)
			if err != nil {
				return err
			}
			if len(kept.GetSigs()) != 0 || len(entry.GetSigs()) != 1 {
				return errors.New("the record's file and the entry's are 1 file")
			}
			return nil
		}, "", false},
		{"a recovery directory that is a link to the right files", func(t *testing.T, w *recordWorld) error {
			w.moveToLink(t, filepath.Join(w.dir, localstate.RecoveryDir), filepath.Join(t.TempDir(), "elsewhere"))
			_, err := RecoveryEntry(w.dir, w.drops().Hash, PolicyEntry)
			return err
		}, "is a link or a file", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newRecordWorld(t)
			w.waiting(t)
			err := tc.read(t, w)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("read = %v, want the entry", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("error = %v, want %s", err, tc.want)
			case tc.named && !strings.Contains(err.Error(), fileName(w.drops().Hash)):
				t.Errorf("error = %v, want it to name the file %s", err, fileName(w.drops().Hash))
			}
		})
	}
}

func TestARecoveryWriterSavesOnlyAfterEveryFile(t *testing.T) {
	tests := []struct {
		name          string
		setup         func(w *recordWorld, t *testing.T)
		run           func(t *testing.T, w *recordWorld) error
		want          string
		check         func(t *testing.T, w *recordWorld)
		writesNothing bool
	}{
		{"every file is written", (*recordWorld).waiting, func(t *testing.T, w *recordWorld) error {
			return w.s.SaveSignedDrops(w.dir, dropsSigned, []*ownerv1.PublishGrantsRequest{grantsFor(t, "web1"), grantsFor(t, "web2")})
		}, "", nil, false},
		{"the second grants file fails", (*recordWorld).waiting, func(t *testing.T, w *recordWorld) error {
			grants, taken := w.blockSecondGrants(t)
			leftBehind := filepath.Join(w.dir, localstate.RecoveryDir, localstate.TempName(fileName(hashOf([]byte("a crashed write")))))
			if err := os.WriteFile(leftBehind, []byte("half a file"), 0o600); err != nil {
				t.Fatal(err)
			}
			err := w.s.SaveSignedDrops(w.dir, dropsSigned, grants)
			if rmErr := os.Remove(taken); rmErr != nil {
				t.Fatal(rmErr)
			}
			return err
		}, "localstate: write", nil, false},
		{"the lines file fails", (*recordWorld).waiting, func(t *testing.T, w *recordWorld) error {
			lines := []string{"Other drops revoke phone."}
			taken := filepath.Join(w.dir, localstate.RecoveryDir, fileName(hashOf(linesObject(lines))))
			if err := os.Mkdir(taken, 0o700); err != nil {
				t.Fatal(err)
			}
			err := w.s.SaveWaitingDrops(w.dir, WaitingDrops{Policy: policyAt(t, 3), KeyList: []byte("another key list"), Lines: lines, Facts: dropsFacts})
			if rmErr := os.Remove(taken); rmErr != nil {
				t.Fatal(rmErr)
			}
			return err
		}, "localstate: write", nil, false},
		{"a rerun after a crash replaces the signatures", (*recordWorld).waiting, func(t *testing.T, w *recordWorld) error {
			grants, taken := w.blockSecondGrants(t)
			if err := w.s.SaveSignedDrops(w.dir, dropsSigned, grants); err == nil {
				t.Fatal("the first run signed, want it to fail at the second grants file")
			}
			if err := os.Remove(taken); err != nil {
				t.Fatal(err)
			}
			return w.s.SaveSignedDrops(w.dir, dropsSignedAgain, grants)
		}, "", func(t *testing.T, w *recordWorld) { w.wantOnlySignatures(t, dropsSignedAgain) }, false},
		{"signing when no drops wait", (*recordWorld).signed, func(t *testing.T, w *recordWorld) error {
			return w.s.SaveSignedDrops(w.dir, dropsSigned, nil)
		}, "holds no waiting drops", nil, true},
		{"drops at version 1", (*recordWorld).waiting, func(t *testing.T, w *recordWorld) error {
			return w.s.SaveWaitingDrops(w.dir, WaitingDrops{Policy: policyAt(t, 1), KeyList: []byte("another key list"), Facts: dropsFacts})
		}, "the version is 1", nil, true},
		{"2 grants documents for 1 server", (*recordWorld).waiting, func(t *testing.T, w *recordWorld) error {
			return w.s.SaveSignedDrops(w.dir, dropsSigned, []*ownerv1.PublishGrantsRequest{grantsFor(t, "web1"), grantsFor(t, "web1")})
		}, "2 sets of access rules are for server web1", nil, true},
		{"signatures that are not 1 for each record", (*recordWorld).waiting, func(t *testing.T, w *recordWorld) error {
			return w.s.SaveSignedDrops(w.dir, DropsSignatures{Policy: []byte("p"), KeyList: []byte("k"), Records: [][]byte{[]byte("r1")}}, nil)
		}, "1 signatures for the 2 records", nil, true},
		{"lines 1 byte past their file's cap", (*recordWorld).waiting, func(t *testing.T, w *recordWorld) error {
			lines := []string{strings.Repeat("a", MaxLinesBytes+LinesBeside)}
			return w.s.SaveWaitingDrops(w.dir, WaitingDrops{Policy: policyAt(t, 3), KeyList: []byte("another key list"), Lines: lines, Facts: dropsFacts})
		}, ErrLinesTooLarge.Error(), nil, true},
		{"drops with no structured description", (*recordWorld).waiting, func(t *testing.T, w *recordWorld) error {
			return w.s.SaveWaitingDrops(w.dir, WaitingDrops{Policy: policyAt(t, 3), KeyList: []byte("another key list"), Lines: dropsLines})
		}, ErrFactsEmpty.Error(), nil, true},
		{"a structured description 1 byte past its share", (*recordWorld).waiting, func(t *testing.T, w *recordWorld) error {
			facts := make([]byte, MaxFactsBytes+1)
			return w.s.SaveWaitingDrops(w.dir, WaitingDrops{Policy: policyAt(t, 3), KeyList: []byte("another key list"), Lines: dropsLines, Facts: facts})
		}, ErrFactsTooLarge.Error(), nil, true},
		{"a waiting writer when signed drops are held", (*recordWorld).signed, func(t *testing.T, w *recordWorld) error {
			return w.s.SaveWaitingDrops(w.dir, WaitingDrops{Policy: policyAt(t, 3), KeyList: []byte("a key list"), Facts: dropsFacts})
		}, ErrRecordHeld.Error(), nil, true},
		{"a recovery publish when one is held", (*recordWorld).published, func(t *testing.T, w *recordWorld) error {
			return w.s.SaveRecoveryPublish(w.dir, recoveryPair(t), nil, false)
		}, ErrRecordHeld.Error(), nil, true},
		{"a recovery publish over waiting drops", (*recordWorld).waiting, func(t *testing.T, w *recordWorld) error {
			return w.s.SaveRecoveryPublish(w.dir, recoveryPair(t), []*ownerv1.PublishGrantsRequest{grantsFor(t, "web1")}, false)
		}, "over drops that the recovery key has not signed", nil, true},
		{"a recovery publish at the signed drops' version", (*recordWorld).signed, func(t *testing.T, w *recordWorld) error {
			return w.s.SaveRecoveryPublish(w.dir, recoveryPairAt(t, 3), nil, false)
		}, "not above the signed drops", nil, true},
		{"a save of a publish over waiting drops", (*recordWorld).waiting, func(_ *testing.T, w *recordWorld) error {
			d := w.drops()
			over := w.s
			over.Recovery = &Recovery{Drops: d, Publish: &RecordedPublish{Version: d.Version + 1, Hash: d.Hash, KeyList: d.KeyList}}
			return Save(w.dir, over)
		}, "nothing was saved", nil, true},
		{"a save of drops with more carried records and cuts than records", (*recordWorld).waiting, func(_ *testing.T, w *recordWorld) error {
			over := w.s
			d := *w.drops()
			d.Carried = len(d.Records) - d.Cuts + 1
			over.Recovery = &Recovery{Drops: &d}
			return Save(w.dir, over)
		}, "fewer than their 2 carried records and 1 cuts", nil, true},
		{"a save of drops that name no lines", (*recordWorld).waiting, func(_ *testing.T, w *recordWorld) error {
			over := w.s
			d := *w.drops()
			d.Lines = ""
			over.Recovery = &Recovery{Drops: &d}
			return Save(w.dir, over)
		}, "the drops name no file of their lines", nil, true},
		{"a save of drops that name no structured description", (*recordWorld).waiting, func(_ *testing.T, w *recordWorld) error {
			over := w.s
			d := *w.drops()
			d.Facts = ""
			over.Recovery = &Recovery{Drops: &d}
			return Save(w.dir, over)
		}, "the drops name no file of their structured description", nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newRecordWorld(t)
			tc.setup(w, t)
			before, filesBefore, indexBefore := w.stateBytes(t), w.files(t), w.index(t)
			err := tc.run(t, w)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("writer = %v, want it to save", err)
				}
				loaded, err := Load(w.dir)
				if err != nil || !loaded.Recovery.Drops.Signed || len(loaded.RecoveryKept) != 2 {
					t.Errorf("the state after the write is %+v (%v), want signed drops and 2 kept IDs", loaded.Recovery, err)
				}
				if tc.check != nil {
					tc.check(t, w)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("writer = %v, want an error saying %q", err, tc.want)
			}
			if after := w.stateBytes(t); !bytes.Equal(after, before) {
				t.Errorf("the state after the failure is %s, want it as it was, %s", after, before)
			}
			if tc.writesNothing {
				if got := w.files(t); !slices.Equal(got, filesBefore) {
					t.Errorf("recovery/ holds %v after the refusal, want the files it held, %v", got, filesBefore)
				}
				if got := w.index(t); got != indexBefore {
					t.Errorf("the index in memory is %s after the refusal, want it as it was, %s", got, indexBefore)
				}
			}
			if err := Save(w.dir, w.s); err != nil {
				t.Fatal(err)
			}
			if got, want := len(w.files(t)), len(w.s.Recovery.files()); got != want {
				t.Errorf("recovery/ holds %d files after the next save, want the %d that the index names", got, want)
			}
		})
	}
}

func TestTheYesMarksOnlyTheLostDevicesRecordsAsDevices(t *testing.T) {
	w := newRecordWorld(t)
	carried, device, cut := []byte("a carried record"), []byte("a device's record"), []byte("a cut")
	if err := w.s.SaveWaitingDrops(w.dir, WaitingDrops{Policy: policyAt(t, 3), KeyList: []byte("a key list"), Carried: [][]byte{carried}, Records: [][]byte{device}, Cuts: [][]byte{cut}, Lines: dropsLines, Facts: dropsFacts}); err != nil {
		t.Fatal(err)
	}
	sigs := DropsSignatures{Policy: []byte("p"), KeyList: []byte("k"), Records: [][]byte{[]byte("r1"), []byte("r2"), []byte("r3")}}
	if err := w.s.SaveSignedDrops(w.dir, sigs, nil); err != nil {
		t.Fatal(err)
	}
	want := []KeptRecord{{ID: hashOf(carried)}, {ID: hashOf(device), Device: true}, {ID: hashOf(cut)}}
	if !slices.Equal(w.s.RecoveryKept, want) {
		t.Errorf("the kept IDs are %+v, want %+v", w.s.RecoveryKept, want)
	}
}

func TestTheTerminalsRecordIsKeptOnlyWhileItsRecoveryRunsAndOnce(t *testing.T) {
	tests := []struct {
		name string
		s    State
		want []KeptRecord
	}{
		{"the terminal's form with a recorded choice", State{RecoveryForm: RecoveryFormTerminal, RecoveryChosen: true}, []KeptRecord{{ID: "r1", Device: true}}},
		{"the terminal's form with its record kept already", State{RecoveryForm: RecoveryFormTerminal, RecoveryChosen: true, RecoveryKept: []KeptRecord{{ID: "r1", Device: true}}}, []KeptRecord{{ID: "r1", Device: true}}},
		{"the terminal's form with no choice, which is an ordinary revoke after the recovery", State{RecoveryForm: RecoveryFormTerminal}, nil},
		{"the app's form with a recorded choice", State{RecoveryForm: RecoveryFormApp, RecoveryChosen: true}, nil},
		{"a state of no recovery", State{}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.s.KeepTerminalRecord("r1")
			if !slices.Equal(tc.s.RecoveryKept, tc.want) {
				t.Errorf("the kept IDs are %+v, want %+v", tc.s.RecoveryKept, tc.want)
			}
		})
	}
}

func TestARecoveryDirectoryThatIsALinkIsNeverWrittenOrSweptThrough(t *testing.T) {
	tests := []struct {
		name     string
		noRecord bool
		run      func(t *testing.T, w *recordWorld) error
	}{
		{"a save that sweeps", false, func(_ *testing.T, w *recordWorld) error { return Save(w.dir, w.s) }},
		{"a writer", false, func(t *testing.T, w *recordWorld) error {
			return w.s.SaveWaitingDrops(w.dir, WaitingDrops{Policy: policyAt(t, 5), KeyList: []byte("another key list"), Facts: dropsFacts})
		}},
		{"a save of a state with no record", true, func(_ *testing.T, w *recordWorld) error { return Save(w.dir, w.s) }},
		{"a save of a state with marks and no publish", true, func(_ *testing.T, w *recordWorld) error {
			w.s.Recovery = &Recovery{Done: true}
			return Save(w.dir, w.s)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newRecordWorld(t)
			target := filepath.Join(t.TempDir(), "elsewhere")
			if tc.noRecord {
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, filepath.Join(w.dir, localstate.RecoveryDir)); err != nil {
					t.Fatal(err)
				}
			} else {
				w.waiting(t)
				w.moveToLink(t, filepath.Join(w.dir, localstate.RecoveryDir), target)
			}
			foreign := filepath.Join(target, "not-the-records.txt")
			if err := os.WriteFile(foreign, []byte("not ours"), 0o600); err != nil {
				t.Fatal(err)
			}
			before := countEntries(t, target)

			err := tc.run(t, w)
			if tc.noRecord && err != nil {
				t.Errorf("save = %v, want it to succeed with no record behind the link", err)
			}
			if !tc.noRecord && (err == nil || !strings.Contains(err.Error(), "is a link or a file")) {
				t.Errorf("error = %v, want one saying that recovery/ is a link", err)
			}
			if _, statErr := os.Stat(foreign); statErr != nil {
				t.Errorf("the file in the directory that recovery/ links to is gone: %v", statErr)
			}
			if got := countEntries(t, target); got != before {
				t.Errorf("the directory that recovery/ links to holds %d entries, want the %d it held", got, before)
			}
		})
	}
}

func countEntries(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

var oldCut = RefusedCut{Field: CutFieldAdmin, Label: "old", Fingerprint: "SHA256:" + strings.Repeat("A", 43)}

func TestLettingGoOfAPublishKeepsTheMarksBesideIt(t *testing.T) {
	tests := []struct {
		name        string
		letGo       func(s *State)
		marks       bool
		wantDrops   bool
		wantRecover bool
	}{
		{"a publish let go keeps the drops and the marks", (*State).LetGoPublish, true, true, true},
		{"drops let go keep the marks", (*State).LetGoDrops, true, false, true},
		{"drops let go with no mark leave no record", (*State).LetGoDrops, false, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := &Recovery{Drops: &RecordedDrops{Version: 3}, Publish: &RecordedPublish{Version: 4}}
			if tc.marks {
				rec.CutRefused, rec.Refused, rec.Done = []RefusedCut{oldCut}, []string{"db1"}, true
				rec.Methods = &RecordedMethods{Picks: []ShownMethod{{ID: strings.Repeat("1", 32)}}}
			}
			s := State{Recovery: rec}
			tc.letGo(&s)
			if (s.Recovery != nil) != tc.wantRecover {
				t.Fatalf("the record after the letting go is %+v, want it held = %t", s.Recovery, tc.wantRecover)
			}
			if s.Recovery == nil {
				return
			}
			if s.Recovery.Publish != nil || (s.Recovery.Drops != nil) != tc.wantDrops {
				t.Errorf("the publishes after the letting go are %+v, want the drops held = %t and no publish", s.Recovery, tc.wantDrops)
			}
			if !slices.Equal(s.Recovery.CutRefused, []RefusedCut{oldCut}) || !slices.Equal(s.Recovery.Refused, []string{"db1"}) || !s.Recovery.Done || s.Recovery.Methods == nil {
				t.Errorf("the marks after the letting go are %+v, want the cut label, the server, Done and the choice of methods", s.Recovery)
			}
		})
	}
}

func TestEveryWriterOfTheRecordKeepsTheMarksBesideIt(t *testing.T) {
	w := newRecordWorld(t)
	w.s.Recovery = &Recovery{CutRefused: []RefusedCut{oldCut}, Refused: []string{"db1"}, Done: true}
	steps := []struct {
		name  string
		write func(t *testing.T)
	}{
		{"the waiting drops", w.waiting},
		{"the signed drops", func(t *testing.T) {
			if err := w.s.SaveSignedDrops(w.dir, dropsSigned, []*ownerv1.PublishGrantsRequest{grantsFor(t, "web1"), grantsFor(t, "web2")}); err != nil {
				t.Fatal(err)
			}
		}},
		{"the recovery publish", func(t *testing.T) {
			if err := w.s.SaveRecoveryPublish(w.dir, recoveryPair(t), nil, false); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, step := range steps {
		step.write(t)
		if r := w.s.Recovery; !slices.Equal(r.CutRefused, []RefusedCut{oldCut}) || !slices.Equal(r.Refused, []string{"db1"}) || !r.Done {
			t.Errorf("the index after %s is %s, want the marks beside it", step.name, w.index(t))
		}
	}
}

func TestLettingGoLeavesNoFileOfThePublish(t *testing.T) {
	tests := []struct {
		name      string
		letGo     func(s *State)
		dropsStay bool
	}{
		{"a publish let go", (*State).LetGoPublish, true},
		{"drops let go with kept IDs", (*State).LetGoDrops, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newRecordWorld(t)
			w.published(t)
			kept := slices.Clone(w.s.RecoveryKept)
			owners := filepath.Join(w.dir, localstate.RecoveryDir, "notes")
			if err := os.Mkdir(owners, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(owners, "keep.txt"), []byte("not ours"), 0o600); err != nil {
				t.Fatal(err)
			}
			named := fileName(hashOf([]byte("not a record")))
			if err := os.MkdirAll(filepath.Join(w.dir, localstate.RecoveryDir, named), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(w.dir, localstate.RecoveryDir, named, "keep.txt"), []byte("not ours"), 0o600); err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.WriteFile(outside, []byte("not ours"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(w.dir, localstate.RecoveryDir, fileName(hashOf([]byte("a stray link"))))); err != nil {
				t.Fatal(err)
			}
			want := []string{"notes", named}
			if tc.dropsStay {
				want = append(want, (&Recovery{Drops: w.drops()}).files()...)
			}
			tc.letGo(&w.s)
			if err := Save(w.dir, w.s); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(owners, "keep.txt")); err != nil {
				t.Errorf("the owner's own file under recovery/ is gone: %v", err)
			}
			if _, err := os.Stat(outside); err != nil {
				t.Errorf("what the swept link pointed to is gone: %v", err)
			}
			got := w.files(t)
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("recovery/ still holds %d files, want %d", len(got), len(want))
			}
			if !slices.Equal(w.s.RecoveryKept, kept) {
				t.Errorf("kept = %v, want %v, which outlive the drops", w.s.RecoveryKept, kept)
			}
			if tc.dropsStay {
				if _, _, err := RecoveryPolicy(w.dir, w.drops().Version, w.drops().Hash); err != nil {
					t.Errorf("the drops' policy no longer reads: %v", err)
				}
			}
		})
	}
}

// TestASweepThatCannotDeleteLeavesTheStateSavedAndSaysSo uses a link at the directory because it fails the sweep for any uid,
// which a directory that refuses a deletion does not for root.
func TestASweepThatCannotDeleteLeavesTheStateSavedAndSaysSo(t *testing.T) {
	w := newRecordWorld(t)
	w.published(t)
	w.moveToLink(t, filepath.Join(w.dir, localstate.RecoveryDir), filepath.Join(t.TempDir(), "elsewhere"))
	w.s.LetGoPublish()
	if err := Save(w.dir, w.s); !errors.Is(err, ErrNotSwept) {
		t.Fatalf("Save = %v, want an error that wraps %v", err, ErrNotSwept)
	}
	got, err := Load(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Recovery == nil || got.Recovery.Publish != nil {
		t.Errorf("Load = a recovery index of %+v, want the saved one, which no longer names the publish", got.Recovery)
	}
}

func TestTheChoiceOfMethodsIsRecordedOnlyWithinItsRules(t *testing.T) {
	t.Parallel()
	google, other := strings.Repeat("1", 32), strings.Repeat("2", 32)
	picks := func(ids ...string) []ShownMethod {
		var out []ShownMethod
		for _, id := range ids {
			out = append(out, ShownMethod{ID: id, Kind: names.MethodGoogle, Subject: "109876543210"})
		}
		return out
	}
	remove := func(t *testing.T, op string) []byte {
		t.Helper()
		const aud = "123e4567-e89b-42d3-a456-426614174000 https://coordinator.example.com:8443 sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
		c := readauth.MethodChange{Aud: aud, Change: strings.Repeat("a", 32), Op: op, Iat: 1_764_000_000, Exp: 1_764_000_300}
		if op == readauth.OpRemove {
			c.Provider, c.Subject = names.MethodGoogle, "109876543210"
		}
		doc, err := c.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	tests := []struct {
		name  string
		write func(t *testing.T, s *State) error
		want  error
	}{
		{"an ID that is no method's", func(_ *testing.T, s *State) error { return s.RecordMethods(picks("G" + google[1:])) }, nil},
		{"1 method picked twice", func(_ *testing.T, s *State) error { return s.RecordMethods(picks(google, google)) }, nil},
		{"a second choice", func(t *testing.T, s *State) error {
			if err := s.RecordMethods(nil); err != nil {
				t.Fatal(err)
			}
			return s.RecordMethods(picks(google))
		}, ErrMethodsChosen},
		{"a removal of a method that the choice doesn't drop", func(t *testing.T, s *State) error {
			if err := s.RecordMethods(picks(google)); err != nil {
				t.Fatal(err)
			}
			return s.RecordRemoval(RecordedRemoval{Method: other, Doc: remove(t, readauth.OpRemove), Sig: []byte("sig")})
		}, nil},
		{"a removal that is no remove document", func(t *testing.T, s *State) error {
			if err := s.RecordMethods(picks(google)); err != nil {
				t.Fatal(err)
			}
			return s.RecordRemoval(RecordedRemoval{Method: google, Doc: remove(t, readauth.OpDisableProviders), Sig: []byte("sig")})
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var s State
			err := tc.write(t, &s)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Errorf("the write = %v, want a refusal that wraps %v", err, tc.want)
			}
		})
	}
	var s State
	if err := s.RecordMethods(picks(google)); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordRemoval(RecordedRemoval{Method: google, Doc: remove(t, readauth.OpRemove), Sig: []byte("sig")}); err != nil {
		t.Errorf("the removal of the picked method = %v, want it recorded", err)
	}
}
