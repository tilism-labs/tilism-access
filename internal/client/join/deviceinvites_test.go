package join

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

const (
	recordInviteID    = "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f"
	recordOtherID     = "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0"
	recordLabel       = "desktop"
	recordKeyLine     = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c"
	recordReadLine    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFZ1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081"
	recordFilePath    = "/data/app/token-1"
	recordHeadHash    = "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658"
	recordHeadVersion = 7
	recordKeptChange  = "c-0123456789abcdef0123456789abcdef"
)

const readableByOthers os.FileMode = 0o644

func openRecords(t *testing.T) (*DeviceInvites, string) {
	t.Helper()
	owner := t.TempDir()
	d, err := OpenDeviceInvites(owner)
	if err != nil {
		t.Fatal(err)
	}
	return d, owner
}

func fullAddRecord() AddRecord {
	return AddRecord{
		Label: recordLabel, File: recordFilePath, Invite: []byte("the invite's bytes"), Sig: []byte("its signature"),
		Seal: []byte("the seal's bytes"), HeadVersion: recordHeadVersion, HeadHash: recordHeadHash, InvitedBy: "laptop", FileWritten: true, Stood: true,
		JoinKey: recordKeyLine, JoinReadKey: recordReadLine, Approver: "laptop", KeptChange: recordKeptChange, End: "refused",
	}
}

func fullApproveRecord() ApproveRecord {
	return ApproveRecord{
		Label: recordLabel, InviteID: recordInviteID, Invite: []byte(workedDeviceInvite), Version: recordHeadVersion, InvitedBy: "laptop",
		JoinKey: recordKeyLine, JoinReadKey: recordReadLine, Approver: "laptop", KeptChange: recordKeptChange, End: "joined",
	}
}

func TestTheStoreReadsBackWhatItWroteAndNothingBeforeIt(t *testing.T) {
	t.Parallel()
	d, _ := openRecords(t)
	if _, found, err := d.ReadAdd(recordLabel); found || err != nil {
		t.Fatalf("ReadAdd of a label with no record = %v, %v, want not found", found, err)
	}
	if _, found, err := d.ReadApprove(recordLabel, recordInviteID); found || err != nil {
		t.Fatalf("ReadApprove of an invite with no record = %v, %v, want not found", found, err)
	}
	add := fullAddRecord()
	for _, end := range []string{"", "cancelled"} {
		add.End = end
		if err := d.WriteAdd(add); err != nil {
			t.Fatal(err)
		}
		want := add
		want.V = recordVersion
		got, found, err := d.ReadAdd(recordLabel)
		if err != nil || !found || !addEqual(got, want) {
			t.Fatalf("ReadAdd after a write with the end %q = %+v, %v, %v, want %+v", end, got, found, err, want)
		}
	}
	approve := fullApproveRecord()
	if err := d.WriteApprove(approve); err != nil {
		t.Fatal(err)
	}
	approve.V = recordVersion
	if got, found, err := d.ReadApprove(recordLabel, recordInviteID); err != nil || !found || !bytes.Equal(mustJSON(t, got), mustJSON(t, approve)) {
		t.Fatalf("ReadApprove = %+v, %v, %v, want %+v", got, found, err, approve)
	}
}

func addEqual(a, b AddRecord) bool {
	return bytes.Equal(a.Invite, b.Invite) && bytes.Equal(a.Sig, b.Sig) && bytes.Equal(a.Seal, b.Seal) &&
		a.V == b.V && a.Label == b.Label && a.File == b.File && a.HeadVersion == b.HeadVersion && a.HeadHash == b.HeadHash &&
		a.FileWritten == b.FileWritten && a.Stood == b.Stood && a.JoinKey == b.JoinKey && a.JoinReadKey == b.JoinReadKey && a.Approver == b.Approver && a.KeptChange == b.KeptChange && a.End == b.End
}

func TestARecordNameOutsideItsGrammarIsRefused(t *testing.T) {
	t.Parallel()
	upper := strings.ToUpper(recordInviteID[:30]) + "AB"
	for _, tc := range []struct {
		name string
		call func(d *DeviceInvites) error
	}{
		{"a label that climbs out of the store, written", func(d *DeviceInvites) error {
			return d.WriteAdd(AddRecord{Label: "../x"})
		}},
		{"a label with a separator, read", func(d *DeviceInvites) error {
			_, _, err := d.ReadAdd("a/b")
			return err
		}},
		{"an upper-case invite_id, written", func(d *DeviceInvites) error {
			return d.WriteApprove(ApproveRecord{Label: recordLabel, InviteID: upper})
		}},
		{"an upper-case invite_id, read", func(d *DeviceInvites) error {
			_, _, err := d.ReadApprove(recordLabel, upper)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, owner := openRecords(t)
			if err := tc.call(d); err == nil {
				t.Fatal("the name was taken, want a refusal")
			}
			var made []string
			err := filepath.WalkDir(owner, func(path string, _ fs.DirEntry, err error) error {
				made = append(made, path)
				return err
			})
			if want := []string{owner, filepath.Join(owner, localstate.DeviceInvitesDir)}; err != nil || !slices.Equal(made, want) {
				t.Errorf("the owner state holds %v (%v) after the refusal, want only %v", made, err, want)
			}
		})
	}
}

func TestARecordThatIsALinkOrNotPrivateIsRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, d *DeviceInvites, path string)
	}{
		{"a link to a good record", func(t *testing.T, d *DeviceInvites, path string) {
			other := fullAddRecord()
			other.Label = "other"
			if err := d.WriteAdd(other); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(d.dir, addPrefix+"other"+jsonSuffix), path); err != nil {
				t.Fatal(err)
			}
		}},
		{"a record with mode 0644", func(t *testing.T, d *DeviceInvites, path string) {
			if err := d.WriteAdd(fullAddRecord()); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, readableByOthers); err != nil {
				t.Fatal(err)
			}
		}},
		{"a FIFO", func(t *testing.T, _ *DeviceInvites, path string) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, _ := openRecords(t)
			path, err := d.addPath(recordLabel)
			if err != nil {
				t.Fatal(err)
			}
			tc.plant(t, d, path)
			if _, found, err := d.ReadAdd(recordLabel); found || !errors.Is(err, localstate.ErrNotPrivateFile) {
				t.Errorf("ReadAdd = found %v, %v, want a refusal that is %v", found, err, localstate.ErrNotPrivateFile)
			}
		})
	}
}

func TestTheRecordsHoldNoTokenWordNonceOrCode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		write func(d *DeviceInvites) error
		path  func(d *DeviceInvites) (string, error)
		keys  []string
	}{
		{"the add record",
			func(d *DeviceInvites) error { return d.WriteAdd(fullAddRecord()) },
			func(d *DeviceInvites) (string, error) { return d.addPath(recordLabel) },
			[]string{"approver", "end", "file", "file_written", "head_hash", "head_version", "invite", "invited_by", "join_key", "join_read_key", "kept_change", "label", "seal", "sig", "stood", "v"}},
		{"the approve record",
			func(d *DeviceInvites) error { return d.WriteApprove(fullApproveRecord()) },
			func(d *DeviceInvites) (string, error) { return d.approvePath(recordInviteID) },
			[]string{"approver", "end", "invite", "invite_id", "invited_by", "join_key", "join_read_key", "kept_change", "label", "v", "version"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, _ := openRecords(t)
			if err := tc.write(d); err != nil {
				t.Fatal(err)
			}
			path, err := tc.path(d)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path) //nolint:gosec // G304: a file in the test's own temporary directory
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			var got []string
			for k := range fields {
				got = append(got, k)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.keys) {
				t.Errorf("the keys are %v, want %v", got, tc.keys)
			}
			words := workedDeviceToken()
			for _, i := range []int{0, 3, 4, 6, 7} {
				if bytes.Contains(raw, []byte(words[i])) {
					t.Errorf("the record holds word %d of the device token, which it must not", i+1)
				}
			}
		})
	}
}

func TestARecordOfAnotherVersionOrOverTheCapIsRefused(t *testing.T) {
	t.Parallel()
	good := string(mustJSON(t, map[string]any{"v": 1, "label": recordLabel, "file": "f", "invite": "", "sig": "", "seal": "", "head_version": 1,
		"head_hash": "h", "invited_by": "laptop", "file_written": false, "stood": false, "join_key": "", "join_read_key": "", "end": ""}))
	for _, tc := range []struct{ name, body, want string }{
		{"version 2 with a field that changed type", `{"v":2,"label":"desktop","invite":{"changed":true}}`, "version 2"},
		{"version 0", strings.Replace(good, `"v":1`, `"v":0`, 1), "version 0"},
		{"a field that version 1 has not", strings.TrimSuffix(good, "}") + `,"token":"x"}`, "unknown field"},
		{"2 records in 1 file", good + good, "is not a record"},
		{"a file over the cap", good + strings.Repeat(" ", maxRecordFile), "over"},
		{"an approver that is no account name", strings.Replace(good, `"end":""`, `"approver":"Not A Label","end":""`, 1), "approver that is not an account name"},
		{"a kept change that is no change ID", strings.Replace(good, `"end":""`, `"kept_change":"c-../pending","end":""`, 1), "kept change that is not a change's ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, _ := openRecords(t)
			path, err := d.addPath(recordLabel)
			if err != nil {
				t.Fatal(err)
			}
			if err := localstate.WriteFile(path, []byte(tc.body)); err != nil {
				t.Fatal(err)
			}
			_, found, err := d.ReadAdd(recordLabel)
			if found || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ReadAdd = found %v, %v, want a refusal that says %q", found, err, tc.want)
			}
		})
	}
	maximal := fullAddRecord()
	maximal.Invite = bytes.Repeat([]byte{0xff}, agentdoc.MaxDeviceInvite)
	maximal.Seal = bytes.Repeat([]byte{0xff}, agentdoc.MaxSeal)
	maximal.File = "/" + strings.Repeat("a", maxRecordPath-1)
	tooBig := fullAddRecord()
	tooBig.Seal = bytes.Repeat([]byte{1}, maxRecordFile)
	for _, tc := range []struct {
		name string
		rec  AddRecord
		fits bool
	}{
		{"a seal as long as the cap", tooBig, false},
		{"a maximal invite and seal and a PATH_MAX path", maximal, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, _ := openRecords(t)
			err := d.WriteAdd(tc.rec)
			if !tc.fits {
				if !errors.Is(err, localstate.ErrTooLarge) {
					t.Errorf("WriteAdd of a record over the cap = %v, want %v", err, localstate.ErrTooLarge)
				}
				return
			}
			if err != nil {
				t.Fatalf("WriteAdd of the largest record = %v, want it written", err)
			}
			got, found, err := d.ReadAdd(tc.rec.Label)
			if err != nil || !found {
				t.Fatalf("ReadAdd of the largest record = found %v, %v, want it read back", found, err)
			}
			want := tc.rec
			want.V = recordVersion
			if !bytes.Equal(mustJSON(t, got), mustJSON(t, want)) {
				t.Error("the largest record reads back changed")
			}
		})
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAnApproveRecordThatNamesAnotherLabelIsNoRecordOfThisRun(t *testing.T) {
	t.Parallel()
	d, _ := openRecords(t)
	if err := d.WriteApprove(fullApproveRecord()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, label, id string
		found           bool
	}{
		{"the label of the record", recordLabel, recordInviteID, true},
		{"another label", "laptop", recordInviteID, false},
		{"another invite", recordLabel, recordOtherID, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, found, err := d.ReadApprove(tc.label, tc.id)
			if err != nil || found != tc.found || (!found && !bytes.Equal(mustJSON(t, rec), mustJSON(t, ApproveRecord{}))) {
				t.Errorf("ReadApprove(%q, %s) = %+v, %v, %v, want found %v and an empty record when not", tc.label, tc.id, rec, found, err, tc.found)
			}
		})
	}
}

func TestAnApproveRecordThatBreaksItsChecksIsNotWritten(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(rec *ApproveRecord)
		want string
	}{
		{"an approver that is no account name", func(rec *ApproveRecord) { rec.Approver = "Not A Label" }, "approver that is not an account name"},
		{"an inviting device that is no account name", func(rec *ApproveRecord) { rec.InvitedBy = "Not A Label" }, "inviting device that is not an account name"},
		{"no inviting device", func(rec *ApproveRecord) { rec.InvitedBy = "" }, "inviting device that is not an account name"},
		{"a kept change that is no change ID", func(rec *ApproveRecord) { rec.KeptChange = "c-../pending" }, "kept change that is not a change's ID"},
		{"an invite of another invite_id", func(rec *ApproveRecord) { rec.InviteID = recordOtherID }, "invite_id is the record's"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, _ := openRecords(t)
			rec := fullApproveRecord()
			tc.edit(&rec)
			if err := d.WriteApprove(rec); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("WriteApprove = %v, want the refusal that says %q", err, tc.want)
			}
			if _, found, err := d.ReadApprove(recordLabel, rec.InviteID); found || err != nil {
				t.Errorf("ReadApprove = found %v, %v, want no record", found, err)
			}
		})
	}
}

func TestAnApproveRecordWhoseInviteIsAnotherIsNotRead(t *testing.T) {
	t.Parallel()
	d, _ := openRecords(t)
	rec := fullApproveRecord()
	rec.V, rec.InviteID = recordVersion, recordOtherID
	path, err := d.approvePath(recordOtherID)
	if err != nil {
		t.Fatal(err)
	}
	if err := localstate.WriteFile(path, mustJSON(t, rec)); err != nil {
		t.Fatal(err)
	}
	const want = "invite_id is the record's"
	if _, found, err := d.ReadApprove(recordLabel, recordOtherID); found || err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("ReadApprove = found %v, %v, want a refusal that says %q", found, err, want)
	}
}
