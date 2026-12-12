package join

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func fullDeviceJoinRecord() DeviceJoinRecord {
	return DeviceJoinRecord{
		Tenant: tenantID, URL: serviceURL, Pin: "sha256:" + strings.Repeat("a", 64), InviteID: recordInviteID, Label: recordLabel,
		Expires: frozenTS + 3600, AnchorVersion: 7, AnchorHash: recordHeadHash, SignerFollows: true,
		Join: []byte("the join's bytes"), InviteSig: []byte("the invite key's signature"), AdminSig: []byte("the admin key's signature"),
		Stood: true, Approver: "laptop", Nonce: bytes.Repeat([]byte{0x5a}, agentdoc.NonceSize), End: "joined",
		ForkAt: 4, KeyListSig: []byte("the key list's signature"), DoneVersion: 8, DoneHash: "sha256:" + strings.Repeat("b", 64),
	}
}

func writeRawDeviceJoin(t *testing.T, owner string, raw []byte) {
	t.Helper()
	if err := localstate.WriteFile(deviceJoinPath(owner), raw); err != nil {
		t.Fatal(err)
	}
}

func TestTheDeviceJoinRecordReadsBackWhatWasWrittenAndNothingBefore(t *testing.T) {
	t.Parallel()
	owner := t.TempDir()
	if _, found, err := ReadDeviceJoin(owner); found || err != nil {
		t.Fatalf("ReadDeviceJoin with no record = found %v, %v, want not found", found, err)
	}
	rec := fullDeviceJoinRecord()
	for _, end := range [][2]string{{"", ""}, {"off-chain", "signer"}} {
		rec.End, rec.ForkBy = end[0], end[1]
		if err := WriteDeviceJoin(owner, rec); err != nil {
			t.Fatal(err)
		}
		want := rec
		want.V = recordVersion
		got, found, err := ReadDeviceJoin(owner)
		if err != nil || !found || !bytes.Equal(mustJSON(t, got), mustJSON(t, want)) {
			t.Fatalf("ReadDeviceJoin after a write with the end %q by %q = %+v, %v, %v, want %+v", end[0], end[1], got, found, err, want)
		}
	}
}

func TestReadDeviceJoinRefusesARecordOfAnotherVersion(t *testing.T) {
	t.Parallel()
	owner := t.TempDir()
	rec := fullDeviceJoinRecord()
	rec.V = recordVersion + 1
	writeRawDeviceJoin(t, owner, mustJSON(t, rec))
	if _, found, err := ReadDeviceJoin(owner); found || err == nil || !strings.Contains(err.Error(), "the device join record") || !strings.Contains(err.Error(), "is version 2") {
		t.Fatalf("ReadDeviceJoin of version 2 = found %v, %v, want a refusal of the device join record that names the version", found, err)
	}
}

func TestDeviceJoinRecordRefusesAWordItsStepsNeverWrite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(r *DeviceJoinRecord)
		want   string
	}{
		// Each want is the refusal's own phrase, which no row's name contains, because the test's temporary directory is named
		// after the row and the refusal prints its path.
		{"an approver that is no account name", func(r *DeviceJoinRecord) { r.Approver = "Laptop!" }, "holds an approver"},
		{"an end that is no word of rule 9", func(r *DeviceJoinRecord) { r.End = "joinedx" }, "holds an end"},
		{"an off-chain end that says no side", func(r *DeviceJoinRecord) { r.End = "off-chain" }, "holds a fork_by"},
		{"an invite ID of 31 digits", func(r *DeviceJoinRecord) { r.InviteID = recordInviteID[:31] }, "holds an invite_id"},
		{"a nonce of 31 bytes", func(r *DeviceJoinRecord) { r.Nonce = r.Nonce[:agentdoc.NonceSize-1] }, "holds a nonce"},
		{"a label that is no account name", func(r *DeviceJoinRecord) { r.Label = "Desktop!" }, "holds a label"},
		{"an upper-case tenant", func(r *DeviceJoinRecord) { r.Tenant = strings.ToUpper(tenantID) }, "holds a tenant"},
		{"an anchor hash of 63 digits", func(r *DeviceJoinRecord) { r.AnchorHash = recordHeadHash[:len(recordHeadHash)-1] }, "holds an anchor_hash"},
		{"a done hash without its prefix", func(r *DeviceJoinRecord) { r.DoneHash = strings.TrimPrefix(r.DoneHash, "sha256:") }, "holds a done_hash"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := fullDeviceJoinRecord()
			tc.mutate(&rec)
			owner := t.TempDir()
			if err := WriteDeviceJoin(owner, rec); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("WriteDeviceJoin = %v, want a refusal that names the %s", err, tc.want)
			}
			if _, err := os.Lstat(deviceJoinPath(owner)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the refused write left a file (%v)", err)
			}
			rec.V = recordVersion
			writeRawDeviceJoin(t, owner, mustJSON(t, rec))
			if _, found, err := ReadDeviceJoin(owner); found || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ReadDeviceJoin = found %v, %v, want a refusal that names the %s", found, err, tc.want)
			}
		})
	}
}

func TestReadDeviceJoinRefusesALinkAndAReadableFile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, owner, path string)
	}{
		{"a link to a good record", func(t *testing.T, owner, path string) {
			target := fullDeviceJoinRecord()
			target.V = recordVersion
			good := filepath.Join(owner, "good.json")
			if err := localstate.WriteFile(good, mustJSON(t, target)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(good, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"a record with mode 0644", func(t *testing.T, owner, path string) {
			if err := WriteDeviceJoin(owner, fullDeviceJoinRecord()); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, readableByOthers); err != nil { //nolint:gosec // G302: the mode that the row plants
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			owner := t.TempDir()
			tc.plant(t, owner, deviceJoinPath(owner))
			if _, found, err := ReadDeviceJoin(owner); found || !errors.Is(err, localstate.ErrNotPrivateFile) {
				t.Errorf("ReadDeviceJoin = found %v, %v, want a refusal that is %v", found, err, localstate.ErrNotPrivateFile)
			}
		})
	}
}

func TestTheDeviceJoinRecordHoldsNoWordOfTheTokenButItsAccountAndID(t *testing.T) {
	t.Parallel()
	owner := t.TempDir()
	if err := WriteDeviceJoin(owner, fullDeviceJoinRecord()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(deviceJoinPath(owner))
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
	want := []string{"admin_sig", "anchor_hash", "anchor_version", "approver", "done_hash", "done_version", "end", "expires", "fork_at",
		"fork_by", "invite_id", "invite_sig", "join", "keylist_sig", "label", "nonce", "pin", "signer_follows", "stale", "stood", "tenant", "url", "v"}
	if !slices.Equal(got, want) {
		t.Errorf("the keys are %v, want %v", got, want)
	}
	words := workedDeviceToken()
	for _, i := range []int{0, 6, 7} {
		if bytes.Contains(raw, []byte(words[i])) {
			t.Errorf("the record holds word %d of the device token, which it must not", i+1)
		}
	}
}

func TestARecordIsThisTokensOnlyForItsAccountAndInvite(t *testing.T) {
	t.Parallel()
	tok, err := DecodeDeviceToken(strings.Join(workedDeviceToken(), " "))
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Forget()
	for _, tc := range []struct {
		name   string
		mutate func(r *DeviceJoinRecord)
		of     bool
	}{
		{"the token's own record", func(*DeviceJoinRecord) {}, true},
		{"another invite", func(r *DeviceJoinRecord) { r.InviteID = recordOtherID }, false},
		{"another tenant", func(r *DeviceJoinRecord) { r.Tenant = otherTenant }, false},
		{"another URL", func(r *DeviceJoinRecord) { r.URL = "https://other.example.test" }, false},
		{"another pin", func(r *DeviceJoinRecord) { r.Pin = "sha256:" + strings.Repeat("b", 64) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := fullDeviceJoinRecord()
			tc.mutate(&rec)
			if got := rec.Of(tok); got != tc.of {
				t.Errorf("Of = %v, want %v", got, tc.of)
			}
		})
	}
}

func TestADeviceJoinRecordOverTheCapIsNotWrittenOrRead(t *testing.T) {
	t.Parallel()
	owner := t.TempDir()
	tooBig := fullDeviceJoinRecord()
	tooBig.Join = bytes.Repeat([]byte{1}, maxDeviceJoinFile)
	if err := WriteDeviceJoin(owner, tooBig); !errors.Is(err, localstate.ErrTooLarge) {
		t.Errorf("WriteDeviceJoin of a record over the cap = %v, want %v", err, localstate.ErrTooLarge)
	}
	writeRawDeviceJoin(t, owner, append(mustJSON(t, fullDeviceJoinRecord()), bytes.Repeat([]byte{' '}, maxDeviceJoinFile)...))
	if _, found, err := ReadDeviceJoin(owner); found || !errors.Is(err, localstate.ErrTooLarge) {
		t.Errorf("ReadDeviceJoin of a file over the cap = found %v, %v, want %v", found, err, localstate.ErrTooLarge)
	}
	// The largest record that its steps write fits, so the cap never refuses a join that a run is in the middle of. Every
	// field is at the most that its grammar allows.
	host := strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("a", 63), strings.Repeat("a", 63), strings.Repeat("a", 61)}, ".")
	largest := fullDeviceJoinRecord()
	largest.URL = "https://" + host + ":65535"
	largest.Pin = "ca-sha256:" + strings.Repeat("f", 64)
	largest.Label = strings.Repeat("a", 32)
	largest.Approver = strings.Repeat("a", 32)
	largest.End = "reveal-refused"
	largest.Expires, largest.AnchorVersion, largest.ForkAt, largest.DoneVersion = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
	largest.Join = bytes.Repeat([]byte{0xff}, agentdoc.MaxDeviceJoin)
	largest.InviteSig = bytes.Repeat([]byte{0xff}, commonv1.MaxSigBytes)
	largest.AdminSig = bytes.Repeat([]byte{0xff}, commonv1.MaxSigBytes)
	if err := WriteDeviceJoin(owner, largest); err != nil {
		t.Fatalf("WriteDeviceJoin of the largest record = %v, want it written", err)
	}
	if _, found, err := ReadDeviceJoin(owner); err != nil || !found {
		t.Errorf("ReadDeviceJoin of the largest record = found %v, %v, want it read back", found, err)
	}
}
