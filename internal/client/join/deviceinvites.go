package join

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	// recordVersion is the `v` of the records. A reader refuses any other, so that a record of a later binary is never read as this one's.
	recordVersion = 1
	// maxRecordPath is PATH_MAX on Linux. FILE's path has its own term in [maxRecordFile], because without it a long path
	// beside a maximal invite and seal would eat the 4 KiB left for the other fields and every write would be refused.
	maxRecordPath = 4 << 10
	// maxRecordFile caps the read and the write of a record: the invite and the seal in base64, 4 KiB for the other
	// fields, and [maxRecordPath] for FILE's path.
	maxRecordFile = (agentdoc.MaxDeviceInvite+agentdoc.MaxSeal)/3*4 + 4<<10 + maxRecordPath

	deviceInviteRecord = "device invite record"

	addPrefix     = "add-"
	approvePrefix = "approve-"
	jsonSuffix    = ".json"
)

// AddRecord is what `device add --json` keeps of 1 device invite for LABEL, so that a rerun sends the invite, its signature
// and the seal again unchanged. It holds no pairing code and nothing that opens the seal.
type AddRecord struct {
	V           int    `json:"v"`
	Label       string `json:"label"`
	File        string `json:"file"`
	Invite      []byte `json:"invite"`
	Sig         []byte `json:"sig"`
	Seal        []byte `json:"seal"`
	HeadVersion uint64 `json:"head_version"`
	HeadHash    string `json:"head_hash"`
	// InvitedBy is the `device` of the read key that signed the invite, which is this device's own.
	InvitedBy string `json:"invited_by"`
	// FileWritten marks that File was written, and Stood that the service holds the invite. Each is set after the step that
	// it marks, so a rerun repairs the step that a stop left.
	FileWritten bool   `json:"file_written"`
	Stood       bool   `json:"stood"`
	JoinKey     string `json:"join_key"`
	JoinReadKey string `json:"join_read_key"`
	Approver    string `json:"approver"`
	KeptChange  string `json:"kept_change"`
	End         string `json:"end"`
}

// ApproveRecord is what `device approve --json` keeps of 1 invite, which the invite's ID names, and it names LABEL because a
// record of another label is not this run's. InvitedBy is recorded when the invite verified, because the head may later drop
// the read key that signed it.
type ApproveRecord struct {
	V           int    `json:"v"`
	Label       string `json:"label"`
	InviteID    string `json:"invite_id"`
	Invite      []byte `json:"invite"`
	Version     uint64 `json:"version"`
	InvitedBy   string `json:"invited_by"`
	JoinKey     string `json:"join_key"`
	JoinReadKey string `json:"join_read_key"`
	Approver    string `json:"approver"`
	KeptChange  string `json:"kept_change"`
	End         string `json:"end"`
}

// DeviceInvites is the store of the records of device invites and their approvals, each a small JSON file written whole so
// that a reader never sees half. The records decide where a rerun resumes, so a reader trusts only a private regular file.
type DeviceInvites struct{ dir string }

// OpenDeviceInvites opens the record store of the owner state directory owner, an absolute path, and makes its
// directory 0700 when missing. It refuses a directory that is a link or that someone else may reach.
func OpenDeviceInvites(owner string) (*DeviceInvites, error) {
	dir := filepath.Join(owner, localstate.DeviceInvitesDir)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("join: the device invite records: %w", err)
	}
	d, err := localstate.OpenPrivateDir(dir)
	if err != nil {
		return nil, fmt.Errorf("join: the device invite records: %w. Move it away", err)
	}
	_ = d.Close()
	return &DeviceInvites{dir: dir}, nil
}

// ReadAdd returns the add record for label, and false when there is none. A label outside the account name grammar is refused
// before it becomes a path.
func (d *DeviceInvites) ReadAdd(label string) (AddRecord, bool, error) {
	path, err := d.addPath(label)
	if err != nil {
		return AddRecord{}, false, err
	}
	var rec AddRecord
	found, err := readRecord(deviceInviteRecord, path, maxRecordFile, &rec)
	if err == nil && found {
		err = checkWords(path, rec.Approver, rec.InvitedBy, rec.KeptChange)
	}
	if err != nil {
		return AddRecord{}, false, err
	}
	return rec, found, nil
}

// WriteAdd replaces the add record for rec.Label with rec, whose V it sets. A label outside the account name grammar is
// refused before it becomes a path, and so are an approver, an inviting device and a kept change outside their grammars
// ([checkWords]), and a record over [maxRecordFile] bytes is refused, because it could not be read.
func (d *DeviceInvites) WriteAdd(rec AddRecord) error {
	path, err := d.addPath(rec.Label)
	if err != nil {
		return err
	}
	if err := checkWords(path, rec.Approver, rec.InvitedBy, rec.KeptChange); err != nil {
		return err
	}
	rec.V = recordVersion
	return writeRecord(deviceInviteRecord, path, maxRecordFile, rec)
}

// checkWords holds the approver to empty or a device label in the account name grammar, the inviting device to such a label and
// never empty, and the kept change to empty or a change's ID ([changes.ParseID]). A record with no inviting device is an older
// one whose document would name no device. A refusal repeats no byte of any.
func checkWords(path, approver, invitedBy, keptChange string) error {
	if approver != "" && !names.ValidAccount(approver) {
		return fmt.Errorf("join: the device invite record %s holds an approver that is not an account name. Move it away", path)
	}
	if !names.ValidAccount(invitedBy) {
		return fmt.Errorf("join: the device invite record %s holds an inviting device that is not an account name. Move it away", path)
	}
	if keptChange != "" {
		if _, err := changes.ParseID(keptChange); err != nil {
			return fmt.Errorf("join: the device invite record %s holds a kept change that is not a change's ID. Move it away", path)
		}
	}
	return nil
}

// ReadApprove returns the approve record of the invite inviteID for label, and false when there is none or it names another
// label. An inviteID that is not 32 lower-case hexadecimal digits is refused before it becomes a path, and a record is held
// to [checkApprove].
func (d *DeviceInvites) ReadApprove(label, inviteID string) (ApproveRecord, bool, error) {
	path, err := d.approvePath(inviteID)
	if err != nil {
		return ApproveRecord{}, false, err
	}
	var rec ApproveRecord
	found, err := readRecord(deviceInviteRecord, path, maxRecordFile, &rec)
	if err == nil && found {
		err = checkApprove(path, rec)
	}
	if err != nil || !found || rec.Label != label {
		return ApproveRecord{}, false, err
	}
	return rec, true, nil
}

// WriteApprove replaces the approve record of rec.InviteID with rec, whose V it sets. It refuses an invite_id outside its
// grammar.
func (d *DeviceInvites) WriteApprove(rec ApproveRecord) error {
	path, err := d.approvePath(rec.InviteID)
	if err != nil {
		return err
	}
	if err := checkApprove(path, rec); err != nil {
		return err
	}
	rec.V = recordVersion
	return writeRecord(deviceInviteRecord, path, maxRecordFile, rec)
}

// checkApprove holds the approve record at path to [checkWords] and requires its invite to be a device invite whose invite_id
// is the record's, because a run that reads the file by an ID prints that invite's document. A refusal repeats no byte of the
// invite.
func checkApprove(path string, rec ApproveRecord) error {
	if err := checkWords(path, rec.Approver, rec.InvitedBy, rec.KeptChange); err != nil {
		return err
	}
	if inv, err := agentdoc.DecodeDeviceInvite(rec.Invite); err != nil || inv.InviteID != rec.InviteID {
		return fmt.Errorf("join: the device invite record %s holds no device invite whose invite_id is the record's. Move it away", path)
	}
	return nil
}

// addPath is the file of label's add record. The account name grammar has no separator or dot, so a label can't name a
// path out of the store.
func (d *DeviceInvites) addPath(label string) (string, error) {
	if !names.ValidAccount(label) {
		return "", errors.New("join: a device invite's label is not an account name")
	}
	return filepath.Join(d.dir, addPrefix+label+jsonSuffix), nil
}

// approvePath is the file of inviteID's approve record, which is held to [ownerv1.CheckID] before it becomes a path.
func (d *DeviceInvites) approvePath(inviteID string) (string, error) {
	if err := ownerv1.CheckID(inviteID); err != nil {
		return "", fmt.Errorf("join: the device invite record: %w", err)
	}
	return filepath.Join(d.dir, approvePrefix+inviteID+jsonSuffix), nil
}

// writeRecord is the 1 writer of a record, which has its V set. limit is the most bytes that the reader takes, so a record
// that is written can be read back.
func writeRecord(name, path string, limit int, rec any) error {
	raw, err := json.Marshal(rec)
	switch {
	case err != nil:
		return fmt.Errorf("join: the %s: %w", name, err)
	case len(raw) > limit:
		return fmt.Errorf("join: the %s is over %d bytes: %w", name, limit, localstate.ErrTooLarge)
	}
	return localstate.WriteFile(path, raw)
}

// readRecord opens path by [localstate.OpenPrivateFile], so that a link or a file that someone else may reach decides
// nothing, and reads at most limit bytes. A missing file is false, and any other error repeats none of the file's bytes.
func readRecord(name, path string, limit int, rec any) (bool, error) {
	f, err := localstate.OpenPrivateFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("join: the %s can't be read, and a link there is refused. Move it away: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	switch {
	case err != nil:
		return false, fmt.Errorf("join: the %s %s: %w", name, path, err)
	case len(raw) > limit:
		return false, fmt.Errorf("join: the %s %s is over %d bytes: %w", name, path, limit, localstate.ErrTooLarge)
	}
	if err := decodeRecord(name, path, raw, rec); err != nil {
		return false, err
	}
	return true, nil
}

// decodeRecord reads the version first and alone, so that a record of a later version is refused by that and not by a field
// that changed with it. The first read refuses text that is not exactly 1 JSON value, so the second can't leave a record
// behind another.
func decodeRecord(name, path string, raw []byte, rec any) error {
	var head struct {
		V int `json:"v"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return fmt.Errorf("join: the %s %s is not a record: %w", name, path, err)
	}
	if head.V != recordVersion {
		return fmt.Errorf("join: the %s %s is version %d, and this Tilism Access reads version %d only. Move it away", name, path, head.V, recordVersion)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(rec); err != nil {
		return fmt.Errorf("join: the %s %s is not a version %d record: %w", name, path, recordVersion, err)
	}
	return nil
}
