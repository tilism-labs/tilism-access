package join

import (
	"encoding/base64"
	"fmt"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const deviceJoinName = "device join record"

// maxDeviceJoinFile caps the read and the write of the join record. Base64 pads the join, its 2 signatures and the key list's
// signature each alone, so the cap sums their encoded lengths and leaves 4 KiB for the other fields.
var maxDeviceJoinFile = base64.StdEncoding.EncodedLen(agentdoc.MaxDeviceJoin) + 3*base64.StdEncoding.EncodedLen(commonv1.MaxSigBytes) + 4<<10

// DeviceJoinRecord is what `init --device-token-file --json` keeps of the new device's join, and a rerun resumes from it.
// Every run sends the join's bytes and signatures again unchanged, because a join of other bytes cancels the invite, and the
// record never holds the token, its secret or a code.
type DeviceJoinRecord struct {
	V             int    `json:"v"`
	Tenant        string `json:"tenant"`
	URL           string `json:"url"`
	Pin           string `json:"pin"`
	InviteID      string `json:"invite_id"`
	Label         string `json:"label"`
	Expires       uint64 `json:"expires"`
	AnchorVersion uint64 `json:"anchor_version"`
	AnchorHash    string `json:"anchor_hash"`
	SignerFollows bool   `json:"signer_follows"`
	// Join is the join's bytes, which step 5 records before it signs them. Stood is the mark that the service holds the join,
	// and Stale the mark that the service answered a send of it with REFUSAL_STALE before it stood, which shows that the service
	// holds other bytes or none.
	Join      []byte `json:"join"`
	InviteSig []byte `json:"invite_sig"`
	AdminSig  []byte `json:"admin_sig"`
	Stood     bool   `json:"stood"`
	Stale     bool   `json:"stale"`
	// Approver is the device of the reveal that was taken, and Nonce is that reveal, which is public. Each is empty until a
	// reveal is taken.
	Approver string `json:"approver"`
	Nonce    []byte `json:"nonce"`
	// End is the word of the join's end, so that a run with a new token knows that this join has ended. ForkAt is the version at
	// which an off-chain device's chain parts from the owner's, and ForkBy which side refused it, `anchor` or `signer`, because
	// a rerun prints the same document.
	End    string `json:"end"`
	ForkAt uint64 `json:"fork_at"`
	ForkBy string `json:"fork_by"`
	// KeyListSig is the admin key's signature of the key list that step 7 verified, recorded before it is sent, so that a
	// rerun at that head sends it again and signs no other.
	KeyListSig  []byte `json:"keylist_sig"`
	DoneVersion uint64 `json:"done_version"`
	DoneHash    string `json:"done_hash"`
}

// Of reports whether the record is for tok: the same tenant, URL, pin and invite. It is the 1 comparison of a record with a
// token, so a record of another invite is never resumed from.
func (r DeviceJoinRecord) Of(tok DeviceToken) bool {
	return keys.Account{Tenant: r.Tenant, URL: r.URL, Pin: r.Pin} == tok.Account() && r.InviteID == tok.InviteID()
}

// ReadDeviceJoin returns the join record in the owner state directory owner, an absolute path, and false when there is none.
// It reads at most [maxDeviceJoinFile] bytes by [readRecord], so that a link or a file that someone else may reach decides
// nothing, and refuses an unknown version or field and a word outside its grammar. No refusal repeats a byte of the record.
func ReadDeviceJoin(owner string) (DeviceJoinRecord, bool, error) {
	path := deviceJoinPath(owner)
	var rec DeviceJoinRecord
	found, err := readRecord(deviceJoinName, path, maxDeviceJoinFile, &rec)
	if err == nil && found {
		err = rec.check(path)
	}
	if err != nil || !found {
		return DeviceJoinRecord{}, false, err
	}
	return rec, true, nil
}

// WriteDeviceJoin replaces the join record in the owner state directory owner with rec, whole. A record whose words are
// outside their grammar or over [maxDeviceJoinFile] bytes is refused and leaves the old record, because this binary could not
// read it back.
func WriteDeviceJoin(owner string, rec DeviceJoinRecord) error {
	path := deviceJoinPath(owner)
	if err := rec.check(path); err != nil {
		return err
	}
	rec.V = recordVersion
	return writeRecord(deviceJoinName, path, maxDeviceJoinFile, rec)
}

func deviceJoinPath(owner string) string { return filepath.Join(owner, localstate.DeviceJoinFile) }

// check holds the words of the record at path that a document prints or a rerun branches on to what their steps write, so that
// a record that another process wrote can't put another word into a document. It is the 1 judge on read and on write.
func (r DeviceJoinRecord) check(path string) error {
	switch {
	case !names.ValidTenant(r.Tenant):
		return fmt.Errorf("join: the %s %s holds a tenant that is not a tenant ID. Move it away", deviceJoinName, path)
	case ownerv1.CheckID(r.InviteID) != nil:
		return fmt.Errorf("join: the %s %s holds an invite_id that is not an invite's ID. Move it away", deviceJoinName, path)
	case !names.ValidAccount(r.Label):
		return fmt.Errorf("join: the %s %s holds a label that is not an account name. Move it away", deviceJoinName, path)
	case !names.ValidPreviousHash(r.AnchorHash):
		return fmt.Errorf("join: the %s %s holds an anchor_hash that is not a head's hash. Move it away", deviceJoinName, path)
	case r.Approver != "" && !names.ValidAccount(r.Approver):
		return fmt.Errorf("join: the %s %s holds an approver that is not an account name. Move it away", deviceJoinName, path)
	case r.End != "" && !deviceJoinEnd(r.End):
		return fmt.Errorf("join: the %s %s holds an end that is not 1 of the words of an end. Move it away", deviceJoinName, path)
	case !deviceJoinForkBy(r.End, r.ForkBy):
		return fmt.Errorf("join: the %s %s holds a fork_by that is not 1 of the words of its end. Move it away", deviceJoinName, path)
	case len(r.Nonce) != 0 && len(r.Nonce) != agentdoc.NonceSize:
		return fmt.Errorf("join: the %s %s holds a nonce that is not %d bytes. Move it away", deviceJoinName, path, agentdoc.NonceSize)
	case r.DoneHash != "" && !names.ValidPreviousHash(r.DoneHash):
		return fmt.Errorf("join: the %s %s holds a done_hash that is not a head's hash. Move it away", deviceJoinName, path)
	}
	return nil
}

func deviceJoinEnd(end string) bool {
	switch end {
	case "joined", "cancelled", "expired", "reveal-refused", "refused", "off-chain":
		return true
	}
	return false
}

// deviceJoinForkBy is whether forkBy is valid for a record whose end is end: `anchor` or `signer` for `off-chain`, and
// empty for every other end.
func deviceJoinForkBy(end, forkBy string) bool {
	if end == "off-chain" {
		return forkBy == "anchor" || forkBy == "signer"
	}
	return forkBy == ""
}
