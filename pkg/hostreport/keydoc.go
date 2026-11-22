package hostreport

import (
	"errors"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// MaxKeyDoc is the largest host key document, in bytes, and any wire cap of a call that carries the document is made
// from this.
const MaxKeyDoc = 2 << 10

// ClockWindow is how far the `ts` of a report or a host key document may be from the clock of the party that reads it.
// [CheckReplaces] applies it to a key document in the future direction only, because a document signed long ago is only
// an old one.
const ClockWindow = 10 * time.Minute

// ErrNotNewer is a host key document whose ts is not greater than that of the one held. Unlike the grants document's
// Stale, the caller reports it, because the owner who uploaded the document has to be told it did not replace the held
// one.
var ErrNotNewer = errors.New("hostreport: key document is not newer than the one held")

// KeyDoc is the owner's statement of which key a host signs its reports with. Nothing in it is trusted until
// [VerifyKeyDoc] has checked its signature.
type KeyDoc struct {
	Host string `bundle:"host"`
	Key  string `bundle:"key"`
	// Tenant is the tenant that the owner signs it for. Without it, a coordinator that serves 2 tenants with 1 owner
	// could give the document of one to the other.
	Tenant string `bundle:"tenant"`
	// TS is the Unix time in seconds at which the owner signed. A document replaces a held one only if its TS is
	// greater, so a coordinator cannot put an older key back.
	TS uint64 `bundle:"ts"`
}

// DecodeKeyDoc decodes raw as a host key document and holds it to the rules of the format. It reads unchecked bytes, so
// a coordinator calls [VerifyKeyDoc].
func DecodeKeyDoc(raw []byte) (KeyDoc, error) {
	return canon.DecodeChecked(raw, limits(MaxKeyDoc, 5), KeyDoc.validate)
}

func (d KeyDoc) validate() error {
	switch {
	case !names.ValidTenant(d.Tenant):
		return refuse(bundle.ErrName, "tenant %s", quote(d.Tenant))
	case !bundle.ValidServer(d.Host):
		return refuse(bundle.ErrName, "host %s", quote(d.Host))
	}
	_, err := d.PublicKey()
	return err
}

// PublicKey parses the key of the document. It fails only for a document that [DecodeKeyDoc] did not produce, and the
// error wraps [bundle.ErrKey].
func (d KeyDoc) PublicKey() (ssh.PublicKey, error) { return names.KeyLine(d.Key) }

// CheckReplaces reports duplicate with no error when next is the held document, and refuses next with [bundle.ErrInvalid] when its
// ts is past now by more than [ClockWindow] and with [ErrNotNewer] when its ts is not greater than floor. floor is the held
// document's ts, nil for none. A held document that no longer verifies is passed as none but its ts stays the floor, so an older
// document by a current admin key cannot put the retired key back.
func CheckReplaces(floor *uint64, held *KeyDoc, next KeyDoc, now time.Time) (duplicate bool, err error) {
	if held != nil && *held == next {
		return true, nil
	}
	var heldTS *uint64
	if held != nil {
		heldTS = &held.TS
	}
	return false, sigdoc.TSRules{Window: ClockWindow, Ahead: bundle.ErrInvalid, NotNewer: ErrNotNewer}.Check(next.TS, floor, heldTS, now)
}
