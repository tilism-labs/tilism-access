package render

import (
	"crypto/sha256"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/krl"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// revocationList is the key revocation list that the revocations make, and what OpenSSH must say of it. A thing under a CA
// that the document does not hold writes nothing. The checks are each revoked form whose key the render holds, which must
// read revoked, then the control key, which must not, and the forms with no key, which the listing must show.
func (r *renderer) revocationList() (krl.List, []KRLCheck, []krl.KeyHash) {
	l := krl.List{Version: r.g.Version, Generated: unixSeconds(r.in.Now)}
	var checks []KRLCheck
	var listed []krl.KeyHash
	for _, f := range r.in.Revoked.Keys() {
		h := krl.KeyHash(f.Print.Fingerprint)
		l.KeyHashes = append(l.KeyHashes, h)
		if f.Key != nil {
			checks = append(checks, KRLCheck{Key: f.Key, Revoked: true})
		} else {
			listed = append(listed, h)
		}
	}
	if control, ok := r.control(); ok {
		checks = append(checks, KRLCheck{Key: control})
	}
	keys := bundle.KeysByFingerprint(r.in.Grants)
	byCA := map[[sha256.Size]byte]int{}
	ca := func(p bundle.KeyPrint) *krl.CA {
		key, held := keys[p.Fingerprint]
		if !held {
			return nil
		}
		i, seen := byCA[p.Fingerprint]
		if !seen {
			i = len(l.CAs)
			byCA[p.Fingerprint] = i
			l.CAs = append(l.CAs, krl.CA{Key: key})
		}
		return &l.CAs[i]
	}
	for _, s := range r.in.Revoked.Serials() {
		if c := ca(s.CA); c != nil {
			c.Serials = append(c.Serials, krl.Range{Lo: s.Serial, Hi: s.Serial})
		}
	}
	for _, id := range r.in.Revoked.IDs() {
		if c := ca(id.CA); c != nil {
			c.IDs = append(c.IDs, id.ID)
		}
	}
	return l.Canonical(), checks, listed
}

// control is the first admin key. The KRL never lists an admin key, because [bundle.Revoke] leaves such an entry out, so
// it is the key that a list that revokes everything would show.
func (r *renderer) control() (ssh.PublicKey, bool) {
	for _, l := range items(r.g.AdminKeys) {
		if key, err := names.KeyLine(l); err == nil {
			return key, true
		}
	}
	return nil, false
}

// unixSeconds is t in seconds since 1970-01-01 UTC, and 0 for an earlier t.
func unixSeconds(t time.Time) uint64 {
	return uint64(max(t.Unix(), 0))
}
