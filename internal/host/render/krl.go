package render

import (
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/krl"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// revocationList is the key revocation list that the revocations make, and what OpenSSH must say of it. The checks are
// each revoked key, which must read revoked, and then the control key, which must not.
func (r *renderer) revocationList() (krl.List, []KRLCheck) {
	l := krl.List{Version: r.g.Version, Generated: unixSeconds(r.in.Now)}
	var checks []KRLCheck
	for _, k := range r.in.Revoked.Keys() {
		l.KeyHashes = append(l.KeyHashes, krl.HashOf(k))
		checks = append(checks, KRLCheck{Key: k, Revoked: true})
	}
	if control, ok := r.control(); ok {
		checks = append(checks, KRLCheck{Key: control})
	}
	byCA := map[string]int{}
	ca := func(key ssh.PublicKey) *krl.CA {
		i, seen := byCA[string(key.Marshal())]
		if !seen {
			i = len(l.CAs)
			byCA[string(key.Marshal())] = i
			l.CAs = append(l.CAs, krl.CA{Key: key})
		}
		return &l.CAs[i]
	}
	for _, s := range r.in.Revoked.Serials() {
		c := ca(s.CA)
		c.Serials = append(c.Serials, krl.Range{Lo: s.Serial, Hi: s.Serial})
	}
	for _, id := range r.in.Revoked.IDs() {
		c := ca(id.CA)
		c.IDs = append(c.IDs, id.ID)
	}
	return l.Canonical(), checks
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
