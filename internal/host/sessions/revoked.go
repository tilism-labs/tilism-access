package sessions

import (
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/report"
)

// revocations is what the KRL that apply renders revokes, indexed to answer for a login that sshd logged. sshd's log line
// carries fingerprints and never a key, so each revoked key is fingerprinted from its exact encoding once, here, and
// compared with the logged one.
type revocations struct {
	keys    map[string]bool
	serials map[string]map[uint64]bool
	ids     map[string]map[string]bool
}

func newRevocations(r Revoked) revocations {
	out := revocations{keys: map[string]bool{}, serials: map[string]map[uint64]bool{}, ids: map[string]map[string]bool{}}
	for _, k := range r.Keys() {
		out.keys[ssh.FingerprintSHA256(k)] = true
	}
	for _, s := range r.Serials() {
		ca := ssh.FingerprintSHA256(s.CA)
		if out.serials[ca] == nil {
			out.serials[ca] = map[uint64]bool{}
		}
		out.serials[ca][s.Serial] = true
	}
	for _, id := range r.IDs() {
		ca := ssh.FingerprintSHA256(id.CA)
		if out.ids[ca] == nil {
			out.ids[ca] = map[string]bool{}
		}
		out.ids[ca][id.ID] = true
	}
	return out
}

func (r revocations) hit(a report.Acceptance) bool {
	if r.keys[a.Key] {
		return true
	}
	return a.Cert && (r.keys[a.CA] || r.serials[a.CA][a.Serial] || r.ids[a.CA][a.ID])
}
