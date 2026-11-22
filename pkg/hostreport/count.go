package hostreport

import (
	"bytes"
	"errors"
	"strconv"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// ErrSeqReused is a set of login reports in which 2 different reports of 1 host have 1 seq. A reader cannot tell which
// is real, so it treats that host's login reports as unreadable.
var ErrSeqReused = errors.New("hostreport: 2 different login reports of 1 host have the same seq")

// LoginID is the identity of 1 login under which every reader counts logins: the host and every field of l, each written with its length in
// front, so no 2 logins share an ID.
func LoginID(host string, l Login) string {
	var id []byte
	for _, f := range [...]string{
		host, utoa(l.At), l.CA, l.CertFP, l.From, l.KeyID, utoa(l.Port), utoa(l.Serial), l.User,
	} {
		id = strconv.AppendInt(id, int64(len(f)), 10)
		id = append(id, ':')
		id = append(id, f...)
	}
	return string(id)
}

func utoa(n uint64) string { return strconv.FormatUint(n, 10) }

// CountLogins returns how many times each [LoginID] counts in host's login reports: the most that it appears in any 1
// report. The caller MUST have verified every payload under host's key, as the function reads no signature. It refuses
// 2 different reports with 1 seq with [ErrSeqReused] and a payload that names another host with [bundle.ErrScope].
func CountLogins(host string, payloads [][]byte) (map[string]int, error) {
	seen := make(map[uint64][]byte, len(payloads))
	counts := make(map[string]int)
	for _, p := range payloads {
		r, err := DecodeLogins(p)
		if err != nil {
			return nil, err
		}
		if err := ownedBy(host, r.Host); err != nil {
			return nil, err
		}
		if first, ok := seen[r.Seq]; ok {
			if !bytes.Equal(first, p) {
				return nil, refuse(ErrSeqReused, "host %s, seq %d", quote(host), r.Seq)
			}
			continue
		}
		seen[r.Seq] = p
		raise(counts, host, r.Logins)
	}
	return counts, nil
}

// CountClaims is [CountLogins] for claim reports, which have no seq. A report is known by its bytes, and a report that
// comes twice raises no count, because a count is the most in any 1 report.
func CountClaims(host string, payloads [][]byte) (map[string]int, error) {
	counts := make(map[string]int)
	for _, p := range payloads {
		r, err := DecodeClaims(p)
		if err != nil {
			return nil, err
		}
		if err := ownedBy(host, r.Host); err != nil {
			return nil, err
		}
		raise(counts, host, r.Claims)
	}
	return counts, nil
}

// ownedBy refuses a report whose host is not the host whose key the caller verified it under, because a count that
// trusted the payload's host would let 1 host's key count logins for another.
func ownedBy(host, reported string) error {
	if reported != host {
		return refuse(bundle.ErrScope, "the report is of host %s, not of %s", quote(reported), quote(host))
	}
	return nil
}

func raise(counts map[string]int, host string, logins bundle.List[Login]) {
	here := make(map[string]int, logins.Len())
	for _, l := range logins.All() {
		here[LoginID(host, l)]++
	}
	for id, n := range here {
		counts[id] = max(counts[id], n)
	}
}
