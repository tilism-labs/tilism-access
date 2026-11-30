package verify

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestSyncProofIsCheckedAgainstTheHostsOwnState(t *testing.T) {
	x := newFixture(t)
	applied := x.encode(x.base())
	p := x.applied(applied)
	var (
		nonce1  = strings.Repeat("a", 64)
		nonce2  = strings.Repeat("b", 64)
		records = "sha256:" + strings.Repeat("c", 64)
		head    = bundle.RecordID(applied)
		want    = Expect{Aud: "a1 https://coordinator.example.test sha256:" + strings.Repeat("d", 64), Host: "s1", Nonces: []string{nonce1, nonce2}, Records: records, Now: now}
	)
	type fields struct {
		aud, hash, host, nonce, records string
		version                         int
		ts                              int64
	}
	proof := func(edit func(*fields)) []byte {
		f := fields{want.Aud, head, "s1", nonce2, records, 1, now.Unix()}
		edit(&f)
		return fmt.Appendf(nil, `{"aud":%q,"head_hash":%q,"head_version":%d,"host":%q,"nonce":%q,"records":%q,"ts":%d}`,
			f.aud, f.hash, f.version, f.host, f.nonce, f.records, f.ts)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		by   keyPair
		err  error
		said string
	}{
		{name: "every field right", raw: proof(func(*fields) {}), by: x.s},
		{name: "signed by an admin key and not a sync key", raw: proof(func(*fields) {}), by: x.a, err: ErrNotSync},
		{name: "aud of another coordinator", raw: proof(func(f *fields) { f.aud += "x" }), by: x.s, err: ErrNotSync, said: "aud is"},
		{name: "nonce that is not 1 of the last 2", raw: proof(func(f *fields) { f.nonce = strings.Repeat("e", 64) }), by: x.s, err: ErrNotSync, said: "nonce is"},
		{name: "host that is another server", raw: proof(func(f *fields) { f.host = "s2" }), by: x.s, err: ErrNotSync, said: "host is"},
		{name: "head hash of another document", raw: proof(func(f *fields) { f.hash = records }), by: x.s, err: ErrWithheld},
		{name: "head version of another document", raw: proof(func(f *fields) { f.version = 2 }), by: x.s, err: ErrWithheld},
		{name: "head of another document and records that are not the digest", raw: proof(func(f *fields) { f.hash, f.records = records, head }), by: x.s, err: ErrWithheld},
		{name: "records that are not the host's digest", raw: proof(func(f *fields) { f.records = head }), by: x.s, err: ErrNotSync, said: "records is"},
		{name: "ts 11 minutes in the past", raw: proof(func(f *fields) { f.ts -= 11 * 60 }), by: x.s, err: ErrNotSync, said: "ts is"},
		{name: "ts 11 minutes in the future", raw: proof(func(f *fields) { f.ts += 11 * 60 }), by: x.s, err: ErrNotSync, said: "ts is"},
		{name: "a proof over the cap", raw: proof(func(f *fields) { f.aud = strings.Repeat("a", bundle.MaxSyncProof) }), by: x.s, err: ErrNotSync, said: "that a proof may have"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(x.verifier, &fakeState{applied: &p}, nil)
			sig := x.sign(bundle.NamespaceSync, tc.raw, tc.by)[0]
			_, err := c.SyncProof(t.Context(), tc.raw, sig, want)
			if tc.err == nil && err != nil {
				t.Fatal(err)
			}
			if tc.err != nil && (!errors.Is(err, tc.err) || !strings.Contains(err.Error(), tc.said)) {
				t.Fatalf("error %v; want %v naming %q", err, tc.err, tc.said)
			}
		})
	}
}
