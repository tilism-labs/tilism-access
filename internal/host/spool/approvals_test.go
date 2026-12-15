//go:build unix

package spool

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
)

func approvalID(n int) string { return fmt.Sprintf("%032x", n) }

func approvalsFile(entries ...string) string {
	return `{"approvals":[` + strings.Join(entries, ",") + `],"v":1}`
}

func approvalEntry(id, cert string) string { return `{"cert":"` + cert + `","id":"` + id + `"}` }

func TestApprovalsRefuseWhatApplyNeverWrites(t *testing.T) {
	over := make([]string, MaxApprovals+1)
	for i := range over {
		over[i] = approvalEntry(approvalID(i), "AA==")
	}
	for _, c := range []struct{ name, raw string }{
		{"ids out of order", approvalsFile(approvalEntry(approvalID(2), "AA=="), approvalEntry(approvalID(1), "AA=="))},
		{"a repeated id", approvalsFile(approvalEntry(approvalID(1), "AA=="), approvalEntry(approvalID(1), "AA=="))},
		{"an id of 31 digits", approvalsFile(approvalEntry(approvalID(1)[1:], "AA=="))},
		{"an id in upper case", approvalsFile(approvalEntry(strings.ToUpper(approvalID(255)), "AA=="))},
		{"an empty certificate", approvalsFile(approvalEntry(approvalID(1), ""))},
		{"a certificate of 4,097 bytes", approvalsFile(approvalEntry(approvalID(1), base64.StdEncoding.EncodeToString(make([]byte, MaxCert+1))))},
		{"a certificate in base64 with a line break", approvalsFile(approvalEntry(approvalID(1), `AA\n==`))},
		{"257 entries", approvalsFile(over...)},
		{"a v of 2", `{"approvals":[],"v":2}`},
		{"an unknown field", `{"approvals":[],"v":1,"x":1}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if a, err := DecodeApprovals([]byte(c.raw)); err == nil {
				t.Errorf("decoded an approvals.json with %s as %d entries", c.name, len(a.Entries))
			}
		})
	}
	if b, err := EncodeApprovals(Approvals{Entries: []Approval{{Cert: make([]byte, MaxCert+1), ID: approvalID(1)}}}); err == nil {
		t.Errorf("encoded a certificate of %d bytes as %s", MaxCert+1, b)
	}
}

func TestTheApprovalsCapFitsTheLargestFile(t *testing.T) {
	if MaxCert != ownerv1.MaxCert {
		t.Errorf("MaxCert = %d, but pkg/proto/owner/v1 says MaxCert is %d", MaxCert, ownerv1.MaxCert)
	}
	if ApprovalsCap != 1_412_118 {
		t.Errorf("ApprovalsCap = %d, but the host service's design says 1,412,118", ApprovalsCap)
	}
	var a Approvals
	for i := range MaxApprovals {
		a.Entries = append(a.Entries, Approval{Cert: bytes.Repeat([]byte{0xff}, MaxCert), ID: approvalID(i)})
	}
	b, err := EncodeApprovals(a)
	if err != nil {
		t.Fatalf("the largest legal approvals.json is refused: %v", err)
	}
	if slack := ApprovalsCap - len(b); slack < 0 || slack > 1 {
		t.Errorf("%d entries are %d bytes, against a cap of %d", MaxApprovals, len(b), ApprovalsCap)
	}
	if got, err := DecodeApprovals(b); err != nil || !reflect.DeepEqual(got, a) {
		t.Errorf("the largest legal approvals.json reads back as %d entries with %v", len(got.Entries), err)
	}
}

func TestApprovalsAreWrittenByApplyAndReadBySync(t *testing.T) {
	f := newFixture(t).withSyncDir(t)
	apply, syncSide := f.open(t), f.openSync(t)
	for name, read := range map[string]func() (Approvals, error){"apply": apply.Approvals, "sync": syncSide.Approvals} {
		if _, err := read(); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s read a missing approvals.json as %v, want os.ErrNotExist", name, err)
		}
	}
	for _, want := range []Approvals{
		{},
		{Entries: []Approval{{Cert: []byte("cert 1"), ID: approvalID(1)}, {Cert: []byte("cert 2"), ID: approvalID(7)}}},
	} {
		if err := apply.WriteApprovals(want); err != nil {
			t.Fatal(err)
		}
		for name, read := range map[string]func() (Approvals, error){"apply": apply.Approvals, "sync": syncSide.Approvals} {
			if got, err := read(); !reflect.DeepEqual(got, want) || err != nil {
				t.Errorf("%s read %+v, %v; want %+v", name, got, err, want)
			}
		}
	}
	var st unix.Stat_t
	if err := unix.Stat(f.path("outbox", ApprovalsName), &st); err != nil || st.Mode&0o7777 != 0o640 || int(st.Gid) != f.l.SyncGID {
		t.Errorf("approvals.json is mode %#o, group %d, %v; want 0640 and group %d", st.Mode&0o7777, st.Gid, err, f.l.SyncGID)
	}
	write(t, f.path("outbox", ApprovalsName), []byte(`{"approvals":[],"v":1,"x":1}`))
	if got, err := syncSide.Approvals(); err == nil {
		t.Errorf("sync read a malformed approvals.json as %+v", got)
	}
}
