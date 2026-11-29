package auditlog

import (
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
	"github.com/tilism-labs/tilism-access/testvectors/vectest"
)

var corpusIDs = []string{
	"head-accept-spec-example",
	"head-refuse-key-outside-set",
	"head-refuse-not-canonical",
	"head-refuse-other-namespace",
	"head-refuse-other-tenant",
	"head-refuse-signed-by-another-key",
	"row-accept-chain-of-3",
	"row-accept-clear-on-unlisted-kind",
	"row-refuse-cert-fp-padded",
	"row-refuse-clear-6-members",
	"row-refuse-clear-8th-member",
	"row-refuse-clear-member-twice",
	"row-refuse-clear-other-member-in-place",
	"row-refuse-detail-without-padding",
	"row-refuse-not-canonical",
	"row-refuse-other-tenant",
	"row-refuse-over-131072-bytes",
	"row-refuse-prev-hash-mismatch",
	"row-refuse-seq-gap",
	"row-refuse-serial-leading-zero",
	"row-refuse-ts-backward",
	"row-refuse-valid-before-not-above-valid-after",
}

var corpusSentinels = map[string]error{
	"NotCanonical":  ErrNotCanonical,
	"Limit":         ErrLimit,
	"Clear":         ErrClear,
	"Seq":           ErrSeq,
	"PrevHash":      ErrPrevHash,
	"TS":            ErrTS,
	"Tenant":        ErrTenant,
	"HeadNamespace": ErrHeadNamespace,
	"HeadKey":       ErrHeadKey,
	"HeadPayload":   ErrHeadPayload,
}

func TestCorpusIsReadAsItWasRecorded(t *testing.T) {
	cases := vectest.Check(t, vectest.Family{Name: "auditlog", IDs: corpusIDs, ErrorsFile: "auditlog.go", Sentinels: corpusSentinels})
	v := newVerifier(t)
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			var err error
			if strings.HasPrefix(c.ID, "row-") {
				err = checkCorpusRun(t, c)
			} else {
				err = checkCorpusHead(t, v, c)
			}
			if want := corpusSentinels[c.Reason]; !errors.Is(err, want) {
				t.Errorf("got %v, want %v", err, want)
			}
		})
	}
}

func checkCorpusRun(t *testing.T, c testvectors.Case) error {
	t.Helper()
	rows := c.Rows()
	if len(rows) == 0 {
		t.Fatal("the case holds no row")
	}
	from := genesis(testvectors.AuditTenant)
	head, read, err := Chain(from, rows)
	if err != nil {
		if _, _, before := Chain(from, rows[:len(rows)-1]); before != nil {
			t.Errorf("the rows before the last are refused: %v", before)
		}
		return err
	}
	if c.Want != testvectors.Accept {
		return nil
	}
	if string(rows[0]) != example1 {
		t.Errorf("the first row of the run is %q, want auditlog.md's first example row", rows[0])
	}
	if c.Hashes.Len() != len(rows) || len(read) != len(rows) {
		t.Fatalf("the case has %d hashes and Chain read %d rows, for %d rows", c.Hashes.Len(), len(read), len(rows))
	}
	for i, raw := range rows {
		if got := HashRow(raw); got != c.Hashes.At(i) {
			t.Errorf("row %d hashes to %s, and the case says %s", i+1, got, c.Hashes.At(i))
		}
	}
	if head != read[len(read)-1].Head(c.Hashes.At(len(rows)-1)) {
		t.Errorf("Chain = %+v, want the head of the last row", head)
	}
	return nil
}

func checkCorpusHead(t *testing.T, v *sshsig.OpenSSHVerifier, c testvectors.Case) error {
	t.Helper()
	keys, err := sshsig.ParseKeys(strings.Split(strings.TrimSuffix(string(c.File("keys")), "\n"), "\n"))
	if err != nil || len(keys) == 0 {
		t.Fatalf("the audit-head keys: %d keys, %v", len(keys), err)
	}
	h, err := VerifyHead(t.Context(), v, keys, testvectors.AuditTenant, c.File("msg"), c.File("sig"), strings.TrimSpace(string(c.File("pub"))))
	if err == nil && (string(c.File("msg")) != exampleHead || h != example1Row(t).Head(example1Hash)) {
		t.Errorf("VerifyHead = %+v of %q, want auditlog.md's example head", h, c.File("msg"))
	}
	return err
}
