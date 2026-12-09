package audit

import (
	"cmp"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/audit/audittest"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	reportSeed   byte = 9
	strangerSeed byte = 77
	covHost           = "s1"
)

func reportKeyLine(t testing.TB) string {
	t.Helper()
	line, _ := archivetest.ReportKey(t, reportSeed)
	return line
}

func keyDocOf(t testing.TB, host string) *commonv1.Signed { return keyDocAged(t, host, day) }

func keyDocAged(t testing.TB, host string, age time.Duration) *commonv1.Signed {
	t.Helper()
	return audittest.HostKeyDoc(t, host, reportSeed, time.UnixMicro(int64(testAt)).Add(-age))
}

func keptKeyDocAged(t testing.TB, host string, age time.Duration) *hosts.KeptKeyDoc {
	t.Helper()
	signed := keyDocAged(t, host, age)
	doc, err := hostreport.DecodeKeyDoc(signed.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return &hosts.KeptKeyDoc{Doc: string(signed.Payload), Sig: string(signed.Sig), Floor: doc.TS}
}

func seconds(micros uint64) uint64 { return micros / 1_000_000 }

type appliedSpec struct {
	age      time.Duration
	loginSeq uint64
	proof    bool
	seed     byte
}

func (a appliedSpec) sign(t testing.TB, host string) *commonv1.Signed {
	t.Helper()
	ts := seconds(testAt - uint64(a.age.Microseconds())) //nolint:gosec // G115: a test age is a few days
	return audittest.AppliedReport(t, host, audittest.AppliedSpec{Seed: cmp.Or(a.seed, reportSeed), TS: ts, LoginSeq: a.loginSeq, Proof: a.proof})
}

type loginSpec struct {
	logins         []hostreport.Login
	seq, prev      uint64
	age, prevAge   time.Duration
	lost, lostCert uint64
	seed           byte
	host           string
	received       time.Duration
}

func (l loginSpec) sign(t testing.TB, host string) *commonv1.Signed {
	t.Helper()
	ts := seconds(testAt - uint64(l.age.Microseconds())) //nolint:gosec // G115: a test age is a few days
	spec := audittest.LoginSpec{
		Seed: cmp.Or(l.seed, reportSeed), Host: l.host, Seq: l.seq, TS: ts, Prev: l.prev, Lost: l.lost, LostCert: l.lostCert, Logins: l.logins,
	}
	if l.logins == nil {
		spec.Logins = []hostreport.Login{{At: ts, CA: testFP, KeyID: "agent-m", Serial: 7, User: "deploy"}}
	}
	if l.prev != 0 {
		spec.PrevTS = seconds(testAt - uint64(l.prevAge.Microseconds())) //nolint:gosec // G115: a test age is a few days
	}
	return audittest.LoginReport(t, host, spec)
}

func (l loginSpec) stored(t testing.TB, host string) *ownerv1.StoredReport {
	received := cmp.Or(l.received, time.Minute)
	return audittest.Stored(l.sign(t, host), seconds(testAt-uint64(received.Microseconds()))) //nolint:gosec // G115: a test age is a few days
}
