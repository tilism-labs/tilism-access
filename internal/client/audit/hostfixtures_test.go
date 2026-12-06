package audit

import (
	"cmp"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/audit/audittest"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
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
	line, _ := archivetest.Key(t, reportSeed)
	return line
}

func keyDocOf(t testing.TB, host string) *commonv1.Signed { return keyDocAged(t, host, day) }

func keyDocAged(t testing.TB, host string, age time.Duration) *commonv1.Signed {
	t.Helper()
	doc, err := hostcert.NewKeyDoc(audittest.Tenant, host, archivetest.PublicKey(t, reportSeed), time.UnixMicro(int64(testAt)).Add(-age))
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Signed{Payload: doc, Sig: archivetest.Sign(t, archivetest.AdminSeed, hostreport.NamespaceHostKey, doc)}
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
	line, _ := archivetest.Key(t, reportSeed)
	ts := seconds(testAt - uint64(a.age.Microseconds())) //nolint:gosec // G115: a test age is a few days
	report := hostreport.AppliedReport{
		Build: "1.0.0", FetcherKey: line, Host: host, LoginSeq: a.loginSeq, Nonce: strings.Repeat("0123456789abcdef", 4),
		Records: "sha256:" + strings.Repeat("0", 64), TimeMark: ts, TS: ts,
	}
	if a.proof {
		report.Caps = canon.NewList(hostreport.CapLoginProof)
	}
	return signedBy(t, cmp.Or(a.seed, reportSeed), hostreport.NamespaceApplied, report)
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
	report := hostreport.LoginReport{
		Host: cmp.Or(l.host, host), Seq: l.seq, TS: ts, Lost: l.lost, LostCert: l.lostCert, PrevNonEmpty: l.prev,
		Logins: canon.NewList(l.logins...),
	}
	if l.logins == nil {
		report.Logins = canon.NewList(hostreport.Login{At: ts, CA: testFP, KeyID: "agent-m", Serial: 7, User: "deploy"})
	}
	if l.prev != 0 {
		report.PrevNonEmptyTS = seconds(testAt - uint64(l.prevAge.Microseconds())) //nolint:gosec // G115: a test age is a few days
	}
	return signedBy(t, cmp.Or(l.seed, reportSeed), hostreport.NamespaceLogins, report)
}

func (l loginSpec) stored(t testing.TB, host string) *ownerv1.StoredReport {
	received := cmp.Or(l.received, time.Minute)
	return audittest.Stored(l.sign(t, host), seconds(testAt-uint64(received.Microseconds()))) //nolint:gosec // G115: a test age is a few days
}

func signedBy(t testing.TB, seed byte, namespace string, report any) *commonv1.Signed {
	t.Helper()
	payload, err := canon.Encode(report)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Signed{Payload: payload, Sig: archivetest.Sign(t, seed, namespace, payload)}
}
