package audittest

import (
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

// HostKeyDoc is the key document of host that names the report key of reportSeed, stamped at, signed by the admin key.
func HostKeyDoc(t testing.TB, host string, reportSeed byte, at time.Time) *commonv1.Signed {
	t.Helper()
	doc, err := hostcert.NewKeyDoc(Tenant, host, archivetest.ReportPublicKey(t, reportSeed), at)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Signed{Payload: doc, Sig: archivetest.Sign(t, archivetest.AdminSeed, hostreport.NamespaceHostKey, doc)}
}

type AppliedSpec struct {
	Seed     byte
	TS       uint64
	LoginSeq uint64
	Proof    bool
}

func AppliedReport(t testing.TB, host string, a AppliedSpec) *commonv1.Signed {
	t.Helper()
	line, _ := archivetest.ReportKey(t, a.Seed)
	report := hostreport.AppliedReport{
		Build: "1.0.0", FetcherKey: line, Host: host, LoginSeq: a.LoginSeq, Nonce: strings.Repeat("0123456789abcdef", 4),
		Records: "sha256:" + strings.Repeat("0", 64), TimeMark: a.TS, TS: a.TS,
	}
	if a.Proof {
		report.Caps = canon.NewList(hostreport.CapLoginProof)
	}
	return sign(t, a.Seed, hostreport.NamespaceApplied, report)
}

// LoginSpec is a login report: the seed of the report key that signs it, its `seq` and `ts` in Unix seconds, the last report
// with a login before it, the loss that it counts and its logins. Host overrides the host that the report names when not empty.
type LoginSpec struct {
	Seed           byte
	Host           string
	Seq, TS        uint64
	Prev, PrevTS   uint64
	Lost, LostCert uint64
	Logins         []hostreport.Login
}

func LoginReport(t testing.TB, host string, l LoginSpec) *commonv1.Signed {
	t.Helper()
	if l.Host != "" {
		host = l.Host
	}
	report := hostreport.LoginReport{
		Host: host, Seq: l.Seq, TS: l.TS, Lost: l.Lost, LostCert: l.LostCert, PrevNonEmpty: l.Prev, PrevNonEmptyTS: l.PrevTS,
		Logins: canon.NewList(l.Logins...),
	}
	return sign(t, l.Seed, hostreport.NamespaceLogins, report)
}

func sign(t testing.TB, seed byte, namespace string, report any) *commonv1.Signed {
	t.Helper()
	payload, err := canon.Encode(report)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Signed{Payload: payload, Sig: archivetest.ReportSign(t, seed, namespace, payload)}
}
