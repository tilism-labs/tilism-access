package enrol

import (
	"cmp"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func reportBy(t *testing.T, signer ssh.Signer, host string, ts time.Time) *commonv1.Signed {
	t.Helper()
	at := uint64(ts.Unix()) //nolint:gosec // G115: ts is positive
	payload, err := canon.Encode(hostreport.AppliedReport{
		Build:      "1.0.0",
		FetcherKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))),
		Host:       host,
		Nonce:      strings.Repeat("0123456789abcdef", 4),
		Records:    "sha256:" + strings.Repeat("0", 64),
		TimeMark:   at,
		TS:         at,
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(signer, hostreport.NamespaceApplied, payload)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Signed{Payload: payload, Sig: sig}
}

func appliedOf(t *testing.T, head ssh.Signer, kept *hosts.KeptKeyDoc, keyDoc, report *commonv1.Signed, down bool) (hostreport.AppliedReport, *hosts.KeptKeyDoc, error) {
	t.Helper()
	f, s := startFake(t, nil)
	f.down.Store(down)
	if keyDoc != nil {
		f.held.Store(&ownerv1.GetHostKeyResponse{KeyDoc: keyDoc})
	}
	if report != nil {
		f.report.Store(&ownerv1.GetHostReportResponse{Report: report, ReceivedAt: uint64(now.Unix())}) //nolint:gosec // G115: now is positive
	}
	return ReadApplied(t.Context(), KeyDocRead{Service: s, Tenant: tenant, Host: host, Read: token, Verifier: realVerifier(t), Head: headOf(head), Kept: kept, Now: now})
}

func TestReadAppliedRefusesWhatIsNotAFreshVerifiedReport(t *testing.T) {
	admin, reportKey := signerOf(t, 1), signerOf(t, 9)
	keyDoc, keyDocSig := signedBy(t, admin, tenant, host, base+100)
	served := &commonv1.Signed{Payload: keyDoc, Sig: keyDocSig}
	for _, tc := range []struct {
		name     string
		noKeyDoc bool
		noReport bool
		down     bool
		kept     *hosts.KeptKeyDoc
		signer   ssh.Signer
		host     string
		age      time.Duration
		cause    error
	}{
		{name: "the service holds no key document, so there is no report key", noKeyDoc: true, kept: keptBy(t, admin, base+100), cause: ErrNoKeyDoc},
		{name: "the service holds no report", noReport: true, cause: ErrNoReport},
		{name: "the report call fails as unavailable", down: true, cause: ErrCallFailed},
		{name: "a report signed by another key than the key document's", signer: signerOf(t, 10), cause: sshsig.ErrUntrustedKey},
		{name: "a report of another host that the key document's key signed", host: "web2.example.test", cause: ErrReportHost},
		{name: "a report 1 s older than the bound", age: MaxReportAge + time.Second},
		{name: "a report 1 s further ahead than the clock window", age: -hostreport.ClockWindow - time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var keyDocEntry, report *commonv1.Signed
			if !tc.noKeyDoc {
				keyDocEntry = served
			}
			if !tc.noReport {
				report = reportBy(t, cmp.Or(tc.signer, reportKey), cmp.Or(tc.host, host), now.Add(-tc.age))
			}
			got, rec, err := appliedOf(t, admin, tc.kept, keyDocEntry, report, tc.down)
			if !errors.Is(err, ErrNoFreshReport) || (tc.cause != nil && !errors.Is(err, tc.cause)) || rec != nil || got.Host != "" ||
				(errors.Is(err, ErrNoReport) && strings.Contains(err.Error(), ErrNoReport.Error())) ||
				(errors.Is(err, ErrReportHost) && strings.Contains(err.Error(), ErrReportHost.Error())) {
				t.Fatalf("ReadApplied = %+v, %+v, %v, want ErrNoFreshReport (beside %v), no report and no record, and no sentinel text of ErrNoReport or ErrReportHost", got, rec, err, tc.cause)
			}
		})
	}

	t.Run("a report exactly at the age bound is read, with the key document's record", func(t *testing.T) {
		report := reportBy(t, reportKey, host, now.Add(-MaxReportAge))
		got, rec, err := appliedOf(t, admin, nil, served, report, false)
		if err != nil || got.Host != host || got.TS != uint64(now.Add(-MaxReportAge).Unix()) || rec == nil || *rec != *keptBy(t, admin, base+100) { //nolint:gosec // G115: now is positive
			t.Fatalf("ReadApplied = %+v, %+v, %v, want the report at the bound and the key document's record", got, rec, err)
		}
	})
}

func TestFreshHoldsAReportToItsAgeBounds(t *testing.T) {
	for _, tc := range []struct {
		name string
		age  time.Duration
		want error
	}{
		{name: "a report at the age bound", age: MaxReportAge},
		{name: "a report at the clock window", age: -hostreport.ClockWindow},
		{name: "a report 1 s older than the bound", age: MaxReportAge + time.Second, want: ErrStale},
		{name: "a report 1 s further ahead than the clock window", age: -hostreport.ClockWindow - time.Second, want: ErrFuture},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := now.Add(-tc.age)
			err := Fresh(hostreport.AppliedReport{Host: host, TS: uint64(at.Unix())}, now) //nolint:gosec // G115: at is positive
			if !errors.Is(err, tc.want) || (tc.want != nil && (!strings.Contains(err.Error(), at.UTC().Format(time.RFC3339)) || strings.Contains(err.Error(), tc.want.Error()))) {
				t.Errorf("Fresh = %v, want %v with the report's time %s and no text of the sentinel, whose prefix is not for an owner", err, tc.want, at.UTC().Format(time.RFC3339))
			}
		})
	}
}
