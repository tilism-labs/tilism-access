package cmdtab

import (
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/audit"
	"github.com/tilism-labs/tilism-access/internal/client/audit/audittest"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	vendorSeed  byte = 40
	outsideSeed byte = 42
	agentSeed   byte = 1
)

type exampleHost struct {
	name    string
	seed    byte
	entry   audit.Host
	applied *audittest.AppliedSpec
	logins  []audittest.LoginSpec
}

type exampleOpen struct {
	host  string
	kind  audit.Kind
	entry audit.Entry
}

func (w *auditWorld) fullExample() {
	t := w.t
	micros := func(rfc3339 string) uint64 { return atTime(t, rfc3339) }
	secs := func(rfc3339 string) uint64 { return micros(rfc3339) / 1_000_000 }
	fingerprint := func(seed byte) string {
		_, fp := archivetest.Key(t, seed)
		return fp
	}
	reportFingerprint := func(seed byte) string {
		_, fp := archivetest.ReportKey(t, seed)
		return fp
	}
	vendor, outside, agent := fingerprint(vendorSeed), fingerprint(outsideSeed), fingerprint(agentSeed)
	proofAt := func(loginSeq uint64, rfc3339 string) *audit.Applied {
		return &audit.Applied{LoginSeq: loginSeq, Proof: true, TS: micros(rfc3339)}
	}

	w.rows("2027-01-14T19:00:00Z", "2027-01-14T19:30:00Z", "2027-01-14T19:59:30Z")
	w.env.Archive = newAuditArchive(t, "s1", "s2", "s3", "s4")

	s1Applied, s2Applied, s4Applied := proofAt(57, "2027-01-14T23:59:00Z"), proofAt(43, "2027-01-13T23:00:00Z"), proofAt(20, "2027-01-13T20:00:00Z")
	hosts := []exampleHost{
		{
			name: "s1", seed: 9,
			entry: audit.Host{
				Applied: s1Applied, ProofApplied: s1Applied, ProofSeen: true, JudgedThrough: s1Applied.TS, LastJudgedSeq: 57,
				LastJudgedTS: micros("2027-01-14T10:00:00Z"), DropMark: secs("2027-01-14T01:30:00Z"),
			},
			applied: &audittest.AppliedSpec{TS: secs("2027-01-15T07:30:00Z"), LoginSeq: 59, Proof: true},
			logins: []audittest.LoginSpec{{
				Seq: 58, TS: secs("2027-01-15T07:00:00Z"), Prev: 57, PrevTS: secs("2027-01-14T10:00:00Z"),
				Logins: []hostreport.Login{
					{At: secs("2027-01-14T01:12:00Z"), CA: vendor, CertFP: agent, KeyID: "agent-m-9", Serial: 9, User: "root"},
					{At: secs("2027-01-14T01:15:00Z"), CA: vendor, KeyID: "agent-m", Serial: 7, User: "deploy"},
					{At: secs("2027-01-14T02:00:00Z"), CA: outside, CertFP: agent, KeyID: "ops", Serial: 1, User: "ops"},
					{At: secs("2027-01-14T02:10:00Z"), CA: outside, CertFP: agent, KeyID: "ops", Serial: 2, User: "ops"},
				},
			}},
		},
		{
			name: "s2", seed: 10,
			entry: audit.Host{
				Applied: s2Applied, ProofApplied: s2Applied, ProofSeen: true, JudgedThrough: s2Applied.TS, LastJudgedSeq: 43,
				LastJudgedTS: micros("2027-01-12T05:00:00Z"), Listed: []audit.Listed{{Seq: 43, TS: micros("2027-01-12T05:00:00Z")}},
			},
			applied: &audittest.AppliedSpec{TS: secs("2027-01-13T23:00:00Z"), LoginSeq: 43, Proof: true},
			logins: []audittest.LoginSpec{{
				Seq: 43, TS: secs("2027-01-12T05:00:00Z"),
				Logins: []hostreport.Login{{At: secs("2027-01-12T03:30:00Z"), CA: vendor, CertFP: agent, KeyID: "agent-m-3", Serial: 3, User: "deploy"}},
			}},
		},
		{
			name:    "s3",
			seed:    11,
			entry:   audit.Host{Applied: &audit.Applied{TS: micros("2027-01-15T07:00:00Z")}},
			applied: &audittest.AppliedSpec{TS: secs("2027-01-15T08:11:00Z")},
		},
		{
			name: "s4", seed: 12,
			entry: audit.Host{Applied: s4Applied, ProofApplied: s4Applied, ProofSeen: true, JudgedThrough: s4Applied.TS, ReusedNumbers: true, ReusedFrom: s4Applied.TS},
		},
	}

	state := w.checkedThrough(3, "2027-01-14T20:00:00Z")
	state.Start = micros("2026-12-10T09:00:00Z")
	state.Hosts = nil
	for _, h := range hosts {
		h.entry.Name = h.name
		h.entry.Key, _ = archivetest.ReportKey(t, h.seed)
		state.Hosts = append(state.Hosts, h.entry)
	}
	state.Kept = []audit.KeptRow{{
		CA: vendor, CertFP: agent, KeyID: "agent-m", Passed: true, ScopeFrom: 1, ScopeTo: 1, Serial: 7,
		ValidAfter: secs("2027-01-14T00:30:00Z"), ValidBefore: secs("2027-01-14T02:30:00Z"),
	}}
	open := []exampleOpen{
		{"", audit.KindGap, audit.Entry{At: micros("2026-11-20T10:00:00Z"), To: micros("2026-12-10T09:00:00Z")}},
		{"s1", audit.KindNotCoveredRun, audit.Entry{
			ReportKey: "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI", SeqFrom: 12, SeqTo: 14, At: micros("2026-12-01T03:00:00Z"), To: micros("2026-12-01T09:00:00Z"),
		}},
		{"s1", audit.KindNotCoveredPeriod, audit.Entry{At: micros("2027-01-05T01:00:00Z"), To: micros("2027-01-06T10:00:00Z")}},
		{"", audit.KindRowUnverifiable, audit.Entry{KeyID: "agent-m", Serial: 17, At: micros("2027-01-08T11:00:00Z"), Reason: "key"}},
		{"s2", audit.KindWithheld, audit.Entry{ReportKey: reportFingerprint(10), SeqFrom: 43, SeqTo: 43, At: micros("2027-01-12T03:00:00Z"), To: micros("2027-01-12T05:00:00Z")}},
		{"s4", audit.KindReusedNumbers, audit.Entry{At: micros("2027-01-13T20:00:00Z")}},
		{"s1", audit.KindLostLogin, audit.Entry{ReportKey: reportFingerprint(9), SeqFrom: 57, SeqTo: 57, At: micros("2027-01-14T06:00:00Z"), To: micros("2027-01-14T10:00:00Z")}},
		{"s1", audit.KindLoginAlarm, audit.Entry{Account: "deploy", KeyID: "agent-m-7", At: micros("2027-01-14T23:58:00Z")}},
		{"s1", audit.KindLoginUnverified, audit.Entry{Account: "deploy", KeyID: "agent-m-7", At: micros("2027-01-14T01:10:00Z"), Reason: "before-start"}},
		{"", audit.KindRowAlarm, audit.Entry{KeyID: "agent-m", Serial: 4096, At: micros("2027-01-14T12:00:00Z"), Reason: "lifetime"}},
		{"", audit.KindDropNotice, audit.Entry{At: micros("2027-01-14T15:30:00Z")}},
		{"", audit.KindDropAlarm, audit.Entry{At: micros("2027-01-14T16:00:00Z")}},
	}
	for _, o := range open {
		if err := state.Open.Add(o.host, o.kind, o.entry); err != nil {
			t.Fatal(err)
		}
	}
	w.save(state)
	w.server.ServeHosts(w.serveHosts(hosts))
}

func (w *auditWorld) serveHosts(hosts []exampleHost) audittest.Hosts {
	t := w.t
	byName := make(map[string]exampleHost, len(hosts))
	for _, h := range hosts {
		byName[h.name] = h
	}
	return audittest.Hosts{
		Key: func(host string) (*commonv1.Signed, error) {
			return audittest.HostKeyDoc(t, host, byName[host].seed, auditNow.Add(-24*time.Hour)), nil
		},
		Report: func(host string) (*commonv1.Signed, error) {
			h := byName[host]
			if h.applied == nil {
				return nil, nil
			}
			spec := *h.applied
			spec.Seed = h.seed
			return audittest.AppliedReport(t, host, spec), nil
		},
		Logins: func(req *ownerv1.ListLoginReportsRequest) (*ownerv1.ListLoginReportsResponse, error) {
			h := byName[req.GetHost()]
			page := &ownerv1.ListLoginReportsResponse{}
			for _, l := range h.logins {
				if req.Since == nil || l.TS >= req.GetSince() {
					l.Seed = h.seed
					page.Reports = append(page.Reports, audittest.Stored(audittest.LoginReport(t, h.name, l), l.TS))
				}
			}
			return page, nil
		},
	}
}
