package push

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/hostanswer"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func hashOf(version uint64) string { return fmt.Sprintf("sha256:%064x", version) }

func (w *world) reportKey(server string) ssh.Signer {
	w.t.Helper()
	s, ok := w.reportKeys[server]
	if !ok || s == nil {
		w.t.Fatalf("the world has no report key for %q", server)
	}
	return s
}

func (w *world) keepKeyDoc(server string, signer ssh.Signer) {
	w.t.Helper()
	doc, err := hostcert.NewKeyDoc(tenant, server, w.reportKey(server).PublicKey(), clock)
	if err != nil {
		w.t.Fatal(err)
	}
	sig, err := sshsig.Sign(signer, hostreport.NamespaceHostKey, doc)
	if err != nil {
		w.t.Fatal(err)
	}
	h := w.pins[server]
	h.KeyDoc = &hosts.KeptKeyDoc{Doc: string(doc), Sig: string(sig), Floor: uint64(clock.Unix())} //nolint:gosec // G115: the clock is positive
	w.pins[server] = h
}

func (w *world) reportOf(server string) hostreport.AppliedReport {
	ts := uint64(clock.Unix()) //nolint:gosec // G115: the clock is positive
	return hostreport.AppliedReport{Build: "1.0.0", FetcherKey: signerLine(w.reportKey(server)), Host: server, Hash: hashOf(7), Version: 7,
		Nonce: strings.Repeat("0123456789abcdef", 4), Records: "sha256:" + strings.Repeat("0", 64), TimeMark: ts, TS: ts}
}

func withheldSays(_ context.Context, _ string, report hostreport.AppliedReport, _ *held.Document) []enrol.Finding {
	return []enrol.Finding{enrol.WithheldUnknown(report, "the reader says so", errors.New("a test"))}
}

func sealedLine(t *testing.T, signer ssh.Signer, r hostreport.AppliedReport) []byte {
	t.Helper()
	payload, err := canon.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(signer, hostreport.NamespaceApplied, payload)
	if err != nil {
		t.Fatal(err)
	}
	line, err := wire.EncodeSealed(wire.Sealed{Payload: payload, Sig: sig})
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func TestHostPushConfirmsOnlyWhatTheSignedReportSays(t *testing.T) {
	const (
		noLandedRecord = `{"applied":"","dangers":0,"grants":{"accepted":1},"records":{"failed":1},"refused":[],"unread":0,"v":1}`
		deferredRecord = `{"applied":"","dangers":0,"grants":{"accepted":1},"records":{"deferred":1},"refused":[],"unread":0,"v":1}`
		grantFailed    = `{"applied":"","dangers":0,"grants":{"failed":1},"records":{},"refused":[],"unread":0,"v":1}`
		lineUnread     = `{"applied":"","dangers":0,"grants":{"accepted":1},"records":{},"refused":[],"unread":1,"v":1}`
		dangerLeft     = `{"applied":"","dangers":1,"grants":{"accepted":1},"records":{},"refused":[],"unread":0,"v":1}`
		dangerLine     = hostanswer.DangerNote + "this server is rolled back, so it writes no applied report\n"
	)
	stranger := enroltest.NewReportSigner(t)
	sealedCap := strings.Repeat("a", wire.SealedCap+1) + "\n"
	tests := []struct {
		name       string
		setup      func(w *world)
		report     func(r *hostreport.AppliedReport)
		signedBy   func(w *world) ssh.Signer
		status     func(line []byte) reply
		answer     string
		chain      func(t *testing.T) held.Chain
		want       []string
		applied    bool
		clear      bool
		noSession  bool
		wantNoteIn string
	}{
		{name: "a report of the sent document from the host's key", want: []string{"web1: applied v7"}, applied: true, clear: true},
		{name: "a report signed by another key", signedBy: func(*world) ssh.Signer { return stranger },
			want: []string{`web1: sent; its report can't be read: the applied-state report of web1 does not verify under its key document: "`}},
		{name: "a report signed by hosts.json's report_key, which the kept document does not name", setup: func(w *world) {
			h := w.pins["web1"]
			h.ReportKey = signerLine(stranger)
			w.pins["web1"] = h
		}, signedBy: func(*world) ssh.Signer { return stranger },
			want: []string{"web1: sent; its report can't be read: the applied-state report of web1 does not verify under its key document"}},
		{name: "a kept document that the head's admin keys did not sign", setup: func(w *world) { w.keepKeyDoc("web1", stranger) },
			want:      []string{"web1: sent; its report can't be read: the host key document that this device kept for web1 does not verify under the head's admin keys"},
			noSession: true},
		{name: "no kept document", setup: func(w *world) {
			h := w.pins["web1"]
			h.KeyDoc = nil
			w.pins["web1"] = h
		}, want: []string{"web1: sent; its report can't be read: this device keeps no verified key document for web1"}, noSession: true},
		{name: "a first-use host that reports the sent document", setup: func(w *world) {
			h := w.pins["web1"]
			h.Pin = hosts.PinFirstUse
			w.pins["web1"] = h
		}, want: []string{"web1: sent; not confirmed. the pin is first-use"}},
		{name: "a report for another host", report: func(r *hostreport.AppliedReport) { r.Host = "web2" },
			want: []string{"web1: sent; its report can't be read: the applied-state report that was read for web1 is not for it"}},
		{name: "a report of the document below", report: func(r *hostreport.AppliedReport) { r.Hash, r.Version = hashOf(6), 6 },
			want: []string{"web1: sent; the host runs v6"}},
		{name: "a report of the sent version at another hash", report: func(r *hostreport.AppliedReport) { r.Hash = hashOf(70) },
			want: []string{"web1: sent; the host runs v7"}},
		{name: "a report with no document run", report: func(r *hostreport.AppliedReport) { r.Hash, r.Version = "", 0 },
			want: []string{"web1: sent; the host runs no access rules"}},
		{name: "a report 1 s older than the bound", report: func(r *hostreport.AppliedReport) { r.TS -= uint64(enrol.MaxReportAge/time.Second) + 1 },
			want: []string{"web1: sent; its report can't be read: the applied-state report of web1 is from", "which is more than 2m15s before this device's clock"}},
		{name: "a report 1 s past the clock window", report: func(r *hostreport.AppliedReport) { r.TS += uint64(hostreport.ClockWindow/time.Second) + 1 },
			want: []string{"web1: sent; its report can't be read: the applied-state report of web1 is from", "which is more than 10m0s after this device's clock"}},
		{name: "a report that rejected the sent document", report: func(r *hostreport.AppliedReport) {
			r.Hash, r.Version = hashOf(6), 6
			r.Rejected = hostreport.Rejection{Hash: hashOf(7), Version: 7, Text: "REFUSAL_CHAIN"}
		}, want: []string{`web1: refused v7: "REFUSAL_CHAIN"`}},
		{name: "a report that rejected the sent document, of a host that still gives what was removed", setup: func(w *world) { w.withheld = withheldSays },
			report: func(r *hostreport.AppliedReport) {
				r.Hash, r.Version = hashOf(6), 6
				r.Rejected = hostreport.Rejection{Hash: hashOf(7), Version: 7, Text: "REFUSAL_CHAIN"}
			}, want: []string{`web1: refused v7: "REFUSAL_CHAIN"`, `  its report needs a look: refused version 7 with "REFUSAL_CHAIN" and still runs version 6, and what it still gives that you removed can't be shown, because the reader says so: "a test"`}},
		{name: "a report of the sent document beside a reader of what a refusing host still gives", setup: func(w *world) { w.withheld = withheldSays },
			report: func(r *hostreport.AppliedReport) { r.Rejected = hostreport.Rejection{Hash: hashOf(5), Version: 5} },
			want:   []string{"web1: applied v7"}, applied: true, clear: true},
		{name: "a report of a rolled-back host", report: func(r *hostreport.AppliedReport) {
			r.Hash, r.Version, r.RolledBack = hashOf(6), 6, true
		}, want: []string{"web1: rolled back, runs v6"}},
		{name: "a status over its cap", status: func([]byte) reply { return reply{out: []byte(sealedCap)} },
			want: []string{"web1: sent; its report can't be read: the output is longer than the cap"}},
		{name: "a status of 2 lines", status: func(l []byte) reply { return reply{out: []byte(string(l) + "\n" + string(l) + "\n")} },
			want: []string{"web1: sent; its report can't be read: the host's status is not exactly 1 line"}},
		{name: "a status with no line end", status: func(l []byte) reply { return reply{out: l} },
			want: []string{"web1: sent; its report can't be read: the host's status is not exactly 1 line"}},
		{name: "a status that is no sealed report", status: func([]byte) reply { return reply{out: []byte(okAnswer + "\n")} },
			want: []string{`web1: sent; its report can't be read: not a sealed report: "`}},
		{name: "a status that ends with 1 and no report", status: func([]byte) reply { return reply{stderr: "no applied report yet\n", status: 1} },
			want: []string{`web1: sent; its report can't be read: the host's status ended with status 1: "no applied report yet"`}},
		{name: "a status that ends with 1 behind a banner", status: func([]byte) reply {
			return reply{stderr: "Welcome to web1\ntlmaccess-apply: no report\n", status: 1}
		}, want: []string{`web1: sent; its report can't be read: the host's status ended with status 1: "tlmaccess-apply: no report"`}},
		{name: "a status that ssh could not run", status: func([]byte) reply { return reply{stderr: "Connection closed\n", status: 255} },
			want: []string{`web1: sent; its report can't be read: ssh failed (exit status 255): "Connection closed"`}},
		{name: "a danger note beside a report of the sent document", status: func(l []byte) reply {
			return reply{out: append(l, '\n'), stderr: dangerLine}
		}, want: []string{"web1: sent; not confirmed, because its status printed a danger note", `  the host's status says "tlmaccess-apply: danger: this se"... (`}},
		{name: "a danger note behind a banner longer than the stderr cap", status: func(l []byte) reply {
			return reply{out: append(l, '\n'), stderr: strings.Repeat("x", 2*maxSSHComplaint) + "\n" + dangerLine}
		}, want: []string{"web1: sent; not confirmed, because its status printed a danger note", `  the host's status says "tlmaccess-apply: danger: this se"... (`}},
		{name: "another note beside a report of the sent document", status: func(l []byte) reply {
			return reply{out: append(l, '\n'), stderr: "Welcome to web1\n"}
		}, want: []string{"web1: applied v7", `  the host's status says "Welcome to web1"`}, applied: true, clear: true},
		{name: "an answer that says a record did not land, beside a report of the sent document", answer: noLandedRecord,
			chain: func(t *testing.T) held.Chain {
				return held.Chain{Grants: []held.Document{document(t, 7, 1000)}, Records: []held.Record{record(t, 1)}}
			}, want: []string{"web1: applied v7", "records 1 failed"}, applied: true},
		{name: "an answer that defers a record that the sent document is for, beside a report of that document", answer: deferredRecord,
			chain: func(t *testing.T) held.Chain {
				return held.Chain{Grants: []held.Document{document(t, 7, 1000)}, Records: []held.Record{record(t, 1)}}
			}, want: []string{"web1: applied v7", "records 1 deferred"}, applied: true},
		{name: "an answer that says a grants document failed, beside a report of the sent document", answer: grantFailed,
			want: []string{"web1: applied v7", "grants 1 failed"}, applied: true},
		{name: "an answer that says a line was not read, beside a report of the sent document", answer: lineUnread,
			want: []string{"web1: applied v7", "1 line unread"}, applied: true},
		{name: "an answer that says a danger line was left, beside a report of the sent document", answer: dangerLeft,
			want: []string{"web1: applied v7", "1 danger lines"}, applied: true},
		{name: "a report of the sent document that says its access rules expired", report: func(r *hostreport.AppliedReport) { r.Expired = true },
			want: []string{"web1: applied v7", "  its report needs a look: its access rules expired"}, applied: true},
		{name: "a report of the sent document that carries a refused notice", report: func(r *hostreport.AppliedReport) {
			r.Refused = bundle.NewList(hostreport.Refusal{Kind: "render", Subject: "deploy", Text: "a grant is left out"})
		}, want: []string{"web1: applied v7", `  its report needs a look: notice "render" "deploy": "a grant is left out"`}, applied: true},
		{name: "a report of the sent document whose only notice is the platform's network-denial residual", report: func(r *hostreport.AppliedReport) {
			r.Refused = bundle.NewList(hostreport.Refusal{Kind: hostreport.KindNetworkDenialResidual, Text: "no kernel denial"})
		}, want: []string{"web1: applied v7", `  web1: for information, notice "network-denial-residual": "no kernel denial"`}, applied: true, clear: true},
		{name: "records and no document held, and a floor that the host runs", setup: func(w *world) {
			s, err := keys.Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			s.Grants = map[string]keys.GrantsFloor{"web1": {Version: 7, Hash: hashOf(7)}}
			if err := keys.Save(w.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
		}, chain: func(t *testing.T) held.Chain { return held.Chain{Records: []held.Record{record(t, 1)}} },
			want: []string{"web1: applied v7", "  sent 0 sets of access rules and 1 record."}, applied: true, clear: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "web1")
			w.keepKeyDoc("web1", w.owner)
			if tt.setup != nil {
				tt.setup(w)
			}
			r := w.reportOf("web1")
			if tt.report != nil {
				tt.report(&r)
			}
			signer := w.reportKey("web1")
			if tt.signedBy != nil {
				signer = tt.signedBy(w)
			}
			line := sealedLine(t, signer, r)
			status := reply{out: append(append([]byte(nil), line...), '\n')}
			if tt.status != nil {
				status = tt.status(line)
			}
			w.servers["web1"].script = []reply{answerOf(0, cmp.Or(tt.answer, okAnswer)), status}
			chain := held.Chain{Grants: []held.Document{document(t, 7, 1000)}}
			if tt.chain != nil {
				chain = tt.chain(t)
			}
			out, err := w.deliver(map[string]held.Chain{"web1": chain})
			if got := strings.HasPrefix(out, "web1: applied "); got != tt.applied {
				t.Errorf("host push printed %q, whose first line says applied = %v, want %v", out, got, tt.applied)
			}
			if (err == nil) != tt.clear || err != nil && !errors.Is(err, ErrNeedsLook) {
				t.Errorf("host push = %v, want exit 0 = %v and otherwise %v", err, tt.clear, ErrNeedsLook)
			}
			rest := out
			for _, want := range tt.want {
				i := strings.Index(rest, want)
				if i < 0 {
					t.Fatalf("the output is %q, want it to hold %q after the text before it", out, want)
				}
				rest = rest[i+len(want):]
			}
			wantRan := []string{enrol.ReceiveCommand, enrol.StatusCommand}
			if tt.noSession {
				wantRan = wantRan[:1]
			}
			if got := w.servers["web1"].ran(); fmt.Sprint(got) != fmt.Sprint(wantRan) {
				t.Errorf("the host was asked to run %q, want %q", got, wantRan)
			}
		})
	}
}

func TestHostPushSaysWhereAChainStopped(t *testing.T) {
	tests := []struct {
		name   string
		second reply
		noSSH  bool
		want   []string
	}{
		{name: "a 2nd session that ssh ends with 255", second: reply{stderr: "Connection closed\n", status: 255},
			want: []string{"web1: failed after the host answered 1 push (1 set of access rules and 0 records), and it may have taken the push that was sent next: ",
				"Run tilism status web1 to read what it runs."}},
		{name: "a 2nd session whose ssh does not start", noSSH: true,
			want: []string{"web1: stopped after the host answered 1 push (1 set of access rules and 0 records), and nothing more was sent: ssh failed"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t, "web1")
			w.keepKeyDoc("web1", w.owner)
			w.servers["web1"].script = []reply{answerOf(0, okAnswer), tt.second}
			if tt.noSSH {
				empty := t.TempDir()
				w.servers["web1"].hook = func() { t.Setenv("PATH", empty) }
			}
			chain := held.Chain{Grants: []held.Document{document(t, 1, 4_500_000), document(t, 2, 4_500_000)}}
			out, err := w.deliver(map[string]held.Chain{"web1": chain})
			if !errors.Is(err, ErrNeedsLook) {
				t.Errorf("host push = %v, want %v", err, ErrNeedsLook)
			}
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("the output is %q, want it to hold %q", out, want)
				}
			}
			for _, c := range w.servers["web1"].ran() {
				if c == enrol.StatusCommand {
					t.Errorf("the host was asked for its status after a run that stopped, so the line would be read as a confirmation")
				}
			}
		})
	}
}
