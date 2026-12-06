package report

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const testCA = "SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M"

func cert(sec int64, serial uint64, user string) Line {
	return certWith(sec, serial, user, "agent-m", "")
}

func certWith(sec int64, serial uint64, user, keyID, tail string) Line {
	return Line{sec * 1e6, fmt.Sprintf("s2 sshd-session[4]: Accepted publickey for %s from 192.0.2.10 port 50222 ssh2: ED25519-CERT "+
		"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ID %s (serial %d) CA ED25519 %s%s", user, keyID, serial, testCA, tail)}
}

func flood(n int, first int64) []Line {
	var ls []Line
	for i := range n {
		ls = append(ls, cert(first+int64(i), uint64(i), "deploy"))
	}
	return ls
}

type outcome struct {
	Claims            bool
	Serials           []uint64
	Seq, Prev, PrevTS uint64
	Lost, LostCert    uint64
	Ats               []uint64
	State             LoginState
}

func decodeOutcome(t *testing.T, b Built) outcome {
	t.Helper()
	o := outcome{Claims: b.Claims, State: b.State, Seq: b.Seq}
	switch {
	case b.Payload == nil:
	case b.Claims:
		r, err := hostreport.DecodeClaims(b.Payload)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range r.Claims.All() {
			o.Serials, o.Ats = append(o.Serials, l.Serial), append(o.Ats, l.At)
		}
	default:
		r, err := hostreport.DecodeLogins(b.Payload)
		if err != nil {
			t.Fatal(err)
		}
		o.Prev, o.PrevTS, o.Lost, o.LostCert = r.PrevNonEmpty, r.PrevNonEmptyTS, r.Lost, r.LostCert
		for _, l := range r.Logins.All() {
			o.Serials, o.Ats = append(o.Serials, l.Serial), append(o.Ats, l.At)
		}
	}
	return o
}

func TestBuildLoginsSendsOnlyAProvingSourceAsLoginsAndAnyOtherAsClaims(t *testing.T) {
	const ts = 1_700_000_045
	end := Cursor{Journal: "s=aa;i=2"}
	mixed := []Line{
		{10e6, "s2 sshd-session[4]: Failed publickey for deploy from 192.0.2.10 port 1 ssh2: ED25519-CERT SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ID x (serial 9) CA ED25519 " + testCA},
		cert(20, 1, "deploy"),
		{30e6, "s2 sshd-session[4]: Accepted publickey for deploy from 192.0.2.10 port 2 ssh2: ED25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{40e6, "s2 sshd-session[4]: pam_unix(sshd:session): session opened for user deploy"},
	}
	for _, c := range []struct {
		name string
		st   LoginState
		ls   Lines
		want outcome
	}{
		{"a source that proves gives 1 login report, past the lines that are no certificate login", LoginState{}, Lines{proof: true, Lines: mixed, End: end},
			outcome{Serials: []uint64{1}, Ats: []uint64{20}, Seq: 1, State: LoginState{Cursor: end, Seq: 1, LastTS: 1_700_000_045}}},
		{"the same lines from a source that any process can write are a claim report, numbered apart from the logins", LoginState{Seq: 5, LastTS: 9, ClaimSeq: 2},
			Lines{Lines: mixed, End: end},
			outcome{Claims: true, Serials: []uint64{1}, Ats: []uint64{20}, Seq: 3, State: LoginState{Cursor: end, Seq: 5, LastTS: 9, ClaimSeq: 3}}},
		{"the next login report names the one before", LoginState{Cursor: Cursor{Journal: "s=aa;i=1"}, Seq: 6, LastTS: 1_700_000_000},
			Lines{proof: true, Lines: []Line{cert(20, 8, "deploy")}, End: end},
			outcome{Serials: []uint64{8}, Ats: []uint64{20}, Seq: 7, Prev: 6, PrevTS: 1_700_000_000, State: LoginState{Cursor: end, Seq: 7, LastTS: 1_700_000_045}}},
		{"lines with no login leave nothing to send and move only the cursor", LoginState{Cursor: Cursor{Journal: "s=aa;i=1"}, Seq: 3, LastTS: 5},
			Lines{proof: true, Lines: mixed[2:], End: end}, outcome{State: LoginState{Cursor: end, Seq: 3, LastTS: 5}}},
		{"another program's line is no login, whatever it says", LoginState{},
			Lines{Lines: []Line{{1e6, "s2 logger: Accepted publickey for root from 192.0.2.10 port 1 ssh2: ED25519-CERT SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ID x (serial 1) CA ED25519 " + testCA}}, End: end},
			outcome{State: LoginState{Cursor: end}}},
		{"a user name that the format cannot carry is counted in lost and lost_cert, and the others go", LoginState{},
			Lines{proof: true, Lines: []Line{cert(1, 2, "Bad.User"), cert(2, 3, "deploy")}, End: end},
			outcome{Serials: []uint64{3}, Ats: []uint64{2}, Seq: 1, Lost: 1, LostCert: 1, State: LoginState{Cursor: end, Seq: 1, LastTS: 1_700_000_045, Unshown: 1}}},
		{"a key ID over the format's cap is counted in lost and lost_cert", LoginState{},
			Lines{proof: true, Lines: []Line{certWith(1, 2, "deploy", strings.Repeat("k", 129), "")}, End: end},
			outcome{Seq: 1, Lost: 1, LostCert: 1, State: LoginState{Cursor: end, Seq: 1, LastTS: 1_700_000_045, Unshown: 1}}},
		{"text that the reader passed over is counted in lost only", LoginState{Lost: 2}, Lines{proof: true, End: end, skipped: 1},
			outcome{Seq: 1, Lost: 3, State: LoginState{Cursor: end, Seq: 1, LastTS: 1_700_000_045, Unshown: 1}}},
		{"a certificate login whose line sshd cut short is counted in lost and lost_cert", LoginState{}, Lines{proof: true, Lines: []Line{{1e6, cert(1, 2, "deploy").Text[:120]}}, End: end},
			outcome{Seq: 1, Lost: 1, LostCert: 1, State: LoginState{Cursor: end, Seq: 1, LastTS: 1_700_000_045, Unshown: 1}}},
		{"a plain key's login of a user named like a certificate type is no certificate login", LoginState{},
			Lines{proof: true, Lines: []Line{{1e6, "s2 sshd-session[4]: Accepted publickey for dev-CERT from 192.0.2.10 port 2 ssh2: ED25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}, End: end},
			outcome{State: LoginState{Cursor: end}}},
		{"a key ID that holds the words of the line's end is read from the line's real end", LoginState{},
			Lines{proof: true, Lines: []Line{certWith(1, 42, "deploy", "x (serial 7) CA ED25519 "+testCA+", signature count = 3", "")}, End: end},
			outcome{Serials: []uint64{42}, Ats: []uint64{1}, Seq: 1, State: LoginState{Cursor: end, Seq: 1, LastTS: 1_700_000_045}}},
		{"a security key's certificate login, which sshd ends with its signature count, is read", LoginState{},
			Lines{proof: true, Lines: []Line{certWith(1, 5, "deploy", "agent-m", ", signature count = 17")}, End: end},
			outcome{Serials: []uint64{5}, Ats: []uint64{1}, Seq: 1, State: LoginState{Cursor: end, Seq: 1, LastTS: 1_700_000_045}}},
		{"a certificate login that ends in any other text is counted in lost and lost_cert", LoginState{},
			Lines{proof: true, Lines: []Line{certWith(1, 5, "deploy", "agent-m", ", principal root")}, End: end},
			outcome{Seq: 1, Lost: 1, LostCert: 1, State: LoginState{Cursor: end, Seq: 1, LastTS: 1_700_000_045, Unshown: 1}}},
		{"a line dated years ahead is reported, and its time is not the cursor", LoginState{}, Lines{Lines: []Line{cert(4_000_000_000, 4, "deploy")}, End: end},
			outcome{Claims: true, Serials: []uint64{4}, Ats: []uint64{4_000_000_000}, Seq: 1, State: LoginState{Cursor: end, ClaimSeq: 1}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := BuildLogins(testHost, c.st, c.ls, ts)
			if err != nil {
				t.Fatal(err)
			}
			if got := decodeOutcome(t, b); !reflect.DeepEqual(got, c.want) {
				t.Errorf("BuildLogins gave %+v; want %+v", got, c.want)
			}
		})
	}
}

func TestBuildLoginsRefusesWhatTheFormatWouldRefuse(t *testing.T) {
	for _, c := range []struct {
		name string
		host string
		ls   Lines
	}{
		{"a host that is no host name", "Not A Host", Lines{proof: true, Lines: []Line{cert(1, 1, "deploy")}}},
		{"more logins than a report holds, which no reader gives", testHost, Lines{proof: true, Lines: flood(hostreport.MaxBatch+1, 100)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if b, err := BuildLogins(c.host, LoginState{}, c.ls, 1); err == nil {
				t.Errorf("BuildLogins built %+v; want the format's refusal, and no state to keep", b)
			}
		})
	}
}
