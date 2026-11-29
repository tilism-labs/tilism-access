package verify

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	passes = "no error"
	fault  = "a fault"
)

func refusal(code RefusalCode) string { return "refusal " + string(code) }

func outcome(err error) string {
	var refused *SignRefused
	switch {
	case err == nil:
		return passes
	case errors.As(err, &refused):
		return refusal(refused.Code)
	}
	return fault
}

func TestTheGateSignsNothingUnlessEveryRunCheckHolds(t *testing.T) {
	x := newFixture(t)
	for _, row := range []struct {
		name   string
		policy func(*policydoc.Doc)
		grants func(*bundle.Grants)
		facts  func(*DelegateFacts)
		want   string
	}{
		{name: "every check holds", want: passes},
		{name: "no head", facts: func(f *DelegateFacts) { f.HeadOK = false }, want: refusal(CodeChain)},
		{name: "marker refuses", facts: func(f *DelegateFacts) { f.MarkerAllows = false }, want: refusal(CodeChain)},
		{name: "head expired", facts: func(f *DelegateFacts) { f.HeadOK, f.HeadErr = false, policydoc.ErrExpired }, want: refusal(CodeExpired)},
		{
			name:  "head expired and no marker",
			facts: func(f *DelegateFacts) { f.HeadOK, f.HeadErr, f.MarkerAllows = false, policydoc.ErrExpired, false },
			want:  refusal(CodeChain),
		},
		{name: "the follower fails", facts: func(f *DelegateFacts) { f.HeadOK, f.HeadErr = false, errors.New("disk") }, want: fault},
		{name: "applied document not tied to the head", grants: func(g *bundle.Grants) { g.RoutineCA = x.f.line }, want: refusal(CodeChain)},
		{name: "applied for web2", facts: func(f *DelegateFacts) { f.Server = "s2" }, want: refusal(CodeChain)},
		{
			name:   "no delegation for the host",
			policy: func(d *policydoc.Doc) { d.Delegations = policydoc.Entries[policydoc.Delegation]{} },
			grants: func(g *bundle.Grants) { g.Delegations = bundle.Entries[bundle.Delegation]{} },
			want:   refusal(CodeUntrustedKey),
		},
		{name: "the applied document lacks the delegation", grants: func(g *bundle.Grants) { g.Delegations = bundle.Entries[bundle.Delegation]{} }, want: refusal(CodeUntrustedKey)},
		{name: "key not held", facts: func(f *DelegateFacts) { f.Held = []string{x.f.line} }, want: refusal(CodeUntrustedKey)},
		{name: "delegation expired", facts: func(f *DelegateFacts) { f.Clock, f.Mark = time.Unix(1_950_000_000, 0), time.Unix(1_950_000_000, 0) }, want: refusal(CodeExpired)},
		{name: "a record waits to be rendered", facts: func(f *DelegateFacts) { f.Live.Unrendered = true }, want: refusal(CodeRevoked)},
		{name: "a readmission is unfinished", facts: func(f *DelegateFacts) { f.Live.Readmitting = true }, want: refusal(CodeRevoked)},
		{name: "another live document", facts: func(f *DelegateFacts) { f.Live.Document = "sha256:other" }, want: refusal(CodeRevoked)},
		{name: "a staged document is live", facts: func(f *DelegateFacts) { f.Live.StageLive = true }, want: refusal(CodeRevoked)},
		{name: "no taken", facts: func(f *DelegateFacts) { f.Live.TakenOK = false }, want: refusal(CodeRevoked)},
		{
			name:   "not synced",
			policy: func(d *policydoc.Doc) { d.RoutineSyncHours = 24 },
			grants: func(g *bundle.Grants) { g.RoutineSyncHours = 24 },
			want:   refusal(CodeChain),
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := x.delegateFacts(row.policy, row.grants)
			if row.facts != nil {
				row.facts(&f)
			}
			d, err := Gate(f)
			if got := outcome(err); got != row.want {
				t.Fatalf("%s: Gate = %s (%v); want %s", row.name, got, err, row.want)
			}
			if err != nil {
				return
			}
			if _, ok := d.reach["deploy2"]; !ok || d.ID() != hostDelegation || !bytes.Equal(d.Key().Marshal(), x.h.pub().Marshal()) {
				t.Errorf("Gate = %q, key %s, reach %v; want %q, the host key, and deploy2 reaching root", d.ID(), ssh.FingerprintSHA256(d.Key()), d.reach, hostDelegation)
			}
		})
	}
}

func TestJudgeRefusesEachRequestCheckThatFails(t *testing.T) {
	x := newFixture(t)
	for _, row := range []struct {
		name     string
		signer   keyPair
		request  func(*agentdoc.Request)
		grants   func(*bundle.Grants)
		delegate func(*Delegate)
		stale    bool
		want     string
	}{
		{name: "every check holds", want: passes},
		{name: "ts 901 s behind", request: func(r *agentdoc.Request) { r.TS = uint64(now.Unix() - 901) }, want: refusal(CodeWindow)}, //nolint:gosec // a fixed positive time
		{name: "signed by a key that no agent has", signer: newKey(t, "stranger"), want: refusal(CodeNoAgent)},
		{name: "a held id", stale: true, want: refusal(CodeStale)},
		{name: "agent not in applied", grants: func(g *bundle.Grants) { g.Agents = bundle.Entries[bundle.Agent]{} }, want: refusal(CodeChain)},
		{name: "account outside scope", request: func(r *agentdoc.Request) { r.Account = "other" }, want: refusal(CodeScope)},
		{name: "ttl over max_ttl_s", request: func(r *agentdoc.Request) { r.TTL = 3601 }, want: refusal(CodeScope)},
		{name: "reaches root with no command", delegate: func(d *Delegate) { d.reach = map[string]string{"deploy": "it joins wheel"} }, want: refusal(CodeScope)},
		{name: "serial 0", request: func(r *agentdoc.Request) { r.ID = "0000000000000000" + r.ID[16:] }, want: refusal(CodeInvalid)},
	} {
		t.Run(row.name, func(t *testing.T) {
			d, err := Gate(x.delegateFacts(nil, row.grants))
			if err != nil {
				t.Fatalf("Gate: %v", err)
			}
			if row.delegate != nil {
				row.delegate(&d)
			}
			signer := row.signer
			if signer.signer == nil {
				signer = x.ag
			}
			payload, sig := x.signedRequest(signer, row.request)
			req, err := d.Request(t.Context(), x.verifier, payload, sig)
			var cert *ssh.Certificate
			if err == nil {
				cert, err = d.Judge(req, func(string) bool { return row.stale })
			}
			if got := outcome(err); got != row.want {
				t.Fatalf("%s: got %s (%v); want %s", row.name, got, err, row.want)
			}
			if err == nil && cert.ValidPrincipals[0] != "deploy@s1" {
				t.Errorf("principal %q; want deploy@s1", cert.ValidPrincipals[0])
			}
		})
	}
}

type fakeLive struct {
	revoke, keysFile []byte
	err              error
}

func (q fakeLive) KRL(keys [][]byte) ([]bool, error) {
	if q.err != nil {
		return nil, q.err
	}
	out := make([]bool, len(keys))
	for i, k := range keys {
		out[i] = bytes.Equal(k, q.revoke)
	}
	return out, nil
}

func (q fakeLive) KeysFile(string) ([]byte, error) { return q.keysFile, nil }

func TestRevokedRefusesACertificateThatTheLiveGenerationTakes(t *testing.T) {
	x := newFixture(t)
	d, err := Gate(x.delegateFacts(nil, nil))
	if err != nil {
		t.Fatalf("Gate: %v", err)
	}
	payload, sig := x.signedRequest(x.ag, nil)
	req, err := d.Request(t.Context(), x.verifier, payload, sig)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	cert, err := d.Judge(req, func(string) bool { return false })
	if err != nil {
		t.Fatalf("Judge: %v", err)
	}
	if err := cert.SignCert(rand.Reader, x.h.signer); err != nil {
		t.Fatal(err)
	}
	line := ssh.MarshalAuthorizedKey
	keysFile := []byte(`restrict,pty,cert-authority,principals="deploy@s1",expiry-time="20300101000000Z" ` + x.h.line + "\n")
	for _, row := range []struct {
		name string
		live fakeLive
		take bool
		want string
	}{
		{name: "the line is there and nothing is revoked", live: fakeLive{keysFile: keysFile}, want: passes},
		{name: "the KRL revokes the certificate", live: fakeLive{revoke: line(cert), keysFile: keysFile}, want: refusal(CodeRevoked)},
		{name: "the KRL revokes the delegation's key", live: fakeLive{revoke: line(d.Key()), keysFile: keysFile}, want: refusal(CodeRevoked)},
		{name: "agent key revoked", live: fakeLive{revoke: line(x.ag.pub()), keysFile: keysFile}, want: refusal(CodeRevoked)},
		{name: "the records take the agent", live: fakeLive{keysFile: keysFile}, take: true, want: refusal(CodeRevoked)},
		{name: "the keys file has no line", live: fakeLive{}, want: refusal(CodeRevoked)},
		{name: "the query fails", live: fakeLive{err: errors.New("ssh-keygen failed"), keysFile: keysFile}, want: fault},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := d
			if row.take {
				d.taken = map[string]bool{agentName: true}
			}
			if got := outcome(d.Revoked(cert, req, row.live)); got != row.want {
				t.Errorf("%s: Revoked = %s; want %s", row.name, got, row.want)
			}
		})
	}
}

func TestAClockSetBackBelowTheMarkSignsNoCompactedRequest(t *testing.T) {
	x := newFixture(t)
	f := x.delegateFacts(nil, nil)
	f.Mark = now.Add(17 * time.Minute)
	f.Clock = now.Add(time.Minute)
	d, err := Gate(f)
	if err == nil {
		payload, sig := x.signedRequest(x.ag, nil)
		var req agentdoc.Request
		if req, err = d.Request(t.Context(), x.verifier, payload, sig); err == nil {
			if _, err = d.Judge(req, func(string) bool { return false }); err == nil {
				t.Fatalf("clock set back below the mark, compacted id: certificate made; want %s", refusal(CodeExpired))
			}
		}
	}
	if got := outcome(err); got != refusal(CodeExpired) {
		t.Errorf("clock set back below the mark: %s (%v); want %s", got, err, refusal(CodeExpired))
	}
}
