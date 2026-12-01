package publish

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/names"
)

const listedIssuer = "CN=Infineon OPTIGA(TM) RSA Manufacturing CA 034,O=Infineon Technologies AG,C=DE"

func ownersDelegation(id, key, scopeAccounts, host string) string {
	entry := fmt.Sprintf("  %s:\n    keys: [%q]\n    quorum: 1\n    expires: 2040-01-01T00:00:00Z\n    scope: {hosts: [web1], kinds: [cert]%s}\n", id, key, scopeAccounts)
	if host != "" {
		entry += "    host: " + host + "\n"
	}
	return entry
}

func TestHostAddWritesTheDelegationOnlyForATrustedTPM(t *testing.T) {
	t.Parallel()
	other := lineOf(p256Signer(t).PublicKey())
	tests := []struct {
		name     string
		delegate bool
		issuer   string
		policy   string
		host     string
		wantID   string
		recorded bool
		wantOut  []string
		notOut   []string
		kept     string
	}{
		{name: "a P-256 key from a listed issuer, in a file with no delegations", delegate: true, issuer: listedIssuer, wantID: "web1", recorded: true,
			wantOut: []string{`held by the host "web1"`, "and the delegation web1 names it"}},
		{name: "an answer with no delegate key", delegate: false, wantOut: []string{"web1 has no TPM, so it holds no delegate key, and you approve its agents' requests"}, notOut: []string{"held by the host"}},
		{name: "a key and no issuer", delegate: true, wantOut: []string{"names no issuer", "you approve its agents' requests"}},
		{name: "a key from swtpm", delegate: true, issuer: "CN=swtpm-localca", wantOut: []string{`issued by "CN=swtpm-localca", which tilism does not trust`}},
		{name: "a key from an issuer of 1,000 bytes, which is quoted and clipped", delegate: true, issuer: "O=" + strings.Repeat("a", 1000), wantOut: []string{"(1002 bytes)"},
			notOut: []string{strings.Repeat("a", 100)}},
		{name: "a listed issuer, and a delegation of the host under another ID with another key", delegate: true, issuer: listedIssuer, wantID: "ci2", recorded: true,
			policy: namedPolicy + "delegations:\n" + ownersDelegation("ci2", other, ", accounts: [deploy]", "web1"), wantOut: []string{"and the delegation ci2 names it"}},
		{name: "a listed issuer, and an owner's delegation of the host's name with no host", delegate: true, issuer: listedIssuer, recorded: true,
			policy: namedPolicy + "delegations:\n" + ownersDelegation("web1", other, "", ""), kept: ownersDelegation("web1", other, "", ""),
			wantOut: []string{"no delegation names it", "under another ID"}, notOut: []string{"and the delegation web1 names it"}},
		{name: "a listed issuer, and a host whose name is no delegation ID", delegate: true, issuer: listedIssuer, host: "web1.lan", recorded: true,
			policy: "hosts:\n  web1.lan: {target: " + addTarget + "}\nroutine_sync_hours: 24\n", wantOut: []string{"no delegation names it", "under another ID"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAddWorld(t)
			a.vouch(t)
			h := a.args(t)
			name := "web1"
			if tc.host != "" {
				name, h.Name = tc.host, tc.host
				a.co.mu.Lock()
				a.co.reportKeys[name] = a.report
				a.co.mu.Unlock()
			}
			if tc.policy != "" {
				a.writePolicy(t, tc.policy)
			}
			var answered string
			if tc.delegate {
				answered = lineOf(a.answerWithDelegateKey(t, tc.issuer))
			}
			start := time.Now()
			if err := a.add(t, h); err != nil {
				t.Fatalf("AddHost: %v\n%s", err, a.out)
			}
			end := time.Now()
			if recorded := a.hostStore(t)[name].DelegateKey; tc.recorded != (recorded != "") || tc.recorded && recorded != answered {
				t.Errorf("hosts.json holds the delegate key %q, want the answer's key %q recorded: %v", recorded, answered, tc.recorded)
			}
			var ids []string
			for d := range a.headDoc(t).Delegations.All() {
				if d.Value.Host == name {
					ids = append(ids, d.Name)
				}
			}
			if want := slices.DeleteFunc([]string{tc.wantID}, func(s string) bool { return s == "" }); !slices.Equal(ids, want) {
				t.Fatalf("the published policy gives host %s the delegations %v, want %v\n%s", name, ids, want, a.out)
			}
			if tc.wantID != "" {
				d, _ := a.headDoc(t).Delegations.Get(tc.wantID)
				key, err := names.KeyLine(d.Keys.At(0))
				if err != nil || d.Keys.Len() != 1 || lineOf(key) != answered || d.Quorum != 1 || d.Scope.Hosts.Len() != 1 || d.Scope.Hosts.At(0) != name ||
					d.Scope.Kinds.Len() != 1 || d.Scope.Kinds.At(0) != "cert" {
					t.Errorf("the delegation %s is %+v (%v), want the answer's key %q alone, quorum 1 and the scope of host %s for certificates", tc.wantID, d, err, answered, name)
				}
				if tc.wantID == "ci2" {
					if d.Scope.Accounts.Len() != 1 || d.Expires != 2208988800 {
						t.Errorf("the delegation ci2 holds the accounts %d and the expiry %d, want its own: 1 account and 2040-01-01", d.Scope.Accounts.Len(), d.Expires)
					}
				} else if lo, hi := start.Add(delegationLife).Unix(), end.Add(delegationLife).Unix(); d.Scope.Accounts.Len() != 0 || d.Expires < lo || d.Expires > hi {
					t.Errorf("the new delegation holds %d accounts and the expiry %d, want none and a year from now, %d to %d", d.Scope.Accounts.Len(), d.Expires, lo, hi)
				}
			}
			if tc.kept != "" && !bytes.Contains(a.policyBytes(t), []byte(tc.kept)) {
				t.Errorf("policy.yaml lost what the owner wrote:\n%s\nwant it to keep\n%s", a.policyBytes(t), tc.kept)
			}
			for _, s := range tc.wantOut {
				if !strings.Contains(a.out.String(), s) {
					t.Errorf("the output lacks %q:\n%s", s, a.out)
				}
			}
			for _, s := range tc.notOut {
				if strings.Contains(a.out.String(), s) {
					t.Errorf("the output has %q:\n%s", s, a.out)
				}
			}
		})
	}
}

func TestHostAddsAdviceIsACommandLineThatHostAddTakes(t *testing.T) {
	t.Parallel()
	a := newAddWorld(t)
	a.vouch(t)
	a.admin.Terminal = false
	h := a.args(t)
	h.Fingerprint, h.Release, h.Service = a.fingerprint(), "/srv/my release", "https://coordinator.lan.test:8443"
	policyBefore := a.policyBytes(t)
	err := a.add(t, h)
	want := "Run tilism host add web1 --target " + addTarget + " --fingerprint " + a.fingerprint() + " --release '/srv/my release' --service https://coordinator.lan.test:8443 in one"
	if err == nil || !errors.Is(err, ErrNeedsTerminal) || !strings.Contains(err.Error(), want) {
		t.Errorf("AddHost = %v, want %v with the advice %q", err, ErrNeedsTerminal, want)
	}
	if !bytes.Equal(a.policyBytes(t), policyBefore) || len(a.host.Seen()) != 0 {
		t.Errorf("a run with no terminal touched policy.yaml or the host")
	}
}
