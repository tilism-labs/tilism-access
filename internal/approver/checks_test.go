package approver

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	secretToken = "ci-job-token-0001" //nolint:gosec // G101: a made-up token of this test
	otherToken  = "ci-job-token-0002" //nolint:gosec // G101: a made-up token of this test
)

var matching = RuleConfig{Agent: "agent-m", Host: "s1", Account: "deploy", MaxTTL: "1h"}

func tokenHash(token string) string {
	return fmt.Sprintf("%s%x", hashPrefix, sha256.Sum256([]byte(token)))
}

func tokenEntry(token string, expires int64) string {
	return fmt.Sprintf("%s %d\n", tokenHash(token), expires)
}

func tokenFile(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ci-tokens")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a file that the test made
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func carrying(id int, token string) func(*agentdoc.Request) {
	return func(q *agentdoc.Request) { q.ID, q.CIToken = fmt.Sprintf("a%031x", id), token }
}

func (r *rig) withCI(path string, checks []Check) {
	r.t.Helper()
	ci, err := NewCIToken(r.t.Context(), path)
	if err != nil {
		r.t.Fatal(err)
	}
	r.ci = ci
	r.restart(epoch, checks)
}

func TestNewRulesRefusesAConfigThatWouldMatchMoreThanTheOwnerWrote(t *testing.T) {
	with := func(edit func(*RuleConfig)) []RuleConfig {
		c := matching
		edit(&c)
		return []RuleConfig{c}
	}
	for _, row := range []struct {
		name string
		cfg  []RuleConfig
		ok   bool
	}{
		{name: "a complete rule with no commands", cfg: []RuleConfig{matching}, ok: true},
		{name: "no rules", cfg: nil},
		{name: "an empty list of rules", cfg: []RuleConfig{}},
		{name: "a rule with no agent", cfg: with(func(c *RuleConfig) { c.Agent = "" })},
		{name: "a rule with no host", cfg: with(func(c *RuleConfig) { c.Host = "" })},
		{name: "a rule with no account", cfg: with(func(c *RuleConfig) { c.Account = "" })},
		{name: "a rule with no max_ttl", cfg: with(func(c *RuleConfig) { c.MaxTTL = "" })},
		{name: "a max_ttl that is not a duration", cfg: with(func(c *RuleConfig) { c.MaxTTL = "1h30x" })},
		{name: "a max_ttl under the shortest certificate", cfg: with(func(c *RuleConfig) { c.MaxTTL = "59s" })},
		{name: "a max_ttl over the longest certificate", cfg: with(func(c *RuleConfig) { c.MaxTTL = "24h1s" })},
		{name: "a command that no document can name", cfg: with(func(c *RuleConfig) { c.Commands = []string{"id", ""} })},
		{name: "a bad rule after a good one", cfg: []RuleConfig{matching, {Agent: "agent-m"}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := NewRules(row.cfg); (err == nil) != row.ok || (err != nil && !errors.Is(err, ErrConfig)) {
				t.Errorf("NewRules = %v; want ok = %v and an ErrConfig otherwise", err, row.ok)
			}
		})
	}
}

func TestNewTimeWindowReadsOnlyHHDashHH(t *testing.T) {
	for _, row := range []struct {
		text string
		ok   bool
	}{
		{text: "08-17", ok: true},
		{text: "22-06", ok: true},
		{text: "09-24", ok: true},
		{text: "09-17x"},
		{text: "09-1+"},
		{text: "+9-17"},
		{text: "05--1"},
		{text: "09-09"},
		{text: "24-06"},
		{text: "06-25"},
	} {
		t.Run(row.text, func(t *testing.T) {
			if _, err := NewTimeWindow(row.text); (err == nil) != row.ok || (err != nil && !errors.Is(err, ErrConfig)) {
				t.Errorf("NewTimeWindow(%q) = %v; want ok = %v and an ErrConfig otherwise", row.text, err, row.ok)
			}
		})
	}
}

func TestRulesRefuseAHostThatThePolicyDoesNotHold(t *testing.T) {
	rules, err := NewRules([]RuleConfig{{Agent: "agent-m", Host: "*", Account: "deploy", MaxTTL: "1h"}})
	if err != nil {
		t.Fatal(err)
	}
	q := Query{Agent: "agent-m", Host: "s9", Account: "deploy", TTL: time.Minute, Doc: policydoc.Doc{}}
	if err := rules.Check(t.Context(), q); !errors.Is(err, ErrNoRule) {
		t.Errorf("Check = %v; want ErrNoRule", err)
	}
}

func TestTimeWindowPassesFromInclusiveToExclusiveInUTCAndAcrossMidnight(t *testing.T) {
	at := func(h, m, s int) time.Time { return time.Date(2027, 1, 15, h, m, s, 0, time.UTC) }
	for _, row := range []struct {
		window string
		now    time.Time
		pass   bool
	}{
		{"08-17", at(7, 59, 59), false},
		{"08-17", at(8, 0, 0), true},
		{"08-17", at(16, 59, 59), true},
		{"08-17", at(17, 0, 0), false},
		{"22-06", at(21, 59, 59), false},
		{"22-06", at(22, 0, 0), true},
		{"22-06", at(23, 59, 59), true},
		{"22-06", at(0, 0, 0), true},
		{"22-06", at(5, 59, 59), true},
		{"22-06", at(6, 0, 0), false},
		{"09-24", at(23, 59, 59), true},
		{"06-08", time.Date(2027, 1, 15, 7, 0, 0, 0, time.FixedZone("UTC+10", 10*3600)), false},
	} {
		t.Run(fmt.Sprintf("%s at %s", row.window, row.now.Format(time.RFC3339)), func(t *testing.T) {
			w, err := NewTimeWindow(row.window)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Check(t.Context(), Query{Now: row.now}); (err == nil) != row.pass || (err != nil && !errors.Is(err, ErrTimeWindow)) {
				t.Errorf("Check = %v; want pass = %v", err, row.pass)
			}
		})
	}
}

func TestNewCITokenRefusesAFileItCannotBelieve(t *testing.T) {
	good := tokenEntry(secretToken, epoch.Unix()+60)
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(secretToken)))
	for _, row := range []struct {
		name  string
		write func(t *testing.T, dir string) string
		ok    bool
	}{
		{name: "an empty file", write: fileWith(""), ok: true},
		{name: "a line with its hash and expiry", write: fileWith(good), ok: true},
		{name: "a missing file", write: func(_ *testing.T, dir string) string { return filepath.Join(dir, "none") }},
		{name: "a link to a good file", write: func(t *testing.T, dir string) string {
			target := fileWith(good)(t, dir)
			link := filepath.Join(dir, "link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return link
		}},
		{name: "a file that the group may write, which shows that read judges the file by tokenFileTrust", write: modeOf(0o660)},
		{name: "a file in a directory that the group may write", write: func(t *testing.T, dir string) string {
			path := fileWith(good)(t, dir)
			if err := os.Chmod(dir, 0o770); err != nil { //nolint:gosec // G302: the row makes a directory that the group may write, on purpose
				t.Fatal(err)
			}
			return path
		}},
		{name: "a line with no expiry", write: fileWith(hashPrefix + hash + "\n")},
		{name: "an expiry of 0", write: fileWith(hashPrefix + hash + " 0\n")},
		{name: "an expiry that is not a number", write: fileWith(hashPrefix + hash + " soon\n")},
		{name: "an expiry with a sign", write: fileWith(hashPrefix + hash + " +1800000060\n")},
		{name: "a hash in capitals", write: fileWith(hashPrefix + strings.ToUpper(hash) + " 1800000060\n")},
		{name: "a hash under another name", write: fileWith("sha512:" + hash + " 1800000060\n")},
		{name: "a last line that a crash cut short", write: fileWith(good + hashPrefix + hash + " 1800000060")},
		{name: "a bad line after a good one", write: fileWith(good + "garbage\n")},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, err := NewCIToken(t.Context(), row.write(t, t.TempDir()))
			if (err == nil) != row.ok || (err != nil && !errors.Is(err, ErrConfig)) {
				t.Errorf("NewCIToken = %v; want ok = %v and an ErrConfig otherwise", err, row.ok)
			}
		})
	}
}

func fileWith(text string) func(*testing.T, string) string {
	return func(t *testing.T, dir string) string {
		t.Helper()
		path := filepath.Join(dir, "ci-tokens")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
}

func modeOf(mode os.FileMode) func(*testing.T, string) string {
	return func(t *testing.T, dir string) string {
		t.Helper()
		path := fileWith(tokenEntry(secretToken, epoch.Unix()+60))(t, dir)
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
}

func TestPassAppliesTheOwnersChecks(t *testing.T) {
	tagged := func(tags ...string) func(*policydoc.Doc) {
		return func(d *policydoc.Doc) {
			d.Hosts = entries(policydoc.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{Target: "aaraj@s1.example.test", Tags: policydoc.NewList(tags...)}})
		}
	}
	rule := func(edit func(*RuleConfig)) []RuleConfig {
		c := matching
		edit(&c)
		return []RuleConfig{c}
	}
	live := []string{tokenEntry(secretToken, epoch.Unix()+600), tokenEntry(otherToken, epoch.Unix()+600)}
	for _, row := range []struct {
		name   string
		rules  []RuleConfig
		window string
		tokens []string
		policy func(*policydoc.Doc)
		req    func(*agentdoc.Request)
		spoil  func(path string) error
		badKey bool
		want   string
	}{
		{name: "a rule that matches"},
		{name: "a rule of another agent", rules: rule(func(c *RuleConfig) { c.Agent = "agent-x" }), want: reasonCheck},
		{name: "a rule for another host", rules: rule(func(c *RuleConfig) { c.Host = "s2" }), want: reasonCheck},
		{name: "a rule for another account", rules: rule(func(c *RuleConfig) { c.Account = "logs" }), want: reasonCheck},
		{name: "a lifetime over the rule's", rules: rule(func(c *RuleConfig) { c.MaxTTL = "29m" }), want: reasonCheck},
		{name: "a lifetime of the rule's longest", rules: rule(func(c *RuleConfig) { c.MaxTTL = "30m" })},
		{name: "a command that the rule does not list", rules: rule(func(c *RuleConfig) { c.Commands = []string{"uptime"} }), req: func(r *agentdoc.Request) { r.Command = "id" }, want: reasonCheck},
		{name: "no command for a rule that lists some", rules: rule(func(c *RuleConfig) { c.Commands = []string{"uptime"} }), want: reasonCheck},
		{name: "a command that the rule lists", rules: rule(func(c *RuleConfig) { c.Commands = []string{"uptime", "id"} }), req: func(r *agentdoc.Request) { r.Command = "id" }},
		{name: "a tag that the host carries", rules: rule(func(c *RuleConfig) { c.Host = "tag:web" }), policy: tagged("web")},
		{name: "a tag that the host lacks", rules: rule(func(c *RuleConfig) { c.Host = "tag:db" }), policy: tagged("web"), want: reasonCheck},
		{name: "every host", rules: rule(func(c *RuleConfig) { c.Host = "*" })},
		{name: "the second of 2 rules", rules: []RuleConfig{{Agent: "agent-x", Host: "s1", Account: "deploy", MaxTTL: "1h"}, matching}},

		{name: "an hour that the window holds", window: "08-17"},
		{name: "an hour before the window", window: "09-17", want: reasonTimeWindow},

		{name: "a token that is listed", tokens: live, req: carrying(1, secretToken)},
		{name: "no token in the request, and the hash of no token listed", tokens: []string{tokenEntry("", epoch.Unix()+600)}, want: reasonCIToken},
		{name: "a token that is not listed", tokens: live, req: carrying(1, "ci-job-token-9999"), want: reasonCIToken},
		{name: "a token that expires now", tokens: []string{tokenEntry(secretToken, epoch.Unix())}, req: carrying(1, secretToken), want: reasonCIToken},
		{name: "a token with 1 second left", tokens: []string{tokenEntry(secretToken, epoch.Unix()+1)}, req: carrying(1, secretToken)},
		{name: "a token with the longest life left", tokens: []string{tokenEntry(secretToken, epoch.Add(MaxCITokenLife).Unix())}, req: carrying(1, secretToken)},
		{name: "a token that outlives the longest life", tokens: []string{tokenEntry(secretToken, epoch.Add(MaxCITokenLife).Unix()+1)}, req: carrying(1, secretToken), want: reasonCIToken},
		{name: "a token file that a line with no expiry spoiled", tokens: live, req: carrying(1, secretToken), want: reasonCIToken,
			spoil: func(p string) error { return os.WriteFile(p, []byte(live[0]+"sha256:00\n"), 0o600) }},
		{name: "a token file that is gone", tokens: live, req: carrying(1, secretToken), want: reasonCIToken, spoil: os.Remove},
		{name: "a token file that others may write after the start", tokens: live, req: carrying(1, secretToken), want: reasonCIToken,
			spoil: func(p string) error { return os.Chmod(p, 0o666) }}, //nolint:gosec // G302: the mode is what the row plants
		{name: "a token for a certificate that the approver will not sign", tokens: live, req: carrying(1, secretToken), badKey: true, want: reasonCertificate},
		{name: "a token for a request that a rule refuses", tokens: live, req: carrying(1, secretToken), rules: rule(func(c *RuleConfig) { c.Agent = "agent-x" }), want: reasonCheck},
		{name: "a token for a request that the hours refuse", tokens: live, req: carrying(1, secretToken), window: "09-17", want: reasonTimeWindow},
		{name: "a token for a request that the scope refuses", tokens: live, req: func(r *agentdoc.Request) { carrying(1, secretToken)(r); r.TTL = 3601 }, want: reasonScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			rules := row.rules
			if rules == nil {
				rules = []RuleConfig{matching}
			}
			owner, err := NewRules(rules)
			if err != nil {
				t.Fatal(err)
			}
			checks := []Check{owner}
			if row.window != "" {
				w, err := NewTimeWindow(row.window)
				if err != nil {
					t.Fatal(err)
				}
				checks = append(checks, w)
			}
			r := newRig(t, row.policy, checks)
			var path string
			if row.tokens != nil {
				path = tokenFile(t, row.tokens...)
				r.withCI(path, checks)
			}
			if row.badKey {
				r.a.key = liar{Signer: signerN(5), says: signerN(3).PublicKey()}
			}
			r.co.pages[0] = []*ownerv1.AccessRequest{agentM(t, row.req)}
			if row.spoil != nil {
				if err := row.spoil(path); err != nil {
					t.Fatal(err)
				}
			}
			tally := r.pass(epoch)
			approved := row.want == ""
			if approved && (tally.Approved != 1 || len(tally.Refused) != 0) || !approved && (tally.Refused[row.want] != 1 || tally.Approved != 0) {
				t.Errorf("Tally = %+v; want approved = %v, and otherwise a refusal for %q", tally, approved, row.want)
			}
			if row.tokens != nil && row.spoil == nil && row.req != nil && row.want != reasonCIToken {
				if spent := !strings.Contains(readFile(t, path), tokenHash(secretToken)); spent != approved {
					t.Errorf("the token is spent = %v after a pass with approved = %v; only an approval spends it", spent, approved)
				}
			}
		})
	}
}

func TestPassSpendsATokenOnceAndOnlyThatToken(t *testing.T) {
	path := tokenFile(t, tokenEntry(secretToken, epoch.Unix()+600), tokenEntry(otherToken, epoch.Unix()+600))
	checks := []Check{allow}
	r := newRig(t, nil, checks)
	r.withCI(path, checks)
	r.co.pages[0] = []*ownerv1.AccessRequest{agentM(t, carrying(1, secretToken))}
	if tally := r.pass(epoch); tally.Approved != 1 {
		t.Fatalf("first pass Tally = %+v; want 1 approval", tally)
	}
	r.co.pages[0] = []*ownerv1.AccessRequest{agentM(t, carrying(2, secretToken)), agentM(t, carrying(3, otherToken))}
	if tally := r.pass(epoch.Add(time.Second)); tally.Approved != 1 || tally.Refused[reasonCIToken] != 1 {
		t.Errorf("second pass Tally = %+v; want 1 approval for the other token and 1 refusal for the spent one", tally)
	}
}

func TestSpendLetsOnly1Of8ApproversOnOneFileHaveATokenAndKeepsTheOthersLines(t *testing.T) {
	const approvers = 8
	path := tokenFile(t, tokenEntry(secretToken, epoch.Unix()+600), tokenEntry(otherToken, epoch.Unix()+600))
	start := make(chan struct{})
	errs := make([]error, approvers)
	var wg sync.WaitGroup
	for i := range approvers {
		c, err := NewCIToken(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = c.spend(t.Context(), secretToken, epoch)
		}()
	}
	close(start)
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else if !errors.Is(err, ErrCIToken) {
			t.Errorf("a spend failed with %v; want ErrCIToken", err)
		}
	}
	if got := readFile(t, path); won != 1 || got != tokenEntry(otherToken, epoch.Unix()+600) {
		t.Errorf("%d approvers got the token and the file holds %q; want 1 and only the other token's line", won, got)
	}
}

func TestSpendRefusesWhenItsContextIsDoneAndLeavesTheToken(t *testing.T) {
	path := tokenFile(t, tokenEntry(secretToken, epoch.Unix()+600))
	c, err := NewCIToken(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.spend(ctx, secretToken, epoch); !errors.Is(err, ErrCIToken) {
		t.Errorf("spend error = %v; want ErrCIToken", err)
	}
	if got := readFile(t, path); got != tokenEntry(secretToken, epoch.Unix()+600) {
		t.Errorf("the token file holds %q after a refused spend; want the token still listed", got)
	}
}

func TestPassGivesTheTokenToTheCITokenAndNoOtherCheck(t *testing.T) {
	var asked []Query
	record := checkFunc(func(q Query) error { asked = append(asked, q); return nil })
	path := tokenFile(t, tokenEntry(secretToken, epoch.Unix()+600))
	r := newRig(t, nil, []Check{record})
	r.withCI(path, []Check{record})
	r.co.pages[0] = []*ownerv1.AccessRequest{agentM(t, carrying(1, secretToken)), agentM(t, carrying(2, otherToken))}
	if tally := r.pass(epoch); tally.Approved != 1 || tally.Refused[reasonCIToken] != 1 {
		t.Fatalf("Tally = %+v; want 1 approval and 1 refusal for the token", tally)
	}
	if len(asked) != 2 {
		t.Fatalf("the check was asked %d times; want 2", len(asked))
	}
	seen := fmt.Sprintf("%#v", asked) + r.logs.String() + readFile(t, path) + string(r.co.approved[0].Cert)
	for i, token := range []string{secretToken, otherToken} {
		if strings.Contains(seen, token) {
			t.Errorf("token %d reached a check's query, the log, the token file or the certificate", i+1)
		}
	}
}

func TestPassLogsNoWarningForASignatureThatDoesNotParse(t *testing.T) {
	var listed []*ownerv1.AccessRequest
	for i := range 3 {
		req := request(t, epoch, 1800)
		req.ID = idN(i + 1)
		payload, err := canon.Encode(req)
		if err != nil {
			t.Fatal(err)
		}
		listed = append(listed, &ownerv1.AccessRequest{Request: &commonv1.Signed{Payload: payload, Sig: []byte("junk")}, State: ownerv1.RequestState_REQUEST_STATE_DENIED})
	}
	r := newRig(t, nil, []Check{allow}, listed...)
	if tally := r.pass(epoch); tally.Refused[reasonUnverified] != 3 || tally.Approved != 0 {
		t.Errorf("Tally = %+v; want 3 unverified", tally)
	}
	if strings.Contains(r.logs.String(), `"level":"WARN"`) {
		t.Errorf("a signature that does not parse was logged: %s", r.logs.String())
	}
}
