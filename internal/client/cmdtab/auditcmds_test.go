package cmdtab

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/audit"
	"github.com/tilism-labs/tilism-access/internal/client/audit/audittest"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator/agenttest"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const auditHeading = "`tilism audit --json`, `tilism audit dismiss ID` and `tilism audit restart`"

var auditNow = time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)

func micros(t time.Time) uint64 { return uint64(t.UnixMicro()) }

func atTime(t testing.TB, rfc3339 string) uint64 {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		t.Fatal(err)
	}
	return micros(parsed)
}

type auditPolicy struct{}

func (auditPolicy) Floor() uint64                          { return 1 }
func (auditPolicy) Follow(context.Context) (uint64, error) { return 1, nil }
func (auditPolicy) Anchor(context.Context) (uint64, string, error) {
	return 1, policydoc.Hash([]byte("an anchor")), nil
}

type auditArchive struct{ docs []policydoc.Doc }

func (a auditArchive) Versions(_ context.Context, from uint64) ([]policydoc.Doc, error) {
	var out []policydoc.Doc
	for _, d := range a.docs {
		if d.Version >= from {
			out = append(out, d)
		}
	}
	return out, nil
}

func (auditArchive) Prune(uint64) error { return nil }

func newAuditArchive(t testing.TB, hosts ...string) auditArchive {
	t.Helper()
	draft, err := policydoc.ParseDraft(archivetest.Chain(t, archivetest.Version{Hosts: hosts, CA: vendorSeed})[0])
	if err != nil {
		t.Fatal(err)
	}
	doc := draft.DraftDoc()
	if len(hosts) == 0 {
		doc.Hosts = policydoc.Entries[policydoc.Host]{}
	}
	return auditArchive{docs: []policydoc.Doc{doc}}
}

type auditWorld struct {
	t      *testing.T
	owner  string
	key    audittest.Key
	log    *audittest.Log
	server *audittest.Server
	env    audit.Env
}

func newAuditWorld(t *testing.T, answer audittest.Answerer) *auditWorld {
	t.Helper()
	w := &auditWorld{t: t, owner: t.TempDir(), key: audittest.NewKey(t, 1), log: audittest.NewLog(t, 1)}
	if answer == nil {
		answer = func(_ int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
			return w.log.Answer(w.key, req), nil
		}
	}
	server, service := audittest.Start(t, []string{w.key.Line()}, answer)
	w.server = server
	w.env = audit.Env{
		Service: service, Tenant: audittest.Tenant, Read: audittest.Read, Verifier: agenttest.NewVerifier(t),
		Policy: auditPolicy{}, Archive: newAuditArchive(t), Now: func() time.Time { return auditNow },
	}
	return w
}

func (w *auditWorld) rows(times ...string) {
	for _, ts := range times {
		w.log.Add("revoke", atTime(w.t, ts))
	}
}

func (w *auditWorld) device() auditDevice {
	return auditDevice{
		locked: func(fn func(localstate.Paths, *keys.State) error) error {
			return fn(localstate.Paths{Owner: w.owner}, &keys.State{})
		},
		env: func(_ context.Context, paths localstate.Paths, s *keys.State, store *audit.Store) (audit.Env, error) {
			hostKeys, err := audit.NewOwnerHostKeys(paths, s)
			if err != nil {
				return audit.Env{}, err
			}
			env := w.env
			env.Store, env.HostKeys = store, hostKeys
			return env, nil
		},
	}
}

func (w *auditWorld) save(s audit.State) {
	w.t.Helper()
	store, _, err := audit.Open(w.owner)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := store.Save(s); err != nil {
		w.t.Fatal(err)
	}
}

func (w *auditWorld) load() audit.State {
	w.t.Helper()
	_, s, err := audit.Open(w.owner)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func (w *auditWorld) checkedThrough(seq uint64, completed string) audit.State {
	w.t.Helper()
	head := w.log.Head(seq)
	signed := w.key.Sign(w.t, head)
	line, _ := archivetest.Key(w.t, 9)
	applied := &audit.Applied{Proof: true, TS: micros(auditNow.Add(-time.Hour))}
	s := audit.New()
	s.Held = &audit.HeldHead{
		Floor: 1, Hash: head.Hash, Seq: head.Seq, Tenant: head.Tenant, TS: head.TS,
		Signed: audit.SignedHead{Key: signed.Key, Payload: string(signed.Payload), Sig: string(signed.Sig)},
	}
	s.Checked, s.FirstCheckSeq, s.Start, s.LastRun = true, 1, head.TS, atTime(w.t, completed)
	s.AnchorVersion, s.AnchorHash = 1, policydoc.Hash([]byte("an anchor"))
	s.Hosts = []audit.Host{{Name: "s1", Key: line, Applied: applied, ProofApplied: applied, ProofSeen: true}}
	return s
}

func (w *auditWorld) run(args []string, json bool) (string, error) {
	var out bytes.Buffer
	c := &Call{Stdout: &out, Args: args, flags: map[string][]string{}}
	if json {
		c.flags["json"] = nil
	}
	err := runAudit(w.t.Context(), c, w.device())
	return out.String(), err
}

func TestAuditPrintsTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, auditHeading)
	const (
		held    = "2027-01-14T19:59:30Z"
		lastRun = "2027-01-14T20:00:00Z"
	)
	earlier := []string{"2027-01-14T19:00:00Z", "2027-01-14T19:30:00Z", held}
	tests := []struct {
		name    string
		example int
		answer  audittest.Answerer
		log     func(w *auditWorld)
		held    bool
	}{
		{name: "a complete check of 4 hosts, with every kind of group open", example: 0, log: (*auditWorld).fullExample},
		{name: "a check that found nothing, on a policy that lists no host", example: 1, log: func(w *auditWorld) {
			w.rows("2027-01-15T07:00:00Z", "2027-01-15T07:30:00Z", "2027-01-15T07:59:00Z")
		}},
		{name: "a refusal that stands, from a log that is gone", example: 2, held: true, log: func(w *auditWorld) { w.rows(earlier...) },
			answer: func(int, *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
				return nil, audittest.NotFound()
			}},
		{name: "a head 30 minutes past the clock", example: 3, held: true, log: func(w *auditWorld) {
			w.rows(earlier...)
			w.rows("2027-01-15T08:30:00Z")
		}},
		{name: "the first run, which the coordinator did not answer", example: 4, answer: func(int, *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
			return nil, connect.NewError(connect.CodeUnavailable, "down")
		}},
	}
	covered := make(map[int]bool, len(examples))
	for _, tc := range tests {
		covered[tc.example] = true
	}
	if len(tests) != len(examples) || len(covered) != len(examples) {
		t.Fatalf("the audit section holds %d json examples and the test has %d cases for %d of them, want 1 case for each", len(examples), len(tests), len(covered))
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newAuditWorld(t, tc.answer)
			if tc.log != nil {
				tc.log(w)
			}
			if tc.held {
				w.save(w.checkedThrough(3, lastRun))
			}
			got, err := w.run(nil, true)
			if err != nil || got != examples[tc.example] {
				t.Errorf("audit --json printed %q with %v, want the example\n%q", got, err, examples[tc.example])
			}
		})
	}
}

func TestTheAuditCommandsFailWithNothingOnStdout(t *testing.T) {
	id := "a-" + strings.Repeat("ab", 16)
	tests := []struct {
		name string
		args []string
		code int
		says string
		busy bool
	}{
		{"audit while another command holds the lock", []string{"audit", "--json"}, ExitBusy, localstate.ErrBusy.Error(), true},
		{"audit dismiss while another command holds the lock", []string{"audit", "dismiss", id}, ExitBusy, localstate.ErrBusy.Error(), true},
		{"audit restart while another command holds the lock", []string{"audit", "restart"}, ExitBusy, localstate.ErrBusy.Error(), true},
		{"audit on a machine with no keys", []string{"audit"}, ExitFailed, "this machine has no admin keys", false},
		{"audit with an argument", []string{"audit", "all"}, ExitUsage, "audit takes no arguments", false},
		{"audit dismiss with no ID", []string{"audit", "dismiss"}, ExitUsage, "audit dismiss takes 1 ID", false},
		{"audit dismiss of an ID in capitals", []string{"audit", "dismiss", strings.ToUpper(id)}, ExitUsage, "audit dismiss takes 1 ID", false},
		{"audit dismiss of an ID of 31 digits", []string{"audit", "dismiss", id[:len(id)-1]}, ExitUsage, "audit dismiss takes 1 ID", false},
		{"audit dismiss with --json", []string{"audit", "dismiss", id, "--json"}, ExitUsage, "json", false},
		{"audit restart with an argument", []string{"audit", "restart", id}, ExitUsage, "audit restart takes no arguments", false},
		{"audit restart with --json", []string{"audit", "restart", "--json"}, ExitUsage, "json", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			if tc.busy {
				holdModeLock(t, getenv)
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: busyAdmin(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != tc.code || !strings.Contains(errOut.String(), tc.says) {
				t.Errorf("%q = %d, stderr %q, want %d and %q", tc.args, code, errOut.String(), tc.code, tc.says)
			}
			if out.Len() != 0 {
				t.Errorf("%q printed %q on stdout, and a failure prints nothing there", tc.args, out.String())
			}
		})
	}
}

func (w *auditWorld) stateFile() []byte {
	w.t.Helper()
	raw, err := os.ReadFile(filepath.Join(w.owner, localstate.AuditDir, audit.StateFile))
	if err != nil {
		w.t.Fatal(err)
	}
	return raw
}

func TestAuditDismissRemovesOnlyTheGroupThatItsIDNames(t *testing.T) {
	w := &auditWorld{t: t, owner: t.TempDir()}
	state := audit.New()
	for _, at := range []time.Time{auditNow, auditNow.Add(-48 * time.Hour)} {
		if err := state.Open.Add("", audit.KindClock, audit.Entry{At: micros(at)}); err != nil {
			t.Fatal(err)
		}
	}
	w.save(state)
	before := w.stateFile()
	dismiss := func(id string) (string, error) {
		var out bytes.Buffer
		err := runAuditDismiss(&Call{Stdout: &out, Args: []string{id}}, w.device())
		return out.String(), err
	}
	if out, err := dismiss("a-" + strings.Repeat("00", 16)); err == nil || !strings.Contains(err.Error(), "no open group has that ID") || out != "" || !bytes.Equal(w.stateFile(), before) {
		t.Errorf("a dismiss of an ID that no group has printed %q with %v, and the state changed %v; want an error that says so, nothing printed and no change",
			out, err, !bytes.Equal(w.stateFile(), before))
	}
	gone, kept := state.Open.Groups[0], state.Open.Groups[1]
	if _, err := dismiss(gone.ID()); err != nil {
		t.Fatal(err)
	}
	if got := w.load().Open.Groups; len(got) != 1 || got[0].ID() != kept.ID() {
		t.Errorf("the open groups after a dismiss of %s are %+v, want only %s", gone.ID(), got, kept.ID())
	}
}

func TestAuditRestartRunsOnlyWhileARefusalStands(t *testing.T) {
	restart := func(w *auditWorld) (string, error) {
		var out bytes.Buffer
		err := runAuditRestart(t.Context(), &Call{Stdout: &out}, w.device())
		return out.String(), err
	}
	t.Run("no refusal stands", func(t *testing.T) {
		w := newAuditWorld(t, nil)
		w.rows("2027-01-14T19:00:00Z", "2027-01-14T19:30:00Z", "2027-01-14T19:59:30Z")
		w.save(w.checkedThrough(3, "2027-01-14T20:00:00Z"))
		before := w.stateFile()
		if out, err := restart(w); err == nil || !strings.Contains(err.Error(), "nothing to restart") || out != "" || !bytes.Equal(w.stateFile(), before) {
			t.Errorf("a restart with no refusal printed %q with %v, and the state changed %v; want an error that says there is nothing to restart, nothing printed and no change",
				out, err, !bytes.Equal(w.stateFile(), before))
		}
	})
	t.Run("a refusal stands", func(t *testing.T) {
		w := newAuditWorld(t, nil)
		w.rows("2027-01-14T19:00:00Z", "2027-01-14T19:30:00Z", "2027-01-14T19:59:30Z", "2027-01-15T07:00:00Z", "2027-01-15T07:59:00Z")
		state := w.checkedThrough(3, "2027-01-14T20:00:00Z")
		if err := state.Open.Add("", audit.KindRefusal, audit.Entry{At: atTime(t, "2027-01-15T07:30:00Z"), Since: state.Held.TS}); err != nil {
			t.Fatal(err)
		}
		state.RefusalStands = true
		w.save(state)
		if out, err := restart(w); err != nil || !strings.Contains(out, "Restarted") {
			t.Fatalf("a restart of a standing refusal printed %q with %v, want it to restart", out, err)
		}
		after, err := w.run(nil, true)
		if err != nil || !strings.Contains(after, `"not_checked":null`) || !strings.Contains(after, `"kind":"gap"`) {
			t.Errorf("the document after the restart is %q with %v, want no refusal in not_checked and the gap that the restart listed", after, err)
		}
	})
}
