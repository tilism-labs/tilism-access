package cmdtab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

const (
	keyRevokeHeading = "`tilism key revoke [LABEL] --json [--keep LABEL]... [--confirm-drops HASH | --drop-carry]`"
	someHash         = "sha256:101bfc496e2fc0dd92cb91b00b6f0a84ddc8574f28a7d379b9ae3f7bbed0ee34"
)

type removalDocOut struct {
	removalDoc
	Candidates json.RawMessage `json:"candidates"`
	Drops      json.RawMessage `json:"drops"`
}

type fakeRemoval struct {
	beginErr  error
	followErr error
	phaseErr  error
	letGoErr  error
	view      removalView
	doc       removalDoc
	stepErr   error
	calls     []string
	chose     removalRun
}

func (f *fakeRemoval) Begin(context.Context) (removalSession, error) {
	f.calls = append(f.calls, "Begin")
	if f.beginErr != nil {
		return nil, f.beginErr
	}
	return f, nil
}

func (f *fakeRemoval) Close() error { f.calls = append(f.calls, "Close"); return nil }

func (f *fakeRemoval) Held() bool { return f.view.Phase.holdsRecord() }

func (f *fakeRemoval) Follow(context.Context) error { return f.followErr }

func (f *fakeRemoval) Phase(context.Context, removalRun) (removalView, error) {
	return f.view, f.phaseErr
}

func (f *fakeRemoval) LetGo(context.Context) error {
	f.calls = append(f.calls, "LetGo")
	return f.letGoErr
}

func (f *fakeRemoval) Land(context.Context) (removalDoc, error) {
	f.calls = append(f.calls, "Land")
	return f.doc, f.stepErr
}

func (f *fakeRemoval) Resend(context.Context) (removalDoc, error) {
	f.calls = append(f.calls, "Resend")
	return f.doc, f.stepErr
}

func (f *fakeRemoval) Choose(_ context.Context, run removalRun) (removalDoc, error) {
	f.calls = append(f.calls, "Choose")
	f.chose = run
	return f.doc, f.stepErr
}

func (f *fakeRemoval) steps() []string {
	if len(f.calls) < 3 {
		return nil
	}
	return f.calls[1 : len(f.calls)-1]
}

func runRevoke(ctx context.Context, f *fakeRemoval, args []string) (code int, stdout, stderr string) {
	table := Commands()
	for i := range table {
		if table[i].Name == "key revoke" {
			table[i].Handler = keyRevokeOver(func(*Call) removalEngine { return f })
		}
	}
	var out, errOut bytes.Buffer
	code = Dispatch(ctx, table, Env{Machine: machine.New(func(string) string { return "" }), Stdout: &out, Stderr: &errOut}, slices.Concat([]string{"key", "revoke"}, args))
	return code, out.String(), errOut.String()
}

func TestKeyRevokeJSONHoldsStep1BeforeItOpensAnything(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		refusal string
		want    removalRun
	}{
		{"no flags", []string{"--json"}, "", removalRun{}},
		{"a label", []string{"--json", "mac"}, "", removalRun{removalChoice: removalChoice{Label: "mac"}}},
		{"a label and --drop-carry", []string{"--json", "mac", "--drop-carry"}, "", removalRun{removalChoice: removalChoice{Label: "mac", DropCarry: true}}},
		{"a label and --confirm-drops", []string{"--json", "mac", "--confirm-drops", someHash}, "", removalRun{removalChoice: removalChoice{Label: "mac"}, ConfirmDrops: someHash}},
		{"--confirm-drops with --drop-carry", []string{"--json", "mac", "--confirm-drops", someHash, "--drop-carry"}, "2 answers", removalRun{}},
		{"--keep, which is not built", []string{"--json", "mac", "--keep", "ipad"}, "--keep is not built", removalRun{}},
		{"--confirm-drops with no label", []string{"--json", "--confirm-drops", someHash}, "need its LABEL", removalRun{}},
		{"--drop-carry with no label", []string{"--json", "--drop-carry"}, "need its LABEL", removalRun{}},
		{"a hash in upper case", []string{"--json", "mac", "--confirm-drops", strings.ToUpper(someHash)}, "sha256: and 64 lower-case", removalRun{}},
		{"a label with a space", []string{"--json", "my key"}, "is not one", removalRun{}},
		{"2 labels", []string{"--json", "mac", "ipad"}, "at most 1 admin key label", removalRun{}},
		{"--drop-carry twice", []string{"--json", "mac", "--drop-carry", "--drop-carry"}, "comes at most once", removalRun{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeRemoval{}
			code, out, errOut := runRevoke(t.Context(), f, tc.args)
			if tc.refusal != "" {
				if code != ExitUsage || out != "" || !strings.Contains(errOut, tc.refusal) || len(f.calls) != 0 {
					t.Errorf("exit %d, stdout %q, stderr %q, calls %v, want exit 2 with nothing on stdout, %q and no call", code, out, errOut, f.calls, tc.refusal)
				}
				return
			}
			if code != ExitDone || !reflect.DeepEqual(f.chose, tc.want) {
				t.Errorf("exit %d (%s), the engine was given %+v, want exit 0 and %+v", code, errOut, f.chose, tc.want)
			}
		})
	}
}

func TestKeyRevokeWithoutJSONRefusesTheFlagsAndTheCallOfTheJSONForm(t *testing.T) {
	call := signer.WithCallbacks(t.Context(), func([]string, []byte) ([]byte, []byte, int, error) { return nil, nil, 1, nil }, nil)
	tests := []struct {
		name string
		ctx  context.Context
		args []string
		want string
	}{
		{"the app's flag with no --json", t.Context(), []string{"mac", "--drop-carry"}, "--drop-carry is a flag of key revoke --json"},
		{"a call with no --json", call, []string{"mac"}, "a call into the app runs only key revoke --json"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeRemoval{}
			code, out, errOut := runRevoke(tc.ctx, f, tc.args)
			if code != ExitUsage || out != "" || !strings.Contains(errOut, tc.want) || len(f.calls) != 0 {
				t.Errorf("exit %d, stdout %q, stderr %q, calls %v, want exit 2 with nothing on stdout and %q", code, out, errOut, f.calls, tc.want)
			}
		})
	}
}

func TestKeyRevokeJSONTakesTheStepOfThePhaseAndEndsAtTheStopsOfTheEngine(t *testing.T) {
	held := func(p removalPhase) removalView {
		return removalView{Phase: p, Choice: removalChoice{Label: "mac", DropCarry: true}}
	}
	stop := func(id, line string) error { return &removalStop{id, errors.New(line)} }
	tests := []struct {
		name    string
		f       *fakeRemoval
		args    []string
		steps   []string
		code    int
		stop    string
		started bool
		stderr  string
		chose   removalRun
	}{
		{"the landed phase", &fakeRemoval{view: held(phaseLanded)}, []string{"mac"}, []string{"Land"}, ExitDone, "", false, "", removalRun{}},
		{"the signed phase", &fakeRemoval{view: held(phaseSigned)}, nil, []string{"Resend"}, ExitDone, "", false, "", removalRun{}},
		{"the none phase with no label", &fakeRemoval{}, nil, []string{"Choose"}, ExitDone, "", false, "", removalRun{}},
		{
			"the let-go phase builds again for the record's choice, whatever the flags say",
			&fakeRemoval{view: held(phaseLetGo)}, []string{"mac", "--drop-carry"}, []string{"LetGo", "Choose"}, ExitDone, "", false, heldCarryLine,
			removalRun{removalChoice: removalChoice{Label: "mac", DropCarry: true}},
		},
		{
			"a let-go that fails builds nothing, and the record is still held",
			&fakeRemoval{view: held(phaseLetGo), letGoErr: errors.New("the state is not writable")}, nil, []string{"LetGo"}, ExitFailed, stopOther, true, "not writable", removalRun{},
		},
		{
			"a stop of the build comes after the let-go's writes",
			&fakeRemoval{view: held(phaseLetGo), stepErr: stop("threshold", "needs 2 approvals")}, nil, []string{"LetGo", "Choose"}, ExitFailed, "threshold", true, "needs 2 approvals", removalRun{},
		},
		{"a --drop-carry beside a held record goes on and says so", &fakeRemoval{view: held(phaseSigned)}, []string{"mac", "--drop-carry"}, []string{"Resend"}, ExitDone, "", false, heldCarryLine, removalRun{}},
		{
			"a stop of the engine before any step, with a record held",
			&fakeRemoval{view: held(phaseSigned), phaseErr: stop("removal-held", "Finish it first")}, []string{"ipad"}, nil, ExitFailed, "removal-held", true, "Finish it first", removalRun{},
		},
		{
			"a stop of the engine before any step, with no record held",
			&fakeRemoval{phaseErr: stop("kept-change", "Cancel it first")}, []string{"mac"}, nil, ExitFailed, "kept-change", false, "Cancel it first", removalRun{},
		},
		{
			"a follow that fails with a record held",
			&fakeRemoval{view: held(phaseSigned), followErr: errors.New("the service is down")}, nil, nil, ExitFailed, stopOther, true, "service is down", removalRun{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runRevoke(t.Context(), tc.f, slices.Concat([]string{"--json"}, tc.args))
			var doc removalDocOut
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatalf("stdout %q is no document: %v", out, err)
			}
			stop := ""
			if doc.Stop != nil {
				stop = *doc.Stop
			}
			if code != tc.code || stop != tc.stop || doc.Started != tc.started || !reflect.DeepEqual(tc.f.steps(), tc.steps) || !strings.Contains(errOut, tc.stderr) {
				t.Errorf("exit %d, stop %q, started %v, steps %v, stderr %q, want exit %d, stop %q, started %v, steps %v and stderr with %q",
					code, stop, doc.Started, tc.f.steps(), errOut, tc.code, tc.stop, tc.started, tc.steps, tc.stderr)
			}
			if !reflect.DeepEqual(tc.chose, removalRun{}) && !reflect.DeepEqual(tc.f.chose, tc.chose) {
				t.Errorf("the build was given %+v, want %+v", tc.f.chose, tc.chose)
			}
		})
	}
}

func TestKeyRevokeJSONEndsAtTheDocumentOfWhereTheStepStopped(t *testing.T) {
	stale := removalDoc{Candidates: json.RawMessage(`[{"label":"mac"}]`)}
	tests := []struct {
		name  string
		f     *fakeRemoval
		code  int
		stop  string
		print bool
		want  string
	}{
		{"a wait", &fakeRemoval{doc: removalDoc{WaitingFor: []string{waitDrops}}}, ExitLook, "", true, `"waiting_for":["drops"]`},
		{"a stop of the engine", &fakeRemoval{doc: stale, stepErr: &removalStop{"choice-stale", errors.New("LABEL is no candidate")}}, ExitFailed, "choice-stale", true, `"candidates":[{"label":"mac"}]`},
		{"an error that names no stop", &fakeRemoval{stepErr: errors.New("the service is down")}, ExitFailed, stopOther, true, `"candidates":[]`},
		{"a stop at the follow", &fakeRemoval{followErr: &removalStop{"new-key", errors.New("this device's key is gone")}}, ExitFailed, "new-key", true, `"started":false`},
		{"another command's lock", &fakeRemoval{beginErr: fmt.Errorf("lock: %w", localstate.ErrBusy)}, ExitBusy, "", false, ""},
		{"a locked read key", &fakeRemoval{stepErr: fmt.Errorf("read key: %w", keys.ErrReadKeyLocked)}, ExitLocked, "", false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runRevoke(t.Context(), tc.f, []string{"--json", "mac"})
			if code != tc.code || (out != "") != tc.print || !strings.Contains(out, tc.want) || (tc.stop != "" && !strings.Contains(out, `"stop":"`+tc.stop+`"`)) {
				t.Errorf("exit %d, stdout %q, stderr %q, want exit %d, stdout with %q and stop %q", code, out, errOut, tc.code, tc.want, tc.stop)
			}
		})
	}
}

func TestTheProductionRemovalPrintsTheStopOfAStateItCantOpen(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	env := Env{Admin: keys.Admin{State: t.TempDir(), Getenv: func(string) string { return "" }}, Stdout: &out, Stderr: &errOut}
	code := Dispatch(t.Context(), Commands(), env, []string{"key", "revoke", "mac", "--json"})
	if code != ExitFailed || !strings.Contains(out.String(), `"stop":"other"`) || errOut.Len() == 0 {
		t.Errorf("exit %d, stdout %q, stderr %q, want exit 1 with the stop other and the state's line", code, out.String(), errOut.String())
	}
}

func TestKeyRevokeJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, keyRevokeHeading)
	if len(examples) != 4 {
		t.Fatalf("the key revoke --json section holds %d json examples, want 4", len(examples))
	}
	for i, example := range examples {
		t.Run(fmt.Sprintf("example %d", i+1), func(t *testing.T) {
			var doc removalDocOut
			dec := json.NewDecoder(strings.NewReader(example))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&doc); err != nil {
				t.Fatalf("the example is not a document of this type: %v", err)
			}
			want := ExitDone
			if len(doc.WaitingFor) > 0 {
				want = ExitLook
			}
			code, out, errOut := runRevoke(t.Context(), &fakeRemoval{doc: removalDoc{
				Candidates: doc.Candidates, ChainReached: doc.ChainReached, Drops: doc.Drops, PostedTo: doc.PostedTo, Refused: doc.Refused,
				RevouchRefused: doc.RevouchRefused, Restore: doc.Restore, Started: doc.Started, WaitingFor: doc.WaitingFor,
			}}, []string{"--json", "mac"})
			if code != want || out != example {
				t.Errorf("exit %d (%s), printed\n%s\nwant exit %d and the example\n%s", code, errOut, out, want, example)
			}
		})
	}
}
