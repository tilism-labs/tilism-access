package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

const ownerChangeID = "o-00112233445566778899aabbccddeeff"

const ownerChangeSection = "`tilism approve o-… --json` and `tilism deny o-… --json`"

const coveredDoc = `{"v":1,"id":"` + ownerChangeID + `","changes":[],"policy":null,"posted_to":[],"refused":[],"waiting_for":[],"end":null,"stop":"still-covered","covered_by":"\"tag:web\""}` + "\n"

const headMovedDoc = `{"v":1,"id":"` + ownerChangeID + `","changes":[],"policy":null,"posted_to":[],"refused":[],"waiting_for":["head-moved"],"end":null,"stop":null,"covered_by":null}` + "\n"

func exitOf(err error) int { return exitCode(err, false) }

func TestOwnerChangeCommandsPrintTheirDocumentAndExitByRule2(t *testing.T) {
	examples := jsondoctest.Examples(t, ownerChangeSection)
	if len(examples) != 3 {
		t.Fatalf("the section %s holds %d json examples, want already, no-agent and denied", ownerChangeSection, len(examples))
	}
	alreadyDoc, noAgentDoc, deniedDoc := examples[0], examples[1], examples[2]
	waits := publish.AppResult{Changes: []keys.StagedChange{{ID: keys.PolicyEditID, Kind: keys.KindPolicyEdit}}, Waiting: publish.WaitOtherChanges}
	tests := []struct {
		name  string
		deny  bool
		args  []string
		flags map[string][]string
		res   publish.AppResult
		err   error
		want  string
		exit  int
	}{
		{"approve of a change that the head holds", false, nil, nil, publish.AppResult{}, ownerchange.ErrAlready, alreadyDoc, ExitDone},
		{"approve of a change whose agent the head lacks", false, nil, nil, publish.AppResult{}, ownerchange.StopNoAgent, noAgentDoc, ExitFailed},
		{"approve of a take that a grant on a tag still covers", false, nil, nil, publish.AppResult{},
			&ownerchange.Stop{ID: ownerchange.StopStillCovered.ID, CoveredBy: "tag:web"}, coveredDoc, ExitFailed},
		{"approve that failed", false, nil, nil, publish.AppResult{}, errors.New("the helper refused"), "*other", ExitFailed},
		{"approve that waits", false, nil, nil, waits, nil, "*other-changes", ExitLook},
		{"approve of a removal whose revocation is held", false, nil, nil, publish.AppResult{}, fmt.Errorf("the agent is out: %w", publish.ErrRecordHeld), "*revocation-held", ExitLook},
		{"approve of a removal whose revocation went out while the head moved", false, nil, nil, publish.AppResult{Waiting: publish.WaitHeadMoved},
			fmt.Errorf("the revocation is posted: %w", publish.ErrRevokedPolicyWaits), headMovedDoc, ExitLook},
		{"approve behind another command's lock", false, nil, nil, publish.AppResult{}, localstate.ErrBusy, "", ExitBusy},
		{"approve with no --json", false, nil, map[string][]string{}, publish.AppResult{}, nil, "", ExitUsage},
		{"approve of an ID with upper-case digits", false, []string{"o-00112233445566778899AABBCCDDEEFF"}, nil, publish.AppResult{}, nil, "", ExitUsage},
		{"deny that the service holds", true, nil, nil, publish.AppResult{}, nil, deniedDoc, ExitDone},
		{"deny with a locked read key", true, nil, nil, publish.AppResult{}, keys.ErrReadKeyLocked, "", ExitLocked},
		{"deny with a note", true, nil, map[string][]string{"json": nil, "note": {"no"}}, publish.AppResult{}, nil, "", ExitUsage},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			c := &Call{Stdout: &out, Args: []string{ownerChangeID}, flags: map[string][]string{"json": nil}}
			if tc.args != nil {
				c.Args = tc.args
			}
			if tc.flags != nil {
				c.flags = tc.flags
			}
			ran := false
			var err error
			if tc.deny {
				err = denyOwnerChangeWith(t.Context(), c, func(context.Context, string) error { ran = true; return tc.err })
			} else {
				err = approveOwnerChangeWith(t.Context(), c, func(context.Context, string) (publish.AppResult, error) { ran = true; return tc.res, tc.err })
			}
			got := out.String()
			matches := got == tc.want
			if len(tc.want) > 1 && tc.want[0] == '*' {
				matches = bytes.Contains(out.Bytes(), []byte(`"`+tc.want[1:]+`"`))
			}
			if exitOf(err) != tc.exit || !matches || ran == (tc.exit == ExitUsage) {
				t.Errorf("the command exited %d (%v), ran %v and printed %q, want exit %d and %q", exitOf(err), err, ran, got, tc.exit, tc.want)
			}
		})
	}
}
