package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

const pendingHeading = "`tilism device pending --json`"

func TestDevicePendingPrintsTheExamplesOfJSONMdAndNothingOnAFailedRead(t *testing.T) {
	examples := jsondoctest.Examples(t, pendingHeading)
	if len(examples) != 2 {
		t.Fatalf("the device pending section holds %d json examples, want the full one and the empty one", len(examples))
	}
	readAt := time.Date(2023, 11, 14, 22, 14, 0, 0, time.UTC)
	email, label := "ada@example.com", "Ada's iPad"
	full := publish.Pending{
		ReadAt: readAt,
		Invites: []publish.PendingInvite{{
			ID: "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", Label: "desktop", Expires: time.Date(2023, 11, 14, 22, 28, 20, 0, time.UTC),
			InvitedBy: "laptop", InvitedAt: time.Date(2023, 11, 14, 22, 13, 20, 0, time.UTC),
		}},
		Requests: []publish.PendingRequest{
			{
				RequestID: "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f", Label: "phone", Kind: "se", TS: time.Date(2023, 11, 14, 22, 13, 40, 0, time.UTC),
				Version: 7, Head: "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658", OwnHead: true,
				Identity: publish.PendingIdentity{MethodID: "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a", Method: "apple", Email: &email},
			},
			{
				RequestID: "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c", Label: "ipad", Kind: "software", TS: time.Date(2023, 11, 14, 22, 12, 0, 0, time.UTC),
				Version: 6, Head: "sha256:2f69e1c0473f581e3384a5fa3215f054c087816ec244cd93287be46a7c7e958e",
				Identity: publish.PendingIdentity{MethodID: "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b", Method: "passkey", PasskeyLabel: &label},
			},
		},
		Kept: []publish.PendingKept{{
			RequestID: "7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d", Label: "tablet",
			TS: time.Date(2023, 11, 14, 21, 50, 0, 0, time.UTC), Until: time.Date(2023, 11, 15, 21, 50, 30, 0, time.UTC),
		}},
		Refused: []publish.PendingRefused{{Of: "request", N: 3, Why: "invalid"}},
	}
	tests := []struct {
		name    string
		args    []string
		json    bool
		read    func(context.Context) (publish.Pending, error)
		want    string
		wantErr string
	}{
		{name: "the full listing", json: true, read: func(context.Context) (publish.Pending, error) { return full, nil }, want: examples[0]},
		{name: "nothing waits", json: true, read: func(context.Context) (publish.Pending, error) { return publish.Pending{ReadAt: readAt}, nil }, want: examples[1]},
		{name: "a read that fails", json: true, wantErr: "down", read: func(context.Context) (publish.Pending, error) { return publish.Pending{}, errors.New("down") }},
		{name: "no --json", wantErr: "takes --json", read: func(context.Context) (publish.Pending, error) { return full, nil }},
		{name: "an argument", json: true, args: []string{"desktop"}, wantErr: "takes no arguments", read: func(context.Context) (publish.Pending, error) { return full, nil }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			c := &Call{Stdout: &out, Args: tc.args, flags: map[string][]string{}}
			if tc.json {
				c.flags["json"] = nil
			}
			err := devicePendingWith(t.Context(), c, tc.read)
			if out.String() != tc.want || (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("device pending printed %q with %v, want %q and an error with %q", out.String(), err, tc.want, tc.wantErr)
			}
		})
	}
}
