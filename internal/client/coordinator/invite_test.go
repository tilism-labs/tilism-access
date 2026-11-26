package coordinator

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

type revealAnswer struct {
	err     error
	verdict ownerv1.UploadVerdict
}

type revealFake struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	answers []revealAnswer
	mu      sync.Mutex
	got     []*ownerv1.RevealInviteRequest
}

func (f *revealFake) RevealInvite(_ context.Context, req *ownerv1.RevealInviteRequest) (*ownerv1.RevealInviteResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.answers[len(f.got)]
	f.got = append(f.got, req)
	if a.err != nil {
		return nil, a.err
	}
	return &ownerv1.RevealInviteResponse{Verdict: a.verdict}, nil
}

func (f *revealFake) calls() []*ownerv1.RevealInviteRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

func TestRevealInviteSendsTheSameRequestOnceMoreAfterNoReplyAndNeverQuotesTheNonce(t *testing.T) {
	const (
		tenant = "11111111-2222-4333-8444-555555555555"
		id     = "0123456789abcdef0123456789abcdef"
	)
	noReply := connect.NewError(connect.CodeUnavailable, "the service is restarting")
	stored := revealAnswer{verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}
	duplicate := revealAnswer{verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE}
	for _, tc := range []struct {
		name      string
		answers   []revealAnswer
		wantCalls int
		wantErr   bool
		verdict   ownerv1.UploadVerdict
	}{
		{"an answer to the 1st call is the service's verdict", []revealAnswer{stored}, 1, false, stored.verdict},
		{"a call with no reply is sent again once, and the service's duplicate is the verdict", []revealAnswer{{err: noReply}, duplicate}, 2, false, duplicate.verdict},
		{"2 calls with no reply end in the error, with no 3rd", []revealAnswer{{err: noReply}, {err: noReply}, stored}, 2, true, 0},
		{"a refusal is never sent again", []revealAnswer{{err: connect.NewError(connect.CodePermissionDenied, "no")}, stored}, 1, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &revealFake{answers: tc.answers}
			register := func(s *wire.Server) { ownerv1connect.RegisterOwnerServiceHandler(s.Connect(), fake) }
			s := startFake(t, readauth.CallHeader, register, func(string) {}, nil)
			sign := func(_, _ string, _ []byte) (string, error) { return "a call token", nil }
			nonce := bytes.Repeat([]byte{0xa7}, 32)
			resp, err := RevealInvite(t.Context(), s, tenant, sign, id, "laptop", nonce)
			if (err != nil) != tc.wantErr || resp.GetVerdict() != tc.verdict {
				t.Errorf("RevealInvite = %v, %v; want the verdict %v and an error %t", resp.GetVerdict(), err, tc.verdict, tc.wantErr)
			}
			want := &ownerv1.RevealInviteRequest{InviteId: id, Device: "laptop", Reveal: nonce}
			calls := fake.calls()
			if len(calls) != tc.wantCalls {
				t.Errorf("the service got %d calls, want %d", len(calls), tc.wantCalls)
			}
			for i, got := range calls {
				if !proto.Equal(got, want) {
					t.Errorf("call %d sent another request than RevealInvite was given", i+1)
				}
			}
			spellings := map[string]string{
				"hex": hex.EncodeToString(nonce), "base64": base64.StdEncoding.EncodeToString(nonce),
				"base64url": base64.RawURLEncoding.EncodeToString(nonce), "raw": string(nonce),
			}
			for name, spelling := range spellings {
				if err != nil && strings.Contains(err.Error(), spelling) {
					t.Errorf("the error holds the nonce in %s", name)
				}
			}
		})
	}
}
