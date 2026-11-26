package coordinator

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

// outlives holds the call until the caller's own context has ended, so that the caller gets no reply after its deadline. It
// waits on the caller's context and not on the handler's, whose deadline the header carries and which can end first.
type revealAnswer struct {
	err      error
	verdict  ownerv1.UploadVerdict
	outlives bool
}

type revealFake struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	caller  context.Context
	answers []revealAnswer
	mu      sync.Mutex
	got     []*ownerv1.RevealInviteRequest
}

func (f *revealFake) RevealInvite(_ context.Context, req *ownerv1.RevealInviteRequest) (*ownerv1.RevealInviteResponse, error) {
	f.mu.Lock()
	a := f.answers[len(f.got)]
	f.got = append(f.got, req)
	f.mu.Unlock()
	if a.outlives {
		<-f.caller.Done()
	}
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
		{"a call with no reply after the caller's deadline is not sent again", []revealAnswer{{err: noReply, outlives: true}, stored}, 1, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			fake := &revealFake{caller: ctx, answers: tc.answers}
			register := func(s *wire.Server) { ownerv1connect.RegisterOwnerServiceHandler(s.Connect(), fake) }
			s := startFake(t, readauth.CallHeader, register, func(string) {}, nil)
			var signs atomic.Int32
			sign := func(_, _ string, _ []byte) (string, error) {
				signs.Add(1)
				return "a call token", nil
			}
			nonce := bytes.Repeat([]byte{0xa7}, 32)
			resp, err := RevealInvite(ctx, s, tenant, sign, id, "laptop", nonce)
			if (err != nil) != tc.wantErr || resp.GetVerdict() != tc.verdict {
				t.Errorf("RevealInvite = %v, %v; want the verdict %v and an error %t", resp.GetVerdict(), err, tc.verdict, tc.wantErr)
			}
			want := &ownerv1.RevealInviteRequest{InviteId: id, Device: "laptop", Reveal: nonce}
			calls := fake.calls()
			if len(calls) != tc.wantCalls || int(signs.Load()) != tc.wantCalls {
				t.Errorf("the service got %d calls and RevealInvite made %d, want %d", len(calls), signs.Load(), tc.wantCalls)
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
