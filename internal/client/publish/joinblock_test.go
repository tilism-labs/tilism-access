package publish

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/names"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	methodOfBlock = "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a"
	blockOfMethod = "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"
)

type joinBlockFake struct {
	mu      sync.Mutex
	asked   []*ownerv1.BlockJoinIdentityRequest
	blocks  []*ownerv1.JoinBlock
	lifted  []string
	answers error
}

func (j *joinBlockFake) snapshot() (asked []*ownerv1.BlockJoinIdentityRequest, lifted []string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Clone(j.asked), slices.Clone(j.lifted)
}

func (f *coordinatorFake) BlockJoinIdentity(_ context.Context, req *ownerv1.BlockJoinIdentityRequest) (*ownerv1.BlockJoinIdentityResponse, error) {
	j := f.joinBlocks
	if j == nil {
		return nil, connect.NewError(connect.CodeNotFound, "no such request or method")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.asked = append(j.asked, proto.CloneOf(req))
	if j.answers != nil {
		return nil, j.answers
	}
	email := "ada@example.com"
	identity := &ownerv1.JoinIdentity{MethodId: methodOfBlock, Method: names.MethodApple, Email: &email}
	switch {
	case req.GetRequestId() != "":
		if f.joinRuns == nil {
			return nil, connect.NewError(connect.CodeNotFound, "no such request")
		}
		f.joinRuns.mu.Lock()
		defer f.joinRuns.mu.Unlock()
		stored, err := f.joinRuns.held(req.GetRequestId())
		if err != nil {
			return nil, err
		}
		identity = stored.GetIdentity()
		stored.State = ownerv1.JoinRequestState_JOIN_REQUEST_STATE_CANCELLED
	case req.GetMethodId() != methodOfBlock:
		return nil, connect.NewError(connect.CodeNotFound, "no such method")
	}
	block := &ownerv1.JoinBlock{BlockId: blockOfMethod, Identity: identity, BlockedAt: 1_700_000_000}
	j.blocks = []*ownerv1.JoinBlock{block}
	return &ownerv1.BlockJoinIdentityResponse{Block: proto.CloneOf(block)}, nil
}

func (f *coordinatorFake) ListJoinBlocks(context.Context, *ownerv1.ListJoinBlocksRequest) (*ownerv1.ListJoinBlocksResponse, error) {
	j := f.joinBlocks
	if j == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, "no blocks")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.answers != nil {
		return nil, j.answers
	}
	resp := &ownerv1.ListJoinBlocksResponse{}
	for _, b := range j.blocks {
		resp.Blocks = append(resp.Blocks, proto.CloneOf(b))
	}
	return resp, nil
}

func (f *coordinatorFake) LiftJoinBlock(_ context.Context, req *ownerv1.LiftJoinBlockRequest) (*ownerv1.LiftJoinBlockResponse, error) {
	j := f.joinBlocks
	if j == nil {
		return nil, connect.NewError(connect.CodeNotFound, "no such block")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.answers != nil {
		return nil, j.answers
	}
	i := slices.IndexFunc(j.blocks, func(b *ownerv1.JoinBlock) bool { return b.GetBlockId() == req.GetBlockId() })
	if i < 0 {
		return nil, connect.NewError(connect.CodeNotFound, "no such block")
	}
	j.blocks = slices.Delete(j.blocks, i, i+1)
	j.lifted = append(j.lifted, req.GetBlockId())
	return &ownerv1.LiftJoinBlockResponse{}, nil
}

func (w *inviteWorld) lastTokenKey(t *testing.T) string {
	t.Helper()
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	if len(w.co.tokenKeys) == 0 {
		t.Fatal("the service accepted no token")
	}
	return w.co.tokenKeys[len(w.co.tokenKeys)-1]
}

func (w *inviteWorld) adminFingerprint(t *testing.T) string {
	t.Helper()
	key, err := names.KeyLine(w.state(t).Keys[0].Pub)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(key)
}

func TestSigninBlocksAreNamedByTheMethodAndLiftedByAnAdminKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		blocked bool
		run     func(t *testing.T, w *inviteWorld) error
		wantErr string
		usage   bool
		check   func(t *testing.T, w *inviteWorld)
	}{
		{name: "a block names the method_id alone, under the read key",
			run: func(t *testing.T, w *inviteWorld) error {
				block, err := w.publisher().BlockMethod(t.Context(), methodOfBlock)
				if err == nil && (block.BlockID != blockOfMethod || block.Identity.MethodID != methodOfBlock) {
					t.Errorf("the block is %+v, want the one that holds the identity of the method", block)
				}
				return err
			},
			check: func(t *testing.T, w *inviteWorld) {
				asked, _ := w.co.joinBlocks.snapshot()
				if len(asked) != 1 || asked[0].GetMethodId() != methodOfBlock || asked[0].GetRequestId() != "" {
					t.Errorf("the service was asked %v, want a block by the method_id alone", asked)
				}
				if got, want := w.lastTokenKey(t), ssh.FingerprintSHA256(w.read.PublicKey()); got != want {
					t.Errorf("the block was signed by %s, want the read key %s", got, want)
				}
			}},
		{name: "a method ID of another shape is a usage error before any call", usage: true, wantErr: "--method takes the method_id",
			run: func(t *testing.T, w *inviteWorld) error {
				_, err := w.publisher().BlockMethod(t.Context(), "ada@example.com")
				return err
			}},
		{name: "a method that the service does not hold is an error that says nothing was blocked", wantErr: "nothing was blocked",
			run: func(t *testing.T, w *inviteWorld) error {
				_, err := w.publisher().BlockMethod(t.Context(), strings.Repeat("5b", 16))
				return err
			}},
		{name: "the list holds the block with the identity that it holds out", blocked: true,
			run: func(t *testing.T, w *inviteWorld) error {
				blocks, err := w.publisher().ListJoinBlocks(t.Context())
				if err == nil && (len(blocks) != 1 || blocks[0].BlockID != blockOfMethod || blocks[0].Identity.Method != names.MethodApple ||
					!blocks[0].BlockedAt.Equal(time.Unix(1_700_000_000, 0))) {
					t.Errorf("the list is %+v, want the 1 block of the method", blocks)
				}
				return err
			}},
		{name: "a list that the service fails is an error and never an empty list", blocked: true, wantErr: "could not be read",
			run: func(t *testing.T, w *inviteWorld) error {
				w.co.joinBlocks.answers = connect.NewError(connect.CodeInternal, "down")
				blocks, err := w.publisher().ListJoinBlocks(t.Context())
				if err == nil || blocks != nil {
					t.Errorf("the list is %+v with %v, want an error and no list", blocks, err)
				}
				return err
			}},
		{name: "a lift is signed by the admin key, which the service takes alone, and tells the owner what the touch is for", blocked: true,
			run: func(t *testing.T, w *inviteWorld) error { return w.publisher().LiftBlock(t.Context(), blockOfMethod) },
			check: func(t *testing.T, w *inviteWorld) {
				if _, lifted := w.co.joinBlocks.snapshot(); !slices.Equal(lifted, []string{blockOfMethod}) {
					t.Errorf("the service lifted %v, want the block", lifted)
				}
				if got, want := w.lastTokenKey(t), w.adminFingerprint(t); got != want {
					t.Errorf("the lift was signed by %s, want the admin key %s", got, want)
				}
				if !strings.Contains(w.out.String(), "which lets the sign-in that it holds out sign in to your account again") {
					t.Errorf("the owner was told\n%s\nwant the sentence that says that the lift lets the sign-in in again", w.out)
				}
			}},
		{name: "a lift of a block that the service does not hold is an error and lifts nothing", blocked: true, wantErr: "nothing was lifted",
			run: func(t *testing.T, w *inviteWorld) error {
				return w.publisher().LiftBlock(t.Context(), strings.Repeat("5b", 16))
			}},
		{name: "a lift that the service refuses is an error and never a lifted block", blocked: true, wantErr: "refused the call token",
			run: func(t *testing.T, w *inviteWorld) error {
				w.co.joinBlocks.answers = connect.NewError(connect.CodeUnauthenticated, "unauthenticated")
				return w.publisher().LiftBlock(t.Context(), blockOfMethod)
			}},
		{name: "a block ID of another shape is a usage error before any call", usage: true, wantErr: "signin unblock takes the block_id",
			run: func(t *testing.T, w *inviteWorld) error { return w.publisher().LiftBlock(t.Context(), "all") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := inviteWorldOn(t, sealedWorld(t))
			w.co.joinBlocks = &joinBlockFake{}
			if tc.blocked {
				w.co.joinBlocks.blocks = []*ownerv1.JoinBlock{{BlockId: blockOfMethod, BlockedAt: 1_700_000_000,
					Identity: &ownerv1.JoinIdentity{MethodId: methodOfBlock, Method: names.MethodApple}}}
			}
			calls := w.co.calls.Load()
			err := tc.run(t, w)
			var usage *UsageError
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("the run failed: %v\n%s", err, w.out)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("the run returned %v, want the refusal %q", err, tc.wantErr)
			case tc.usage != errors.As(err, &usage):
				t.Errorf("the run returned %v, want a usage error: %v", err, tc.usage)
			case tc.usage && w.co.calls.Load() != calls:
				t.Errorf("a usage error reached the service with %d calls", w.co.calls.Load()-calls)
			}
			if tc.check != nil {
				tc.check(t, w)
			}
		})
	}
}
