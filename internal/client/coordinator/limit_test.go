package coordinator

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator/waittest"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
)

func limited() error {
	return connect.NewError(connect.CodeResourceExhausted, "stored less than 60 seconds ago")
}

func grantsOf(n int) *ownerv1.PublishGrantsRequest {
	return &ownerv1.PublishGrantsRequest{Grants: &commonv1.Entry{Object: make([]byte, n)}}
}

func TestResendAfterLimit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		procedure string
		req       *ownerv1.PublishGrantsRequest
		answers   []error
		wantCalls int
		wantWaits int
		wantCode  connect.Code
		wantNamed string
	}{
		{name: "a refusal that the next send gets past", req: grantsOf(100), answers: []error{limited(), nil}, wantCalls: 2, wantWaits: 1},
		{name: "a refusal that never lifts ends in the service's error after the retries", req: grantsOf(100), answers: []error{limited()},
			wantCalls: 1 + LimitRetries, wantWaits: LimitRetries, wantCode: connect.CodeResourceExhausted},
		{name: "a refusal of a request over the cap, which is the cap's and not the limit's", req: grantsOf(6 << 20), answers: []error{limited(), nil},
			wantCalls: 1, wantCode: connect.CodeResourceExhausted},
		{name: "an answer that is no refusal by the limit", req: grantsOf(100), answers: []error{connect.NewError(connect.CodeUnavailable, "down"), nil},
			wantCalls: 1, wantCode: connect.CodeUnavailable},
		{name: "a procedure whose cap is unknown is no retry that is silently off", procedure: "/tilism.access.owner.v1.OwnerService/PublishGrant", req: grantsOf(100),
			answers: []error{limited(), nil}, wantCalls: 1, wantCode: connect.CodeResourceExhausted, wantNamed: "OwnerService/PublishGrant "},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var log waittest.SleepLog
			var out bytes.Buffer
			calls := 0
			send := func() (*struct{}, error) {
				calls++
				return &struct{}{}, tc.answers[min(calls, len(tc.answers))-1]
			}
			procedure := cmp.Or(tc.procedure, ownerv1connect.OwnerServicePublishGrantsProcedure)
			_, err := resendAfterLimit(t.Context(), Waiter{Sleep: log.Sleep, Out: &out}, grantsLimitLine, procedure, tc.req, send)
			if (err != nil) != (tc.wantCode != 0) || (err != nil && connect.CodeOf(err) != tc.wantCode) {
				t.Errorf("the error is %v, want one of code %v, or none for code 0", err, tc.wantCode)
			}
			if err != nil && !strings.Contains(err.Error(), tc.wantNamed) {
				t.Errorf("the error is %q, want it to name %q", err, tc.wantNamed)
			}
			if calls != tc.wantCalls {
				t.Errorf("the request was sent %d times, want %d", calls, tc.wantCalls)
			}
			if len(log.Slept()) != tc.wantWaits || strings.Count(out.String(), "so this sends again in 60 s.") != tc.wantWaits {
				t.Errorf("the publish waited %v and said %q, want %d waits of %s, and the line once for each", log.Slept(), out.String(), tc.wantWaits, LimitWait)
			}
			for _, d := range log.Slept() {
				if d != LimitWait {
					t.Errorf("a wait of %s, want %s", d, LimitWait)
				}
			}
		})
	}
}

func TestTheWaitEndsWhenItsContextEnds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		cancelAt   time.Duration
		wantAt     time.Duration
		wantSent   int
		wantCancel bool
	}{
		{name: "a wait that runs out", wantAt: LimitWait, wantSent: 2},
		{name: "a context that ends 10 seconds in", cancelAt: 10 * time.Second, wantAt: 10 * time.Second, wantSent: 1, wantCancel: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.cancelAt > 0 {
					time.AfterFunc(tc.cancelAt, cancel)
				}
				start, sent := time.Now(), 0
				send := func() (*struct{}, error) {
					sent++
					if sent == 1 {
						return nil, limited()
					}
					return &struct{}{}, nil
				}
				_, err := resendAfterLimit(ctx, Waiter{}, grantsLimitLine, ownerv1connect.OwnerServicePublishGrantsProcedure, grantsOf(100), send)
				if at := time.Since(start); at != tc.wantAt || sent != tc.wantSent {
					t.Errorf("it returned after %s and %d sends, want %s and %d", at, sent, tc.wantAt, tc.wantSent)
				}
				if errors.Is(err, context.Canceled) != tc.wantCancel || (err != nil) != tc.wantCancel {
					t.Errorf("the error is %v, want one that wraps context.Canceled: %v", err, tc.wantCancel)
				}
			})
		})
	}
}
