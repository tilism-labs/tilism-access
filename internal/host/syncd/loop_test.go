//go:build unix

package syncd

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
)

func TestRoundStartsAreAtLeastTheGapApart(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	k.fetch = func(context.Context, *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
		return proofAnswer("p"), nil
	}
	f.point(k)
	f.report("")
	f.drainAlways()
	f.loop()
	k.waitFetches(t, 4)
	_, starts, _ := k.seen()
	for i := 2; i < 4; i++ {
		if d := starts[i].Sub(starts[i-1]); d < testTiming.gap*4/5 {
			t.Errorf("calls %d and %d came %v apart, under the %v gap", i, i+1, d, testTiming.gap)
		}
	}
}

func TestANewReportEndsAHeldCall(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	held := make(chan struct{})
	k.fetch = func(ctx context.Context, req *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
		if !req.GetHold() {
			return proofAnswer(req.GetNonce()), nil
		}
		close(held)
		<-ctx.Done()
		return nil, connect.NewError(connect.CodeCanceled, "held call ended")
	}
	f.point(k)
	f.report("")
	f.drainAlways()
	f.loop()
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("no held call in 5 s")
	}
	nonce := f.report("")
	fetches := k.waitFetches(t, 3)
	if next := fetches[2]; next.GetHold() || next.GetNonce() != nonce {
		t.Errorf("the call after the new report has hold %v and nonce %s; want no hold and %s", next.GetHold(), next.GetNonce(), nonce)
	}
}

func TestTheLoopStartsARoundWhenResendIsDueAndNoReportComes(t *testing.T) {
	f := newFixture(t)
	f.timing.resend = time.Second
	k := newCoordinator(t)
	k.fetch = func(_ context.Context, req *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
		if req.After != nil {
			return proofAnswer("p"), nil
		}
		return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Grants{Grants: &commonv1.Entry{Object: []byte("a grants document")}}}, nil
	}
	f.point(k)
	f.report("")
	f.drainAlways()
	f.loop()
	k.waitFetches(t, 5)
}
