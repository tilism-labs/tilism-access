package publish

import (
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
)

var errLimit = connect.NewError(connect.CodeResourceExhausted, "a policy that no recovery key signed was stored less than 60 seconds ago, so send it again later")

func limitHolds(owed *atomic.Int64) bool { return owed.Add(-1) >= 0 }

func messages[M proto.Message](in []M) []proto.Message {
	out := make([]proto.Message, len(in))
	for i, m := range in {
		out[i] = m
	}
	return out
}

func TestAPublishThatTheLimitHoldsBackWaitsAndSendsTheSameBytesAgain(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		world    func(t *testing.T) *world
		owe      func(co *coordinatorFake) *atomic.Int64
		run      func(t *testing.T, w *world) error
		sent     func(co *coordinatorFake) []proto.Message
		wantSent int
		line     string
		asked    []string
	}{
		{name: "the policy", world: func(t *testing.T) *world { return newWorld(t, "", nil) },
			owe:      func(co *coordinatorFake) *atomic.Int64 { return &co.policyLimited },
			run:      func(t *testing.T, w *world) error { return w.publish(t) },
			sent:     func(co *coordinatorFake) []proto.Message { return messages(co.requests) },
			wantSent: 2, line: "takes 10 new policies at once", asked: firstAsked},
		{name: "a grants document", world: func(t *testing.T) *world { w, _ := serverWorld(t, ""); return w },
			owe: func(co *coordinatorFake) *atomic.Int64 { return &co.grantsLimited },
			run: func(t *testing.T, w *world) error {
				_, err := w.publisher().PublishWithHashes(t.Context())
				return err
			},
			sent:     func(co *coordinatorFake) []proto.Message { return messages(co.grants) },
			wantSent: 3, line: "takes 10 new sets of access rules for each server at once",
			asked: slices.Concat(firstAsked, []string{"sign-host-certs", "sign-publish"})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			tc.owe(w.co).Store(1)
			if err := tc.run(t, w); err != nil {
				t.Fatalf("the publish that the limit held back once: %v", err)
			}
			sent := tc.sent(w.co)
			if len(sent) != tc.wantSent || !proto.Equal(sent[0], sent[1]) {
				t.Errorf("the service took %d requests and the first 2 are equal = %v, want %d, and the same bytes sent again", len(sent), len(sent) > 1 && proto.Equal(sent[0], sent[1]), tc.wantSent)
			}
			if want := []time.Duration{coordinator.LimitWait}; !slices.Equal(w.slept.Slept(), want) {
				t.Errorf("the publish waited %v, want %v", w.slept.Slept(), want)
			}
			if n := strings.Count(w.out.String(), tc.line); n != 1 || !strings.Contains(w.out.String(), "so this sends again in 60 s.") {
				t.Errorf("the output says the wait %d times, want once, with %q and 60 s:\n%s", n, tc.line, w.out)
			}
			if !slices.Equal(w.asked(t), tc.asked) {
				t.Errorf("the helper was asked %v, want %v: nothing is signed again for the retry", w.asked(t), tc.asked)
			}
		})
	}
}
