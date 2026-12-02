package publish

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func TestReadsHoldNoLockWhileTheServiceAnswersAnyOfTheirCalls(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		read func(t *testing.T, w *world) func() error
	}{
		{name: "status, which follows the head and reads each server", read: func(t *testing.T, w *world) func() error {
			return func() error {
				_, err := w.publisher().Status(t.Context(), StatusAsk{})
				return err
			}
		}},
		{name: "host push's comparison of a refusing host with the document that the service serves", read: func(t *testing.T, w *world) func() error {
			if _, err := w.publishFile(t, serversFile+"grants:\n  - {who: owner, as: deploy, on: web1}\n"); err != nil {
				t.Fatal(err)
			}
			if _, err := w.publishFile(t, serversFile); err != nil {
				t.Fatal(err)
			}
			_, applied := w.co.chainAt(t, "web1", 1)
			_, refused := w.co.chainAt(t, "web1", 2)
			report := hostreport.AppliedReport{Host: "web1", Hash: applied, Version: 2,
				Rejected: hostreport.Rejection{Hash: refused, Version: 3, Text: "useradd failed"}}
			return func() error {
				if found := w.publisher().Withheld(t.Context(), "web1", report, nil); len(found) == 0 {
					t.Error("Withheld found nothing, want what web1 still gives")
				}
				return nil
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := statusWorld(t)
			read := tc.read(t, w)
			var calls, busy atomic.Int64
			try := func() {
				calls.Add(1)
				h, err := w.admin.HoldStateWithin(context.Background(), 0)
				if err != nil {
					busy.Add(1)
					return
				}
				_ = h.Release()
			}
			w.co.onCall.Store(&try)
			if err := read(); err != nil {
				t.Fatal(err)
			}
			if calls.Load() == 0 || busy.Load() != 0 {
				t.Errorf("%d of %d calls to the service found the owner locks held, want none of at least 1", busy.Load(), calls.Load())
			}
		})
	}
}
