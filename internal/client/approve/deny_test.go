package approve

import (
	"strings"
	"testing"

	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func (w *world) deny(id string, note *string) error {
	w.t.Helper()
	return Approver{Admin: w.admin, Verifier: w.verifier}.Deny(w.t.Context(), id, note)
}

func ptr(s string) *string { return &s }

func TestDenyRefusesABadNoteBeforeItCalls(t *testing.T) {
	w := newWorld(t)
	err := w.deny(reqID, ptr(""))
	if err == nil || !strings.Contains(err.Error(), "nothing was denied: note is empty, over 500 bytes or not printable ASCII") {
		t.Errorf("deny = %v, want the note's rule, and that nothing was sent", err)
	}
	if got := w.co.denied(); len(got) != 0 {
		t.Errorf("the service was asked for %d denials, want none", len(got))
	}
}

func TestDenySendsTheDenialWithNoTouch(t *testing.T) {
	tests := []struct {
		name string
		note *string
	}{
		{"a note of 500 bytes", ptr(strings.Repeat("a", 500))},
		{"no note", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			if err := w.deny(reqID, tc.note); err != nil {
				t.Fatalf("deny: %v", err)
			}
			got := w.co.denied()
			if len(got) != 1 || got[0].id != reqID || (got[0].note == nil) != (tc.note == nil) || (tc.note != nil && *got[0].note != *tc.note) {
				t.Errorf("the service was asked for %+v, want the request %s with the note as given", got, reqID)
			}
			if n := w.helperCalls(); n != 0 {
				t.Errorf("the admin key's helper ran %d times, want none", n)
			}
			if !strings.Contains(w.out.String(), "Denied request r-"+reqID) {
				t.Errorf("the screen says %q, want the denial", w.out.String())
			}
		})
	}
}

func TestDenyTellsWhyTheServiceDidNotDenyIt(t *testing.T) {
	tests := []struct {
		name   string
		refuse ownerv1.Refusal
		says   string
	}{
		{"another approver got there first", ownerv1.Refusal_REFUSAL_STALE, "decided the request first"},
		{"the request expired", ownerv1.Refusal_REFUSAL_WINDOW, "the request expired"},
		{"any other refusal", ownerv1.Refusal_REFUSAL_INVALID, "refused with REFUSAL_INVALID"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.denyWith = tc.refuse
			err := w.deny(reqID, nil)
			if err == nil || !strings.Contains(err.Error(), tc.says) || !strings.Contains(err.Error(), "not denied") {
				t.Errorf("deny = %v, want an error that says %q", err, tc.says)
			}
		})
	}
}
