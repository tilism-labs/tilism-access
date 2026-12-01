package publish

import (
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestAFirstPublishWritesTheConsoleOfItsAccountToken(t *testing.T) {
	t.Parallel()
	const console = "https://console.example.com"
	for _, tc := range []struct{ name, console string }{
		{"a token with no console", ""},
		{"a token with a console", console},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", nil)
			w.setState(t, func(s *keys.State) { s.ConsoleURL = tc.console })
			if err := w.publish(t); err != nil {
				t.Fatalf("publish = %v, want it to send the first policy", err)
			}
			if len(w.co.requests) != 1 {
				t.Fatalf("the coordinator took %d policies, want 1", len(w.co.requests))
			}
			draft, err := policydoc.ParseDraft(w.co.requests[0].GetPolicy().GetObject())
			if err != nil {
				t.Fatal(err)
			}
			if got := draft.DraftDoc().Services.ConsoleURL; got != tc.console {
				t.Errorf("the first policy's console_url is %q, want %q", got, tc.console)
			}
		})
	}
}
