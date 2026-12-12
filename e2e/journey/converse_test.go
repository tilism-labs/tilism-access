package journey

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestADeadlineErrorRedactsBeforeItCutsTheOutput(t *testing.T) {
	skipWithoutPTY(t)
	const secret, marker = "abacus yo-yo zebra", "[secret]" //nolint:gosec // G101: a made-up phrase
	// The terminal writes the secret's line end as 2 bytes, so the output after the secret's first byte is len(secret)+2+filler,
	// which this makes errorTail plus half of the secret.
	filler := errorTail - 2 - (len(secret) - len(secret)/2)
	script := fmt.Sprintf("printf '%%s\\n' '%s'; head -c %d /dev/zero | tr '\\0' x; sleep 30\n", secret, filler)
	for _, c := range []struct {
		name string
		run  func(context.Context, *Tilism) error
	}{
		{"Converse", func(ctx context.Context, tl *Tilism) error {
			_, err := tl.Converse(ctx, []Rule{Typed("Never: ", "x")})
			return err
		}},
		{"Run", func(ctx context.Context, tl *Tilism) error {
			_, err := tl.Run(ctx, []Answer{{"Never:", "x"}})
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			tl := fakeTilism(t, script)
			tl.Redact = func(text string) string { return strings.ReplaceAll(text, secret, marker) }
			ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
			defer cancel()
			err := c.run(ctx, tl)
			switch {
			case !errors.Is(err, context.DeadlineExceeded):
				t.Fatalf("returned %v, want the deadline", err)
			case strings.Contains(err.Error(), "zebra"):
				t.Errorf("the error %q holds the end of the secret", err)
			case !strings.Contains(err.Error(), marker):
				t.Errorf("the error %q shows no marker where the secret was, so the row proves nothing", err)
			}
		})
	}
}
