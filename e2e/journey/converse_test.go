package journey

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestConverseAnswersEachPromptWhereverAndWheneverItAppears(t *testing.T) {
	skipWithoutPTY(t)
	const ask = `printf 'A: '; read a; printf 'B: '; read b; printf 'A: '; read c; echo "got $a $b $c"; exit 4
`
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	res, err := fakeTilism(t, ask).Converse(ctx, []Rule{Typed("B: ", "two"), Typed("A: ", "one")})
	if err != nil || res.Exit != 4 || !strings.Contains(string(res.Output), "got one two one\n") {
		t.Errorf("Converse = exit %d, %q, %v, want exit 4 and the 3 answers in the output", res.Exit, res.Output, err)
	}
}

func TestConverseTypesWhatTheRunPrintedEarlier(t *testing.T) {
	skipWithoutPTY(t)
	const ask = `echo "shown once: hunter2"; printf 'Again: '; read p; echo "typed $p"
`
	fromOutput := Rule{Prompt: "Again: ", Reply: func(seen []byte) (string, error) {
		_, after, ok := bytes.Cut(seen, []byte("shown once: "))
		word, _, _ := bytes.Cut(after, []byte("\n"))
		if !ok {
			return "", errors.New("the output shows no passphrase")
		}
		return string(word), nil
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	res, err := fakeTilism(t, ask).Converse(ctx, []Rule{fromOutput})
	if err != nil || !strings.Contains(string(res.Output), "typed hunter2\n") {
		t.Errorf("Converse = %q, %v, want the passphrase that the run showed to be typed back", res.Output, err)
	}
}

func TestConverseRefusesWhatItCannotAnswerOrBeTold(t *testing.T) {
	skipWithoutPTY(t)
	failing := func([]byte) (string, error) { return "", errors.New("no such passphrase") }
	// Each row has a far-off deadline, so a run that waits for it and not for the output to go silent fails the row.
	const asksOnce = "printf 'A: '; read a\n"
	for _, c := range []struct {
		name   string
		script string // the fake's, or asksOnce when it is empty
		rules  []Rule
		want   []string
	}{
		{"a rule with no prompt", "", []Rule{Typed("", "x")}, []string{"has no prompt"}},
		{"a rule with no reply", "", []Rule{{Prompt: "A: "}}, []string{`"A: " has no reply`}},
		{"a rule with a negative limit", "", []Rule{{Prompt: "A: ", Reply: failing, Max: -1}}, []string{`"A: "`, "negative limit"}},
		{"a reply that fails ends the run and names its prompt", "", []Rule{{Prompt: "A: ", Reply: failing}}, []string{`"A: "`, "no such passphrase"}},
		{"a prompt that no rule knows fails when the output goes silent and shows what it asked", "", []Rule{Typed("B: ", "x")}, []string{errUnanswered.Error(), `"A:"`}},
		{"a prompt that comes more often than its rule's limit ends the run and names the prompt",
			"for i in 1 2 3 4; do printf 'A: '; read a; done\n", []Rule{{Prompt: "A: ", Reply: func([]byte) (string, error) { return "x", nil }, Max: 2}},
			[]string{`"A: "`, "more than 2 times"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			_, err := fakeTilism(t, cmp.Or(c.script, asksOnce)).Converse(ctx, c.rules)
			for _, w := range c.want {
				if err == nil || !strings.Contains(err.Error(), w) {
					t.Errorf("Converse returned %v, want an error that holds %q", err, w)
				}
			}
		})
	}
}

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

func TestConverseWatchSeesTheOutputAndTypesNothing(t *testing.T) {
	skipWithoutPTY(t)
	const script = `echo "invite: abc"; n=$(timeout --foreground 1 head -c 1 | wc -c); echo "typed $((n)) bytes"
`
	var seen []byte
	watch := Watch("invite: abc\n", func(out []byte) error {
		seen = out
		return nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	res, err := fakeTilism(t, script).Converse(ctx, []Rule{watch})
	switch {
	case err != nil:
		t.Fatalf("Converse returned %v", err)
	case !strings.HasSuffix(string(seen), "invite: abc\n"):
		t.Errorf("the watch saw %q, want the output up to the end of its text", seen)
	case !strings.Contains(string(res.Output), "typed 0 bytes"):
		t.Errorf("the output is %q, want the watch to have typed nothing", res.Output)
	}
}

func TestConverseWatchEndsTheRunWhenItsSeeFails(t *testing.T) {
	skipWithoutPTY(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	watch := Watch("invite:", func([]byte) error { return errors.New("no such invite") })
	_, err := fakeTilism(t, "echo invite: abc; sleep 30\n").Converse(ctx, []Rule{watch})
	if err == nil || !strings.Contains(err.Error(), "no such invite") || !strings.Contains(err.Error(), `"invite:"`) {
		t.Errorf("Converse returned %v, want the error of see, with the watched text", err)
	}
}
