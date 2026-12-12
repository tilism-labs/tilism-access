package journey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"
)

// Rule is 1 reply that [Tilism.Converse] types every time its Prompt appears, and Reply gets the output up to the prompt and
// returns the line to type. Max is the most times it answers the prompt in 1 run, and zero is no limit.
type Rule struct {
	Prompt string
	Reply  func(seen []byte) (string, error)
	Max    int

	// silent is a rule that types nothing, not even a line end ([Watch]).
	silent bool
}

func Typed(prompt, reply string) Rule {
	return Rule{Prompt: prompt, Reply: func([]byte) (string, error) { return reply, nil }}
}

// Watch is the rule that types nothing when text appears: [Tilism.Converse] calls see with the output up to the end of text
// and moves on. Set [Tilism].Redact for any rule that sees secret text, because a run's error quotes the end of its output.
func Watch(text string, see func(seen []byte) error) Rule {
	return Rule{Prompt: text, silent: true, Reply: func(seen []byte) (string, error) {
		if see == nil {
			return "", nil
		}
		return "", see(seen)
	}}
}

// Converse runs tlmaccess with args and answers its prompts by rules, as often as each appears, until the process ends. A prompt
// that no rule knows is an error once the output has been silent after it for [promptIdle]. Where 2 prompts start at the same
// place the first rule wins, so a longer prompt goes before its own prefix.
func (t *Tilism) Converse(ctx context.Context, rules []Rule, args ...string) (Result, error) {
	for _, r := range rules {
		switch {
		case r.Prompt == "":
			return Result{}, errors.New("journey: a rule has no prompt to wait for")
		case r.Reply == nil:
			return Result{}, fmt.Errorf("journey: the rule for %q has no reply to type", r.Prompt)
		case r.Max < 0:
			return Result{}, fmt.Errorf("journey: the rule for %q has the negative limit %d", r.Prompt, r.Max)
		}
	}
	asked := make([]int, len(rules))
	return t.drive(ctx, args, func(ctx context.Context, term *terminal) error {
		for {
			if i, seen, ok := term.out.next(rules); ok {
				r := rules[i]
				asked[i]++
				if r.Max > 0 && asked[i] > r.Max {
					return fmt.Errorf("the prompt %q came more than %d times, so it is asked again and again", r.Prompt, r.Max)
				}
				reply, err := r.Reply(seen)
				if err != nil {
					return fmt.Errorf("the reply to %q: %w", r.Prompt, err)
				}
				if !r.silent {
					if err := term.reply(reply); err != nil {
						return err
					}
				}
				continue
			}
			select {
			case <-term.out.poke:
			case <-term.exited:
				return nil
			case <-time.After(term.out.idle):
				if err := term.out.stalled(term.exited); err != nil {
					return err
				}
			case <-ctx.Done():
				return fmt.Errorf("no exit before %w; the output ends %s", ctx.Err(), quoteTail(term.out.bytes(), term.out.redact))
			}
		}
	})
}

// next is the index of the rule whose prompt appears first after the last prompt that was taken, with the output up to the end
// of that prompt, and it moves past the prompt. It reports false when no rule's prompt has appeared.
func (o *output) next(rules []Rule) (i int, seen []byte, ok bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	best, at := -1, 0
	for i, c := range rules {
		if j := bytes.Index(o.buf[o.pos:], []byte(c.Prompt)); j >= 0 && (best < 0 || j < at) {
			best, at = i, j
		}
	}
	if best < 0 {
		return 0, nil, false
	}
	o.pos += at + len(rules[best].Prompt)
	return best, bytes.Clone(o.buf[:o.pos]), true
}
