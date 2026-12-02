package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/tty/ttytest"
)

func testTerminal(t *testing.T) *os.File {
	t.Helper()
	_, slave := ttytest.Open(t)
	return slave
}

func TestAskTakesOnlyALineTypedAfterTheQuestion(t *testing.T) {
	for _, c := range []struct {
		name   string
		before string
		typed  []string
		want   string
		err    error
	}{
		{"a line typed before the question is not its answer", "y\n", []string{"n\n"}, "n", nil},
		{"the rest of a line cut at its cap is not the next answer", "", []string{strings.Repeat("n", maxAnswerLine) + "y\n", "n\n"}, "n", nil},
		{"a question that nobody answers gives up when its context ends", "", []string{""}, "", context.DeadlineExceeded},
		{"a ^D at the start of a line ends the terminal", "", []string{"\x04"}, "", io.EOF},
	} {
		t.Run(c.name, func(t *testing.T) {
			master, slave := ttytest.Open(t)
			screen := watchScreen(master)
			if c.before != "" {
				_, err := master.WriteString(c.before)
				must(t, err)
				must(t, screen.waitFor(strings.TrimSuffix(c.before, "\n"), 1))
			}
			term := newTTYTerminal(slave)
			var line string
			var err error
			for i, typed := range c.typed {
				wait := 10 * time.Second
				if typed == "" {
					wait = 100 * time.Millisecond
				}
				ctx, cancel := context.WithTimeout(t.Context(), wait)
				go func() {
					if err := screen.waitFor("Q? ", i+1); err != nil {
						t.Error(err)
					} else if typed != "" {
						_, _ = master.WriteString(typed)
					}
				}()
				line, err = term.Ask(ctx, "Q? ")
				cancel()
			}
			if line != c.want || !errors.Is(err, c.err) {
				t.Errorf("Ask = %q, %v; want %q, %v", line, err, c.want, c.err)
			}
		})
	}
}

type screen struct {
	mu   sync.Mutex
	text strings.Builder
	more *sync.Cond
}

func watchScreen(master *os.File) *screen {
	s := &screen{}
	s.more = sync.NewCond(&s.mu)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			s.mu.Lock()
			s.text.Write(buf[:n])
			s.more.Broadcast()
			s.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return s
}

func (s *screen) waitFor(text string, n int) error {
	stop := time.AfterFunc(10*time.Second, func() { s.mu.Lock(); s.more.Broadcast(); s.mu.Unlock() })
	defer stop.Stop()
	deadline := time.Now().Add(10 * time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	for strings.Count(s.text.String(), text) < n {
		if time.Now().After(deadline) {
			return fmt.Errorf("the terminal did not show %q %d times: %q", text, n, s.text.String())
		}
		s.more.Wait()
	}
	return nil
}
