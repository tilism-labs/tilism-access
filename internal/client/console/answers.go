package console

import (
	"bufio"
	"context"
	"io"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

// maxQueued is how many answers a reader that reads ahead holds before a question takes them. More lines than questions are
// the app's mistake, so a reader with a full queue waits, and sees the end of its input only once a question takes a line.
const maxQueued = 8

// Answers is the owner's answers to a [Prompter]'s questions, 1 line each, read by [localstate.ReadCodeInput], which keeps at most 64
// bytes of a line and returns a longer one empty. The end of the input is [ErrCancelled] at the question that waits for it.
type Answers struct {
	lines  chan []byte
	demand chan struct{}
	asked  bool
}

// StreamAnswers reads r ahead, in the background, for `tilism console --json`, and returns its answers and a ctx that ends
// when r does, at its end or an error, or when the returned func is called. The app closes stdin to end a run, so the end of
// r has to be seen while no question waits.
func StreamAnswers(ctx context.Context, r io.Reader) (context.Context, *Answers, func()) {
	ctx, cancel := context.WithCancel(ctx)
	a := &Answers{lines: make(chan []byte, maxQueued)}
	go a.read(r, cancel)
	return ctx, a, cancel
}

// TypedAnswers reads r only while a question waits, so that nothing typed for another reader of the terminal, such as a key's
// passphrase, is taken as an answer.
func TypedAnswers(r io.Reader) *Answers {
	a := &Answers{lines: make(chan []byte), demand: make(chan struct{}, 1)}
	go a.read(r, func() {})
	return a
}

func (a *Answers) read(r io.Reader, end func()) {
	in := bufio.NewReader(r)
	for {
		if a.demand != nil {
			<-a.demand
		}
		line, err := localstate.ReadCodeInput(in)
		if err != nil {
			close(a.lines)
			end()
			return
		}
		a.lines <- line
	}
}

// next is the next answer, or [ErrCancelled] at the end of the input, or ctx's error once ctx ends. A line demanded for a
// question that ctx ended is kept for the next question, and is never read twice.
func (a *Answers) next(ctx context.Context) ([]byte, error) {
	if a.demand != nil && !a.asked {
		select {
		case a.demand <- struct{}{}:
		default:
		}
		a.asked = true
	}
	select {
	case line, ok := <-a.lines:
		a.asked = false
		if !ok {
			return nil, ErrCancelled
		}
		return line, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
