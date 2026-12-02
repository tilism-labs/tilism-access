//go:build unix

package cmd

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/tilism-labs/tilism-access/internal/tty"
)

const joinPoll = time.Second

func NewJoinEnv() JoinEnv {
	return JoinEnv{Terminal: openTerminal, TTY: openTTY, Hostname: os.Hostname, Addrs: hostAddrs, Wait: func(ctx context.Context) error {
		t := time.NewTimer(joinPoll)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}}
}

type ttyTerminal struct {
	f *os.File
	r *bufio.Reader
}

// openTTY is the process's controlling terminal, and false when it has none. Join opens /dev/tty and not standard input,
// since standard input may be an installer's script that a download pipes into sudo, while /dev/tty is still root's
// terminal.
func openTTY() (*os.File, bool) {
	f, err := tty.Open()
	if err != nil {
		return nil, false
	}
	if !tty.IsTerminal(f) {
		_ = f.Close()
		return nil, false
	}
	return f, true
}

// openTerminal is the process's controlling terminal, and false when it has none or when a read of it cannot be given a
// deadline, since root's question must close at its time whatever root does.
func openTerminal() (Terminal, bool) {
	f, ok := openTTY()
	if !ok {
		return nil, false
	}
	if f.SetReadDeadline(time.Time{}) != nil {
		_ = f.Close()
		return nil, false
	}
	return newTTYTerminal(f), true
}

func newTTYTerminal(f *os.File) *ttyTerminal {
	return &ttyTerminal{f: f, r: bufio.NewReaderSize(f, maxAnswerLine)}
}

func (t *ttyTerminal) Show(text string) error {
	_, err := io.WriteString(t.f, text)
	return err
}

// Ask discards the terminal's pending input right before it shows the question, so that a line that root typed while the
// join waited, or the rest of a line that an earlier Ask cut at maxAnswerLine, is never the answer.
func (t *ttyTerminal) Ask(ctx context.Context, question string) (string, error) {
	if err := onFD(t.f, discardInput); err != nil {
		return "", err
	}
	t.r.Reset(t.f)
	if err := t.Show(question); err != nil {
		return "", err
	}
	stop := context.AfterFunc(ctx, func() { _ = t.f.SetReadDeadline(time.Now()) })
	defer func() { stop(); _ = t.f.SetReadDeadline(time.Time{}) }()
	line, err := t.r.ReadSlice('\n')
	switch {
	case ctx.Err() != nil:
		return "", ctx.Err()
	case errors.Is(err, bufio.ErrBufferFull):
		return string(line), nil
	case errors.Is(err, io.EOF) && len(line) > 0:
		return string(line), nil
	case err != nil:
		return "", err
	}
	return string(line[:len(line)-1]), nil
}

func (t *ttyTerminal) Close() error { return t.f.Close() }

// onFD runs op on f's descriptor through its raw connection, and not f.Fd, which would take f out of the poller and so
// stop its read deadline.
func onFD(f *os.File, op func(fd int) error) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if err := rc.Control(func(fd uintptr) { opErr = op(int(fd)) }); err != nil {
		return err
	}
	return opErr
}
