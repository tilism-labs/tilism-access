package runner

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"golang.org/x/term"
)

// A stdinPin judges what a caller gives a program on its standard input and returns what the child is given instead. For
// a pin that reads the input, that is a fresh reader of the judged bytes, so a reader that answers differently the second
// time never reaches root's child.
type stdinPin func(args []string, in io.Reader) (io.Reader, error)

// fixedStdin permits exactly want. It reads at most 1 byte more than want, so that an endless reader is refused and not
// buffered.
func fixedStdin(want string) stdinPin {
	return func(_ []string, in io.Reader) (io.Reader, error) {
		got, err := io.ReadAll(io.LimitReader(in, int64(len(want))+1))
		if err != nil || string(got) != want {
			return nil, fmt.Errorf("%w: it is not the %d bytes that the program is pinned to", ErrBadStdin, len(want))
		}
		return strings.NewReader(want), nil
	}
}

// OneShotStdinMax is the most standard input that an enroll one-shot is given, the size of the anchor. internal/host/cmd
// holds it equal to hostanchor.MaxSize.
const OneShotStdinMax = 64 << 10

// ReceiveStdinMax is the most standard input that a receive one-shot is given, the size of the largest push.
// internal/host/cmd holds it equal to wire.MaxPush, which this package cannot import.
const ReceiveStdinMax = 8<<20 + 512<<10 + 16

// DelegateConfigStdinMax is the most standard input that a write-delegate-config one-shot is given, the size of the largest
// delegate.json. internal/host/cmd holds it equal to delegatecheck.MaxConfig.
const DelegateConfigStdinMax = 64 << 10

// PolicyAnchorStdinMax is the most standard input that an anchor-policy one-shot is given, the size of the largest policy anchor.
// internal/host/cmd holds it equal to hostanchor.MaxPolicyAnchor.
const PolicyAnchorStdinMax = 33 << 10

// CAStartStdinMax is the most standard input that tlmaccess-ca --start is given, the size of the largest spec that it reads.
// internal/host/cmd holds it equal to cahost.MaxSpec, which this package cannot import.
const CAStartStdinMax = 64 << 10

// caStartStdin permits at most [CAStartStdinMax] bytes of standard input to tlmaccess-ca --start, and none to its other modes.
// It reads 1 byte more than the cap, so that an endless reader is refused and not buffered.
func caStartStdin(args []string, in io.Reader) (io.Reader, error) {
	if !slices.Equal(args, []string{"--start"}) {
		return nil, fmt.Errorf("%w: only tlmaccess-ca --start reads standard input", ErrBadStdin)
	}
	got, err := io.ReadAll(io.LimitReader(in, CAStartStdinMax+1))
	if err != nil || len(got) > CAStartStdinMax {
		return nil, fmt.Errorf("%w: it is longer than the %d bytes that tlmaccess-ca --start may have", ErrBadStdin, CAStartStdinMax)
	}
	return bytes.NewReader(got), nil
}

// oneShotStdinMax is the most standard input that a confined one-shot of each verb is given; the verbs that read none are
// not in it.
var oneShotStdinMax = map[string]int{"enroll": OneShotStdinMax, "receive": ReceiveStdinMax, "write-delegate-config": DelegateConfigStdinMax,
	"anchor-policy": PolicyAnchorStdinMax}

func OneShotReadsStdin(verb string) bool {
	_, ok := oneShotStdinMax[verb]
	return ok
}

// oneShotVerb is the word after the binary that follows the `--` ending the properties, and "" when there is none. A
// property's value is never a bare `--` (oneShotProp), so the first one is the separator.
func oneShotVerb(args []string) string {
	sep := slices.Index(args, "--")
	if sep < 0 || sep+2 >= len(args) {
		return ""
	}
	return args[sep+2]
}

// OneShotOnTerminal is whether a one-shot's argv is the terminal form, which only join has: systemd-run --pty in the place
// of --pipe, so that root reads join's code and answers its question there.
func OneShotOnTerminal(args []string) bool { return len(args) > 0 && args[0] == "--pty" }

// terminalStdin permits a terminal and nothing else, passed on as it is, since root types into it while the child runs.
func terminalStdin(in io.Reader) (io.Reader, error) {
	f, ok := in.(*os.File)
	if !ok || !isTTY(f) {
		return nil, fmt.Errorf("%w: a one-shot on a terminal reads a terminal, not %T", ErrBadStdin, in)
	}
	return in, nil
}

// isTTY is whether f answers the ioctl that reads a terminal's settings (TCGETS, and TIOCGETA on FreeBSD). That is narrower
// than tty.IsTerminal, which takes every character device but /dev/null.
func isTTY(f *os.File) bool {
	rc, err := f.SyscallConn()
	if err != nil {
		return false
	}
	is := false
	if err := rc.Control(func(fd uintptr) { is = term.IsTerminal(int(fd)) }); err != nil {
		return false
	}
	return is
}

// oneShotStdin permits standard input only for the verbs that read it (oneShotStdinMax), at most that verb's cap of it,
// and a terminal to a one-shot of the terminal form. It reads 1 byte more than the cap, so that an endless reader is
// refused and not buffered.
func oneShotStdin(args []string, in io.Reader) (io.Reader, error) {
	verb := oneShotVerb(args)
	if OneShotOnTerminal(args) {
		return terminalStdin(in)
	}
	if !OneShotReadsStdin(verb) {
		return nil, fmt.Errorf("%w: only a one-shot of a verb that takes input (enroll, receive, write-delegate-config, anchor-policy) reads standard input", ErrBadStdin)
	}
	limit := oneShotStdinMax[verb]
	got, err := io.ReadAll(io.LimitReader(in, int64(limit)+1))
	if err != nil || len(got) > limit {
		return nil, fmt.Errorf("%w: it is longer than the %d bytes that %s may have", ErrBadStdin, limit, verb)
	}
	return bytes.NewReader(got), nil
}

// connectionStdin permits only an AF_UNIX stream socket as the connection of `sshd -i`, and nothing for `-t` or `-T`.
// sshd serves a real session on any socket it is given, so a TCP socket, a pipe or a file must not reach it.
func connectionStdin(args []string, in io.Reader) (io.Reader, error) {
	if len(args) == 0 || args[0] != "-i" {
		return nil, fmt.Errorf("%w: only sshd -i reads a connection", ErrBadStdin)
	}
	f, ok := in.(*os.File)
	if !ok || !isUnixStream(f) {
		return nil, fmt.Errorf("%w: it is %T, not an AF_UNIX stream socket", ErrBadStdin, in)
	}
	return in, nil
}

// checkStdin is the reader that name's child is given for in, and an error wrapping ErrBadStdin when name's pin refuses
// in, or when it has no pin and in is not nil.
func checkStdin(name string, args []string, in io.Reader) (io.Reader, error) {
	if in == nil {
		return nil, nil
	}
	pin := stdinPins[name]
	if pin == nil {
		return nil, fmt.Errorf("%w: %s reads none", ErrBadStdin, name)
	}
	out, err := pin(args, in)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// CheckStdin is checkStdin for fakes that stand in for Host, so that a test cannot pass with a standard input that
// production refuses.
func CheckStdin(name string, args []string, in io.Reader) (io.Reader, error) {
	return checkStdin(name, args, in)
}
