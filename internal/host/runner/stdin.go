package runner

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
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

// oneShotStdinMax is the most standard input that a confined one-shot of each verb is given; the verbs that read none are
// not in it.
var oneShotStdinMax = map[string]int{"enroll": OneShotStdinMax, "receive": ReceiveStdinMax, "write-delegate-config": DelegateConfigStdinMax,
	"anchor-policy": PolicyAnchorStdinMax}

func OneShotReadsStdin(verb string) bool {
	_, ok := oneShotStdinMax[verb]
	return ok
}

// oneShotStdin permits standard input only for the verbs that read it (oneShotStdinMax), and at most that verb's cap of
// it. It reads 1 byte more than the cap, so that an endless reader is refused and not buffered.
func oneShotStdin(args []string, in io.Reader) (io.Reader, error) {
	// The verb is the word after the binary, which follows the first `--`; a property's value is never a bare `--`
	// (oneShotProp).
	sep := slices.Index(args, "--")
	if sep < 0 || sep+2 >= len(args) || !OneShotReadsStdin(args[sep+2]) {
		return nil, fmt.Errorf("%w: only a one-shot of a verb that takes input (enroll, receive, write-delegate-config, anchor-policy) reads standard input", ErrBadStdin)
	}
	verb := args[sep+2]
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
