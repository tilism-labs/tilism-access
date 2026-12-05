package localstate

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// maxCodeLine is the most bytes of a typed line that are kept. A pairing code is 8 characters, or 9 with its hyphen, and the
// sign-up's code is 43, so a longer line is a typo, which is not counted.
const maxCodeLine = 64

// ErrNoCode is input that ends before any text, so that no code was given. It holds no byte of the input.
var ErrNoCode = errors.New("no pairing code was typed, so nothing was approved")

// CodeFlags are the names of a command's 2 flags that give a run its code: Stdin for a run outside a call into the app, which
// has a stdin, and File for a call, which has none.
type CodeFlags struct{ Stdin, File string }

// AppCodeFlags are the code flags of the forms that finish a browser session of the app's.
var AppCodeFlags = CodeFlags{Stdin: "app-code-stdin", File: "app-code-file"}

// Check judges the code flags against the setting before a command opens anything: the Stdin flag in a call into the app
// and the File flag outside one are refused, each with a line that names the flag of the setting. It holds neither flag
// to being given.
func (f CodeFlags) Check(stdin, file, inCall bool) error {
	switch {
	case stdin && inCall:
		return fmt.Errorf("--%s is for a run that has a stdin, and a call into the app has none. Pass the code with --%s", f.Stdin, f.File)
	case file && !inCall:
		return fmt.Errorf("--%s is for a call into the app, which has no stdin. A run outside one passes the code with --%s", f.File, f.Stdin)
	}
	return nil
}

// ReadCodeInput reads the 1 line that the owner typed as a code, without its line ending. A line over [maxCodeLine] bytes is
// read to its end and returned empty, so its rest is never read as the next answer, and no error holds a byte of what was
// read, because the line may be a code.
func ReadCodeInput(r io.Reader) ([]byte, error) {
	in, ok := r.(io.ByteReader)
	if !ok {
		in = bufio.NewReader(r)
	}
	var line []byte
	read, long := 0, false
	for {
		b, err := in.ReadByte()
		if err != nil {
			if read == 0 {
				return nil, ErrNoCode
			}
			break
		}
		read++
		if b == '\n' {
			break
		}
		if len(line) == maxCodeLine {
			long = true
			continue
		}
		line = append(line, b)
	}
	if long {
		return nil, nil
	}
	return bytes.TrimSuffix(line, []byte{'\r'}), nil
}

// ReadOwnerInput applies read to stdin when fromStdin is set, and otherwise to path opened by [OpenPrivateFile], which
// refuses a link and any file but a private regular file of this user's. No error repeats a byte of what was read.
func ReadOwnerInput(stdin io.Reader, fromStdin bool, path, what, undone string, read func(io.Reader) ([]byte, error)) ([]byte, error) {
	if fromStdin {
		return read(stdin)
	}
	f, err := OpenPrivateFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s can't be read, so %s: %w", what, undone, err)
	}
	defer func() { _ = f.Close() }()
	return read(f)
}
