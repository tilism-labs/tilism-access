//go:build unix

package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

// errJoinCodeOutOnTerminal is a confined join with both a terminal and --code-out. Its child runs on a pseudo-terminal of
// its own, whose output reaches only root's terminal, so this process could not fill the code file.
var errJoinCodeOutOnTerminal = errors.New("on a terminal the code shows there; run the join without --code-out, or from no terminal")

type joinShot struct {
	args  []string
	term  *os.File
	codes *codeFile
}

func (s joinShot) close() error {
	var errs []error
	if s.term != nil {
		errs = append(errs, s.term.Close())
	}
	if s.codes != nil {
		errs = append(errs, s.codes.close())
	}
	return errors.Join(errs...)
}

// prepareJoinShot is the parent's part of a confined join. A join with neither a terminal nor --code-out is
// [errJoinNoTerminal], one without a terminal or --expect-account is [errJoinNoExpect], and one with both a terminal and
// --code-out is [errJoinCodeOutOnTerminal], before anything runs. The caller closes the shot.
func prepareJoinShot(e Env, args []string) (joinShot, error) {
	o, err := parseJoinFlags(args)
	if err != nil {
		return joinShot{}, err
	}
	term, onTerminal := e.Join.TTY()
	if onTerminal && o.codeOut != "" {
		return joinShot{}, errors.Join(errJoinCodeOutOnTerminal, term.Close())
	}
	if err := o.readers(onTerminal); err != nil {
		return joinShot{}, err
	}
	var shot joinShot
	if onTerminal {
		shot.term = term
	} else {
		if shot.codes, err = createCodeFile(e, o.codeOut); err != nil {
			return joinShot{}, err
		}
		o.codeOut, o.codeStdout = "", true
	}
	if len(o.selfAddrs) == 0 {
		if found, err := e.Join.Addrs(); err == nil {
			o.selfAddrs = offerAddrs(found)
		}
	}
	shot.args = o.args()
	return shot, nil
}

// codeFile is the --code-out file, which holds the code that the join shows now while the join runs. The process that
// created it removes it when the join ends.
type codeFile struct {
	f    *os.File
	path string
	run  Runner
}

// createCodeFile creates path as a new file of root's in a directory that only root can write, and refuses whatever is
// already there, so that no other user can read the code or have made the file that root's reader trusts.
func createCodeFile(e Env, path string) (*codeFile, error) {
	f, err := e.Run.CreateFile(path, codeOutMode)
	if err != nil {
		return nil, fmt.Errorf("--code-out: %w", err)
	}
	return &codeFile{f: f, path: path, run: e.Run}, nil
}

// close removes the file whatever the join's outcome, since a join run again at the same path would otherwise be refused.
// The removal is safe because the file was made with O_EXCL, so what is at path is the file that this process made.
func (c *codeFile) close() error {
	closeErr := c.f.Close()
	err := c.run.Remove(c.path)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return errors.Join(closeErr, err)
}

// writeCode replaces the file's code with shown, and syncs it, so that a reader finds the code of now and not of a code
// that has ended.
func (c *codeFile) writeCode(shown string) error {
	if err := c.f.Truncate(0); err != nil {
		return err
	}
	if _, err := c.f.WriteAt([]byte(shown+"\n"), 0); err != nil {
		return err
	}
	return c.f.Sync()
}

type codeSink interface{ writeCode(shown string) error }

type stdoutCodes struct{ w io.Writer }

func (s stdoutCodes) writeCode(shown string) error {
	_, err := io.WriteString(s.w, shown+"\n")
	return err
}

// maxRelayLine is the longest line that the relay holds while it waits for the line's end. A code is 14 bytes, so a longer
// line is passed on unread.
const maxRelayLine = 4 << 10

// codeRelay is the confined child's standard output as the parent reads it: each line that is a code goes to the code
// file, and every other line, the verb's JSON answer, to out.
type codeRelay struct {
	codes *codeFile
	out   io.Writer
	line  []byte
}

func (r *codeRelay) Write(p []byte) (int, error) {
	for rest := p; len(rest) > 0; {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			r.line = append(r.line, rest...)
			if len(r.line) > maxRelayLine {
				return len(p), r.flush()
			}
			break
		}
		r.line = append(r.line, rest[:i+1]...)
		rest = rest[i+1:]
		if err := r.endLine(); err != nil {
			return len(p) - len(rest), err
		}
	}
	return len(p), nil
}

func (r *codeRelay) endLine() error {
	line := r.line
	r.line = nil
	if shown := string(bytes.TrimSuffix(line, []byte("\n"))); isShownCode(shown) {
		return r.codes.writeCode(shown)
	}
	_, err := r.out.Write(line)
	return err
}

func (r *codeRelay) flush() error {
	if len(r.line) == 0 {
		return nil
	}
	_, err := r.out.Write(r.line)
	r.line = nil
	return err
}

func isShownCode(s string) bool {
	return len(s) == 14 && s[4] == '-' && s[9] == '-' && agentdoc.InCodeAlphabet(s[:4]+s[5:9]+s[10:])
}
