package render

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// MaxTaken is the most bytes that [TakenFile] holds: the grants document's 256 agents, each a name of at most 32 bytes
// and a newline.
const MaxTaken = 256 * 33

// takenFile is the content of [TakenFile]: the agents of g that revoked takes, 1 name a line in name order. It is
// judged under g and not under the renderer's document, because [bundle.Revoked.Subtract] removes the keys that
// [bundle.Revoked.Taken] looks for.
func takenFile(g bundle.Grants, revoked bundle.Revoked) string {
	taken := revoked.Taken(g)
	var b strings.Builder
	for e := range g.Agents.All() { // in name order, which ParseTaken holds the file to
		if taken(e.Name) {
			b.WriteString(e.Name + "\n")
		}
	}
	return b.String()
}

// ParseTaken is the agents that a [TakenFile] names. It refuses a file over [MaxTaken], a last line with no newline, a
// name outside names.ValidAccount, and names that are out of order or repeated. A reader must read with a limit of at
// least MaxTaken+1 bytes, so that a cut file is refused and never taken for a shorter list.
func ParseTaken(raw []byte) ([]string, error) {
	if len(raw) > MaxTaken {
		return nil, fmt.Errorf("render: the taken file is over %d bytes", MaxTaken)
	}
	if len(raw) == 0 {
		return nil, nil
	}
	body, ok := bytes.CutSuffix(raw, []byte("\n"))
	if !ok {
		return nil, errors.New("render: the taken file's last line has no newline")
	}
	var out []string
	for name := range strings.SplitSeq(string(body), "\n") {
		switch {
		case !names.ValidAccount(name):
			return nil, fmt.Errorf("render: %q in the taken file is not an agent name", name)
		case len(out) > 0 && name <= out[len(out)-1]:
			return nil, fmt.Errorf("render: %q in the taken file is repeated or out of order", name)
		}
		out = append(out, name)
	}
	return out, nil
}
