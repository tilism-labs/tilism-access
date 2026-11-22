package difffuzz

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

type Rust struct {
	Path string
}

// Verdict starts the entry with kind, writes doc to its stdin and reads its 1 line. A start that fails, an exit status
// other than 0 and output that is not a verdict are errors, so that a decoder crash is reported as a finding and never
// as an agreement.
func (r Rust) Verdict(ctx context.Context, kind Kind, doc []byte) (Verdict, error) {
	cmd := exec.CommandContext(ctx, r.Path, string(kind)) //nolint:gosec // G204: the binary is the one make difffuzz built, and kind is one of the constants of this package
	cmd.Stdin = bytes.NewReader(doc)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return Verdict{}, fmt.Errorf("difffuzz: the Rust entry failed on a %s document of %d bytes: %w: %s", kind, len(doc), err, strings.TrimSpace(stderr.String()))
	}
	return parseVerdict(stdout.String())
}
