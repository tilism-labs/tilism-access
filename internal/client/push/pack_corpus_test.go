package push

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/testvectors"
)

func TestNextPushWritesTheAcceptCasesOfThePushCorpus(t *testing.T) {
	cases, err := testvectors.LoadPush()
	if err != nil {
		t.Fatal(err)
	}
	packed := 0
	for _, c := range cases {
		lines := bytes.SplitAfter(c.Raw(), []byte{'\n'})
		var chain held.Chain
		whole := c.Want == testvectors.Accept
		for i, outcome := range c.Lines.All() {
			line := bytes.TrimSuffix(lines[i], []byte{'\n'})
			switch outcome.Kind {
			case testvectors.KindRevocation:
				chain.Records = append(chain.Records, held.Record{ID: fmt.Sprintf("sha256:%064x", i), TS: uint64(len(chain.Records)), Line: line})
			case testvectors.KindGrants:
				chain.Grants = append(chain.Grants, held.Document{Version: uint64(len(chain.Grants)) + 1, Hash: fmt.Sprintf("sha256:%064x", i+1), Line: line})
			default:
				whole = false
			}
		}
		if !whole {
			continue
		}
		packed++
		if got, err := nextPush(chain); err != nil || !bytes.Equal(got.stdin, c.Raw()) {
			t.Errorf("%s: nextPush wrote %d bytes and %v; want the case's %d bytes", c.ID, len(got.stdin), err, len(c.Raw()))
		}
	}
	if packed == 0 {
		t.Error("no accept case of the push corpus was packed")
	}
}
