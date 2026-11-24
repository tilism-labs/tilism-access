package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/testvectors"
)

var pushCorpusIDs = []string{
	"accept-16-lines",
	"accept-line-at-cap",
	"accept-line-base64-line-break",
	"accept-line-build-129",
	"accept-line-no-envelope",
	"accept-line-over-cap",
	"accept-line-sync-kind",
	"accept-line-version-2",
	"accept-revocation-then-grants",
	"accept-spec-example",
	"refuse-17-lines",
	"refuse-empty",
	"refuse-no-final-lf",
	"refuse-over-size",
}

var (
	wholeReasons = map[string]string{
		"Size": "bytes, over the", "Empty": "it is empty", "NoFinalLF": "does not end in a line end", "Lines": "lines, over the",
	}
	lineReasons = map[string]string{
		"Version": "v is not 1", "Build": "a build ID of", "Cap": "file may have", "Base64": "line break",
	}
)

func TestParsePushHoldsEachCaseOfThePushCorpus(t *testing.T) {
	cases, err := testvectors.LoadPush()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, c := range cases {
		ids = append(ids, c.ID)
		t.Run(c.ID, func(t *testing.T) {
			p, err := ParsePush(c.Raw())
			if c.Want == testvectors.Refuse {
				phrase, ok := wholeReasons[c.Reason]
				if !ok || !errors.Is(err, ErrPush) || !strings.Contains(err.Error(), phrase) || len(p.Items)+len(p.Lines) != 0 {
					t.Errorf("ParsePush gave %v and %d judged lines; want a push refused whole for %s (%q) and no line judged", err, len(p.Items)+len(p.Lines), c.Reason, phrase)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePush refused the push whole: %v", err)
			}
			items, refused := p.Items, p.Lines
			for i, want := range c.Lines.All() {
				if want.Reason == "" {
					if len(items) == 0 {
						t.Fatalf("line %d: want a line read, and ParsePush read no more", i+1)
					}
					sum := sha256.Sum256(items[0].Object)
					if got := "sha256:" + hex.EncodeToString(sum[:]); string(items[0].Kind) != want.Kind || got != want.Hash {
						t.Errorf("line %d: read as %s of %s; want %s of %s", i+1, items[0].Kind, got, want.Kind, want.Hash)
					}
					items = items[1:]
					continue
				}
				if len(refused) == 0 || refused[0].Line != i+1 || !lineRefusedFor(refused[0].Why, want.Reason) {
					t.Errorf("line %d: refusals left %v; want the line unread for %s", i+1, refused, want.Reason)
					continue
				}
				refused = refused[1:]
			}
			if len(items)+len(refused) != 0 {
				t.Errorf("ParsePush judged %d lines more than the case holds", len(items)+len(refused))
			}
		})
	}
	slices.Sort(ids)
	if !slices.Equal(ids, pushCorpusIDs) {
		t.Errorf("the push family has the ids %v; this test holds it to %v", ids, pushCorpusIDs)
	}
}

// lineRefusedFor is whether why is the refusal of a line that a case says is unread for reason; an unknown reason is no
// match. The kind sync has 2 refusals, because Parse refuses the push body as a malformed sync file before ParsePush sees
// the kind.
func lineRefusedFor(why error, reason string) bool {
	switch reason {
	case "Kind":
		return errors.Is(why, ErrSyncProof) || errors.Is(why, ErrEnvelope)
	case "Canonical":
		return errors.Is(why, canon.ErrNotCanonical)
	}
	phrase, ok := lineReasons[reason]
	return ok && errors.Is(why, ErrEnvelope) && strings.Contains(why.Error(), phrase)
}

// The corpus holds the cap of 8,912,912 bytes from above and this holds it from below, so that a check of >= against
// the cap fails.
func TestParsePushReadsAPushOfExactlyTheByteCap(t *testing.T) {
	cases, err := testvectors.LoadPush()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if c.ID != "refuse-over-size" {
			continue
		}
		first, last, ok := bytes.Cut(bytes.TrimSuffix(c.Raw(), []byte{'\n'}), []byte{'\n'})
		if !ok {
			t.Fatal("refuse-over-size is not 2 lines")
		}
		e, err := Parse(last)
		if err != nil || len(e.Build) < 2 {
			t.Fatalf("the last line of refuse-over-size parses as %v with a build ID of %q", err, e.Build)
		}
		e.Build = e.Build[1:]
		short, err := Encode(e)
		if err != nil {
			t.Fatal(err)
		}
		raw := slices.Concat(first, []byte{'\n'}, short, []byte{'\n'})
		const specCap = 8_912_912
		if p, err := ParsePush(raw); len(raw) != specCap || err != nil || len(p.Items) != 2 {
			t.Errorf("a push of %d bytes (want %d) gave %v and %d items; want it read as 2 lines", len(raw), specCap, err, len(p.Items))
		}
		return
	}
	t.Error("the push corpus has no refuse-over-size")
}
