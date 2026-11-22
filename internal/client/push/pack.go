package push

import (
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

type onePush struct {
	stdin   []byte
	records int
	grants  int
}

type parentAndVersion struct {
	previous string
	version  uint64
}

// nextPush packs the first push of c: every record first, so that no document holds a revocation back, then the documents
// oldest first, up to [wire.MaxFiles] and [wire.MaxPush]. A document with the parent and version of 1 already in the push
// starts the next push. The push is read back with [wire.ParsePush], and any refusal is an error that sends nothing.
func nextPush(c held.Chain) (onePush, error) {
	var p onePush
	lines := 0
	fits := func(line []byte) bool {
		if lines == wire.MaxFiles || (lines > 0 && len(p.stdin)+len(line)+1 > wire.MaxPush) {
			return false
		}
		p.stdin = append(append(p.stdin, line...), '\n')
		lines++
		return true
	}
	for _, r := range c.Records {
		if !fits(r.Line) {
			break
		}
		p.records++
	}
	if p.records == len(c.Records) {
		seen := map[parentAndVersion]bool{}
		for _, d := range c.Grants {
			step := parentAndVersion{d.Previous, d.Version}
			if seen[step] || !fits(d.Line) {
				break
			}
			seen[step] = true
			p.grants++
		}
	}
	parsed, err := wire.ParsePush(p.stdin)
	if err != nil {
		return onePush{}, fmt.Errorf("push: the host would refuse the push whole: %w", err)
	}
	if len(parsed.Lines) > 0 {
		return onePush{}, fmt.Errorf("push: the host would refuse line %d of the push: %w", parsed.Lines[0].Line, parsed.Lines[0].Why)
	}
	return p, nil
}

// afterApplied is the documents of rest above the version of the held document whose hash is applied. An applied that is
// empty or is the hash of no held document leaves rest as it is, so the host's word never makes a device send less.
func afterApplied(rest, all []held.Document, applied string) []held.Document {
	i := slices.IndexFunc(all, func(d held.Document) bool { return d.Hash == applied })
	if i < 0 {
		return rest
	}
	return slices.DeleteFunc(slices.Clone(rest), func(d held.Document) bool { return d.Version <= all[i].Version })
}
