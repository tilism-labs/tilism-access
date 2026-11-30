package apply

import (
	"bytes"
	"crypto/sha256"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/host/krl"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// widenLive is the live path that both renders of widens use, so that the drop-in, which names it, compares as equal.
const widenLive = "/live"

// widenRender renders in with only the files and the KRL that widens reads. A render that kept the KRL's checks would
// keep in's revoked set alive beside the other render and input.
func widenRender(in render.Input) (render.Output, error) {
	in.Live = widenLive
	out, err := render.Render(in)
	return render.Output{Files: out.Files, KRL: out.KRL}, err
}

// widens is whether publishing now in place of was gives anything that was does not, comparing what sshd reads so that an
// unknown change counts as a widening, with [render.TakenFile] read inverted like the KRL. On a strict host the KRL is
// compared only under the CAs that next holds, since no certificate of a dropped CA can log in.
func widens(was, now render.Output, next bundle.Grants, strict bool) bool {
	for path, f := range now.Files {
		if path == render.TakenFile {
			continue
		}
		old, ok := was.Files[path]
		if !ok || !within(f.Data, old.Data) {
			return true
		}
	}
	if !within(was.Files[render.TakenFile].Data, now.Files[render.TakenFile].Data) {
		return true
	}
	lifts := was.KRL
	if strict {
		trusted := bundle.KeysByFingerprint(next)
		lifts.CAs = slices.DeleteFunc(slices.Clone(was.KRL.CAs), func(ca krl.CA) bool {
			_, held := trusted[sha256.Sum256(ca.Key.Marshal())]
			return !held
		})
	}
	return !now.KRL.Holds(lifts)
}

// within is whether every line of b is a line of of, a keys line taken 1 principal at a time.
func within(b, of []byte) bool {
	have := map[string]bool{}
	for l := range bytes.SplitSeq(of, []byte("\n")) {
		for _, a := range atoms(l) {
			have[a] = true
		}
	}
	for l := range bytes.SplitSeq(b, []byte("\n")) {
		for _, a := range atoms(l) {
			if !have[a] {
				return false
			}
		}
	}
	return true
}

// principalsOpt opens the principals option of a keys line. The principal grammar has neither a comma nor a quote, so
// the option ends at the next quote.
var principalsOpt = []byte(`principals="`)

// atoms is the line as 1 line for each principal it names, so that a line that loses a principal reads as narrower and
// not as a new line. A line with no principals option is itself.
func atoms(line []byte) []string {
	before, rest, ok := bytes.Cut(line, principalsOpt)
	if !ok {
		return []string{string(line)}
	}
	list, after, ok := bytes.Cut(rest, []byte(`"`))
	if !ok {
		return []string{string(line)}
	}
	var out []string
	for p := range bytes.SplitSeq(list, []byte(",")) {
		out = append(out, string(before)+string(principalsOpt)+string(p)+`"`+string(after))
	}
	return out
}
