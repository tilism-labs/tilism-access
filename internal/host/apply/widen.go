package apply

import (
	"bytes"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/host/render"
)

// widenLive is the live path that both renders of widens use, so that the drop-in, which names it, compares as equal.
const widenLive = "/live"

// widens is whether publishing next in place of prev gives anything that prev does not, comparing what sshd reads so that
// a change it does not know of counts as a widening. [render.TakenFile] is read inverted like the KRL: an agent that prev
// took and next does not widens.
func widens(prev, next render.Input) (bool, error) {
	prev.Live, next.Live = widenLive, widenLive
	was, err := render.Render(prev)
	if err != nil {
		return false, err
	}
	now, err := render.Render(next)
	if err != nil {
		return false, err
	}
	for path, f := range now.Files {
		if path == render.TakenFile {
			continue
		}
		old, ok := was.Files[path]
		if !ok || !within(f.Data, old.Data) {
			return true, nil
		}
	}
	if !within(was.Files[render.TakenFile].Data, now.Files[render.TakenFile].Data) {
		return true, nil
	}
	for _, pass := range was.KRL.Passes {
		i := slices.IndexFunc(now.KRL.Passes, func(p render.KRLPass) bool { return bytes.Equal(p.CA, pass.CA) })
		if i < 0 || !within(pass.Spec, now.KRL.Passes[i].Spec) {
			return true, nil
		}
	}
	return false, nil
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
