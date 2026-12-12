package helper

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func FuzzAnswerNeverPanics(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join(goldens, "*", "*.json"))
	var calls []json.RawMessage
	for _, path := range files {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a golden that the glob above found under testvectors/describe
		var g golden
		var req request
		if err != nil || json.Unmarshal(raw, &g) != nil || json.Unmarshal(g.Request, &req) != nil {
			f.Fatalf("%s: not a golden: %v", path, err)
		}
		if !testing.Short() || len(calls)%64 == 0 {
			f.Add(uint16(len(calls)), req.Stdin) //nolint:gosec // G115: fewer than 65,536 goldens
		}
		calls = append(calls, g.Request)
	}
	f.Fuzz(func(t *testing.T, which uint16, stdin []byte) {
		var req map[string]any
		_ = json.Unmarshal(calls[int(which)%len(calls)], &req)
		req["stdin"] = stdin
		raw, _ := json.Marshal(req)
		Answer(raw, func([]byte, []byte, string, string) int { return 0 })
	})
}

func FuzzPolicyChangeNamesEveryDifferingGrantHostAndRole(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join(goldens, "*", "*.json"))
	var docs [][]byte
	for _, path := range files {
		raw, _ := os.ReadFile(path) //nolint:gosec // G304: a golden that the glob above found under testvectors/describe
		var g struct{ Request request }
		if json.Unmarshal(raw, &g) == nil && g.Request.Policy != nil && !slices.ContainsFunc(docs, func(d []byte) bool { return string(d) == string(g.Request.Policy.Document) }) {
			docs = append(docs, g.Request.Policy.Document)
		}
	}
	if len(docs) == 0 {
		f.Fatalf("no golden under %s holds a stored policy", goldens)
	}
	for i := range docs {
		f.Add(docs[i], docs[(i+1)%len(docs)])
	}
	f.Fuzz(func(t *testing.T, was, now []byte) {
		w, errW := policydoc.ParseDraft(was)
		n, errN := policydoc.ParseDraft(now)
		if errW != nil || errN != nil {
			return
		}
		o, d := w.DraftDoc(), n.DraftDoc()
		p := policyChange(&o, d)
		items := func(d policydoc.Doc) map[string][]string {
			m := map[string][]string{}
			for _, g := range d.Grants.All() {
				on := strings.ReplaceAll(g.On, "*", "every server")
				m[fmt.Sprintf("%#v", g)] = []string{"grant", "who " + g.Who, "as " + g.As, on}
			}
			for e := range d.Hosts.All() {
				m[fmt.Sprintf("%#v", e)] = []string{"host", e.Name}
			}
			for e := range d.Roles.All() {
				m[fmt.Sprintf("%#v", e)] = []string{"role", e.Name}
			}
			return m
		}
		a, b := items(o), items(d)
		for _, pair := range [][2]map[string][]string{{a, b}, {b, a}} {
			for k, words := range pair[0] {
				named := slices.ContainsFunc(p.details, func(r detail) bool {
					return !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(r.Label+": "+r.Value, w) })
				})
				if _, same := pair[1][k]; !same && !named {
					t.Errorf("%s differs, and no Details row names it: %q", k, p.details)
				}
			}
		}
	})
}
