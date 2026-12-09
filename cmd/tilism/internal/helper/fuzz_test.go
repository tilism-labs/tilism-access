package helper

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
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
		f.Add(uint16(len(calls)), req.Stdin) //nolint:gosec // G115: fewer than 65,536 goldens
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
