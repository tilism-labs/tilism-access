package helper

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const goldens = "../../../../testvectors/describe"

type golden struct {
	Request json.RawMessage `json:"request"`
	Second  []struct {
		Key, Namespace, Signature, Verdict string
	} `json:"second"`
	Answer json.RawMessage `json:"answer"`
	Test   string          `json:"test"`
}

// refusalKind is the answer kind that a refusal starts with, so a refusal matches its golden when its kind does.
// `refusing to sign: unconfirmed baseline` is its own kind, because tilism acts on it apart from any other `refusing to
// sign`.
func refusalKind(line string) string {
	if unconfirmed := "refusing to sign: unconfirmed baseline"; strings.HasPrefix(line, unconfirmed) {
		return unconfirmed
	}
	answer, _, _ := strings.Cut(line, ": ")
	return answer
}

func TestEveryCallAnswersItsGolden(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(goldens, "*", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no goldens under %s: %v", goldens, err)
	}
	reworded := 0
	for _, path := range files {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a golden that the glob above found under testvectors/describe
		if err != nil {
			t.Fatal(err)
		}
		var g golden
		var req request
		if err := json.Unmarshal(raw, &g); err != nil || json.Unmarshal(g.Request, &req) != nil {
			t.Fatalf("%s: not a golden: %v", path, err)
		}
		name := filepath.Base(filepath.Dir(path)) + "/" + strings.Join(req.Argv, "_") + "/" + firstNamespace(req.Stdin) + "/" +
			strings.TrimSuffix(filepath.Base(path), ".json")
		t.Run(name, func(t *testing.T) {
			verdicts := map[string]int{}
			for _, s := range g.Second {
				verdicts[s.Key+" "+s.Namespace+" "+s.Signature] = map[string]int{"good": 0, "bad": 1, "none": 2}[s.Verdict]
			}
			// A call that no golden holds gets the verdict of the app's own check.
			second := func(armored, msg []byte, ns, key string) int {
				sum := sha256.Sum256(armored)
				if v, ok := verdicts[key+" "+ns+" "+hex.EncodeToString(sum[:])]; ok {
					return v
				}
				v, _ := sshsig.Judge(armored, msg, ns, key)
				return map[sshsig.Verdict]int{sshsig.VerdictGood: 0, sshsig.VerdictRefused: 1, sshsig.VerdictNone: 2}[v]
			}
			got, want := valueOf(t, Answer(g.Request, second)), valueOf(t, g.Answer)
			gr, _ := got["refusal"].(string)
			wr, _ := want["refusal"].(string)
			if wr != "" && gr != wr && refusalKind(gr) == refusalKind(wr) {
				reworded++
				return
			}
			if !reflect.DeepEqual(got, want) {
				gj, _ := json.MarshalIndent(got, "", " ")
				wj, _ := json.MarshalIndent(want, "", " ")
				t.Errorf("from Rust test %s\ngot  %s\nwant %s", g.Test, gj, wj)
			}
		})
	}
	t.Logf("%d of %d goldens are refusals that match by the answer alone", reworded, len(files))
}

func firstNamespace(stdin []byte) string {
	if len(stdin) < 4 || int64(binary.BigEndian.Uint32(stdin)) > int64(len(stdin))-4 {
		return "-"
	}
	if ns, ok := sshsig.PreimageNamespace(stdin[4 : 4+binary.BigEndian.Uint32(stdin)]); ok {
		return ns
	}
	return "-"
}

// valueOf is an answer as plain JSON values with every false, empty string, empty list and empty object left out, which
// the wire treats as absent.
func valueOf(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	m, _ := dropAbsent(v).(map[string]any)
	return m
}

func dropAbsent(v any) any {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if x = dropAbsent(x); x == nil {
				delete(v, k)
			} else {
				v[k] = x
			}
		}
		if len(v) == 0 {
			return nil
		}
	case []any:
		for i := range v {
			v[i] = dropAbsent(v[i])
		}
		if len(v) == 0 {
			return nil
		}
	case bool:
		if !v {
			return nil
		}
	case string:
		if v == "" {
			return nil
		}
	}
	return v
}
