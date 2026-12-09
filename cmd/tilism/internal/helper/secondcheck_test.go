package helper

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestAJoinConfirmationIsRefusedUnlessTheSecondCheckAccepts(t *testing.T) {
	raw, err := os.ReadFile(goldens + "/join_confirm/1735a71f187aed63.json")
	var g golden
	if err != nil || json.Unmarshal(raw, &g) != nil {
		t.Fatalf("the golden does not read: %v", err)
	}
	for _, row := range []struct {
		name   string
		second Verifier
		refuse bool
	}{
		{"a check that accepts", func([]byte, []byte, string, string) int { return 0 }, false},
		{"no check", nil, true},
		{"a check that refuses", func([]byte, []byte, string, string) int { return 1 }, true},
		{"a check with no verdict", func([]byte, []byte, string, string) int { return 2 }, true},
	} {
		refusal, _ := valueOf(t, Answer(g.Request, row.second))["refusal"].(string)
		if row.refuse != strings.HasPrefix(refusal, confirmAnswer+": ") {
			t.Errorf("%s: the refusal is %q", row.name, refusal)
		}
	}
}
