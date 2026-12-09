package helper

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/texts"
)

func TestEveryEscapeAndFillOfTheSharedVectorsGivesItsText(t *testing.T) {
	raw, err := os.ReadFile("../../../../testvectors/strings/escapes.json")
	var file struct {
		Escapes []struct {
			ID, Input, Want string
			Values          map[string]string
			Lists           map[string][]string
		}
	}
	if err != nil || json.Unmarshal(raw, &file) != nil {
		t.Fatalf("the shared escape vectors do not read: %v", err)
	}
	templates, err := texts.Templates()
	if err != nil {
		t.Fatal(err)
	}
	text := func(h string) string {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	lists := 0
	for _, c := range file.Escapes {
		if c.ID == "" {
			if got := escape(text(c.Input)); got != c.Want {
				t.Errorf("the escape of %q is %q, want %q", text(c.Input), got, c.Want)
			}
			continue
		}
		var slots []string
		for name, v := range c.Values {
			slots = append(slots, "{"+name+"}", escape(text(v)))
		}
		for name, items := range c.Lists {
			var shown []string
			for _, item := range items {
				shown = append(shown, escape(text(item)))
			}
			slots = append(slots, "{"+name+"}", sentenceList(shown))
			lists++
		}
		if got := strings.NewReplacer(slots...).Replace(templates[c.ID]); templates[c.ID] == "" || got != c.Want {
			t.Errorf("%s fills to %q, want %q", c.ID, got, c.Want)
		}
	}
	if len(file.Escapes) != 16 || lists != 4 {
		t.Errorf("the shared vectors hold %d cases and %d list joins, and this test was written for 16 and 4", len(file.Escapes), lists)
	}
}
