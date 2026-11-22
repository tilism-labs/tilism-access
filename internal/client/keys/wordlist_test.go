package keys

import (
	"slices"
	"strings"
	"testing"
)

func diceIndex(i int) string {
	var dice [5]byte
	for p := len(dice) - 1; p >= 0; p-- {
		dice[p] = byte('1' + i%6)
		i /= 6
	}
	return string(dice[:])
}

func TestTheEmbeddedWordlistIsTheEFFLargeListInDiceOrder(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(effLargeText, "\n"), "\n")
	if len(lines) != 7776 {
		t.Fatalf("the list has %d lines, want 7776", len(lines))
	}
	seen := map[string]bool{}
	for i, line := range lines {
		index, word, ok := strings.Cut(line, "\t")
		if !ok || index != diceIndex(i) || word == "" || seen[word] {
			t.Fatalf("line %d is %q, want the index %s and a word that is new", i+1, line, diceIndex(i))
		}
		seen[word] = true
	}
	words := effWords()
	if len(words) != len(lines) {
		t.Fatalf("the parsed list has %d words, want %d", len(words), len(lines))
	}
	if words[0] != "abacus" || words[len(words)-1] != "zoom" {
		t.Errorf("the parsed list runs from %q to %q, want abacus to zoom", words[0], words[len(words)-1])
	}
}

func TestNewPassphraseIsFiveWordsOfTheList(t *testing.T) {
	list := effWords()
	for range 50 {
		pass, err := newPassphrase()
		if err != nil {
			t.Fatal(err)
		}
		words := strings.Split(pass, " ")
		if len(words) != 5 || slices.ContainsFunc(words, func(w string) bool { return !slices.Contains(list, w) }) {
			t.Fatalf("passphrase %q is not 5 words of the list", pass)
		}
	}
}
