package keys

import (
	"crypto/rand"
	_ "embed"
	"fmt"
	"math/big"
	"strings"
	"sync"
)

// effLargeText is EFF's large wordlist as EFF publishes it: 7,776 lines of a dice index (11111 to 66666), a tab and a
// word. NOTICE gives its licence.
//
//go:embed eff_large_wordlist.txt
var effLargeText string

var effWords = sync.OnceValue(func() []string {
	var words []string
	for line := range strings.SplitSeq(effLargeText, "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			words = append(words, f[1])
		}
	}
	return words
})

// passphraseWords is how many words a generated passphrase has. Each word is 1 of 7,776, so 5 of them are about 64
// bits, which is what a stolen handle file has to guess once the key is also stolen.
const passphraseWords = 5

// newPassphrase draws each word on its own from the whole list with crypto/rand, so that no word is likelier than
// another.
func newPassphrase() (string, error) {
	words := effWords()
	size := big.NewInt(int64(len(words)))
	picked := make([]string, passphraseWords)
	for i := range picked {
		n, err := rand.Int(rand.Reader, size)
		if err != nil {
			return "", fmt.Errorf("keys: %w", err)
		}
		picked[i] = words[n.Int64()]
	}
	return strings.Join(picked, " "), nil
}
