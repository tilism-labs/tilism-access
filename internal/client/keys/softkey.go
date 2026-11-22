package keys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
)

// minPassphrase is the shortest passphrase ssh-keygen accepts. A shorter one that reached it through askpass would make
// it ask again, get no answer and write the key in the clear, so it is refused here.
const minPassphrase = 5

const softwareNotice = "This key file is encrypted with a passphrase that you choose, and you type it each time the key signs.\n" +
	"Without it the key can't be used, and nobody can recover it for you.\n"

const keyFilePrompt = "Passphrase: "

const againPrompt = "Again: "

// newPassphraseTries bounds how often a new passphrase is asked for, so that an SSH_ASKPASS program that keeps giving a
// short or a different answer is not run for ever. 2 forgives 1 mistake and fails on the next.
const newPassphraseTries = 2

var errNewPassphrase = errors.New("keys: no passphrase was given that is long enough and the same twice")

// askNewPassphrase asks for a new passphrase and its confirmation and returns it once the 2 answers are the same and long
// enough. It asks the pair once more after a bad answer, with the reason in front of the next prompt, and fails with
// [errNewPassphrase] after a second one. The caller zeroes what it returns.
func (a Admin) askNewPassphrase(ctx context.Context, notice, prompt, again string) ([]byte, error) {
	a.say(a.Err, "%s", notice)
	reason := ""
	for range newPassphraseTries {
		first, err := a.askPassphrase(ctx, reason+prompt)
		if err != nil {
			return nil, a.noAnswer(err)
		}
		second, err := a.askPassphrase(ctx, again)
		if err != nil {
			clear(first)
			return nil, a.noAnswer(err)
		}
		same, long := bytes.Equal(first, second), len(first) >= minPassphrase
		clear(second)
		switch {
		case !long:
			reason = fmt.Sprintf("A passphrase needs at least %d characters.\n", minPassphrase)
		case !same:
			reason = "The 2 answers differ.\n"
		default:
			return first, nil
		}
		clear(first)
	}
	return nil, fmt.Errorf("%w. %s", errNewPassphrase, strings.TrimSpace(reason))
}
