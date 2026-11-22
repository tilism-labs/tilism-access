package keys

import (
	"bufio"
	"context"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/signer"
)

// backupLabel is fixed so that a setup that stopped part way can find the handle it made.
const backupLabel = "backup-1"

const backupNotice = "Now your backup key: a second security key that you keep somewhere safe, which can take over if you lose this one.\n" +
	"Its key file is encrypted with this passphrase, shown once:\n\n  %s\n\n" +
	"Save it in your password manager, not with the key. Without it the backup can't be used, and with it anyone who holds the key can use it.\n" +
	"Use a different security key for the backup than the one you just used for your owner key.\n"

const recoveryNotice = "Now your recovery key: a software key in a file, which can take over if you lose your owner key.\n" +
	"The file is encrypted with this passphrase, shown once:\n\n  %s\n\n" +
	"Save it in your password manager, not with the file. Without it the key can't be used, and with it anyone who holds the file can use it.\n" +
	"Keep the file itself offline.\n"

// backupQuestion is asked only of an owner none of whose admin keys is a security key, and it is the only place that
// offers the recovery key, which is opt-in.
const backupQuestion = "What will hold your backup key?\n" +
	"  1  Security key  a second FIDO key that you keep somewhere safe\n" +
	"  2  Recovery key  for an owner with no security key: a software key in a file, kept encrypted under a passphrase that is shown once, and stored offline.\n" +
	"                   It is weaker than a security key, so tilism status flags every change that it signs\n"

// backupKey makes a second key, an sk key or the software recovery key, encrypted under a generated passphrase that the
// owner confirms saving first. Its key check asks for the passphrase again, so a passphrase copied wrong is found here
// and not when the backup is needed.
func (a Admin) backupKey(ctx context.Context, in *bufio.Reader, dir string, s State) (Key, error) {
	kind := signer.KindSK
	if !s.hasSecurityKey() {
		var err error
		if kind, err = a.askSignerKind(in, backupMenu); err != nil {
			return Key{}, err
		}
	}
	recovery := kind == signer.KindFile
	notice := backupNotice
	if recovery {
		notice = recoveryNotice
	}
	cfg, err := a.keyHandle(ctx, dir, backupLabel, kind, func() (string, error) { return a.backupPassphrase(in, notice) })
	if err != nil {
		return Key{}, err
	}
	k, err := a.checked(ctx, backupLabel, cfg)
	if err != nil {
		return Key{}, err
	}
	if recovery {
		k.Kind = kindRecovery
	}
	return k, nil
}

// backupPassphrase shows the generated passphrase in notice, a format with 1 %s, and returns it only once the owner has
// confirmed it is saved, because a key made under a passphrase that nobody kept can never be used.
func (a Admin) backupPassphrase(in *bufio.Reader, notice string) (string, error) {
	if !a.StderrTerminal {
		return "", fmt.Errorf("the backup passphrase is shown once on your screen, and stderr is not a terminal here, so a log or a file could keep it. Run %s with stderr on the terminal", a.command)
	}
	pass, err := newPassphrase()
	if err != nil {
		return "", err
	}
	a.say(a.Err, notice, pass)
	if err := a.confirmSaved(in); err != nil {
		return "", err
	}
	return pass, nil
}

// confirmSaved waits for the owner to press Enter once the passphrase is saved, and gives up when the input ends first,
// because nobody then confirmed anything. Nothing is typed back, because the key check that follows asks for the
// passphrase again.
func (a Admin) confirmSaved(in *bufio.Reader) error {
	a.say(a.Err, "Press Enter once you have saved it: ")
	if _, err := in.ReadString('\n'); err != nil {
		return a.noAnswer(err)
	}
	return nil
}
