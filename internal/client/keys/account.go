package keys

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// Account is the tenant that an account token names and the coordination service that holds it, in the 1 spelling that
// [AccountOf] makes. Compare accounts with ==, and never the text they were written as.
type Account struct{ Tenant, URL, Pin string }

const askOperator = "Ask your operator for the account token, and then run tilism init owner --token-file FILE"

// errBadToken is what `tilism init owner --token-file` says of a token that is not an account's. It never repeats the token.
var errBadToken = errors.New("that is not an account token. It is 3 words, the tenant, the coordination service's URL and its pin. " + askOperator)

var errAccountSet = errors.New("this device already belongs to an account, and a token can't change that. Use another state directory (tilism --state DIR) for a second account")

var ErrNoAccount = errors.New("this device has no account. Run tilism init owner --token-file FILE with the token from the page that made your account")

// parseAccountToken reads a new-account token in the 1 spelling that [readauth.Audience] writes. A CA pin is taken, its
// root coming from the service's handshake, and a token has 3 words and no more, so a root written after them is refused
// and never read.
func parseAccountToken(token string) (Account, error) {
	f := strings.Fields(token)
	if len(f) != 3 {
		return Account{}, errBadToken
	}
	acct, err := AccountOf(f[0], f[1], f[2])
	switch {
	case errors.Is(err, errNotAnAccount):
		return Account{}, errBadToken
	case err != nil:
		return Account{}, err
	case acct != (Account{f[0], f[1], f[2]}):
		return Account{}, errBadToken
	}
	return acct, nil
}

// errNotAnAccount is a tenant that no account has, or a service that no audience can name. It repeats no value.
var errNotAnAccount = errors.New("the tenant is not a lower-case UUID, or the audience that it makes is too long")

// AccountOf is the account that tenant, url and pin name, in the 1 spelling that [readauth.Audience] writes. It is the
// only code that makes an account from words, so that they are compared as accounts and never as the text they were typed
// as. The pin may be a CA pin, whose root the service sends in its handshake, and a refusal repeats no word of its input
// that the service's own parse did not already repeat.
func AccountOf(tenant, url, pin string) (Account, error) {
	s, err := svc.FromToken(url, pin)
	if err != nil {
		return Account{}, fmt.Errorf("the service can't be used: %w", err)
	}
	if _, err := readauth.Audience(tenant, s); err != nil {
		return Account{}, errNotAnAccount
	}
	return Account{tenant, s.URL(), s.Pin().String()}, nil
}

// Service is the coordination service that a is on. It is the 1 place in the client that makes a [svc.Service] from an
// account, so that every dial of a CA pin takes its root from the handshake in the same way.
func (a Account) Service() (*svc.Service, error) { return svc.FromToken(a.URL, a.Pin) }

// Service is the coordination service that this device's account is on, and [ErrNoAccount] when it has none.
func (s State) Service() (*svc.Service, error) {
	if s.Tenant == "" {
		return nil, ErrNoAccount
	}
	return Account{s.Tenant, s.CoordinatorURL, s.CoordinatorPin}.Service()
}

// readAccount reads the token that init was given and has the person confirm the account it names, before any key is made
// or anything is written. A token from stdin is refused before read runs, because the y/N is read from the same stream, and
// when the app confirmed the account (want.Given) nobody is asked and the token must name that account.
func (a Admin) readAccount(in *bufio.Reader, read func() (string, error), tokenStdin bool, want machine.ConfirmedAccount) (acct Account, given bool, err error) {
	if read == nil {
		return Account{}, false, nil
	}
	if !want.Given() {
		if tokenStdin {
			return Account{}, false, fmt.Errorf("%w. Run %s --token in a terminal, or %s --token-file FILE", errAccountTokenOnStdin, a.command, a.command)
		}
		if !a.Terminal {
			return Account{}, false, fmt.Errorf("%w. Run %s --token-file FILE in one", errAccountNoTerminal, a.command)
		}
	}
	raw, err := read()
	if err != nil {
		return Account{}, false, err
	}
	if acct, err = parseAccountToken(raw); err != nil {
		return Account{}, false, err
	}
	if want.Given() {
		if err := CheckConfirmed(acct, want, askOperator); err != nil {
			return Account{}, false, err
		}
		return acct, true, nil
	}
	switch yes, err := a.ConfirmAccount(in, acct, "This token makes this device the owner of the account"); {
	case err != nil:
		return Account{}, false, err
	case !yes:
		return Account{}, false, errAccountNotConfirmed
	}
	return acct, true, nil
}

// ConfirmAccount shows acct under intro, asks the person whether it is their account, and returns whether it is. A no and
// the end of input are false, and nothing is written.
func (a Admin) ConfirmAccount(in *bufio.Reader, acct Account, intro string) (bool, error) {
	a.say(a.Err, "%s\n  tenant  %s\n  service %s\n  pin     %s\n", intro, acct.Tenant, acct.URL, acct.Pin)
	return a.Confirm(in, "Is that your account?")
}

// CheckConfirmed is nil when acct, the account that a token names, is the account that the app confirmed, compared as the
// accounts that [AccountOf] makes of them, so a different tenant, URL or pin never matches. A mismatch repeats no value of
// the token or of the flags and ends with next, the form's own next step.
func CheckConfirmed(acct Account, want machine.ConfirmedAccount, next string) error {
	confirmed, err := AccountOf(want.Tenant, want.URL, want.Pin)
	switch {
	case errors.Is(err, errNotAnAccount):
		return errConfirmedNotAnAccount
	case err != nil:
		return fmt.Errorf("the confirmed account: %w", err)
	case confirmed != acct:
		return fmt.Errorf("%w. %s", errAccountMismatch, next)
	}
	return nil
}

// errConfirmedNotAnAccount names both flags because [errNotAnAccount] does not say which of the 2 is at fault.
var errConfirmedNotAnAccount = errors.New("--confirm-tenant is not a lower-case UUID, or --confirm-url makes an audience that is too long, so they can't be an account's")

var errAccountMismatch = errors.New("the token names another account than the one that was confirmed, so nothing was written")

var errAccountNoTerminal = errors.New("an account token asks you to confirm its account, which needs a terminal")

var errAccountTokenOnStdin = errors.New("an account token is confirmed with y/N, which is read from stdin, so the token can't come from stdin")

var errAccountNotConfirmed = errors.New("not confirmed, so nothing was written. " + askOperator)

// Confirm writes prompt and a [y/N] to the questions stream and reads 1 answer from in. Only y and yes confirm, so an
// empty answer and the end of input are a no.
func (a Admin) Confirm(in *bufio.Reader, prompt string) (bool, error) {
	a.say(a.Err, "%s [y/N] ", prompt)
	line, err := in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

var errAnchorNoRecoveryKey = errors.New("this device holds no recovery key yet, and a coordinator makes no account whose anchor names none, so there are no flags to give your operator. Run tilism init owner in a terminal to make your 2 recovery keys")

// FirstThreshold is the threshold of an account's first policy. The first document needs the anchor's whole threshold,
// and the device that makes the account holds only its own keys, so it is 1.
const FirstThreshold = 1

// AnchorFlags is the flags of `tlmaccess-coordinator tenant create` that name the anchor: the first policy's admin keys, this
// device's read key and the threshold. The anchor is held to [policydoc.CheckAnchorReadKeys], so that the client never prints
// an anchor that the coordinator refuses. Each recovery key is also named by an --anchor-recovery-key, in the order the keys
// were made, and a state that holds none is refused with [errAnchorNoRecoveryKey], because a coordinator makes no such tenant.
func AnchorFlags(s State) (string, error) {
	if !slices.ContainsFunc(s.Keys, func(k Key) bool { return k.Kind == kindRecovery }) {
		return "", errAnchorNoRecoveryKey
	}
	anchor := policydoc.Anchor{Threshold: FirstThreshold}
	flags := make([]string, 0, len(s.Keys)+len(recoveryLabels)+2)
	var recovery []string
	for _, k := range s.Keys {
		anchor.Keys = append(anchor.Keys, k.Pub)
		flags = append(flags, "--anchor-key "+canon.ShellWord(k.Pub))
		if k.Kind == kindRecovery {
			recovery = append(recovery, "--anchor-recovery-key "+canon.ShellWord(k.Pub))
		}
	}
	if err := policydoc.CheckAnchorReadKeys(anchor, []string{s.ReadKey}); err != nil {
		return "", fmt.Errorf("the anchor of this device's keys is one that a coordinator refuses, so there are no flags to give your operator: %w. %s", err, machine.SetUpAgain("to run tilism init owner and make new keys"))
	}
	flags = append(flags, recovery...)
	flags = append(flags, "--anchor-read-key "+canon.ShellWord(s.ReadKey), fmt.Sprintf("--anchor-threshold %d", FirstThreshold))
	return strings.Join(flags, " "), nil
}

// AccountPresence is the probe that status gives [machine.Inputs.OwnerAccount]: Present when the owner state in dir names
// an account, Absent when the account token is the only thing that owner setup still lacks, and Unknown otherwise.
func AccountPresence(dir string) machine.Presence { return setupPresence(dir, waitAccount) }

// BackupPresence is the probe that status gives [machine.Inputs.OwnerBackup]: Present when the owner state in dir holds its
// recovery keys, Absent when they are the only thing that owner setup still lacks, and Unknown otherwise.
func BackupPresence(dir string) machine.Presence { return setupPresence(dir, waitBackup) }

func setupPresence(dir, what string) machine.Presence {
	s, err := Load(dir)
	switch waits := s.SetupWaits(); {
	case err != nil:
		return machine.Unknown
	case !slices.Contains(waits, what):
		return machine.Present
	case len(waits) == 1:
		return machine.Absent
	}
	return machine.Unknown
}

// ErrBackupWaiting is what a first publish says while owner setup lacks its 2 recovery keys. It is the line that status
// prints for the same state.
//
//nolint:staticcheck // ST1005: the closing full stop is part of the sentence that status prints
var ErrBackupWaiting = errors.New(machine.BackupWaiting)

// WaitsForBackup is whether owner setup still lacks its 2 recovery keys. A first policy is refused while it does, because a
// tenant designates recovery keys only in its first document or under a recovery key's signature.
func (s State) WaitsForBackup() bool { return s.waitsFor(waitBackup) }

// JoinsAnAccount is whether the account that s records came from a device token and not from this device's own account step. It
// holds only for a state with no head and no published policy, which each caller rules out first, because the first publish
// clears [State.NewAccount].
func (s State) JoinsAnAccount() bool { return s.Tenant != "" && !s.NewAccount }

// recordAccount makes this device the one that made the account a names, which is what lets its first policy be signed
// with no policy before it. The caller holds the owner lock.
func recordAccount(dir string, a Account) error { return saveAccount(dir, a, true) }

// RecordJoinAccount records a, the account of a device token, as the account of a device that joins it. It never sets
// [State.NewAccount], because a device that joins signs no first policy, and the caller holds the owner lock.
func RecordJoinAccount(dir string, a Account) error { return saveAccount(dir, a, false) }

// saveAccount records a in the owner state in dir, and newAccount marks the device as the one that made it. A device that
// has a policy, or another account, is refused, and the same account again is not, so that a setup that stopped after this
// step can run again.
func saveAccount(dir string, a Account, newAccount bool) error {
	s, err := Load(dir)
	if err != nil {
		return err
	}
	if have := (Account{s.Tenant, s.CoordinatorURL, s.CoordinatorPin}); s.Published || (have != Account{} && have != a) {
		return errAccountSet
	}
	s.Tenant, s.CoordinatorURL, s.CoordinatorPin = a.Tenant, a.URL, a.Pin
	s.NewAccount = s.NewAccount || newAccount
	return Save(dir, s)
}
