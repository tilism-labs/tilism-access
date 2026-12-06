package keys

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const signUpDocVersion = 1

var (
	errTerminalSigner = errors.New("this device's owner key is not one that the Tilism Access app's signer holds, so no window would show the sign-up and nothing was signed." +
		" Run tilism init owner --service URL --pin PIN --console ORIGIN in a terminal")
	errSignUpSetUp    = errors.New("this device's owner setup is done, or it records an account already, so no sign-up runs here and nothing was written")
	errSignUpBadFlags = machine.Usage("--service and --pin name no coordination service that Tilism Access can use, or --console no Console origin, so nothing was opened." +
		" Run tilism help init for the forms")
	errSignUpNoCode  = machine.Usage("init owner --finish got no code, and no sign-up of this device's waits to be resumed, so nothing was opened")
	errSignUpBadCode = machine.Usage("the code is not 43 characters of unpadded URL-safe base64, so it is no code of a sign-in, and nothing was opened")
)

type formStop struct {
	err  error
	word string
}

// signUpStops is that table. The first row whose error an end is decides its word, and an end that no row holds is no stop.
var signUpStops = []formStop{
	{errTerminalSigner, "terminal-signer"},
	{errSignUpStartAgain, "start-again"},
	{errSignUpAnswerLost, "answer-lost"},
	{errSignUpBadAnswer, "answer-lost"},
	{errSignUpExisting, "existing-account"},
	{errSignUpLimited, "limited"},
	{errSignUpUnavailable, "unchecked"},
	{errSignUpNotSigned, "not-signed"},
	{ErrCallRecoveryPassphrase, "not-signed"},
	{errSignUpOperator, "operator"},
	{errSignUpAnchorRefused, "refused"},
	{errSignUpRefused, "refused"},
	{errOtherRecoveryKey, "other-key"},
}

func signUpStopOf(err error) (string, bool) {
	for _, s := range signUpStops {
		if errors.Is(err, s.err) {
			return s.word, true
		}
	}
	return "", false
}

// signUpBeginDoc is the document of a begin, with exactly 1 of URL and Stop set.
type signUpBeginDoc struct {
	V    int     `json:"v"`
	URL  *string `json:"url"`
	Stop *string `json:"stop"`
}

type signUpFinishDoc struct {
	V                 int          `json:"v"`
	Account           *AccountDoc  `json:"account"`
	Recovery          *recoveryDoc `json:"recovery"`
	ExistingCreatedAt *string      `json:"existing_created_at"`
	Stop              *string      `json:"stop"`
}

// signUpForm runs the begin or the finish under the owner lock and writes the mode file only to mark the setup done, so a
// refusal leaves it as it was. The caller holds the mode lock.
func (a Admin) signUpForm(ctx context.Context, in machine.SetupInput) error {
	if in.SignUp.Form == machine.SignUpBegin {
		return a.signUpBegin(ctx, in)
	}
	return a.signUpFinish(ctx, in)
}

// signUpBegin asks the service how it makes accounts ([askSignUpOffer]) before any key, so that no key or file is made for a
// sign-in that the service has none of. Nothing is written before the keys and the run file.
func (a Admin) signUpBegin(ctx context.Context, in machine.SetupInput) error {
	f := *in.SignUp
	inCall := in.Owner.App
	pass, err := a.signUpPassphrase(f)
	if err != nil {
		return err
	}
	defer clear(pass)
	service, err := signUpService(f)
	if err != nil {
		return errSignUpBadFlags
	}
	if in.Net.AppURL == nil {
		return errSignUpNoNet
	}
	return a.underOwnerLock(in, func(s State, done bool) error {
		if done || s.Published || s.Tenant != "" {
			return errSignUpSetUp
		}
		if !inCall && !s.AppHoldsKeys() {
			return a.printBeginStop(errTerminalSigner)
		}
		switch err := askSignUpOffer(ctx, in, service); {
		case errors.Is(err, errSignUpOperator):
			return a.printBeginStop(err)
		case err != nil:
			return err
		}
		if inCall {
			if s, err = a.phoneKeys(ctx, in, s, pass); err != nil {
				return err
			}
		}
		if _, err := signUpAnchorOf(s, inCall); err != nil {
			return err
		}
		verifier, err := readauth.NewVerifier()
		if err != nil {
			return err
		}
		challenge, err := readauth.S256(verifier)
		if err != nil {
			return err
		}
		page, err := in.Net.AppURL(f.Console, challenge, inCall)
		if err != nil {
			return err
		}
		if err := keepSignUpRun(in.Paths.Owner, signUpRun{service: service, console: f.Console, verifier: verifier}); err != nil {
			return err
		}
		return jsondoc.Write(a.Out, signUpBeginDoc{V: signUpDocVersion, URL: &page})
	})
}

func signUpService(f machine.SignUpFlags) (*svc.Service, error) {
	s, err := svc.FromToken(f.Service, f.Pin)
	if err != nil {
		return nil, fmt.Errorf("the coordination service can't be used: %w", err)
	}
	if err := checkConsole(f.Console); err != nil {
		return nil, err
	}
	return s, nil
}

// signUpFinish reads the code, and in a call the passphrase, before it opens the owner state. Every end after the run is read
// is a document.
func (a Admin) signUpFinish(ctx context.Context, in machine.SetupInput) error {
	f := *in.SignUp
	inCall := in.Owner.App
	// The passphrase's file is removed first, so that no refusal leaves it on disk.
	key, err := finishRecoveryKey(f)
	if err != nil {
		return err
	}
	defer key.Clear()
	code, err := a.signUpCode(f)
	if err != nil {
		return err
	}
	codeAt := a.Now()
	return a.underOwnerLock(in, func(s State, done bool) error {
		if s.resumesSignUp() {
			return a.signUpRecorded(in, s)
		}
		if done || s.Published || s.Tenant != "" {
			return errSignUpSetUp
		}
		if !inCall && !s.AppHoldsKeys() {
			return a.printFinishStop(errTerminalSigner)
		}
		if code == "" {
			return errSignUpNoCode
		}
		signer, err := a.claimSignerOf(s, key, inCall)
		switch {
		case errors.Is(err, errOtherRecoveryKey):
			return a.printFinishStop(err)
		case err != nil:
			return err
		}
		return a.finishForm(ctx, in, signer, code, codeAt)
	})
}

func (a Admin) claimSignerOf(s State, key CallRecoveryKey, inCall bool) (claimSigner, error) {
	if inCall {
		return a.phoneSigns(s, key)
	}
	anchor, err := signUpAnchor(s)
	if err != nil {
		return claimSigner{}, err
	}
	return a.deviceKeySigns(s, anchor), nil
}

// signUpPassphrase takes every PATH ([takePassphraseFiles]), so that a repeated flag is [errCallRecoveryPassFiles] with every
// file removed. The caller clears the passphrase.
func (a Admin) signUpPassphrase(f machine.SignUpFlags) ([]byte, error) {
	return takePassphraseFiles(f.PassphraseFiles)
}

// finishRecoveryKey is the finish's --recovery-key FILE with its --recovery-passphrase-file ([TakeCallRecoveryKey]), which only
// a call gives, and the zero key with neither. The caller clears it.
func finishRecoveryKey(f machine.SignUpFlags) (CallRecoveryKey, error) {
	switch {
	case len(f.PassphraseFiles) > 0:
		return TakeCallRecoveryKey(f.RecoveryKey, f.PassphraseFiles...)
	case f.RecoveryKey != "":
		return TakeCallRecoveryKey(f.RecoveryKey)
	}
	return CallRecoveryKey{}, nil
}

// finishForm keeps the run on an end before the run is spent that is no stop, such as a signer that can't be opened, and
// returns its own error. Every end after the run is spent is a document.
func (a Admin) finishForm(ctx context.Context, in machine.SetupInput, signer claimSigner, code string, codeAt time.Time) error {
	run, err := readSignUpRun(in.Paths.Owner)
	switch {
	case errors.Is(err, errSignUpStartAgain):
		return a.printFinishStop(err)
	case err != nil:
		return err
	}
	spent := false
	signer.spent = func() error {
		err := removeSignUpRun(in.Paths.Owner)
		spent = err == nil
		return err
	}
	o := a.finishSignUp(ctx, in, run, signer, code, codeAt)
	if _, stop := signUpStopOf(o.err); o.end != signUpRecord && !stop && !spent {
		return o.err
	}
	if o.end != signUpRecord {
		return a.printFinishStop(o.err)
	}
	recorded, err := Load(in.Paths.Owner)
	if err != nil {
		return a.printFinishStop(fmt.Errorf("%w: %w", errSignUpAnswerLost, err))
	}
	return a.signUpRecorded(in, recorded)
}

func (a Admin) underOwnerLock(in machine.SetupInput, fn func(s State, done bool) error) error {
	stored, err := machine.Read(in.Paths.Mode)
	if err != nil {
		return err
	}
	lock, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	s, err := Load(in.Paths.Owner)
	if err != nil {
		return err
	}
	return fn(s, stored[machine.Owner] == machine.Done)
}

func (s State) resumesSignUp() bool {
	return s.Tenant != "" && s.NewAccount && s.Head == nil && !s.Published && len(s.SetupWaits()) == 0
}

func (a Admin) signUpRecorded(in machine.SetupInput, s State) error {
	if err := machine.SetState(in.Paths.Mode, machine.Owner, machine.Done); err != nil {
		return a.printFinishStop(fmt.Errorf("%w: %w", errSignUpAnswerLost, err))
	}
	return jsondoc.Write(a.Out, signUpFinishDoc{
		V:        signUpDocVersion,
		Account:  &AccountDoc{Tenant: s.Tenant, URL: s.CoordinatorURL, Pin: s.CoordinatorPin},
		Recovery: recoveryDocOf(s),
	})
}

// printBeginStop prints the begin's document of the stop err at exit 3, with err's line on stderr.
func (a Admin) printBeginStop(err error) error {
	word, ok := signUpStopOf(err)
	if !ok {
		return err
	}
	return a.printStop(err, signUpBeginDoc{V: signUpDocVersion, Stop: &word})
}

// printFinishStop prints the finish's document of the stop err at exit 3, with err's line on stderr. An error that no row of
// [signUpStops] holds comes only after the run was spent, so it is `answer-lost`, which never sends the code again.
func (a Admin) printFinishStop(err error) error {
	word, ok := signUpStopOf(err)
	if !ok {
		err = fmt.Errorf("%w: %w", errSignUpAnswerLost, err)
		word, _ = signUpStopOf(err)
	}
	doc := signUpFinishDoc{V: signUpDocVersion, Stop: &word}
	var existing existingAccount
	if errors.As(err, &existing) {
		at := existing.created.UTC().Format(time.RFC3339)
		doc.ExistingCreatedAt = &at
	}
	return a.printStop(err, doc)
}

// printStop writes doc, err's line on stderr, and ends the run at exit 3 ([machine.ErrSetupWaiting]), which leaves the setup
// waiting for its account with every key kept.
func (a Admin) printStop(err error, doc any) error {
	if werr := jsondoc.Write(a.Out, doc); werr != nil {
		return werr
	}
	a.say(a.Err, "tilism: %v\n", err)
	return machine.ErrSetupWaiting
}

// signUpCode returns "" for input that ends before any text, which only a resume may have. A line over the reader's cap and
// any other text outside the challenge grammar are [errSignUpBadCode].
func (a Admin) signUpCode(f machine.SignUpFlags) (string, error) {
	line, err := a.codeLine(f)
	switch {
	case errors.Is(err, localstate.ErrNoCode):
		return "", nil
	case err != nil:
		return "", machine.Usage("the code can't be read, so nothing was opened")
	case !readauth.ValidChallenge(string(line)):
		return "", errSignUpBadCode
	}
	return string(line), nil
}

const maxCodeFile = 4096

// codeLine reads the first line of stdin or of the private file at --app-code-file. A code file that can't be read is a
// usage error that repeats nothing of it, and an empty file is no code, as empty stdin is none.
func (a Admin) codeLine(f machine.SignUpFlags) ([]byte, error) {
	line, err := localstate.ReadOwnerInput(a.In, f.CodeStdin, f.CodeFile, "the code", "nothing was opened", readCodeLine)
	if err != nil && !f.CodeStdin && !errors.Is(err, localstate.ErrNoCode) {
		return nil, machine.Usage("--app-code-file names no private file of yours, so nothing was opened")
	}
	return line, err
}

func readCodeLine(r io.Reader) ([]byte, error) {
	return localstate.ReadCodeInput(io.LimitReader(r, maxCodeFile))
}

// maxSignUpRun bounds the read of [localstate.SignUpRunFile]. A record is under 600 bytes.
const maxSignUpRun = 2048

type keptSignUpRun struct {
	Verifier string `json:"verifier"`
	URL      string `json:"url"`
	Pin      string `json:"pin"`
	Console  string `json:"console"`
}

// keepSignUpRun writes r's record in dir at mode 0600 through a temporary file and a rename, replacing the record of
// any earlier begin.
func keepSignUpRun(dir string, r signUpRun) error {
	data, err := json.Marshal(keptSignUpRun{Verifier: r.verifier, URL: r.service.URL(), Pin: r.service.Pin().String(), Console: r.console})
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	return localstate.WriteFile(filepath.Join(dir, localstate.SignUpRunFile), data)
}

// readSignUpRun leaves the record in place, because the finish spends it only once the claims are signed
// ([removeSignUpRun]). No record, or one that breaks its rules, is [errSignUpStartAgain].
func readSignUpRun(dir string) (signUpRun, error) {
	f, err := localstate.OpenPrivateFile(filepath.Join(dir, localstate.SignUpRunFile))
	if errors.Is(err, fs.ErrNotExist) {
		return signUpRun{}, errSignUpStartAgain
	}
	if err != nil {
		return signUpRun{}, fmt.Errorf("keys: the record of the sign-up can't be read: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSignUpRun+1))
	_ = f.Close()
	if err != nil {
		return signUpRun{}, fmt.Errorf("keys: the record of the sign-up can't be read: %w", err)
	}
	return decodeSignUpRun(data)
}

func decodeSignUpRun(data []byte) (signUpRun, error) {
	var k keptSignUpRun
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if len(data) > maxSignUpRun || dec.Decode(&k) != nil || dec.More() {
		return signUpRun{}, fmt.Errorf("%w: its record doesn't read", errSignUpStartAgain)
	}
	service, err := signUpService(machine.SignUpFlags{Service: k.URL, Pin: k.Pin, Console: k.Console})
	if _, verr := readauth.S256(k.Verifier); err != nil || verr != nil {
		return signUpRun{}, fmt.Errorf("%w: its record doesn't read", errSignUpStartAgain)
	}
	return signUpRun{service: service, console: k.Console, verifier: k.Verifier}, nil
}

// removeSignUpRun removes the record in dir, which spends the run, so that its code is sent at most once. A record that can't
// be removed is an error, so that nothing is sent that a rerun could send again.
func removeSignUpRun(dir string) error {
	if err := os.Remove(filepath.Join(dir, localstate.SignUpRunFile)); err != nil { //nolint:gosec // G703: the run file of the owner state directory, a fixed name below it
		return fmt.Errorf("keys: the record of the sign-up can't be removed, so nothing was sent: %w", err)
	}
	return nil
}
