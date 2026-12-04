package signertest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const JoinRefused = "refusing to sign this join"

// TokenEnv is the text that the owner gives the helper on its own surface in `read-token`, for a test that stands in
// for the owner. A real helper never takes the token from its environment, an argument, a file or stdin, because
// `tilism` names all of them.
const TokenEnv = "TILISM_SIGNERTEST_TOKEN" //nolint:gosec // G101: the name of a variable, which holds no credential

const (
	deviceTokenWord  = "tlmaccess-device-v1"
	deviceTokenWords = 10

	readTokenCmd        = "read-token"
	readTokenRefused    = "refusing to read a token"
	firstPublishCmd     = "sign-first-publish"
	firstPublishRefused = "refusing to sign the first publish"

	anchorFile       = "anchor"
	baselineFile     = "baseline"
	fromAnchor       = "anchor "
	signedBaseline   = "signed"
	recoveryBaseline = "recovery"
	openSuffix       = ".open"
)

// exclusive are the calls that refuse to start while 1 of them is open, so that of 2 calls that take an anchor neither
// replaces the anchor that the other's approval gave, and no first publish or recovery publish takes a baseline beside an
// anchor.
var exclusive = []string{readTokenCmd, readJoinConfirmCmd, firstPublishCmd, recoveryCmd}

// readToken keeps its anchor and baseline in the state directory ([StateEnv]), and without one, or under
// [FaultTerminalOnly], it answers `unknown command`. It keeps no clock, so its anchor never lapses.
func readToken(fault string, out, errw io.Writer) int {
	st := stateFromEnv()
	switch {
	case st == "" || fault == FaultTerminalOnly:
		return answer(errw, "unknown command read-token", 2)
	case fault == FaultEmptyToken:
		return 0
	}
	release, err := st.start(readTokenCmd)
	if err != nil {
		return answer(errw, readTokenRefused+": "+err.Error(), 1)
	}
	defer release()
	words := strings.Fields(os.Getenv(TokenEnv))
	if len(words) != deviceTokenWords || words[0] != deviceTokenWord {
		return answer(errw, "the owner gave no device token", 1)
	}
	anchor := words[2] + " " + words[8] + " " + words[9]
	baseline, err := st.read(baselineFile)
	if err != nil {
		return answer(errw, "reading the baseline: "+err.Error(), 1)
	}
	held, err := st.read(anchorFile)
	if err != nil {
		return answer(errw, "reading the anchor: "+err.Error(), 1)
	}
	switch {
	case baseline != "" && baseline != fromAnchor+anchor:
		return answer(errw, readTokenRefused+": it holds a baseline that no anchor of this token gave", 1)
	case baseline == "" && held != anchor:
		st.logApproval(readTokenCmd)
		if err := st.holdAnchor(anchor); err != nil {
			return answer(errw, readTokenRefused+": "+err.Error(), 1)
		}
	}
	_, _ = fmt.Fprintln(out, strings.Join(words, " "))
	return 0
}

// holdAnchor holds anchor in place of any anchor before it, after it checks that no baseline was stored meanwhile.
func (s state) holdAnchor(anchor string) error {
	if b, err := s.read(baselineFile); err != nil || b != "" {
		return errors.Join(errors.New("a baseline was stored meanwhile"), err)
	}
	return s.write(anchorFile, anchor)
}

// checkJoin runs before any prompt and refuses a device join while the helper holds a baseline, or while it holds an
// anchor unless the join decodes and its tenant is the anchor's. Any other message passes, and so does a device join to
// a helper with no state directory.
func (s state) checkJoin(preimage, msg []byte) error {
	if ns, _ := sshsig.PreimageNamespace(preimage); ns != agentdoc.NamespaceDeviceJoin {
		return nil
	}
	if err := s.noBaseline(); err != nil {
		return err
	}
	anchor, err := s.read(anchorFile)
	if err != nil || anchor == "" {
		return err
	}
	tenant, _, _ := strings.Cut(anchor, " ")
	j, err := agentdoc.DecodeDeviceJoin(msg)
	if err != nil {
		return fmt.Errorf("the device join does not decode: %w", err)
	}
	if j.Tenant != tenant {
		return errors.New("its tenant is not the anchor's")
	}
	return nil
}

// startFirstPublish refuses, before any prompt, while a `read-token` is open or the helper holds a baseline, whatever
// gave it, or an anchor. It marks the call open until release, and a helper with no state directory checks nothing.
func (s state) startFirstPublish() (release func(), err error) {
	if s == "" {
		return func() {}, nil
	}
	if release, err = s.start(firstPublishCmd); err != nil {
		return nil, err
	}
	if err := errors.Join(s.noBaseline(), s.noAnchor()); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// storeSignedBaseline stores policy as the baseline of a first publish, after it checks that no anchor was stored
// meanwhile.
func (s state) storeSignedBaseline(policy []byte) error {
	if err := s.noAnchor(); err != nil {
		return err
	}
	return s.holdSigned(policy)
}

func (s state) noBaseline() error {
	if b, err := s.read(baselineFile); err != nil || b != "" {
		return errors.Join(errors.New("it holds a baseline"), err)
	}
	return nil
}

func (s state) noAnchor() error {
	if a, err := s.read(anchorFile); err != nil || a != "" {
		return errors.Join(errors.New("it holds an anchor"), err)
	}
	return nil
}

// start marks sub open until release, and refuses when a call of [exclusive] is open already, another sub included.
func (s state) start(sub string) (release func(), err error) {
	own := filepath.Join(string(s), sub+openSuffix)
	f, err := os.OpenFile(own, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: the path is the test's own state directory
	if errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("another %s is open", sub)
	}
	if err != nil {
		return nil, err
	}
	_ = f.Close()
	release = func() { _ = os.Remove(own) }
	for _, other := range slices.DeleteFunc(slices.Clone(exclusive), func(c string) bool { return c == sub }) {
		if _, err := os.Stat(filepath.Join(string(s), other+openSuffix)); !errors.Is(err, os.ErrNotExist) {
			release()
			return nil, fmt.Errorf("a %s is open", other)
		}
	}
	return release, nil
}

// Open marks sub, `read-token` or `sign-first-publish`, open in the state directory stateDir, as a call that started and
// has not ended, so that a test can make a call that comes while it is open.
func Open(stateDir, sub string) error {
	if _, err := state(stateDir).start(sub); err != nil {
		return fmt.Errorf("signertest: %w", err)
	}
	return nil
}

// TakeAnchor does to stateDir what `follow` does with an entry that is the anchor's: the anchor becomes the origin of
// the baseline and is held no longer. It stands in for `follow` when the token's `HASH` names no document that the test
// holds, and fails when the helper holds no anchor.
func TakeAnchor(stateDir string) error {
	s := state(stateDir)
	a, err := s.read(anchorFile)
	if err == nil && a == "" {
		err = errors.New("the helper holds no anchor")
	}
	if err == nil {
		err = s.write(baselineFile, fromAnchor+a)
	}
	if err == nil {
		err = os.Remove(filepath.Join(stateDir, anchorFile))
	}
	if err != nil {
		return fmt.Errorf("signertest: %w", err)
	}
	return nil
}

// Anchor is the anchor that the helper with the state directory stateDir holds, as TENANT, VERSION and HASH, and "" while it
// holds none.
func Anchor(stateDir string) (string, error) {
	a, err := state(stateDir).read(anchorFile)
	if err != nil {
		return "", fmt.Errorf("signertest: %w", err)
	}
	return a, nil
}

func (s state) read(name string) (string, error) {
	if s == "" {
		return "", nil
	}
	b, err := os.ReadFile(filepath.Join(string(s), name)) //nolint:gosec // G304: the path is the test's own state directory
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(b), err
}

// write keeps text as the state file name, in place of any earlier one, by a temporary file and a rename so that a reader
// sees the whole file or none.
func (s state) write(name, text string) error {
	if s == "" {
		return nil
	}
	tmp, err := os.CreateTemp(string(s), name+"-*")
	if err != nil {
		return err
	}
	_, err = tmp.WriteString(text)
	if err = errors.Join(err, tmp.Close()); err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(string(s), name))
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}
