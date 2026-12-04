package coordinator

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
)

// ErrRemoved ends a command whose call the coordination service refused because the head no longer holds this device's key, as
// after another device removed it. A caller returns it in place of the call's own error, whose text is the service's.
var ErrRemoved = errors.New("This device was removed from your account. Join it again with a new invite if it's yours.") //nolint:staticcheck // ST1005: the message is a whole sentence, which ends with a full stop

// Removed reports whether err is [ErrRemoved] or a call's error that the service answered as a removal. The device can't
// check the claim, because it can't read the head, so a caller that takes it erases nothing.
func Removed(err error) bool { return errors.Is(err, ErrRemoved) }

// removal is the error of a call that the service answered as a removal. It is [ErrRemoved] to [errors.Is].
type removal struct{ error }

func (e removal) Unwrap() error { return e.error }

func (removal) Is(target error) bool { return target == ErrRemoved }

// ErrNotKnown ends a command whose read the coordination service refused as `unauthenticated` in its own error body, as for a
// tenant it no longer holds. The device can't tell a closure from a faulty or hostile service or a wrong clock, so a caller
// that takes it erases nothing.
var ErrNotKnown = errors.New("The coordination service no longer knows this device's account.") //nolint:staticcheck // ST1005: the message is a whole sentence, which ends with a full stop

// NotKnown reports whether err is [ErrNotKnown] or a call's error that the service's own body answered `unauthenticated`. An
// `unauthenticated` that the Connect client filled in from the HTTP status, as for a proxy's 401, is not.
func NotKnown(err error) bool { return errors.Is(err, ErrNotKnown) }

// notKnown is the error of a call that the service's own body answered `unauthenticated`. It is [ErrNotKnown] to [errors.Is],
// and its code still reads as [Unauthenticated].
type notKnown struct{ error }

func (e notKnown) Unwrap() error { return e.error }

func (notKnown) Is(target error) bool { return target == ErrNotKnown }

const removedName = "Removed"

// maxErrorBody is how many bytes of an error answer [errorWitness] reads to tell its code. A body past this is no answer
// of the coordinator's.
const maxErrorBody = 4 << 10

// errorWitness reads the service's error bodies on the wire to tell a code that the service wrote from one that the Connect
// client filled in from the HTTP status, as for a proxy's 403. The device takes `Removed` only from a body whose own `code` is
// `permission_denied`, and [ErrNotKnown] only from one whose own `code` is `unauthenticated`, never from a proxy's 401.
type errorWitness struct{ removed, unauthenticated atomic.Bool }

// watch records what the error body of resp, if it is 1, says ([errorWitness.note]). It reads at most [maxErrorBody] bytes and 1 more, so
// that a body over the cap is told from one at it, and gives the Connect client the whole body.
func (w *errorWitness) watch(resp *http.Response) {
	if resp.StatusCode == http.StatusOK {
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody+1))
	var rest io.Reader = resp.Body
	if err != nil {
		rest = failingReader{err}
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), rest), resp.Body}
	if err == nil && len(body) <= maxErrorBody {
		w.note(body)
	}
}

func (w *errorWitness) note(body []byte) {
	code, message, ok := errorBody(body)
	switch {
	case !ok:
	case code == "permission_denied" && strings.Contains(message, removedName):
		w.removed.Store(true)
	case code == "unauthenticated":
		w.unauthenticated.Store(true)
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func errorBody(body []byte) (code, message string, ok bool) {
	var e struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &e) != nil || e.Code == "" {
		return "", "", false
	}
	return e.Code, e.Message, true
}
