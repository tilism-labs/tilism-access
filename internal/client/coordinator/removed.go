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

const removedName = "Removed"

// maxErrorBody is how many bytes of an error answer [errorWitness] reads to tell its code. A body past this is no answer
// of the coordinator's.
const maxErrorBody = 4 << 10

// errorWitness reads the service's error bodies on the wire to tell a code that the service wrote from one that the Connect
// client filled in from the HTTP status, as for a proxy's 403. The device takes `Removed` only from a body whose own `code` is
// `permission_denied`.
type errorWitness struct{ removed atomic.Bool }

// watch records whether the error body of resp, if it is 1, names a removal. It reads at most [maxErrorBody] bytes and 1 more, so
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
	if err == nil && len(body) <= maxErrorBody && bodyNamesRemoval(body) {
		w.removed.Store(true)
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func bodyNamesRemoval(body []byte) bool {
	var e struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	return json.Unmarshal(body, &e) == nil && e.Code == "permission_denied" && strings.Contains(e.Message, removedName)
}
