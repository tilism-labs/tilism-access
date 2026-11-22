package report

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const (
	kindRender   = "render"
	kindInbox    = "inbox"
	kindLogin    = "login"
	kindMore     = "more"
	kindRejected = "rejected"

	kindDenialOff     = "network-denial-off"
	kindDenialUnknown = "network-denial-unknown"
)

// capNetworkDenied is the cap that says that the kernel denied apply the network for the run that built the report. A
// report has it or a notice of a `network-denial-` kind, never both and never neither.
const capNetworkDenied = "network-denied"

// Denial is what a run's probe found of the kernel's network denial for apply. The zero value is DenialUnknown, so that a
// caller that sets nothing gets the notice and never the cap.
type Denial uint8

const (
	DenialUnknown Denial = iota
	// DenialInForce is the kernel's refusal of the socket, and the only value that gives the cap.
	DenialInForce
	DenialOff
	DenialResidual
)

// ErrFetcherKey is the refusal to build an applied report because sync's key is not one that the report's format
// accepts. It wraps the format's refusal, and the caller says why in a danger line, since no applied report can carry
// the words.
var ErrFetcherKey = errors.New("report: sync's key.pub is not an ed25519 public key line")

// Rejected is the newest grants document that verification refused. A Version of 0 is one that the format's rejected
// cannot name, which BuildApplied sends as the report's first notice.
type Rejected struct {
	Hash    string
	Version uint64
	// Why is verify's own error. Its text is clipped and made printable, and is never acted on.
	Why error
}

// KeptRejection is the rejection of a document that apply kept in mark.json, which holds no text, so that a report can name
// it in a run that judged nothing.
func KeptRejection(hash string, version uint64) *Rejected {
	return &Rejected{Hash: hash, Version: version, Why: errKept}
}

var errKept = errors.New("this host reverted or withdrew the document, and never applies it again")

// Applied is what apply knows when it builds the applied-state report. All of it comes from the host's own state, never
// from the coordinator.
type Applied struct {
	Host, Build string
	Hash        string
	Version     uint64
	Records     bundle.Set
	Mark        uint64
	FetcherKey  []byte
	// Caps are what the host can do. RoutineAccounts are the accounts the live generation writes a routine CA line
	// for, and for a host whose Caps hold routine-accounts, none means none.
	Caps, RoutineAccounts   []string
	Expired, RoutineDropped bool
	RolledBack              bool
	// Rejected is what the run refused or reverted. Kept is the newest document that any run did, which the report names
	// only when the run named no versioned one, and only while RolledBack.
	Rejected, Kept *Rejected
	Dangers        []string
	// InboxLeft and InboxUnread are the counts of the last [spool.Result]: entries that could not be removed, and files
	// removed unread over the run's caps.
	InboxLeft, InboxUnread int
	LoginsLost             int
	Denial                 Denial
	DenialErr              error
}

// BuildApplied encodes the unsigned applied-state report that in describes and decodes it with pkg/hostreport's own
// decoder, so that apply never signs a report that the coordinator would refuse for its form. A key.pub that the format
// refuses gives [ErrFetcherKey].
func BuildApplied(in Applied, nonce string, ts uint64) ([]byte, error) {
	r := hostreport.AppliedReport{
		Build:           in.Build,
		Caps:            bundle.NewList(in.caps()...),
		Expired:         in.Expired,
		FetcherKey:      fetcherLine(in.FetcherKey),
		Hash:            in.Hash,
		Host:            in.Host,
		Nonce:           nonce,
		Records:         in.Records.Digest(),
		RecordsCount:    uint64(in.Records.Len()), //nolint:gosec // G115: a count is not negative
		Refused:         bundle.NewList(notices(in.unversioned(), in.Dangers, in.counted())...),
		RolledBack:      in.RolledBack,
		RoutineAccounts: bundle.NewList(in.RoutineAccounts...),
		RoutineDropped:  in.RoutineDropped,
		TimeMark:        in.Mark,
		TS:              ts,
		Version:         in.Version,
	}
	if j := in.named(); j != nil {
		r.Rejected = hostreport.Rejection{Hash: j.Hash, Text: names.Plain(errText(j.Why), hostreport.MaxRejectedText), Version: j.Version}
	}
	return encodeApplied(&r)
}

// caps are the host's caps, with network-denied added only when the probe proved the denial.
func (in Applied) caps() []string {
	if in.Denial != DenialInForce {
		return in.Caps
	}
	return append(slices.Clone(in.Caps), capNetworkDenied)
}

func (in Applied) named() *Rejected {
	for _, j := range []*Rejected{in.Rejected, in.Kept} {
		if j != nil && j.Version != 0 {
			return j
		}
	}
	return nil
}

// unversioned is the notice of a refused document that names no version, which the format's rejected cannot carry. It is
// the first notice, so that the cut of the render's lines never reaches it, and the hash comes before the reason, so that
// a clip of the text only shortens the reason.
func (in Applied) unversioned() []hostreport.Refusal {
	j := in.Rejected
	if j == nil || j.Version != 0 {
		return nil
	}
	return []hostreport.Refusal{{Kind: kindRejected, Text: names.Plain(fmt.Sprintf("the document %s was refused: %s", j.Hash, errText(j.Why)), hostreport.MaxRefusedText)}}
}

func fetcherLine(key []byte) string { return strings.TrimSuffix(string(key), "\n") }

// encodeApplied is the bytes of r, held to the format by encodeChecked. A key.pub that the format refuses gives
// [ErrFetcherKey].
func encodeApplied(r *hostreport.AppliedReport) ([]byte, error) {
	raw, err := encodeChecked("applied report", r, hostreport.DecodeApplied)
	if errors.Is(err, bundle.ErrKey) {
		return nil, fmt.Errorf("%w: %w", ErrFetcherKey, err)
	}
	return raw, err
}

// encodeChecked encodes v and decodes the bytes with decode, the format's own decoder, so that apply never signs a
// report that the coordinator would refuse for its form.
func encodeChecked[T any](what string, v any, decode func([]byte) (T, error)) ([]byte, error) {
	raw, err := canon.Encode(v)
	if err == nil {
		_, err = decode(raw)
	}
	if err != nil {
		return nil, fmt.Errorf("report: %s: %w", what, err)
	}
	return raw, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// counted are the notices of what a run lost or could not clean up, and of a denial that is not proven, which the owner
// has to hear of. Each is a line of its own, and there are at most 4.
func (in Applied) counted() []hostreport.Refusal {
	var out []hostreport.Refusal
	if in.InboxLeft > 0 {
		out = append(out, hostreport.Refusal{Kind: kindInbox, Text: fmt.Sprintf(
			"%d inbox entries could not be removed (a mount point, deeper than 16 levels, or a failed unlink), and each takes a listing slot in every run", in.InboxLeft)})
	}
	if in.InboxUnread > 0 {
		out = append(out, hostreport.Refusal{Kind: kindInbox, Text: fmt.Sprintf(
			"%d inbox files were removed unread, over the files or bytes that one run reads", in.InboxUnread)})
	}
	if in.LoginsLost > 0 {
		out = append(out, hostreport.Refusal{Kind: kindLogin, Text: fmt.Sprintf(
			"%d login log lines are not in a report (a user name or key ID outside the format, a time that cannot be read, a line over 1 MiB, or a log that was rotated or truncated, which counts as 1)", in.LoginsLost)})
	}
	if n, ok := in.denialNotice(); ok {
		out = append(out, n)
	}
	return out
}

// denialNotice is the notice that stands in for the cap network-denied, and false when the cap is given. It is a fault on
// a platform whose unit denies the network, the documented residual on one that cannot, or an unknown, which is also what
// the zero value says.
func (in Applied) denialNotice() (hostreport.Refusal, bool) {
	notInForce := fmt.Sprintf("kernel network denial is not in force for tlmaccess-apply on %s; code guards only", in.Host)
	switch in.Denial {
	case DenialInForce:
		return hostreport.Refusal{}, false
	case DenialOff:
		return hostreport.Refusal{Kind: kindDenialOff, Text: notInForce}, true
	case DenialResidual:
		return hostreport.Refusal{Kind: hostreport.KindNetworkDenialResidual, Text: notInForce}, true
	case DenialUnknown:
	}
	return hostreport.Refusal{Kind: kindDenialUnknown, Text: names.Plain(fmt.Sprintf(
		"tlmaccess-apply on %s could not tell whether kernel network denial is in force (%s); code guards only", in.Host, errText(in.DenialErr)), hostreport.MaxRefusedText)}, true
}

// notices are the refusal lines of the report. The first lines and the counted lines always have their place, and what
// the render left out fills the rest, with a last line that says how many did not fit.
func notices(first []hostreport.Refusal, dangers []string, counted []hostreport.Refusal) []hostreport.Refusal {
	room := hostreport.MaxRefusals - len(first) - len(counted)
	out := make([]hostreport.Refusal, 0, hostreport.MaxRefusals)
	out = append(out, first...)
	for i, d := range dangers {
		if len(dangers) > room && i == room-1 {
			out = append(out, hostreport.Refusal{Kind: kindMore, Text: fmt.Sprintf("%d more notices do not fit in this report", len(dangers)-i)})
			break
		}
		out = append(out, hostreport.Refusal{Kind: kindRender, Text: names.Plain(d, hostreport.MaxRefusedText)})
	}
	return append(out, counted...)
}
