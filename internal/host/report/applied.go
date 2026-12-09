package report

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const (
	kindRender      = "render"
	kindInbox       = "inbox"
	kindLogin       = "login"
	kindLoginBehind = "login-behind"
	kindMore        = "more"
	kindRejected    = "rejected"

	kindDenialOff     = "network-denial-off"
	kindDenialUnknown = "network-denial-unknown"
)

// capNetworkDenied is the cap that says that the kernel denied apply the network for the run that built the report. A
// report has it or a notice of a `network-denial-` kind, never both and never neither.
const capNetworkDenied = "network-denied"

const (
	// maxLoginNotices is the most notices that a login step gives a report. Every report keeps room for them, so that a
	// reissue can put its own in place of the ones that it copies.
	maxLoginNotices = 2
	loginBehindSecs = uint64(time.Hour / time.Second)
)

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
var ErrFetcherKey = errors.New("report: sync's key.pub is not a public key line of the host sync key's type")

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
	// ServerAccounts is what the host read of its user database. Nil is a database that the host could not read, so the
	// report lacks the cap, which says unknown.
	ServerAccounts *ServerAccounts
	RolledBack     bool
	// Rejected is what the run refused or reverted. Kept is the newest document that any run did, which the report names
	// only when the run named no versioned one, and only while RolledBack.
	Rejected, Kept *Rejected
	Dangers        []string
	// InboxLeft and InboxUnread are the counts of the last [spool.Result]: entries that could not be removed, and files
	// removed unread over the run's caps.
	InboxLeft, InboxUnread int
	Logins                 LoginRun
	Denial                 Denial
	DenialErr              error
	CA                     CA
}

// BuildApplied encodes the unsigned applied-state report that in describes and decodes it with pkg/hostreport's own
// decoder, so that apply never signs a report that the coordinator would refuse for its form. A key.pub that the format
// refuses gives [ErrFetcherKey].
func BuildApplied(in Applied, nonce string, ts uint64) ([]byte, error) {
	r := withCA(withServerAccounts(withLogins(in.report(nonce, ts), in.Logins), in.ServerAccounts), in.CA)
	return encodeApplied(&r)
}

func (in Applied) report(nonce string, ts uint64) hostreport.AppliedReport {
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
	return r
}

// caps are the host's caps, with network-denied added only when the probe proved the denial.
func (in Applied) caps() []string {
	if in.Denial != DenialInForce {
		return in.Caps
	}
	return append(slices.Clone(in.Caps), capNetworkDenied)
}

// withLogins is r with the cap login-proof, login_seq and the login notices of run, in place of any that r had, and is
// the 1 place that gives the cap. The cap and login_seq go together, and only when run proves the log, so that every
// unknown is the cap's absence.
func withLogins(r hostreport.AppliedReport, run LoginRun) hostreport.AppliedReport {
	caps := without(r.Caps, func(c string) bool { return c == hostreport.CapLoginProof })
	refused := without(r.Refused, func(f hostreport.Refusal) bool { return f.Kind == kindLogin || f.Kind == kindLoginBehind })
	r.LoginSeq = 0
	if run.proves(r.TS) {
		caps, r.LoginSeq = append(caps, hostreport.CapLoginProof), run.Seq
	}
	r.Caps, r.Refused = bundle.NewList(caps...), bundle.NewList(append(refused, run.notices(r.TS)...)...)
	return r
}

func without[T any](l bundle.List[T], drop func(T) bool) []T {
	var out []T
	for _, v := range l.All() {
		if !drop(v) {
			out = append(out, v)
		}
	}
	return out
}

// proves is whether a report at ts may have the cap login-proof: the step read a log that proves a login, with no
// failure, and its reader is not behind. A loss does not take the cap away, because the login reports count it in their
// lost.
func (run LoginRun) proves(ts uint64) bool {
	return run.Err == nil && run.Read && run.Proof && !run.behind(ts)
}

// behind is whether the reader stopped with more to read at a line more than 1 hour before ts, so that the login
// reports may lack lines. A full batch with no line that could be dated is behind.
func (run LoginRun) behind(ts uint64) bool {
	return run.Full && uint64(max(run.Last, 0))/1e6+loginBehindSecs < ts
}

// notices are the notices of the login step at ts, at most maxLoginNotices. A failure is told whatever the source,
// since a reader that fails is not a quiet host.
func (run LoginRun) notices(ts uint64) []hostreport.Refusal {
	var out []hostreport.Refusal
	if run.Unshown > 0 {
		out = append(out, hostreport.Refusal{Kind: kindLogin, Text: fmt.Sprintf(
			"the login log lost %d lines or spans that no report carries (a user name or key ID outside the format, a certificate login that sshd cut short, a time that cannot be read, a line over 1 MiB, or a log or a cursor that was rotated, truncated, replaced or lost, which counts as 1)", run.Unshown)})
	}
	switch {
	case run.Err != nil:
		out = append(out, hostreport.Refusal{Kind: kindLogin, Text: names.Plain(fmt.Sprintf(
			"the login log was not read to its end by this run, so the login reports may lack its newest lines: %s", errText(run.Err)), hostreport.MaxRefusedText)})
	case run.behind(ts):
		out = append(out, hostreport.Refusal{Kind: kindLoginBehind, Text: "the reader of the login log is more than 1 hour behind this report, so the login reports may lack lines that the log holds"})
	}
	return out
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

// counted are the notices of what a run could not clean up, and of a denial that is not proven, which the owner has to
// hear of. Each is a line of its own, and there are at most 3.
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

// notices are the refusal lines of the report but the login step's and the routine CA's. The first lines, the counted lines
// and room for maxLoginNotices and maxCANotices always have their place, and what the render left out fills the rest, with
// a last line that says how many did not fit.
func notices(first []hostreport.Refusal, dangers []string, counted []hostreport.Refusal) []hostreport.Refusal {
	room := hostreport.MaxRefusals - len(first) - len(counted) - maxLoginNotices - maxCANotices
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
