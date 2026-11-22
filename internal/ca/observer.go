package ca

import (
	"time"

	"connectrpc.com/connect/v2"
)

// Observer is what the CA's parts report for a metrics sink to count. It may be called from more than 1 goroutine, so an
// implementation is safe for concurrent use and returns at once.
type Observer interface {
	Judged(Outcome)
	// Called is the result of 1 relay call: proc is [ProcLease], [ProcPoll] or [ProcPostResult], and code is "ok", a
	// named Connect code such as "unavailable", or "other".
	Called(proc, code string)
	// RecordPass is 1 pass of GetRecords over the whole record set: what it read when err is nil, and its failure when not.
	RecordPass(p Pass, err error)
	// LeaseHeld is time that the CA held the lease, reported when the hold ends, at the next granted Lease or at the
	// loss. It counts from the send of the last granted Lease and at most [leaseHeld], so time after a loss or a lapse
	// is never counted.
	LeaseHeld(d time.Duration)
}

const (
	ProcLease      = "Lease"
	ProcPoll       = "Poll"
	ProcPostResult = "PostResult"
)

type NopObserver struct{}

func (NopObserver) Judged(Outcome)          {}
func (NopObserver) Called(string, string)   {}
func (NopObserver) RecordPass(Pass, error)  {}
func (NopObserver) LeaseHeld(time.Duration) {}

func observerOr(o Observer) Observer {
	if o == nil {
		return NopObserver{}
	}
	return o
}

// labelledCodes are the only Connect codes that [codeOf] gives as they are. A coordinator chooses an error's code and
// connect-go accepts any "code_<n>", so a label that took every code would give the coordinator an unbounded number of
// series in the CA's metrics.
var labelledCodes = map[connect.Code]bool{
	connect.CodeInvalidArgument:    true,
	connect.CodeNotFound:           true,
	connect.CodeAlreadyExists:      true,
	connect.CodePermissionDenied:   true,
	connect.CodeResourceExhausted:  true,
	connect.CodeFailedPrecondition: true,
	connect.CodeUnimplemented:      true,
	connect.CodeInternal:           true,
	connect.CodeUnavailable:        true,
	connect.CodeUnauthenticated:    true,
}

func codeOf(err error) string {
	if err == nil {
		return "ok"
	}
	if code := connect.CodeOf(err); labelledCodes[code] {
		return code.String()
	}
	return "other"
}
