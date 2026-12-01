package cmdtab

import (
	"context"
	"errors"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

// statusVersion is the `v` of `status --json`. A change to a key, a type or a meaning of it is the next version.
const statusVersion = 2

// stopRemoved is the `stop` of a device that the service refused because the head no longer holds its read key.
const stopRemoved = "removed"

// statusDoc is the document that `status --json` prints. Its lists are never nil, so that an empty one is `[]`.
type statusDoc struct {
	V          int            `json:"v"`
	SetUp      bool           `json:"set_up"`
	Account    *statusAccount `json:"account"`
	CheckedAt  string         `json:"checked_at"`
	Policy     *statusPolicy  `json:"policy"`
	Devices    []statusDevice `json:"devices"`
	Servers    []statusServer `json:"servers"`
	KeptChange *statusKept    `json:"kept_change"`
	// WaitingFor is what the app must do before the document shows more, and is never nil: "republish" at a lapsed head, "follow"
	// for a device that stored no head and could not learn what the service holds.
	WaitingFor []string `json:"waiting_for"`
	// Retry is why a device that stored no head could not learn it, and nil unless WaitingFor holds "follow".
	Retry *string `json:"retry"`
	// Recovery is that a recovery started this device's owner mode and is not done, and nil otherwise. It is set whether or not
	// SetUp is.
	Recovery *statusRecovery       `json:"recovery"`
	Removing *statusRemoving       `json:"removing"`
	Restore  []publish.RestoreItem `json:"restore"`
	// Retired is the state directories that a recovery with --fresh-state retired on this device, never nil, and empty while
	// Policy is nil.
	Retired []statusRetired `json:"retired"`
	Stop    *string         `json:"stop"`
}

type statusRetired struct {
	Dir       string `json:"dir"`
	Since     string `json:"since"`
	Removable bool   `json:"removable"`
}

type statusRecovery struct {
	Unfinished bool   `json:"unfinished"`
	Posted     bool   `json:"posted"`
	Form       string `json:"form"`
}

type statusRemoving struct {
	Label string   `json:"label"`
	Keep  []string `json:"keep"`
}

type statusAccount struct {
	Tenant  string `json:"tenant"`
	Service string `json:"service"`
	Pin     string `json:"pin"`
}

// statusKept: ID is what `tilism change cancel` takes. Refused is nil for a pair that no refusal has reached.
type statusKept struct {
	ID      string  `json:"id"`
	Version uint64  `json:"version"`
	Hash    string  `json:"hash"`
	Refused *string `json:"refused"`
}

const waitRepublish = "republish"

const waitFollow = "follow"

// The words of `retry`. A reader treats a word that it doesn't know as [retryService].
const (
	retryService      = "service"
	retryCannotVerify = "cannot-verify"
)

// retryWord is [retryCannotVerify] for a signature that this device could not check to a verdict, and [retryService]
// for every other cause.
func retryWord(u *publish.Unlearned) string {
	if u.CannotVerify {
		return retryCannotVerify
	}
	return retryService
}

type statusPolicy struct {
	Version uint64 `json:"version"`
	Hash    string `json:"hash"`
}

type statusDevice struct {
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
}

type statusServer struct {
	Name            string          `json:"name"`
	Tags            []string        `json:"tags"`
	HostKey         string          `json:"host_key"`
	Pin             string          `json:"pin"`
	State           publish.State   `json:"state"`
	ExpectedVersion *uint64         `json:"expected_version"`
	Report          *statusReport   `json:"report"`
	Looks           []statusFinding `json:"looks"`
	Info            []statusFinding `json:"info"`
}

type statusReport struct {
	ReportedAt     string  `json:"reported_at"`
	AppliedVersion *uint64 `json:"applied_version"`
}

type statusFinding struct {
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Text    string `json:"text"`
}

// statusJSON prints the document in 1 write after [publish.Publisher.Status] has finished, so that a failure of Status leaves stdout
// empty. A machine that is not set up (setUp false) prints the document of no account and reads nothing. A lapsed head, or a device
// that stored no head and could not learn what the service holds, is [ExitLook] with its reason on stderr.
func (c *Call) statusJSON(ctx context.Context, paths localstate.Paths, setUp bool, recovery *statusRecovery, readOwner func(context.Context, *Call) (publish.Status, error)) error {
	if !setUp {
		doc := emptyStatusDoc(c.adminFor().Now())
		doc.Recovery = recovery
		return jsondoc.Write(c.Stdout, doc)
	}
	status, err := c.readOwner(ctx, readOwner)
	if coordinator.Removed(err) {
		return c.removedStatus(paths)
	}
	if err != nil {
		return err
	}
	if err := jsondoc.Write(c.Stdout, newStatusDoc(status)); err != nil {
		return err
	}
	switch {
	case status.Expired != "":
		return &ExitError{ExitLook, errors.New(status.Expired)}
	case status.Unlearned != nil:
		return &ExitError{ExitLook, errors.New(status.Unlearned.Reason)}
	}
	return nil
}

// removedStatus ends `status --json` for a device that the service refused as removed: the document of a complete setup with
// nothing judged, then [coordinator.ErrRemoved], which is exit 1. The device can't check the claim, because it can't read the
// head, so it erases nothing.
func (c *Call) removedStatus(paths localstate.Paths) error {
	s, err := keys.Load(paths.Owner)
	if err != nil {
		return err
	}
	acct, err := keys.AccountOf(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
	if err != nil {
		return err
	}
	stop := stopRemoved
	doc := emptyStatusDoc(c.adminFor().Now())
	doc.SetUp, doc.Account, doc.Stop = true, &statusAccount{Tenant: acct.Tenant, Service: acct.URL, Pin: acct.Pin}, &stop
	if err := jsondoc.Write(c.Stdout, doc); err != nil {
		return err
	}
	return coordinator.ErrRemoved
}

// emptyStatusDoc is the document of a machine that is not set up, with every list empty and not nil.
func emptyStatusDoc(at time.Time) statusDoc {
	return statusDoc{
		V: statusVersion, CheckedAt: jsondoc.Time(at), Devices: []statusDevice{}, Servers: []statusServer{}, WaitingFor: []string{},
		Restore: []publish.RestoreItem{}, Retired: []statusRetired{},
	}
}

// newStatusDoc is the document of an owner whose setup is complete. When s has no head, a lapsed one
// ([publish.Status.Expired]) or one it could not learn ([publish.Status.Unlearned]), the document has no policy, no device and
// no server.
func newStatusDoc(s publish.Status) statusDoc {
	doc := emptyStatusDoc(s.At)
	doc.SetUp = true
	doc.Account = &statusAccount{Tenant: s.Account.Tenant, Service: s.Account.URL, Pin: s.Account.Pin}
	if s.Kept != nil {
		doc.KeptChange = &statusKept{ID: s.Kept.ID, Version: s.Kept.Version, Hash: s.Kept.Hash}
		if s.Kept.Refused != changes.NotRefused {
			word := string(s.Kept.Refused)
			doc.KeptChange.Refused = &word
		}
	}
	if s.Removing != nil {
		doc.Removing = &statusRemoving{Label: s.Removing.Label, Keep: append([]string{}, s.Removing.Keep...)}
	}
	if s.Expired != "" {
		doc.WaitingFor = []string{waitRepublish}
		return doc
	}
	if s.Unlearned != nil {
		word := retryWord(s.Unlearned)
		doc.WaitingFor, doc.Retry = []string{waitFollow}, &word
		return doc
	}
	if s.Head == nil {
		return doc
	}
	if s.Restore != nil {
		doc.Restore = s.Restore
	}
	for _, r := range s.Retired {
		doc.Retired = append(doc.Retired, statusRetired{Dir: r.Dir, Since: jsondoc.Time(r.Since), Removable: r.Removable})
	}
	doc.Policy = &statusPolicy{Version: s.Head.Version, Hash: s.Head.Hash}
	for _, a := range s.Head.Admins {
		doc.Devices = append(doc.Devices, statusDevice(a))
	}
	for _, l := range s.Servers {
		if l.Listed {
			doc.Servers = append(doc.Servers, newStatusServer(l))
		}
	}
	return doc
}

const pinNone = "none"

func pinWord(pin hosts.Pin) string {
	if pin == "" {
		return pinNone
	}
	return string(pin)
}

func newStatusServer(l publish.ServerLine) statusServer {
	s := statusServer{
		Name: l.Name, Tags: l.Tags, HostKey: l.HostKey, Pin: pinWord(l.PinKind), State: l.State, ExpectedVersion: l.ExpectedVersion,
		Looks: findings(l.LookFindings), Info: findings(l.InfoFindings),
	}
	if l.Report != nil {
		s.Report = &statusReport{ReportedAt: jsondoc.Time(l.Report.At), AppliedVersion: l.Report.Applied}
	}
	return s
}

func findings(fs []enrol.Finding) []statusFinding {
	out := make([]statusFinding, 0, len(fs))
	for _, f := range fs {
		out = append(out, statusFinding{Kind: f.Kind, Subject: f.Subject, Text: f.Text})
	}
	return out
}
