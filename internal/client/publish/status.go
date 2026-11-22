package publish

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// StatusAsk is what `tilism status` asks of an owner device: the servers to show, or every server of the head when it names
// none.
type StatusAsk struct{ Hosts []string }

const noPolicyYet = "No policy is published yet, so there is no server to show."

const (
	unknownFact   = "unknown"
	neverReported = "never"
	noPin         = "no pin on this device"
)

// Status is what `tilism status` shows an owner. Info needs no look, and Notes, the account's own words, come before the
// servers and each needs a look. Servers has 1 line for each server that was asked for, in the order of their names.
type Status struct {
	Info    []string
	Notes   []string
	Servers []ServerLine
}

// Clean reports whether nothing in s needs a look, which is the only status that exits 0.
func (s Status) Clean() bool {
	return len(s.Notes) == 0 && !slices.ContainsFunc(s.Servers, func(l ServerLine) bool { return len(l.Look) > 0 })
}

// ServerLine is what status knows of 1 server; each fact is [unknownFact] where it could not be learned. A line is clean only
// when Look is empty, and Info, such as the residual of its platform, never makes it need a look.
type ServerLine struct {
	Name     string
	Applied  string
	Expected string
	Reported string
	Pin      string
	Look     []string
	Info     []string
}

// statusHosts is the servers of ask, each held to the host grammar before anything is read, sorted and with no repeat. A name
// that is none, or that an option parser would read as a flag, is a [UsageError].
func statusHosts(asked []string) ([]string, error) {
	for _, h := range asked {
		if !names.ValidLowerHost(h) {
			return nil, &UsageError{fmt.Errorf("%s is not a host name in lower case", canon.Quote([]byte(h)))}
		}
	}
	return slices.Compact(slices.Sorted(slices.Values(asked))), nil
}

type statusRead struct {
	service  *svc.Service
	tenant   string
	read     coordinator.Signer
	verifier sigdoc.Verifier
	head     policydoc.Doc
	servers  []string
	served   map[string]servedHead
	stuck    unfollowed
	store    hosts.Hosts
}

// Status reads what each server of the head applied, from the host's own signed report. Each HOST is checked before any read,
// the head is followed under the owner lock, and reports are read with no lock held. Expected comes from the head alone, so a
// withheld document or old report never reads clean.
func (p Publisher) Status(ctx context.Context, ask StatusAsk) (Status, error) {
	asked, err := statusHosts(ask.Hosts)
	if err != nil {
		return Status{}, err
	}
	var st Status
	var f statusRead
	err = p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		switch later, err := laterState(*s); {
		case err != nil:
			return err
		case !later:
			return nil
		}
		var err error
		f, st.Notes, err = p.followForStatus(ctx, paths, s, asked)
		return err
	})
	switch {
	case err != nil:
		return Status{}, err
	case f.service == nil:
		return Status{Info: []string{noPolicyYet}}, nil
	}
	now := p.Admin.Now()
	for _, name := range f.servers {
		st.Servers = append(st.Servers, f.line(ctx, name, now))
	}
	return st, nil
}

// followForStatus runs with the owner lock held and a published policy in the state. A server of asked that the head does not
// name is shown and not read, and with no asked every server of the head is shown.
func (p Publisher) followForStatus(ctx context.Context, paths localstate.Paths, s *keys.State, asked []string) (statusRead, []string, error) {
	service, err := s.Service()
	if err != nil {
		return statusRead{}, nil, err
	}
	readKey, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return statusRead{}, nil, err
	}
	followedHead, expired, err := p.followHead(ctx, paths, service, s, readKey.Read)
	if err != nil {
		return statusRead{}, nil, err
	}
	head := followedHead.Doc()
	var notes []string
	if expired {
		notes = append(notes, fmt.Sprintf("The policy expired at %s. %s", expiryOf(head), republishAdvice))
	}
	switch waits, err := localstate.PendingPublishExists(paths.Owner); {
	case err != nil:
		return statusRead{}, nil, err
	case waits:
		notes = append(notes, fmt.Sprintf("A policy that this device signed waits in %s. Run tilism publish.", filepath.Join(paths.Owner, localstate.PendingPublishFile)))
	}
	f := statusRead{service: service, tenant: s.Tenant, read: readKey.Read, head: head, servers: asked}
	if len(asked) == 0 {
		f.servers = slices.Sorted(slices.Values(hostNames(head)))
	}
	named := slices.DeleteFunc(slices.Clone(f.servers), func(name string) bool { _, ok := head.Hosts.Get(name); return !ok })
	reader, err := p.newServedReader(ctx, paths, service, s, readKey.Read, head)
	if err != nil {
		return statusRead{}, nil, err
	}
	f.verifier = reader.verifier
	if f.served, f.stuck, err = p.servedHeads(ctx, paths, service, s, readKey.Read, reader, named); err != nil {
		return statusRead{}, nil, err
	}
	if f.store, err = hosts.Load(paths.Owner); err != nil {
		return statusRead{}, nil, err
	}
	return f, notes, nil
}

// expectation is the document that the head says a server runs. hash is empty when there is none, and look says why.
type expectation struct {
	version uint64
	hash    string
	look    string
}

// expectation is what the service serves for name, read as [Publisher.refuseLagging] reads it, so status adds no rule of its
// own.
func (f statusRead) expectation(name string) expectation {
	served, ok := f.served[name]
	switch {
	case f.stuck[name] != "":
		return expectation{look: f.stuck[name]}
	case !ok:
		return expectation{look: fmt.Sprintf(noDocumentBehind, name)}
	case signer.CheckBundleTie(f.head, served.head.Grants) != nil:
		return expectation{look: fmt.Sprintf(removalBehind, name)}
	}
	return expectation{version: served.head.Grants.Version, hash: served.head.Hash}
}

// line is step 4 of [Publisher.Status] for 1 server, which the caller holds no lock for.
func (f statusRead) line(ctx context.Context, name string, now time.Time) ServerLine {
	record := f.store[name]
	line := ServerLine{Name: name, Applied: unknownFact, Expected: unknownFact, Reported: unknownFact, Pin: pinText(record.Pin)}
	if _, named := f.head.Hosts.Get(name); !named {
		line.Look = []string{fmt.Sprintf("not a server of the policy (version %d)", f.head.Version)}
		return line
	}
	want := f.expectation(name)
	if want.hash != "" {
		line.Expected = strconv.FormatUint(want.version, 10)
	} else {
		line.Look = append(line.Look, want.look)
	}
	report, _, err := enrol.ReadReport(ctx, enrol.KeyDocRead{
		Service: f.service, Tenant: f.tenant, Host: name, Read: f.read, Verifier: f.verifier, Head: f.head, Kept: record.KeyDoc, Now: now,
	})
	if err != nil {
		if errors.Is(err, enrol.ErrNoKeyDoc) || errors.Is(err, enrol.ErrNoReport) {
			line.Reported = neverReported
		}
		line.Look = append(line.Look, unreadLook(err))
		return line
	}
	at := time.Unix(int64(report.TS), 0).UTC() //nolint:gosec // G115: the decoder holds ts to 2^53-1
	line.Applied, line.Reported = appliedText(report), ago(now.Sub(at))
	switch err := enrol.Fresh(report, now); {
	case errors.Is(err, enrol.ErrStale):
		line.Look = append(line.Look, "not reporting since "+at.Format(time.RFC3339))
	case err != nil:
		line.Look = append(line.Look, "its clock is ahead: its newest report is dated "+at.Format(time.RFC3339))
	}
	return line.withReport(report, want, record.Pin)
}

func (l ServerLine) withReport(report hostreport.AppliedReport, want expectation, pin hosts.Pin) ServerLine {
	looks, info := enrol.Findings(report)
	l.Look, l.Info = append(l.Look, looks...), append(l.Info, info...)
	if want.hash == "" {
		return l
	}
	switch verdict, doubt := enrol.Judge(report, want.hash, pin); {
	case verdict == enrol.NotConfirmed:
		l.Look = append(l.Look, doubt)
	case verdict == enrol.Applied:
	case report.Hash == "":
		l.Look = append(l.Look, fmt.Sprintf("has applied no grants document, and version %d is expected", want.version))
	case report.Version < want.version:
		l.Look = append(l.Look, fmt.Sprintf("applied version %d, which is below the expected version %d", report.Version, want.version))
	case report.Version > want.version:
		l.Look = append(l.Look, fmt.Sprintf("runs version %d, which is above the version %d that the service serves, so the service serves an older document than the host runs", report.Version, want.version))
	default:
		l.Look = append(l.Look, fmt.Sprintf("runs another document at version %d than the one that is expected", want.version))
	}
	return l
}

// unreadLook is what status says of a host whose report could not be read. Words that are not this device's are clipped and
// quoted, and the causes that this device knows are said in fixed words, because the clip would cut the verifier's own prefix.
func unreadLook(err error) string {
	var call *enrol.CallError
	var bad *enrol.VerifyError
	switch {
	case errors.Is(err, enrol.ErrNoKeyDoc):
		return "never enrolled at the coordination service"
	case errors.Is(err, enrol.ErrNoReport):
		return "never reported"
	case errors.As(err, &call):
		return "could not be read: " + canon.Quote([]byte(call.Err.Error()))
	case errors.Is(err, sshsig.ErrUntrustedKey):
		return "unverifiable: it is not signed by a key that is trusted for it"
	case errors.Is(err, enrol.ErrKeyDocScope):
		return "unverifiable: its key document is for another tenant or host"
	case errors.Is(err, enrol.ErrReportHost):
		return "unverifiable: its report is for another host"
	case errors.As(err, &bad):
		return "unverifiable: " + canon.Quote([]byte(bad.Err.Error()))
	}
	return "unverifiable: " + canon.Quote([]byte(err.Error()))
}

func pinText(pin hosts.Pin) string {
	if pin == "" {
		return noPin
	}
	return string(pin)
}

func versionText(version uint64) string { return fmt.Sprintf("version %d", version) }

func appliedText(report hostreport.AppliedReport) string {
	if report.Hash == "" {
		return "nothing"
	}
	return versionText(report.Version)
}

func ago(d time.Duration) string {
	if d < 0 {
		return span(-d) + " ahead"
	}
	return span(d) + " ago"
}

func span(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}
