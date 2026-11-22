package cmdtab

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

// statusVersion is the `v` of `status --json`. A change to a key, a type or a meaning of it is the next version.
const statusVersion = 1

// statusDoc is the document that `status --json` prints. Its lists are never nil, so that an empty one is `[]`.
type statusDoc struct {
	V         int            `json:"v"`
	SetUp     bool           `json:"set_up"`
	CheckedAt string         `json:"checked_at"`
	Policy    *statusPolicy  `json:"policy"`
	Devices   []statusDevice `json:"devices"`
	Servers   []statusServer `json:"servers"`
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

// statusJSON prints the document in 1 write after [publish.Publisher.Status] has finished, so that any error leaves stdout
// empty. A machine that is not set up (setUp false) prints the document of no account and reads nothing. A lapsed head is
// [ExitLook], because a document judged against it would show a tick that nothing vouches for.
func (c *Call) statusJSON(ctx context.Context, setUp bool, readOwner func(context.Context, *Call) (publish.Status, error)) error {
	doc := statusDoc{V: statusVersion, CheckedAt: jsondoc.Time(c.adminFor().Now()), Devices: []statusDevice{}, Servers: []statusServer{}}
	if setUp {
		owner, err := c.readOwner(ctx, readOwner)
		if err != nil {
			return err
		}
		if owner.Expired != "" {
			return &ExitError{ExitLook, errors.New(owner.Expired)}
		}
		doc = newStatusDoc(owner)
	}
	return jsondoc.Write(c.Stdout, doc)
}

// newStatusDoc is the document of an owner whose setup is complete. When s has no head, because no policy is published,
// the document has no policy, no device and no server.
func newStatusDoc(s publish.Status) statusDoc {
	doc := statusDoc{V: statusVersion, SetUp: true, CheckedAt: jsondoc.Time(s.At), Devices: []statusDevice{}, Servers: []statusServer{}}
	if s.Head == nil {
		return doc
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
