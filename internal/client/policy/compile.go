package policy

import (
	"errors"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type Sources struct {
	Tenant            string
	Version           uint64
	Previous          string
	Expires           int64
	AdminKeys         policydoc.List[policydoc.AdminKey]
	AdminThreshold    uint64
	ReadKeys          policydoc.List[policydoc.ReadKey]
	RoutineCA         string
	RoutineCAOperator string
	CAHost            policydoc.CAHost
	NarrowingKey      string
	SyncKeys          policydoc.List[string]
	Services          policydoc.Services
	Carried           Carried
	// HeadGrants are the grants of the head that the policy follows, and none for a first policy. They only let a pair of
	// grants that give the same access through when the head already held both.
	HeadGrants policydoc.List[policydoc.Grant]
	// HeadUnknown is set only by [OwnerSources], whose offline check has no head, so the compile leaves the rule on carried
	// pairs to `publish`, which checks against the real head.
	HeadUnknown bool
}

// Carried are the fields that every reader accepts and that a publish of policy.yaml never changes. The policy after a head
// takes them from the head byte for byte, so that a device that can't change them never drops what a newer device wrote.
type Carried struct {
	RevokedHostKeys policydoc.List[string]
	ConsoleURL      string
}

// carriedFrom is what head carries into the policy after it. It is the 1 place that names those fields of a head, so a field
// that joins them is carried by every policy that follows a head.
func carriedFrom(head policydoc.Doc) Carried {
	return Carried{RevokedHostKeys: head.RevokedHostKeys, ConsoleURL: head.Services.ConsoleURL}
}

// setOn sets every field of doc that the sources hold and is the one place that says which fields those are, for
// [Compile] and [CheckCurrent]. The console URL is set from Carried after the services, so that no source of the service
// pins can drop it.
func (s Sources) setOn(doc *policydoc.Doc) {
	doc.Tenant, doc.Version, doc.Previous, doc.Expires = s.Tenant, s.Version, s.Previous, s.Expires
	doc.AdminKeys, doc.AdminThreshold, doc.ReadKeys = s.AdminKeys, s.AdminThreshold, s.ReadKeys
	doc.RoutineCA, doc.RoutineCAOperator, doc.CAHost = s.RoutineCA, s.RoutineCAOperator, s.CAHost
	doc.NarrowingKey, doc.SyncKeys, doc.Services = s.NarrowingKey, s.SyncKeys, s.Services
	doc.RevokedHostKeys, doc.Services.ConsoleURL = s.Carried.RevokedHostKeys, s.Carried.ConsoleURL
}

// setOn sets every field of doc that the file holds, and leaves the fields that [Sources] holds. It and [fileOf], its
// reverse, are the only places that list the fields of a File.
func (f File) setOn(doc *policydoc.Doc) {
	doc.Hosts, doc.Agents, doc.Roles, doc.Grants, doc.Delegations = f.Hosts, f.Agents, f.Roles, f.Grants, f.Delegations
	doc.BreakGlass, doc.RoutineSyncHours = f.BreakGlass, f.RoutineSyncHours
}

// fileOf is the reverse of [File.setOn], so that the compile of a published document gives the grants documents that its
// file gave.
func fileOf(doc policydoc.Doc) File {
	return File{Hosts: doc.Hosts, Agents: doc.Agents, Roles: doc.Roles, Grants: doc.Grants, Delegations: doc.Delegations,
		BreakGlass: doc.BreakGlass, RoutineSyncHours: doc.RoutineSyncHours}
}

// unscanned judges every host by the root groups of every OS family, because no host has been scanned yet.
func unscanned(string) rootgroups.Family { return rootgroups.Unknown }

// Compile joins the file with its sources into the policy document and its canonical bytes. policydoc.Encode reads them back
// as ParseDraft does, so a refusal of a rule or a limit comes from it first, then the rule that no publish makes a new pair
// of grants that give the same access, and then CheckRootGroups.
func Compile(f File, s Sources) (policydoc.Doc, []byte, error) {
	var doc policydoc.Doc
	f.setOn(&doc)
	s.setOn(&doc)
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		return policydoc.Doc{}, nil, err
	}
	if !s.HeadUnknown {
		if err := policydoc.CheckNoNewSameGrant(doc.Grants, s.HeadGrants); err != nil {
			return policydoc.Doc{}, nil, err
		}
	}
	if err := policydoc.CheckRootGroups(doc, unscanned); err != nil {
		return policydoc.Doc{}, nil, err
	}
	return doc, raw, nil
}

// VendorFindings is a finding at the line of each grant of the policy.yaml in data that the vendor rule refuses when the
// vendor holds the routine CA, so that the owner can drop them before the vendor is given the CA. A file that does not
// decode returns its findings with [ErrRefused].
func VendorFindings(data []byte) ([]Finding, error) {
	f, found := Decode(data)
	if hasError(found) {
		return found, ErrRefused
	}
	var doc policydoc.Doc
	f.setOn(&doc)
	var out []Finding
	for _, breach := range doc.VendorBreaches(true) {
		out = append(out, f.compileFinding(breach))
	}
	return out, nil
}

// ErrHeadRefused is a head that the compile of its own file refuses, as a head that an older build made may be when a rule
// has tightened since. No policy is made from the head.
var ErrHeadRefused = errors.New("policy: your published policy's own file has errors")

// CompileHead is [CompileData] for a policy made from head and not from policy.yaml, so a publish that carries only what src
// changes is made from the head the owner verified. The 1 error finding of the grants is [ErrHeadRefused]; warnings never
// stop it, since the head was signed with them.
func CompileHead(head policydoc.Doc, src Sources, heads map[string]Head) (Compiled, error) {
	f := fileOf(head)
	doc, raw, err := Compile(f, src)
	if err != nil {
		return Compiled{}, err
	}
	grants, found := CompileGrants(f, doc, heads)
	for _, finding := range found {
		if !finding.Warning {
			return Compiled{}, fmt.Errorf("%w: %s", ErrHeadRefused, finding.Message)
		}
	}
	return Compiled{Doc: doc, Raw: raw, Grants: grants}, nil
}

var reasons = []struct {
	sentinel error
	name     string
}{
	{policydoc.ErrName, "Name"}, {policydoc.ErrKey, "Key"}, {policydoc.ErrInvalid, "Invalid"},
	{policydoc.ErrRootGroup, "RootGroup"}, {policydoc.ErrLimit, "Limit"},
	{bundle.ErrName, "Name"}, {bundle.ErrInvalid, "Invalid"},
}

func withReason(err error) string {
	msg := err.Error()
	for _, r := range reasons {
		if errors.Is(err, r.sentinel) {
			return msg + " (" + r.name + ")"
		}
	}
	return msg
}

func (f File) lineOf(path string) int {
	for {
		if line, ok := f.lines[path]; ok {
			return line
		}
		i := strings.LastIndexAny(path, ".[")
		if i < 0 {
			return 1
		}
		path = path[:i]
	}
}

func (f File) compileFinding(err error) Finding {
	line := 1
	var field *policydoc.FieldError
	if errors.As(err, &field) {
		line = f.lineOf(field.Path)
	}
	return Finding{Line: line, Message: withReason(err)}
}
