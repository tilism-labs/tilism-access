package audit

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// Archive is the policy versions that the device has verified and the owner's follower archived, which the check reads for the
// agents' keys of the versions in a row's scope.
type Archive interface {
	// Versions are the documents from the version from to the newest that the device holds, oldest first. The first may be of a
	// version above from, when the archive lacks the versions between.
	Versions(ctx context.Context, from uint64) ([]policydoc.Doc, error)
	Prune(below uint64) error
}

type version struct {
	number  uint64
	doc     policydoc.Doc
	agents  map[string]string
	keys    map[string]bool
	hosts   []string
	ca      *RoutineCA
	signers map[string]bool
}

// readVersion is the version that doc holds. A key that is no key line can't be in a document that the follower verified, and
// is an error.
func readVersion(doc policydoc.Doc) (version, error) {
	v := version{number: doc.Version, doc: doc, agents: make(map[string]string, doc.Agents.Len()), keys: make(map[string]bool, doc.Agents.Len()), signers: make(map[string]bool)}
	signers, err := signerLines(doc)
	if err != nil {
		return version{}, fmt.Errorf("audit: policy version %d: %w", doc.Version, err)
	}
	for _, fp := range signers {
		v.signers[fp] = true
	}
	for agent := range doc.Agents.All() {
		fp, err := fingerprintOf(agent.Value.Key)
		if err != nil {
			return version{}, fmt.Errorf("audit: the agent %q of policy version %d: %w", agent.Name, doc.Version, err)
		}
		v.agents[agent.Name], v.keys[fp] = fp, true
	}
	for host := range doc.Hosts.All() {
		v.hosts = append(v.hosts, host.Name)
	}
	ca, named, err := routineCAOf(doc)
	if err != nil {
		return version{}, err
	}
	if named {
		v.ca = &ca
	}
	return v, nil
}

// routineCAOf is the routine CA key of doc with its operator, and whether doc names one. It is the 1 reader of that member, so a
// run that notes the CA keys of versions whose agents it does not read takes the same key as one that reads them whole.
func routineCAOf(doc policydoc.Doc) (ca RoutineCA, named bool, err error) {
	if doc.RoutineCA == "" {
		return RoutineCA{}, false, nil
	}
	fp, err := fingerprintOf(doc.RoutineCA)
	if err != nil {
		return RoutineCA{}, false, fmt.Errorf("audit: the routine CA of policy version %d: %w", doc.Version, err)
	}
	return RoutineCA{Fingerprint: fp, Operator: doc.RoutineCAOperator}, true, nil
}

func signerLines(doc policydoc.Doc) ([]string, error) {
	var lines []string
	for _, k := range doc.AdminKeys.All() {
		lines = append(lines, k.Key)
	}
	for d := range doc.Delegations.All() {
		for _, k := range d.Value.Keys.All() {
			lines = append(lines, k)
		}
	}
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		fp, err := fingerprintOf(line)
		if err != nil {
			return nil, err
		}
		out = append(out, fp)
	}
	return out, nil
}

func fingerprintOf(line string) (string, error) {
	key, err := names.KeyLine(line)
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(key), nil
}

func readVersions(docs []policydoc.Doc) ([]version, error) {
	out := make([]version, 0, len(docs))
	for _, d := range docs {
		v, err := readVersion(d)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// noteVersions keeps for the life of the state the routine CA keys and each agent key that a version dropped. A key that is
// seen dropped has no bound until a later run stores a head, and one that was seen before keeps the bound that it has.
func (s *State) noteVersions(versions []version) {
	for i, v := range versions {
		if v.ca != nil {
			s.noteCA(*v.ca)
		}
		if i == 0 {
			continue
		}
		for _, fp := range slices.Sorted(maps.Keys(versions[i-1].keys)) {
			if !v.keys[fp] && !slices.ContainsFunc(s.DropBounds, func(d DropBound) bool { return d.Fingerprint == fp }) {
				s.DropBounds = append(s.DropBounds, DropBound{Fingerprint: fp})
			}
		}
	}
}

func (s *State) noteRoutineCAs(docs []policydoc.Doc) error {
	for _, doc := range docs {
		ca, named, err := routineCAOf(doc)
		if err != nil {
			return err
		}
		if named {
			s.noteCA(ca)
		}
	}
	return nil
}

func (s *State) noteCA(ca RoutineCA) {
	if !slices.Contains(s.RoutineCAs, ca) {
		s.RoutineCAs = append(s.RoutineCAs, ca)
	}
}

func fromVersion(docs []policydoc.Doc, from uint64) []policydoc.Doc {
	return slices.DeleteFunc(slices.Clone(docs), func(d policydoc.Doc) bool { return d.Version < from })
}

// scopeOf is the versions from the version from to the newest. When the archive lacks the oldest ones, the scope starts at
// the oldest that it holds, which can only narrow what a key may be.
func scopeOf(versions []version, from uint64) []version {
	i, _ := slices.BinarySearchFunc(versions, from, func(v version, from uint64) int {
		switch {
		case v.number < from:
			return -1
		case v.number > from:
			return 1
		}
		return 0
	})
	return versions[i:]
}
