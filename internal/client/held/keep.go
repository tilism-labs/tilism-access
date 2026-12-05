package held

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/version"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

// PruneError is a keep whose writes all succeeded and whose prune of the store did not. What was kept is held.
type PruneError struct{ Err error }

func (e *PruneError) Error() string { return "the store could not be pruned: " + e.Err.Error() }

func (e *PruneError) Unwrap() error { return e.Err }

// KeepGrants stores docs, the grants documents that a publish signed, and prunes the store, never dropping a server's
// newest document. A document that does not parse, is not for head's tenant or names no server of head stops the keep
// before anything is written. A prune that fails after the writes is a [*PruneError], and the documents are held.
func KeepGrants(state string, head policydoc.Doc, docs []*commonv1.Entry) error {
	return keepGrants(state, head, docs, maxGrantsBytes)
}

func keepGrants(state string, head policydoc.Doc, docs []*commonv1.Entry, byteCap int64) error {
	servers := make(map[string]bool, head.Hosts.Len())
	for h := range head.Hosts.All() {
		servers[h.Name] = true
	}
	root := filepath.Join(state, dirName, grantsName)
	type file struct {
		path string
		line []byte
	}
	files := make([]file, len(docs))
	for i, e := range docs {
		g, err := decodeGrants(e.GetObject())
		switch {
		case err != nil:
			return fmt.Errorf("held: a set of access rules does not parse, so none is kept: %w", err)
		case g.Tenant != head.Tenant:
			return errors.New("held: a set of access rules is for another tenant than the policy, so none is kept")
		case !servers[g.Server]:
			return fmt.Errorf("held: a set of access rules is for %s, which the policy does not name, so none is kept", g.Server)
		}
		line, err := encode(wire.KindGrants, e)
		if err != nil {
			return fmt.Errorf("held: the access rules of %s: %w", g.Server, err)
		}
		dir, err := serverDir(root, g.Server)
		if err != nil {
			return err
		}
		files[i] = file{filepath.Join(dir, versionName(g.Version)), line}
	}
	for _, f := range files {
		if err := localstate.WriteFile(f.path, f.line); err != nil {
			return fmt.Errorf("held: %w", err)
		}
	}
	if err := pruneGrants(root, servers, byteCap); err != nil {
		return &PruneError{err}
	}
	return nil
}

// DropGrants removes the held file of each of docs that holds that very document, so that a push never sends a document
// that the coordination service refused. A later signing at the same version stays, and a document that is not held is
// no error.
func DropGrants(state string, docs []*commonv1.Entry) error {
	root := filepath.Join(state, dirName, grantsName)
	var errs []error
	for _, e := range docs {
		g, err := decodeGrants(e.GetObject())
		if err != nil {
			errs = append(errs, fmt.Errorf("held: a set of access rules does not parse, so it is not dropped: %w", err))
			continue
		}
		dir, err := serverDir(root, g.Server)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, removeIfHash(filepath.Join(dir, versionName(g.Version)), bundle.RecordID(e.GetObject())))
	}
	return errors.Join(errs...)
}

// removeIfHash removes the grants file at path when its object has the ID hash. A file that is missing, does not read or
// holds another document is left, and is no error.
func removeIfHash(path, hash string) error {
	env, _, err := readEnvelope(path, wire.KindGrants)
	if err == nil && bundle.RecordID(env.Object) == hash {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("held: %w", err)
		}
	}
	return nil
}

// KeepRecord stores entry, a signed revocation record, as unposted and prunes posted records to at most [maxRecords],
// oldest by `ts` first; the prune never removes an unposted record, because a bound never blocks a revocation. Only an
// owner's and an agent's records are kept, and others are refused. A prune that fails after the write is a [*PruneError],
// and the record is held.
func KeepRecord(state string, entry *commonv1.Entry) error {
	if _, err := checkRecord(entry); err != nil {
		return fmt.Errorf("held: the record is not kept: %w", err)
	}
	line, err := encode(wire.KindRevocation, entry)
	if err != nil {
		return fmt.Errorf("held: the record is not kept: %w", err)
	}
	if err := localstate.WriteFile(filepath.Join(state, dirName, unpostedName, recordName(bundle.RecordID(entry.GetObject()))), line); err != nil {
		return fmt.Errorf("held: %w", err)
	}
	if err := pruneRecords(state); err != nil {
		return &PruneError{err}
	}
	return nil
}

// QueueKeep stores entries, records that the coordination service took and that the kept set of tilism status could not take, in
// the keep queue. Nothing prunes it, because a record that left it unkept would be one that no check of a host counts.
func QueueKeep(state string, entries []*commonv1.Entry) error {
	var errs []error
	for _, e := range entries {
		if _, err := checkEntry(e); err != nil {
			errs = append(errs, fmt.Errorf("held: the record is not queued: %w", err))
			continue
		}
		line, err := encode(wire.KindRevocation, e)
		if err == nil {
			err = localstate.WriteFile(filepath.Join(state, dirName, keepingName, recordName(bundle.RecordID(e.GetObject()))), line)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("held: %w", err))
		}
	}
	return errors.Join(errs...)
}

// encode is the envelope that holds e's object and signatures, as a push sends it. The build ID is the host's to carry and
// never compare.
func encode(kind wire.Kind, e *commonv1.Entry) ([]byte, error) {
	return wire.Encode(wire.Envelope{Build: version.BuildID(), Kind: kind, Object: e.GetObject(), Sigs: e.GetSigs()})
}

// serverDir is the 1 place that a server name becomes a path, for [Load] and for the keeps. A name that is no server name
// has no directory, so no path made from it leaves the store.
func serverDir(root, server string) (string, error) {
	if !bundle.ValidServer(server) {
		return "", fmt.Errorf("held: %s is not a server name", canon.Quote([]byte(server)))
	}
	return filepath.Join(root, server), nil
}

type grantsFile struct {
	path    string
	server  string
	version uint64
	size    int64
	mod     time.Time
}

// pruneGrants removes the directory of every server that servers lacks, then each server's documents past [maxPerServer],
// then, while over byteCap, the oldest that are not their server's newest. It goes on past a failed removal, so 1 stuck
// file leaves the other bounds held.
func pruneGrants(root string, servers map[string]bool, byteCap int64) error {
	dirs, err := readDir(root)
	if err != nil {
		return err
	}
	var errs []error
	var older []grantsFile
	var total int64
	for _, d := range dirs {
		path := filepath.Join(root, d.Name())
		if !servers[d.Name()] || !d.IsDir() {
			errs = append(errs, os.RemoveAll(path))
			continue
		}
		files, err := serverFiles(path, d.Name())
		errs = append(errs, err)
		slices.SortFunc(files, func(a, b grantsFile) int { return cmp.Compare(b.version, a.version) })
		for i, f := range files {
			if i >= maxPerServer {
				errs = append(errs, os.Remove(f.path))
				continue
			}
			if i > 0 { // the newest of a server is never one that the byte bound removes
				older = append(older, f)
			}
			total += f.size
		}
	}
	slices.SortFunc(older, func(a, b grantsFile) int {
		return cmp.Or(a.mod.Compare(b.mod), strings.Compare(a.server, b.server), cmp.Compare(a.version, b.version))
	})
	for _, f := range older {
		if total <= byteCap {
			break
		}
		errs = append(errs, os.Remove(f.path))
		total -= f.size
	}
	return errors.Join(errs...)
}

// serverFiles lists the documents in dir, the directory of server, and removes the temporary files that a write cut short
// left. A file that is no document name is left alone.
func serverFiles(dir, server string) ([]grantsFile, error) {
	entries, err := readDir(dir)
	if err != nil {
		return nil, err
	}
	var files []grantsFile
	var errs []error
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		v, named := versionOf(e.Name())
		switch info, err := e.Info(); {
		case localstate.IsTemp(e.Name()):
			errs = append(errs, os.Remove(path))
		case !named || !e.Type().IsRegular():
		case err != nil:
			errs = append(errs, fmt.Errorf("held: %w", err))
		default:
			files = append(files, grantsFile{path: path, server: server, version: v, size: info.Size(), mod: info.ModTime()})
		}
	}
	return files, errors.Join(errs...)
}

// pruneRecords removes posted records, the oldest by `ts` first, until the store holds [maxRecords]; an unposted record
// counts toward the total and is never removed. A file that does not read as a record has a `ts` of 0, so it goes first.
func pruneRecords(state string) error {
	unposted, _, err := readDirUpTo(filepath.Join(state, dirName, unpostedName), maxUnpostedFiles)
	if err != nil {
		return err
	}
	var errs []error
	room := maxRecords
	for _, e := range unposted {
		switch {
		case localstate.IsTemp(e.Name()):
			errs = append(errs, os.Remove(filepath.Join(state, dirName, unpostedName, e.Name())))
		case e.Type().IsRegular():
			room--
		}
	}
	dir := filepath.Join(state, dirName, recordsName)
	entries, err := readDir(dir)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	type kept struct {
		path string
		ts   uint64
	}
	recs := make([]kept, 0, len(entries))
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		switch {
		case localstate.IsTemp(e.Name()):
			errs = append(errs, os.Remove(path))
		case e.Type().IsRegular():
			rec, _, _ := readRecord(path, e.Name(), checkRecord)
			recs = append(recs, kept{path, rec.TS})
		}
	}
	slices.SortFunc(recs, func(a, b kept) int { return cmp.Or(cmp.Compare(a.ts, b.ts), strings.Compare(a.path, b.path)) })
	for _, r := range recs[:max(0, len(recs)-max(0, room))] {
		errs = append(errs, os.Remove(r.path))
	}
	return errors.Join(errs...)
}
