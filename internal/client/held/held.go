// Package held keeps on the owner's device the signed objects that `tilism host push` sends with the coordination service
// down, and no key. Neither a keep nor [Load] verifies a signature: the host verifies every line before it applies it, so a
// planted file costs a refused line and never an applied change.
package held

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	dirName      = "held"
	grantsName   = "grants"
	recordsName  = "records"
	unpostedName = "unposted"
	keepingName  = "keeping"
	fileSuffix   = ".json"
	idPrefix     = "sha256:"
)

// maxPerServer is the lines of 1 push, so that the chain of 1 run of publishes fits it. maxGrantsBytes is all the grants
// documents of every server together, because 1 document may be 4 MiB.
const (
	maxPerServer         = wire.MaxFiles
	maxRecords           = 256
	maxGrantsBytes int64 = 256 << 20
)

// maxUnpostedFiles is the most entries of the unposted directory that a read lists. The prune leaves that directory
// alone, so nothing else bounds what something else has put in it.
const maxUnpostedFiles = 4 * maxRecords

type Document struct {
	Version  uint64
	Hash     string
	Previous string
	Line     []byte
}

// Entry is d's object and signatures, as the coordination service serves a grants document, for a reader that verifies them,
// because nothing here does. A line that is no grants envelope, or whose object does not have d's hash, is an error.
func (d Document) Entry() (*commonv1.Entry, error) {
	env, err := wire.Parse(d.Line)
	switch {
	case err != nil:
		return nil, err
	case env.Kind != wire.KindGrants:
		return nil, fmt.Errorf("the held line is a %s envelope, not a set of access rules", env.Kind)
	case bundle.RecordID(env.Object) != d.Hash:
		return nil, errors.New("the held line holds another document than its hash names")
	}
	return &commonv1.Entry{Object: env.Object, Sigs: env.Sigs}, nil
}

type Record struct {
	ID   string
	TS   uint64
	Line []byte
}

// Entry is r's object and signatures, as a post sends them. A line that is no envelope is an error.
func (r Record) Entry() (*commonv1.Entry, error) {
	env, err := wire.Parse(r.Line)
	if err != nil {
		return nil, err
	}
	return &commonv1.Entry{Object: env.Object, Sigs: env.Sigs}, nil
}

// Chain is what a push to 1 server has: the server's documents, oldest first, and every record that applies to it. The
// records that the coordination service has no verdict on come first, then the others, each group oldest first.
type Chain struct {
	Grants  []Document
	Records []Record
}

type Skipped struct {
	File string
	Why  error
}

// Load reads the chain that a push to server sends: the newest [maxPerServer] documents of server and at most [maxRecords] records, every unposted record first so that the
// bound never cuts one. A file that does not check out is skipped and named, and never sent.
func Load(state, tenant, server string) (Chain, []Skipped, error) {
	if !names.ValidTenant(tenant) {
		return Chain{}, nil, fmt.Errorf("held: %s is not a tenant ID", canon.Quote([]byte(tenant)))
	}
	dir, err := serverDir(filepath.Join(state, dirName, grantsName), server)
	if err != nil {
		return Chain{}, nil, err
	}
	docs, skipped, err := loadGrants(dir, tenant, server)
	if err != nil {
		return Chain{}, nil, err
	}
	recs, more, err := loadRecords(state, tenant)
	if err != nil {
		return Chain{}, nil, err
	}
	return Chain{Grants: docs, Records: recs}, append(skipped, more...), nil
}

// regularFiles lists the regular files of dir, but not the temporary file that a write cut short leaves, and skips and
// names anything else, because a link or a directory is not what this tool wrote. A limit above 0 lists at most that many
// entries and names dir as skipped when it holds more.
func regularFiles(dir string, limit int) (files []string, skipped []Skipped, err error) {
	var entries []fs.DirEntry
	more := false
	if limit > 0 {
		entries, more, err = readDirUpTo(dir, limit)
	} else {
		entries, err = readDir(dir)
	}
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		switch {
		case localstate.IsTemp(e.Name()):
		case !e.Type().IsRegular():
			skipped = append(skipped, Skipped{File: filepath.Join(dir, e.Name()), Why: errors.New("it is not a regular file")})
		default:
			files = append(files, e.Name())
		}
	}
	if more {
		skipped = append(skipped, Skipped{File: dir, Why: fmt.Errorf("it holds more than %d files, and the rest are not read", limit)})
	}
	return files, skipped, nil
}

func readDir(dir string) ([]fs.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("held: %w", err)
	}
	return entries, nil
}

func readDirUpTo(dir string, limit int) (entries []fs.DirEntry, more bool, err error) {
	d, err := os.Open(dir) //nolint:gosec // G304: a directory of the store
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("held: %w", err)
	}
	entries, err = d.ReadDir(limit + 1)
	if err = errors.Join(ignoreEOF(err), d.Close()); err != nil {
		return nil, false, fmt.Errorf("held: %w", err)
	}
	if len(entries) > limit {
		return entries[:limit], true, nil
	}
	return entries, false, nil
}

func ignoreEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// readEnvelope reads the file at path, which may hold at most the cap of kind, and parses it as an envelope of kind. It
// returns the bytes that were read, which [wire.Parse] accepts in canonical form only, so they are the line to send.
func readEnvelope(path string, kind wire.Kind) (wire.Envelope, []byte, error) {
	raw, err := localstate.ReadFile(path, int64(wire.Cap(kind)))
	if err != nil {
		return wire.Envelope{}, nil, err
	}
	env, err := wire.Parse(raw)
	switch {
	case err != nil:
		return wire.Envelope{}, nil, err
	case env.Kind != kind:
		return wire.Envelope{}, nil, fmt.Errorf("it holds a %s envelope, and this directory holds %s files", env.Kind, kind)
	}
	return env, raw, nil
}

// versionName is the file name of a grants document of version v. A name that another spelling of a number has (a
// leading zero, a plus sign) is no version, so each document has 1 file name.
func versionName(v uint64) string { return strconv.FormatUint(v, 10) + fileSuffix }

func versionOf(name string) (uint64, bool) {
	stem, ok := strings.CutSuffix(name, fileSuffix)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(stem, 10, 64)
	return v, err == nil && strconv.FormatUint(v, 10) == stem
}

func recordName(id string) string { return strings.TrimPrefix(id, idPrefix) + fileSuffix }

func recordIDOf(name string) (string, bool) {
	stem, ok := strings.CutSuffix(name, fileSuffix)
	id := idPrefix + stem
	return id, ok && names.ValidPreviousHash(id)
}

func loadGrants(dir, tenant, server string) ([]Document, []Skipped, error) {
	files, skipped, err := regularFiles(dir, 0)
	if err != nil {
		return nil, nil, err
	}
	type named struct {
		name    string
		version uint64
	}
	var found []named
	for _, f := range files {
		if v, ok := versionOf(f); ok {
			found = append(found, named{f, v})
		} else {
			skipped = append(skipped, Skipped{File: filepath.Join(dir, f), Why: errors.New("its name is not a version and .json")})
		}
	}
	slices.SortFunc(found, func(a, b named) int { return cmp.Compare(b.version, a.version) })
	found = found[:min(len(found), maxPerServer)]
	var docs []Document
	for _, f := range slices.Backward(found) {
		path := filepath.Join(dir, f.name)
		d, err := readGrants(path, tenant, server, f.version)
		if err != nil {
			skipped = append(skipped, Skipped{File: path, Why: err})
			continue
		}
		docs = append(docs, d)
	}
	return docs, skipped, nil
}

// readGrants compares the tenant, the server and the version of the decoded document with the caller's, so a file that
// sits in another server's directory is not that server's.
func readGrants(path, tenant, server string, version uint64) (Document, error) {
	env, raw, err := readEnvelope(path, wire.KindGrants)
	if err != nil {
		return Document{}, err
	}
	g, err := decodeGrants(env.Object)
	switch {
	case err != nil:
		return Document{}, err
	case g.Tenant != tenant:
		return Document{}, errors.New("it is for another tenant")
	case g.Server != server:
		return Document{}, fmt.Errorf("it is for the server %s", canon.Quote([]byte(g.Server)))
	case g.Version != version:
		return Document{}, fmt.Errorf("its version is %d, and its name says %d", g.Version, version)
	}
	return Document{Version: g.Version, Hash: bundle.RecordID(env.Object), Previous: g.Previous, Line: raw}, nil
}

func decodeGrants(object []byte) (bundle.Grants, error) {
	d, err := bundle.ParseDraft(bundle.KindGrants, object)
	if err != nil {
		return bundle.Grants{}, err
	}
	g, _ := d.DraftGrants()
	return g, nil
}

// loadRecords is the records that a push sends: every unposted record, then the newest posted ones that [maxRecords]
// leaves room for, each group oldest first. Every record is for the whole tenant, so each server gets the same.
func loadRecords(state, tenant string) ([]Record, []Skipped, error) {
	unposted, skipped, err := readRecordDir(filepath.Join(state, dirName, unpostedName), tenant, maxUnpostedFiles, checkRecord)
	if err != nil {
		return nil, nil, err
	}
	posted, more, err := readRecordDir(filepath.Join(state, dirName, recordsName), tenant, 0, checkRecord)
	if err != nil {
		return nil, nil, err
	}
	unposted = newest(unposted, maxRecords)
	posted = slices.DeleteFunc(posted, func(r Record) bool {
		return slices.ContainsFunc(unposted, func(u Record) bool { return u.ID == r.ID })
	})
	posted = newest(posted, maxRecords-len(unposted))
	return append(unposted, posted...), append(skipped, more...), nil
}

func newest(recs []Record, n int) []Record { return recs[max(0, len(recs)-n):] }

// readRecordDir reads the records in dir that are for tenant and that check takes, oldest first, and names every file
// that it can't take. limit is the most files that it lists, and 0 means all of them.
func readRecordDir(dir, tenant string, limit int, check func(*commonv1.Entry) (bundle.Revocation, error)) ([]Record, []Skipped, error) {
	files, skipped, err := regularFiles(dir, limit)
	if err != nil {
		return nil, nil, err
	}
	recs := make([]Record, 0, len(files))
	for _, f := range files {
		path := filepath.Join(dir, f)
		rec, rev, err := readRecord(path, f, check)
		switch {
		case err != nil:
		case rev.Tenant != tenant:
			err = errors.New("it is for another tenant")
		default:
			recs = append(recs, rec)
			continue
		}
		skipped = append(skipped, Skipped{File: path, Why: err})
	}
	slices.SortFunc(recs, func(a, b Record) int { return cmp.Or(cmp.Compare(a.TS, b.TS), strings.Compare(a.ID, b.ID)) })
	return recs, skipped, nil
}

// Unposted is the records that this device holds and that the coordination service has given no verdict on, for the caller's tenant, oldest first.
// A file that does not check out is skipped and named, and never posted.
func Unposted(state, tenant string) ([]Record, []Skipped, error) {
	if !names.ValidTenant(tenant) {
		return nil, nil, fmt.Errorf("held: %s is not a tenant ID", canon.Quote([]byte(tenant)))
	}
	return readRecordDir(filepath.Join(state, dirName, unpostedName), tenant, maxUnpostedFiles, checkRecord)
}

// Queued is the keep queue of the caller's tenant ([QueueKeep]), oldest first: the records that the coordination service
// took and that the kept set has not taken yet, of any scope. A file that does not check out is skipped and named.
func Queued(state, tenant string) ([]Record, []Skipped, error) {
	if !names.ValidTenant(tenant) {
		return nil, nil, fmt.Errorf("held: %s is not a tenant ID", canon.Quote([]byte(tenant)))
	}
	return readRecordDir(filepath.Join(state, dirName, keepingName), tenant, maxUnpostedFiles, checkEntry)
}

// DropQueued takes the record with ID id out of the keep queue, once the kept set holds it. A record that is not queued is no
// error, and an id that is no record ID is refused, so that no path is made from it.
func DropQueued(state, id string) error {
	if !names.ValidPreviousHash(id) {
		return fmt.Errorf("held: %s is not a record ID", canon.Quote([]byte(id)))
	}
	if err := os.Remove(filepath.Join(state, dirName, keepingName, recordName(id))); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("held: %w", err)
	}
	return nil
}

// Settle moves the record with ID id out of the unposted ones once the coordination service has given a verdict on it; a
// record whose post failed stays unposted. A record that is not unposted is no error, and an id that is no record ID is
// refused, so that no path is made from it.
func Settle(state, id string) error {
	if !names.ValidPreviousHash(id) {
		return fmt.Errorf("held: %s is not a record ID", canon.Quote([]byte(id)))
	}
	to := filepath.Join(state, dirName, recordsName)
	if err := os.MkdirAll(to, 0o700); err != nil {
		return fmt.Errorf("held: %w", err)
	}
	name := recordName(id)
	if err := os.Rename(filepath.Join(state, dirName, unpostedName, name), filepath.Join(to, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("held: %w", err)
	}
	return nil
}

// readRecord reads the record in the file called name at path, which check takes. Its name must be the ID of its object, so
// that a file can't stand for another record or twice for 1.
func readRecord(path, name string, check func(*commonv1.Entry) (bundle.Revocation, error)) (Record, bundle.Revocation, error) {
	id, ok := recordIDOf(name)
	if !ok {
		return Record{}, bundle.Revocation{}, errors.New("its name is not an ID and .json")
	}
	env, raw, err := readEnvelope(path, wire.KindRevocation)
	if err != nil {
		return Record{}, bundle.Revocation{}, err
	}
	rev, err := check(&commonv1.Entry{Object: env.Object, Sigs: env.Sigs})
	switch {
	case err != nil:
		return Record{}, bundle.Revocation{}, err
	case bundle.RecordID(env.Object) != id:
		return Record{}, bundle.Revocation{}, errors.New("its name is not the ID of its record")
	}
	return Record{ID: id, TS: rev.TS, Line: raw}, rev, nil
}

// checkRecord is [checkEntry] and also refuses a scope other than the tenant, because the service fails the whole call for a
// record of a server that has no stored head, and a push sends every held record to every server.
func checkRecord(entry *commonv1.Entry) (bundle.Revocation, error) {
	rev, err := checkEntry(entry)
	if err == nil && rev.Scope != names.ScopeTenant {
		return bundle.Revocation{}, fmt.Errorf("its scope is %s, and a push sends every held record to every server", canon.Quote([]byte(rev.Scope)))
	}
	return rev, err
}

// checkEntry reads entry as an owner's or an agent's record and refuses what makes the coordination service fail the whole
// PostRecords call: an entry that fails the entry check of a record, a signature whose armor does not read, and a signature
// outside the namespace of the record's kind. It verifies no signature.
func checkEntry(entry *commonv1.Entry) (bundle.Revocation, error) {
	if err := commonv1.ValidateEntry(entry, commonv1.MaxRecordObject); err != nil {
		return bundle.Revocation{}, fmt.Errorf("it fails the entry check of a posted record: %w", err)
	}
	var errs []error
	for _, k := range [...]struct {
		kind      bundle.Kind
		namespace string
	}{{bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner}, {bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent}} {
		d, err := bundle.ParseDraft(k.kind, entry.GetObject())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for i, sig := range entry.GetSigs() {
			ns, err := sshsig.Namespace(sig)
			switch {
			case err != nil:
				return bundle.Revocation{}, fmt.Errorf("its signature %d does not read: %w", i+1, err)
			case ns != k.namespace:
				return bundle.Revocation{}, fmt.Errorf("its signature %d is in the namespace %s, and a record of this kind is signed in %s", i+1, canon.Quote([]byte(ns)), k.namespace)
			}
		}
		rev, _ := d.DraftRevocation()
		return rev, nil
	}
	return bundle.Revocation{}, fmt.Errorf("it is no owner or agent record: %w", errors.Join(errs...))
}
