package changes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

const version = 1

// Sentinels for a file that is read and refused. A missing file is [fs.ErrNotExist], and one over [MaxBytes] is
// [localstate.ErrTooLarge].
var (
	// ErrFormat is a file whose layout this package does not read: another version, an unknown key, a server that is
	// named twice or is no host name, or an entry that fails its own validation.
	ErrFormat        = errors.New("changes: the file is not a change that this version of Tilism Access reads")
	ErrTooManyGrants = errors.New("changes: the file has more sets of access rules than a policy has servers")
	ErrNoChange      = errors.New("no change waits on this device")
	ErrOtherChange   = errors.New("another change waits on this device")
)

// envelope is the file as it is written. Pair and the request of each entry are kept raw so that the file's own keys are
// checked before any message is decoded.
type envelope struct {
	V           int             `json:"v"`
	Pair        json.RawMessage `json:"pair"`
	Grants      json.RawMessage `json:"grants"`
	Records     json.RawMessage `json:"records,omitempty"`
	Refused     Refusal         `json:"refused,omitempty"`
	OwnerChange string          `json:"owner_change,omitempty"`
	Revoke      string          `json:"revoke,omitempty"`
	RevokeKey   string          `json:"revoke_key,omitempty"`
}

type entry struct {
	Server  string          `json:"server"`
	Request json.RawMessage `json:"request"`
}

type recordEntry struct {
	Entry json.RawMessage `json:"entry"`
}

// Read reads the change that file keeps, and a missing file is [fs.ErrNotExist]. It reads at most [MaxBytes] and refuses
// more than [MaxGrants] entries before it decodes any, so a change that it returns is well formed and its signatures are
// unread.
func Read(ctx context.Context, file string) (Change, error) { return read(ctx, file, MaxBytes) }

func read(ctx context.Context, file string, limit int64) (Change, error) {
	raw, err := localstate.ReadFile(file, limit)
	if err != nil {
		return Change{}, fmt.Errorf("changes: %w", err)
	}
	return decode(ctx, raw, file)
}

// ReadFrom is [Read] for a change that r holds, named name, and refuses more than limit bytes with
// [localstate.ErrTooLarge]. A caller that opens a path it does not own checks that the open file is a regular one first,
// because r may block.
func ReadFrom(ctx context.Context, r io.Reader, name string, limit int64) (Change, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return Change{}, fmt.Errorf("changes: read %s: %w", name, err)
	}
	if int64(len(raw)) > limit {
		return Change{}, fmt.Errorf("changes: %s is over %d bytes: %w", name, limit, localstate.ErrTooLarge)
	}
	return decode(ctx, raw, name)
}

func decode(ctx context.Context, raw []byte, file string) (Change, error) {
	var probe struct {
		V json.RawMessage `json:"v"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return Change{}, fmt.Errorf("%s is not a change: %w: %w", file, ErrFormat, err)
	}
	var (
		c   Change
		err error
	)
	if probe.V == nil {
		c.Pair, err = decodePair(ctx, raw)
	} else {
		c, err = decodeEnvelope(ctx, raw)
	}
	if err != nil {
		return Change{}, fmt.Errorf("%s is not a change: %w", file, err)
	}
	return c, nil
}

func decodePair(ctx context.Context, raw []byte) (*ownerv1.PublishPolicyRequest, error) {
	limit, err := coordinator.PublishPolicyCap()
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, fmt.Errorf("%w: the policy and key list are %d bytes, over the %d that a policy upload may be", ErrFormat, len(raw), limit)
	}
	req := &ownerv1.PublishPolicyRequest{}
	if err := wire.Codec().UnmarshalRead(ctx, bytes.NewReader(raw), req); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	return req, nil
}

// checkKeys refuses the JSON object in raw unless each of its keys is 1 of allowed, spelled exactly, and appears once.
// encoding/json matches a key without regard to case and keeps the last of a duplicate, so a file that another reader
// would read differently is refused here.
func checkKeys(raw []byte, allowed ...string) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return fmt.Errorf("%w: it is no JSON object", ErrFormat)
	}
	seen := make(map[string]bool, len(allowed))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrFormat, err)
		}
		key, _ := tok.(string)
		switch {
		case !slices.Contains(allowed, key):
			return fmt.Errorf("%w: the key %q is not one of %q", ErrFormat, key, allowed)
		case seen[key]:
			return fmt.Errorf("%w: the key %q is there twice", ErrFormat, key)
		}
		seen[key] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return fmt.Errorf("%w: %w", ErrFormat, err)
		}
	}
	return nil
}

// decodeEnvelope reads the file of version 1 in raw. The entries are counted as they are split, so that more than
// [MaxGrants] of them end the read before the first is decoded.
func decodeEnvelope(ctx context.Context, raw []byte) (Change, error) {
	if err := checkKeys(raw, "v", "pair", "grants", "records", "refused", "owner_change", "revoke", "revoke_key"); err != nil {
		return Change{}, err
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Change{}, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if env.V != version {
		return Change{}, fmt.Errorf("%w: it is layout %d, and this version of Tilism Access reads layout %d", ErrFormat, env.V, version)
	}
	if !env.Refused.valid() {
		return Change{}, fmt.Errorf("%w: %q is not how a refusal ends", ErrFormat, string(env.Refused))
	}
	if env.OwnerChange != "" {
		if _, err := ownerchange.ParseID(env.OwnerChange); err != nil {
			return Change{}, fmt.Errorf("%w: %w", ErrFormat, err)
		}
	}
	switch {
	case env.Revoke == "" && env.RevokeKey == "":
	case !policydoc.ValidAgentName(env.Revoke):
		return Change{}, fmt.Errorf("%w: %q is not the name of an agent", ErrFormat, env.Revoke)
	case !validKeyLine(env.RevokeKey):
		return Change{}, fmt.Errorf("%w: the revocation owed for %q names no key", ErrFormat, env.Revoke)
	case env.OwnerChange == "":
		return Change{}, fmt.Errorf("%w: a revocation is owed only by the pair of an owner change", ErrFormat)
	}
	pair, err := decodePair(ctx, env.Pair)
	if err != nil {
		return Change{}, err
	}
	entries, err := splitEntries(env.Grants)
	if err != nil {
		return Change{}, err
	}
	grants := make([]Grants, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		g, err := decodeGrants(ctx, e)
		if err != nil {
			return Change{}, err
		}
		if seen[g.Server] {
			return Change{}, fmt.Errorf("%w: 2 sets of access rules for server %q", ErrFormat, g.Server)
		}
		seen[g.Server] = true
		grants = append(grants, g)
	}
	records, err := decodeRecords(ctx, env.Records)
	if err != nil {
		return Change{}, err
	}
	return Change{Pair: pair, Grants: grants, Records: records, Refused: env.Refused, OwnerChange: env.OwnerChange, Revoke: env.Revoke, RevokeKey: env.RevokeKey}, nil
}

func validKeyLine(line string) bool {
	_, err := names.KeyLine(line)
	return err == nil
}

func decodeRecords(ctx context.Context, array json.RawMessage) ([]Record, error) {
	if len(array) == 0 || string(array) == "null" {
		return nil, nil
	}
	var texts []json.RawMessage
	if err := json.Unmarshal(array, &texts); err != nil {
		return nil, fmt.Errorf("%w: records is not a list: %w", ErrFormat, err)
	}
	records := make([]Record, len(texts))
	for i, text := range texts {
		if err := checkKeys(text, "entry"); err != nil {
			return nil, err
		}
		var r recordEntry
		if err := json.Unmarshal(text, &r); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrFormat, err)
		}
		e := &commonv1.Entry{}
		if err := wire.Codec().UnmarshalRead(ctx, bytes.NewReader(r.Entry), e); err != nil {
			return nil, fmt.Errorf("%w: record %d: %w", ErrFormat, i, err)
		}
		if err := commonv1.ValidateEntry(e, commonv1.MaxRecordObject); err != nil {
			return nil, fmt.Errorf("%w: record %d: %w", ErrFormat, i, err)
		}
		records[i] = Record{Entry: e}
	}
	return records, nil
}

// splitEntries splits the array of entries without decoding any of them, and stops at the entry after the [MaxGrants]th.
func splitEntries(array json.RawMessage) ([]entry, error) {
	if len(array) == 0 || string(array) == "null" {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(array))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return nil, fmt.Errorf("%w: grants is not a list", ErrFormat)
	}
	var entries []entry
	for dec.More() {
		if len(entries) == MaxGrants {
			return nil, fmt.Errorf("%w: over the %d servers that a policy has", ErrTooManyGrants, MaxGrants)
		}
		var text json.RawMessage
		if err := dec.Decode(&text); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrFormat, err)
		}
		var e entry
		if err := checkKeys(text, "server", "request"); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(text, &e); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrFormat, err)
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func decodeGrants(ctx context.Context, e entry) (Grants, error) {
	if !bundle.ValidServer(e.Server) {
		return Grants{}, fmt.Errorf("%w: %q is not the name of a server", ErrFormat, e.Server)
	}
	req := &ownerv1.PublishGrantsRequest{}
	if err := wire.Codec().UnmarshalRead(ctx, bytes.NewReader(e.Request), req); err != nil {
		return Grants{}, fmt.Errorf("%w: the access rules of %s: %w", ErrFormat, e.Server, err)
	}
	if err := req.Validate(); err != nil {
		return Grants{}, fmt.Errorf("%w: the access rules of %s: %w", ErrFormat, e.Server, err)
	}
	return Grants{Server: e.Server, Request: req}, nil
}

// Encode is the file of c, which [Read] reads back. It refuses a change over [MaxBytes] with [localstate.ErrTooLarge] and any
// change that the reader would refuse, because it reads back what it wrote with the reader's own decoder, so a file that was
// written can always be read and cancelled.
func Encode(ctx context.Context, c Change) ([]byte, error) { return encode(ctx, c, MaxBytes) }

func encode(ctx context.Context, c Change, limit int64) ([]byte, error) {
	var pair bytes.Buffer
	if err := wire.Codec().MarshalWrite(ctx, &pair, c.Pair); err != nil {
		return nil, err
	}
	entries := make([]entry, len(c.Grants))
	for i, g := range c.Grants {
		var req bytes.Buffer
		if err := wire.Codec().MarshalWrite(ctx, &req, g.Request); err != nil {
			return nil, err
		}
		entries[i] = entry{Server: g.Server, Request: req.Bytes()}
	}
	grants, err := json.Marshal(entries)
	if err != nil {
		return nil, fmt.Errorf("changes: %w", err)
	}
	records, err := encodeRecords(ctx, c.Records)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(envelope{V: version, Pair: pair.Bytes(), Grants: grants, Records: records, Refused: c.Refused, OwnerChange: c.OwnerChange, Revoke: c.Revoke, RevokeKey: c.RevokeKey})
	if err != nil {
		return nil, fmt.Errorf("changes: %w", err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("the change takes %d bytes, over the %d that a change file holds: %w", len(raw), limit, localstate.ErrTooLarge)
	}
	if _, err := decodeEnvelope(ctx, raw); err != nil {
		return nil, fmt.Errorf("the change would not be read back: %w", err)
	}
	return raw, nil
}

func encodeRecords(ctx context.Context, records []Record) (json.RawMessage, error) {
	if len(records) == 0 {
		return nil, nil
	}
	texts := make([]recordEntry, len(records))
	for i, r := range records {
		var buf bytes.Buffer
		if err := wire.Codec().MarshalWrite(ctx, &buf, r.Entry); err != nil {
			return nil, err
		}
		texts[i] = recordEntry{Entry: buf.Bytes()}
	}
	array, err := json.Marshal(texts)
	if err != nil {
		return nil, fmt.Errorf("changes: %w", err)
	}
	return array, nil
}

// Cancel removes the change that file keeps when its ID is id ([Change.HasID]), and returns it. It is [ErrNoChange] for a
// missing file and [ErrOtherChange] for another change, and the file stays for both.
func Cancel(ctx context.Context, file, id string) (Change, error) {
	c, err := Read(ctx, file)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return Change{}, ErrNoChange
	case err != nil:
		return Change{}, err
	case !c.HasID(id):
		return Change{}, fmt.Errorf("%w, and its ID is %s", ErrOtherChange, c.ID())
	}
	if err := os.Remove(file); err != nil {
		return Change{}, fmt.Errorf("changes: %w", err)
	}
	return c, nil
}
