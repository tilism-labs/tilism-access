package state

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// caKeysName holds the public half of the server's routine CA pair and its last fault, which runs read from here so that no
// run reads the CA's private directory.
const caKeysName = "ca-keys.json"

// CAKeys is state/ca-keys.json, whole. Retry is the Unix second before which no keygen runs again, with Tries the keygens
// that failed in a row, and Started is the hash of the seed the CA was last started with, or "" before a start.
type CAKeys struct {
	Pair    hostreport.CAKeys
	Fault   hostreport.Refusal
	Retry   int64
	Tries   uint64
	Started string
}

type caKeysFile struct {
	CACustody  string `bundle:"ca_custody,omitempty"`
	CAPub      string `bundle:"ca_pub,omitempty"`
	CARelayPub string `bundle:"ca_relay_pub,omitempty"`
	FaultKind  string `bundle:"fault_kind,omitempty"`
	Fault      string `bundle:"fault,omitempty"`
	Retry      uint64 `bundle:"retry,omitempty"`
	Started    string `bundle:"started,omitempty"`
	Tries      uint64 `bundle:"tries,omitempty"`
	V          uint64 `bundle:"v"`
}

const caKeysVersion = 1

var caKeysLimits = canon.Limits{MaxBytes: 4 << 10, MaxDepth: 1, MaxKey: 16, MaxString: 2 * hostreport.MaxRefusedText, MaxEntries: 9,
	MaxValues: 10, MaxHeld: 16 << 10}

// errCAKeys is a ca-keys.json that breaks a rule of its own, which a read never takes for a server with no pair.
var errCAKeys = errors.New("state: ca-keys.json is of another version, holds a fault that is not a CA notice's kind and printable text within the cap of a notice, or a started that is no hash")

func (f caKeysFile) record() (CAKeys, error) {
	if f.V != caKeysVersion || !validFault(f.FaultKind, f.Fault) || (f.Started != "" && !names.ValidPreviousHash(f.Started)) {
		return CAKeys{}, errCAKeys
	}
	pair, err := hostreport.ParseCAKeys(f.CACustody, f.CAPub, f.CARelayPub)
	if err != nil {
		return CAKeys{}, err
	}
	fault := hostreport.Refusal{Kind: f.FaultKind, Text: f.Fault}
	return CAKeys{Pair: pair, Fault: fault, Retry: int64(f.Retry), Tries: f.Tries, Started: f.Started}, nil //nolint:gosec // G115: written from a non-negative Unix second
}

func validFault(kind, text string) bool {
	if kind == "" && text == "" {
		return true
	}
	return hostreport.IsCAKind(kind) && names.Text(text, 1, hostreport.MaxRefusedText)
}

// CAKeys is what the host holds of its routine CA, and false when it holds no record; a file that does not decode is damage.
// Reading damage as no record makes no second pair, since the keygen that follows never makes a key twice.
func (s *Store) CAKeys(ctx context.Context) (CAKeys, bool, error) {
	return read(ctx, s, caKeysName, func(b []byte) (CAKeys, error) {
		var f caKeysFile
		if _, err := canon.Decode(b, caKeysLimits, &f); err != nil {
			return CAKeys{}, err
		}
		return f.record()
	})
}

func (s *Store) SetCAKeys(ctx context.Context, k CAKeys) error {
	if k.Fault.Subject != "" {
		return errCAKeys
	}
	f := caKeysFile{FaultKind: k.Fault.Kind, Fault: k.Fault.Text, Retry: uint64(max(k.Retry, 0)), Tries: k.Tries, Started: k.Started, V: caKeysVersion}
	f.CACustody, f.CAPub, f.CARelayPub = k.Pair.Lines()
	if _, err := f.record(); err != nil {
		return err
	}
	b, err := canon.Encode(&f)
	return s.put(ctx, caKeysName, b, err)
}

// DropCAKeys removes the record, and does nothing when there is none. A caller drops it only once the pair is gone, since
// only the CA's uninstall removes the pair.
func (s *Store) DropCAKeys(ctx context.Context) error { return s.remove(ctx, caKeysName) }
