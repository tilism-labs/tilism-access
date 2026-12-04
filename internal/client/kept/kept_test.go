package kept

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func TestPutRefusesAWholeRecordPastTheBytesOfTheFileAndItsScopeCantBeChecked(t *testing.T) {
	t.Parallel()
	owner := t.TempDir()
	set, err := Load(owner)
	if err != nil {
		t.Fatal(err)
	}
	record := func(i int) Record {
		obj := make([]byte, commonv1.MaxRecordObject)
		copy(obj, fmt.Appendf(nil, "record %d", i))
		return Record{ID: bundle.RecordID(obj), Scope: names.ScopeServerPrefix + "web1", Namespace: bundle.NamespaceRevokeAgent, Object: obj}
	}
	most := maxRecordBytes/commonv1.MaxRecordObject + 1
	i := 0
	for i < most && set.Put(record(i)) {
		i++
	}
	if i == 0 || i == most || set.Len() != i {
		t.Fatalf("the set took %d records of %d bytes and holds %d, want a refusal under %d records", i, commonv1.MaxRecordObject, set.Len(), most)
	}
	if err := Save(owner, set); err != nil {
		t.Errorf("Save of a set that Put held to its bound = %v", err)
	}
	if !set.PastBound("web1") || set.PastBound("web2") {
		t.Errorf("web1 is past the bound %v and web2 %v, want only web1", set.PastBound("web1"), set.PastBound("web2"))
	}
}

func TestLoadRefusesAFileThatSaveWouldNotWrite(t *testing.T) {
	t.Parallel()
	byID := func(n int) []Record {
		out := make([]Record, n)
		for i := range out {
			out[i] = Record{ID: bundle.RecordID(fmt.Appendf(nil, "record %d", i)), Scope: names.ScopeTenant}
		}
		return slices.SortedFunc(slices.Values(out), func(a, b Record) int { return cmp.Compare(a.ID, b.ID) })
	}
	two := byID(2)
	object := []byte("a record")
	tests := []struct {
		name    string
		records []Record
		v       int
	}{
		{"a file past the bound on records", byID(MaxRecords + 1), 1},
		{"records that do not ascend by ID", []Record{two[1], two[0]}, 1},
		{"a whole record whose bytes are not those of its ID", []Record{{ID: two[0].ID, Scope: names.ScopeTenant, Namespace: bundle.NamespaceRevokeAgent, Object: object}}, 1},
		{"a record kept by its ID that names a key", []Record{{ID: two[0].ID, Scope: names.ScopeTenant, Keys: []string{"ssh-ed25519 AAAA"}}}, 1},
		{"a version that this build does not write", []Record{}, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			owner := t.TempDir()
			raw, err := json.Marshal(file{V: tc.v, Records: tc.records})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(owner, localstate.KeptFile), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(owner); !errors.Is(err, ErrUnreadable) {
				t.Errorf("Load = %v, want ErrUnreadable", err)
			}
		})
	}
}
