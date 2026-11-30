package state

import (
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestAWalkOfTheReadmissibleRefusalsGivesEachOnceInIDOrderAfterWhereItGoesOn(t *testing.T) {
	e := newEnv(t)
	refused := e.keepRefused("1", "2", "3")
	low, err := idNumber(refused[0])
	e.must(err)
	high, err := idNumber(refused[2])
	e.must(err)
	var extra []string
	for k := 1; k < scopeWindow; k++ {
		extra = append(extra, idOf(new(big.Int).Sub(low, big.NewInt(int64(k)))))
	}
	for k := 1; k <= 2*scopeWindow; k++ {
		extra = append(extra, idOf(new(big.Int).Add(high, big.NewInt(int64(k)))))
	}
	e.store.fsys = padded{FS: e.store.fsys, extra: extra}
	for _, c := range []struct {
		after   string
		want    []string
		wantErr bool
	}{
		{"", refused, false},
		{refused[0], refused[1:], false},
		{"sha256:0", nil, true},
	} {
		t.Run(fmt.Sprintf("after %q", c.after), func(t *testing.T) {
			var got []string
			var err error
			for ref, rerr := range e.store.Readmissible(t.Context(), c.after) {
				if err = rerr; err != nil {
					break
				}
				got = append(got, ref.ID)
			}
			if !slices.Equal(got, c.want) || (err != nil) != c.wantErr {
				t.Errorf("the walk gave %q and %v; want %q and an error: %t", got, err, c.want, c.wantErr)
			}
		})
	}
}

func TestTheWalkOfTheReadmissibleRefusalsAndARecordsWalkBesideItHold1ListOfIDs(t *testing.T) {
	const records, bound = 250_000, 12 << 20
	e := newEnv(t)
	refused := e.keepRefused("low")[0]
	low, err := idNumber(refused)
	e.must(err)
	extra := make([]string, records-1)
	for i := range extra {
		extra[i] = idOf(low.Add(low, big.NewInt(1)))
	}
	e.store.fsys = padded{FS: e.store.fsys, extra: extra}
	before, gave, used, listed := heap(), 0, uint64(0), 0
	for ref, err := range e.store.Readmissible(t.Context(), "") {
		e.must(err)
		if gave++; ref.ID != refused {
			continue
		}
		for _, err := range e.store.Records(t.Context()) {
			e.must(err)
			if listed++; listed == 2 {
				break
			}
			used = max(heap(), before) - before
		}
	}
	if gave != 1 || listed != 2 || used > bound {
		t.Errorf("the walk gave %d records, the Records walk beside it %d, and they held %d bytes of heap; want 1, 2 and at most %d",
			gave, listed, used, bound)
	}
}

func TestTheUnrenderedMarkerCountsOnlyTheRecordsThatWaitForARender(t *testing.T) {
	for _, row := range []struct {
		name    string
		steps   func(e *env)
		kept    uint64
		damaged bool
	}{
		{"a record kept active", func(e *env) { e.keepActive("a") }, 1, false},
		{"a record kept refused", func(e *env) { e.keepRefused("r") }, 0, false},
		{"a refused record that a readmission admits", func(e *env) { e.must(e.store.Admit(e.t.Context(), e.keepRefused("r")[0])) }, 1, false},
		{"a record kept after a generation that read the others went live", func(e *env) {
			e.keepActive("a")
			e.must(e.store.KeptLive(e.t.Context()))
			e.keepActive("b")
		}, 1, false},
		{"a record kept after the marker was damaged", func(e *env) {
			e.keepActive("a")
			e.write(unrenderedName, []byte("{"))
			e.keepActive("b")
		}, 0, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := newEnv(t)
			row.steps(e)
			kept, err := e.store.KeptUnrendered(t.Context())
			there, uerr := e.store.Unrendered(t.Context())
			e.must(uerr)
			if errors.Is(err, ErrDamaged) != row.damaged || !row.damaged && (err != nil || kept != row.kept) || !there {
				t.Errorf("the marker is there %v and counts %d, %v; want it there, counting %d, and ErrDamaged %v", there, kept, err, row.kept, row.damaged)
			}
		})
	}
}

func (e *env) keepActive(n string) {
	e.t.Helper()
	in, v := e.rec(n)
	e.must(e.store.KeepRecord(e.t.Context(), in, v))
}

func (e *env) keepRefused(ns ...string) []string {
	e.t.Helper()
	ids := make([]string, len(ns))
	for i, n := range ns {
		in, v := e.rec(n)
		v.Outcome, v.Reason, v.Basis = verify.Refused, bundle.ErrScope, strings.Repeat("0", 64)
		e.must(e.store.KeepRecord(e.t.Context(), in, v))
		ids[i] = bundle.RecordID(in.Raw)
	}
	slices.Sort(ids)
	return ids
}

func idNumber(id string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(strings.TrimPrefix(id, "sha256:"), 16)
	if !ok {
		return nil, fmt.Errorf("%s is no record ID", id)
	}
	return n, nil
}

func idOf(n *big.Int) string { return fmt.Sprintf("sha256:%064x%s", n, recordSuffix) }

type padded struct {
	fs.FS
	extra []string
}

func (p padded) Open(name string) (fs.File, error) {
	f, err := p.FS.Open(name)
	if err != nil || name != recordsDir {
		return f, err
	}
	dir, ok := f.(fs.ReadDirFile)
	if !ok {
		return nil, errors.New("records/ is no directory")
	}
	return &paddedDir{ReadDirFile: dir, extra: p.extra}, nil
}

type paddedDir struct {
	fs.ReadDirFile
	extra []string
}

func (d *paddedDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if out, err := d.ReadDirFile.ReadDir(n); len(out) > 0 || len(d.extra) == 0 {
		return out, err
	}
	k := min(n, len(d.extra))
	out := make([]fs.DirEntry, k)
	for i, name := range d.extra[:k] {
		out[i] = gone(name)
	}
	d.extra = d.extra[k:]
	return out, nil
}

type gone string

func (g gone) Name() string             { return string(g) }
func (gone) IsDir() bool                { return false }
func (gone) Type() fs.FileMode          { return 0 }
func (gone) Info() (fs.FileInfo, error) { return nil, fs.ErrNotExist }

func heap() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}
