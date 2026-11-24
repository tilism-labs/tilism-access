package testvectors

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

const specExamplePush = "3f426cddff6de23f62157224384310fac9bd2347b1dd050eabfe3489df98cbee"

func TestLoadPushReadsTheEmbeddedFamilyAndItsSpecExample(t *testing.T) {
	cases, err := LoadPush()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if c.ID != "accept-spec-example" {
			continue
		}
		if sum := sha256.Sum256(c.Raw()); hex.EncodeToString(sum[:]) != specExamplePush {
			t.Errorf("%s is %x, and spec/push.md's example is %s", c.ID, sum, specExamplePush)
		}
		return
	}
	t.Error("the family has no accept-spec-example")
}

func TestLoadPushRefusesACaseThatBreaksARuleOfTheFamily(t *testing.T) {
	hash := "sha256:" + hex.EncodeToString(make([]byte, 32))
	read := PushLine{Hash: hash, Kind: KindRevocation}
	accept := PushEntry{ID: "accept-one-line", Lines: canon.NewList(read), Want: Accept}
	refuse := PushEntry{ID: "refuse-empty", Reason: "Empty", Want: Refuse}
	for _, row := range []struct {
		name string
		from PushEntry
		edit func(*PushEntry)
		raw  string
	}{
		{"a want that is not accept or refuse", accept, func(e *PushEntry) { e.Want = "maybe" }, "x\n"},
		{"an id of the other verdict", accept, func(e *PushEntry) { e.ID = "refuse-one-line" }, "x\n"},
		{"a refusal with a reason that push.md lacks", refuse, func(e *PushEntry) { e.Reason = "Tiny" }, ""},
		{"a refusal with lines", refuse, func(e *PushEntry) { e.Lines = canon.NewList(read) }, ""},
		{"an accept with a reason", accept, func(e *PushEntry) { e.Reason = "Size" }, "x\n"},
		{"an accept with no lines", accept, func(e *PushEntry) { e.Lines = canon.NewList[PushLine]() }, ""},
		{"an accept with 17 lines", accept, func(e *PushEntry) { e.Lines = canon.NewList(make17(read)...) }, "x\n"},
		{"a line that is read with no hash", accept, func(e *PushEntry) { e.Lines = canon.NewList(PushLine{Kind: KindGrants}) }, "x\n"},
		{"a line that is read with the kind sync", accept, func(e *PushEntry) { e.Lines = canon.NewList(PushLine{Hash: hash, Kind: "sync"}) }, "x\n"},
		{"a line that is not read with a kind", accept, func(e *PushEntry) { e.Lines = canon.NewList(PushLine{Kind: KindGrants, Reason: "Cap"}) }, "x\n"},
		{"a line that is not read for a reason that push.md lacks", accept, func(e *PushEntry) { e.Lines = canon.NewList(PushLine{Reason: "Tiny"}) }, "x\n"},
		{"an accept whose push has more line ends than entries", accept, func(*PushEntry) {}, "x\ny\n"},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := row.from
			e.Files = filesOf(t, map[string]string{"push": "push/p.bin"})
			row.edit(&e)
			raw, err := canon.Encode(manifestOf[PushEntry]{Cases: canon.NewList(e)})
			if err != nil {
				t.Fatal(err)
			}
			fsys := fstest.MapFS{"push/manifest.json": {Data: raw}, "push/push/p.bin": {Data: []byte(row.raw)}}
			if _, err := LoadPushFS(fsys); !errors.Is(err, ErrPushCase) {
				t.Errorf("LoadPushFS error = %v; want %v", err, ErrPushCase)
			}
		})
	}
}

func make17(l PushLine) []PushLine {
	lines := make([]PushLine, maxPushLines+1)
	for i := range lines {
		lines[i] = l
	}
	return lines
}
