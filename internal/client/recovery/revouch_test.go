package recovery

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	revouchHead, revouchBase = 10, 5
	keptTS                   = frozenTS - 10_000
)

func seenAt(v uint64) int64 { return frozenTS - 100_000 + int64(v)*1_000 } //nolint:gosec // G115: v is at most revouchHead

type revouchWorld struct {
	t         testing.TB
	p         people
	in        RevouchIn
	listed    map[string][]uint64
	from, gap uint64
	headAlso  string
	seen      map[uint64]int64
	refuse    string
}

func newRevouchWorld(t testing.TB, v sigdoc.Verifier) *revouchWorld {
	w := &revouchWorld{t: t, p: newPeople(t), listed: map[string][]uint64{}, from: 1, seen: map[uint64]int64{}}
	head := w.p.first()
	head.Version = revouchHead
	w.in = RevouchIn{
		Head: head, Verifier: v, Base: revouchBase, Kept: map[string]*hosts.KeptKeyDoc{},
		KeptAdmins: []string{lineOf(w.p.phone.PublicKey())}, Room: 16 << 20, Now: frozen,
	}
	for ver := uint64(1); ver <= revouchHead; ver++ {
		w.seen[ver] = seenAt(ver)
	}
	w.list("db1", 1, revouchHead)
	w.keep("db1", w.p.laptop, keptTS, revouchHead, false)
	return w
}

func (w *revouchWorld) list(host string, first, last uint64) {
	w.listed[host] = nil
	w.alsoList(host, first, last)
}

func (w *revouchWorld) alsoList(host string, first, last uint64) {
	for v := first; v <= last; v++ {
		w.listed[host] = append(w.listed[host], v)
	}
}

func (w *revouchWorld) keep(host string, by ssh.Signer, ts, headVersion uint64, uploaded bool) {
	w.t.Helper()
	report := signer(w.t, 100+uint32(len(w.in.Kept))) //nolint:gosec // G115: a few hosts
	raw, err := canon.Encode(hostreport.KeyDoc{Host: host, Key: lineOf(report.PublicKey()), Tenant: tenantID, TS: ts})
	if err != nil {
		w.t.Fatal(err)
	}
	sig, err := sshsig.Sign(by, hostreport.NamespaceHostKey, raw)
	if err != nil {
		w.t.Fatal(err)
	}
	w.in.Kept[host] = &hosts.KeptKeyDoc{Doc: string(raw), Sig: string(sig), Floor: ts, HeadVersion: headVersion, Uploaded: uploaded}
}

func (w *revouchWorld) input() RevouchIn {
	w.t.Helper()
	in := w.in
	in.Chain = nil
	for v := w.from; v <= revouchHead; v++ {
		if v == w.gap {
			continue
		}
		l := Listing{Version: v, Seen: w.seen[v]}
		for host, versions := range w.listed {
			if slices.Contains(versions, v) {
				l.Hosts = append(l.Hosts, host)
			}
		}
		in.Chain = append(in.Chain, l)
	}
	var listed []policydoc.Entry[policydoc.Host]
	for host, versions := range w.listed {
		if slices.Contains(versions, revouchHead) {
			listed = append(listed, policydoc.Entry[policydoc.Host]{Name: host})
		}
	}
	if w.headAlso != "" {
		listed = append(listed, policydoc.Entry[policydoc.Host]{Name: w.headAlso})
	}
	var err error
	if in.Head.Hosts, err = policydoc.NewEntries(listed...); err != nil {
		w.t.Fatal(err)
	}
	return in
}

func keptOf(t testing.TB, in RevouchIn, host string) *hosts.KeptKeyDoc {
	t.Helper()
	kept := in.Kept[host]
	if kept == nil {
		t.Fatalf("the world keeps no document for %s", host)
	}
	return kept
}

func (w *revouchWorld) copyCost(host string) int {
	w.t.Helper()
	doc, err := hostreport.DecodeKeyDoc([]byte(keptOf(w.t, w.in, host).Doc))
	if err != nil {
		w.t.Fatal(err)
	}
	doc.TS = uint64(frozenTS)
	raw, err := canon.Encode(doc)
	if err != nil {
		w.t.Fatal(err)
	}
	return HostKeyPairBytes(raw)
}

func outcomes(r Revouches) map[string]string {
	out := map[string]string{}
	add := func(host, s string) {
		if out[host] != "" {
			s = out[host] + "+" + s
		}
		out[host] = s
	}
	for _, c := range r.Copies {
		s := "copy"
		if c.ListedAfterBase != 0 {
			s += fmt.Sprintf(" listed=%d", c.ListedAfterBase)
		}
		if c.UploadedHere {
			s += " uploaded"
		}
		add(c.Doc.Host, s)
	}
	for _, l := range r.Left {
		add(l.Host, string(l.Why))
	}
	for _, h := range r.Refused {
		add(h, "refused")
	}
	return out
}

func checkCopies(t *testing.T, in RevouchIn, r Revouches) {
	t.Helper()
	for _, c := range r.Copies {
		record := keptOf(t, in, c.Doc.Host)
		kept, err := hostreport.DecodeKeyDoc([]byte(record.Doc))
		if err != nil {
			t.Fatal(err)
		}
		floor := record.Floor
		back, err := hostreport.DecodeKeyDoc(c.Raw)
		switch {
		case err != nil || back != c.Doc:
			t.Errorf("the copy of %s decodes to %+v, %v, want %+v", c.Doc.Host, back, err, c.Doc)
		case c.Doc.Host != kept.Host || c.Doc.Key != kept.Key || c.Doc.Tenant != kept.Tenant:
			t.Errorf("the copy of %s is %+v, want the host, key and tenant of %+v", c.Doc.Host, c.Doc, kept)
		case c.Doc.TS <= max(kept.TS, floor) || c.Doc.TS < uint64(in.Now.Unix()): //nolint:gosec // G115: a fixed time
			t.Errorf("the copy of %s has ts %d, want one past %d and %d and not before %d", c.Doc.Host, c.Doc.TS, kept.TS, floor, in.Now.Unix())
		case c.Added != kept.TS:
			t.Errorf("the copy of %s is added at %d, want the kept ts %d", c.Doc.Host, c.Added, kept.TS)
		}
	}
}

type cannotVerify struct{}

func (cannotVerify) VerifyAll(context.Context, []ssh.PublicKey, string, []byte, [][]byte, int) (sshsig.Verified, error) {
	return sshsig.Verified{}, fmt.Errorf("%w: a test", sshsig.ErrCannotVerify)
}

func TestRevouchCopiesOnlyWhatRule14Lets(t *testing.T) {
	v := newVerifier(t)
	rows := []struct {
		name string
		edit func(w *revouchWorld)
		want map[string]string
		err  error
	}{
		{name: "a host whose kept document only a dropped key signed gets a copy",
			want: map[string]string{"db1": "copy"}},
		{name: "a host whose kept document a kept admin key signed gets nothing",
			edit: func(w *revouchWorld) { w.keep("db1", w.p.phone, keptTS, revouchHead, false) },
			want: map[string]string{}},
		{name: "a host that the change drops gets nothing",
			edit: func(w *revouchWorld) { w.in.DroppedHosts = []string{"db1"} },
			want: map[string]string{}},
		{name: "a host that this device keeps no document for is left out",
			edit: func(w *revouchWorld) { delete(w.in.Kept, "db1") },
			want: map[string]string{"db1": string(LeftNoKeptDoc)}},
		{name: "a host that this device keeps only a floor for is left out as keeping no document",
			edit: func(w *revouchWorld) { w.in.Kept["db1"] = &hosts.KeptKeyDoc{Floor: keptTS} },
			want: map[string]string{"db1": string(LeftNoKeptDoc)}},
		{name: "a kept document that no admin key of the head signed is left out",
			edit: func(w *revouchWorld) { w.keep("db1", w.p.botA, keptTS, revouchHead, false) },
			want: map[string]string{"db1": string(LeftUnverified)}},
		{name: "a host whose own upload NotNewer refused is left out",
			edit: func(w *revouchWorld) { w.in.NotNewer = []string{"db1"} },
			want: map[string]string{"db1": string(LeftNotNewer)}},
		{name: "a host that a version after the base dropped and a later one listed is left out",
			edit: func(w *revouchWorld) { w.list("db1", 1, 6); w.alsoList("db1", 8, revouchHead) },
			want: map[string]string{"db1": string(LeftRelistedAfterBase)}},
		{name: "a host that the version right after the base dropped and a later one listed is left out",
			edit: func(w *revouchWorld) { w.list("db1", 1, revouchBase); w.alsoList("db1", revouchBase+2, revouchHead) },
			want: map[string]string{"db1": string(LeftRelistedAfterBase)}},
		{name: "a host that the base itself dropped and a later version listed gets a copy",
			edit: func(w *revouchWorld) { w.list("db1", 1, revouchBase-1); w.alsoList("db1", revouchBase+1, revouchHead) },
			want: map[string]string{"db1": fmt.Sprintf("copy listed=%d", revouchBase+1)}},
		{name: "a host dropped before the base and listed again gets a copy when its ts is after the drop",
			edit: func(w *revouchWorld) { w.list("db1", 1, 2); w.alsoList("db1", 4, revouchHead) },
			want: map[string]string{"db1": "copy"}},
		{name: "a host dropped before the base is left out when its ts is within the drop's margin of its seen time",
			edit: func(w *revouchWorld) {
				w.list("db1", 1, 2)
				w.alsoList("db1", 4, revouchHead)
				w.keep("db1", w.p.laptop, uint64(seenAt(3))+930, revouchHead, false) //nolint:gosec // G115: a fixed time
			},
			want: map[string]string{"db1": string(LeftOlderThanDrop)}},
		{name: "a host whose dropping version has no seen time is left out",
			edit: func(w *revouchWorld) { w.list("db1", 1, 2); w.alsoList("db1", 4, revouchHead); w.seen[3] = 0 },
			want: map[string]string{"db1": string(LeftDropUnseen)}},
		{name: "a document that a read took over another key with no drop after the replaced one's head is left out",
			edit: func(w *revouchWorld) {
				w.list("db1", 1, 2)
				w.alsoList("db1", 4, revouchHead)
				w.in.Kept["db1"].RekeyedAfter = 3
			},
			want: map[string]string{"db1": string(LeftRekeyedWithoutDrop)}},
		{name: "a document that a read took over another key gets a copy when a drop follows the replaced one's head",
			edit: func(w *revouchWorld) {
				w.list("db1", 1, revouchBase-1)
				w.alsoList("db1", revouchBase+1, revouchHead)
				w.keep("db1", w.p.laptop, keptTS, revouchBase+1, false)
				w.in.Kept["db1"].RekeyedAfter = 3
			},
			want: map[string]string{"db1": fmt.Sprintf("copy listed=%d", revouchBase+1)}},
		{name: "a document kept under a head before the host's latest listing is left out",
			edit: func(w *revouchWorld) {
				w.list("db1", 1, 2)
				w.alsoList("db1", 4, revouchHead)
				w.keep("db1", w.p.laptop, keptTS, 3, false)
			},
			want: map[string]string{"db1": string(LeftKeptBeforeListing)}},
		{name: "a document that this device uploaded needs no recorded head",
			edit: func(w *revouchWorld) { w.keep("db1", w.p.laptop, keptTS, 0, true) },
			want: map[string]string{"db1": "copy uploaded"}},
		{name: "a host that the base does not list names its first listing after the base",
			edit: func(w *revouchWorld) { w.list("db1", 7, revouchHead) },
			want: map[string]string{"db1": "copy listed=7"}},
		{name: "a change with no base leaves out a document that this device did not upload",
			edit: func(w *revouchWorld) { w.in.Base = 0 },
			want: map[string]string{"db1": string(LeftNotUploadedHere)}},
		{name: "a change with no base copies a document that this device uploaded",
			edit: func(w *revouchWorld) { w.in.Base = 0; w.keep("db1", w.p.laptop, keptTS, 0, true) },
			want: map[string]string{"db1": "copy uploaded"}},
		{name: "a host listed since before the chain's first version is left out",
			edit: func(w *revouchWorld) { w.from = 3 },
			want: map[string]string{"db1": string(LeftHistoryCut)}},
		{name: "a host unlisted back to the chain's first version is left out",
			edit: func(w *revouchWorld) { w.from = 3; w.list("db1", 7, revouchHead) },
			want: map[string]string{"db1": string(LeftHistoryCut)}},
		{name: "a copy's ts passes the kept floor when the clock is behind it",
			edit: func(w *revouchWorld) {
				w.keep("db1", w.p.laptop, keptTS, revouchHead, false)
				w.in.Kept["db1"].Floor = frozenTS + 100
			},
			want: map[string]string{"db1": "copy"}},
		{name: "the copies stop at the first one past the helper's floor",
			edit: func(w *revouchWorld) {
				long := "b" + strings.Repeat("x", 40)
				for _, host := range []string{"a1", long, "c1"} {
					w.list(host, 1, revouchHead)
					w.keep(host, w.p.laptop, keptTS, revouchHead, false)
				}
				w.in.Room = w.copyCost("a1") + w.copyCost("c1")
			},
			want: map[string]string{"a1": "copy", "b" + strings.Repeat("x", 40): string(LeftPastFloor), "c1": string(LeftPastFloor), "db1": string(LeftPastFloor)}},
		{name: "a copy that the coordinator refused moves to revouch_refused",
			edit: func(w *revouchWorld) { w.refuse = "db1" },
			want: map[string]string{"db1": "refused"}},
		{name: "a check that does not run to a verdict is an error",
			edit: func(w *revouchWorld) { w.in.Verifier = cannotVerify{} },
			err:  sshsig.ErrCannotVerify},
		{name: "a chain that does not end at the head is the caller's fault",
			edit: func(w *revouchWorld) { w.in.Head.Version = revouchHead + 1 },
			err:  policydoc.ErrInvalid},
		{name: "a chain whose last listing is not the head's hosts is the caller's fault",
			edit: func(w *revouchWorld) { w.headAlso = "web9" },
			err:  policydoc.ErrInvalid},
		{name: "a base above the head is the caller's fault",
			edit: func(w *revouchWorld) { w.in.Base = revouchHead + 1 },
			err:  policydoc.ErrInvalid},
		{name: "a chain with a gap is the caller's fault",
			edit: func(w *revouchWorld) { w.gap = 4 },
			err:  policydoc.ErrInvalid},
		{name: "an empty chain is the caller's fault",
			edit: func(w *revouchWorld) { w.from = revouchHead + 1 },
			err:  policydoc.ErrInvalid},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			w := newRevouchWorld(t, v)
			if row.edit != nil {
				row.edit(w)
			}
			in := w.input()
			got, err := Revouch(context.Background(), in)
			if row.err != nil || err != nil {
				if !errors.Is(err, row.err) {
					t.Fatalf("Revouch = %v, want %v", err, row.err)
				}
				return
			}
			if w.refuse != "" && !got.Refuse(w.refuse) {
				t.Fatalf("Refuse(%s) found no copy", w.refuse)
			}
			checkCopies(t, in, got)
			if out := outcomes(got); !maps.Equal(out, row.want) {
				t.Errorf("Revouch = %v, want %v", out, row.want)
			}
		})
	}
}

func TestAHostChainBuildsASetOnlyForAListingThatDoesNotShareItsSlice(t *testing.T) {
	const hosts, versions = 4096, MaxSteps + 1
	before := make([]string, hosts)
	for i := range before {
		before[i] = fmt.Sprintf("h%04d", i)
	}
	after := slices.Clone(before)
	after[0] = "renamed"
	chain := make([]Listing, versions)
	for i := range uint64(versions) {
		chain[i] = Listing{Version: i + 1, Hosts: before}
		if i >= versions/2 {
			chain[i].Hosts = after
		}
	}
	h := newHostChain(chain)
	sets := map[uintptr]bool{}
	for _, set := range h.listed {
		sets[reflect.ValueOf(set).Pointer()] = true
	}
	if run, ok := h.runOf("renamed"); len(sets) != 2 || !ok || run.start != versions/2+1 {
		t.Errorf("the host chain built %d sets and starts the renamed host at version %d, %v, want 2 and %d", len(sets), run.start, ok, versions/2+1)
	}
}
