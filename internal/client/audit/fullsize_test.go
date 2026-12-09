package audit

import (
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/raceflag"
	"github.com/tilism-labs/tilism-access/internal/testtier"
)

const (
	maxInt53        = 1<<53 - 1
	maxUint64       = 1<<64 - 1
	loginsPerReport = 500
	maxKeyText      = 1024
)

func pad(prefix string, n int) string { return prefix + strings.Repeat("x", n-len(prefix)) }

func maxHostName(n int) string {
	return "h" + strconv.Itoa(n) + "." + strings.Repeat("a", 63-len("h"+strconv.Itoa(n)))
}

func fingerprint(n int) string {
	sum := sha256.Sum256([]byte(strconv.Itoa(n)))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func maxEntry(i uint64) Entry {
	return Entry{
		Account: pad("account", 32), At: testAt + i, KeyID: pad("key", 128), Reason: pad("reason", 16), ReportKey: testFP,
		SeqFrom: maxInt53, SeqTo: maxInt53, Serial: maxUint64, Since: maxInt53, To: maxInt53,
	}
}

func fullSizeState(t *testing.T) State {
	t.Helper()
	s := filledState(t)
	s.RefusedFirst = &SignedHead{Key: pad("ssh-ed25519 ", maxKeyText), Payload: pad("{", 256), Sig: pad("sig", maxSig)}
	s.RefusedLatest = s.RefusedFirst
	s.Open = OpenSet{}
	for g := range MaxGroups {
		host := maxHostName(g)
		for i := range MaxDetails {
			if err := s.Open.Add(host, KindWithheld, maxEntry(uint64(i))); err != nil {
				t.Fatal(err)
			}
		}
	}
	late := LateLogin{Account: pad("account", 32), At: maxInt53, KeyID: pad("key", 128), Reason: pad("reason", 16)}
	for left, e := MaxLate, 0; left > 0; e++ {
		n := min(left, MaxLatePerEntry)
		s.Open.Groups[0].Entries[e].Late = slices.Repeat([]LateLogin{late}, n)
		left -= n
	}
	row := KeptRow{
		CA: testFP, CertFP: testFP, KeyID: pad("key", 128), Passed: true, FirstCheck: true,
		ScopeFrom: maxInt53 - 1, ScopeTo: maxInt53, Serial: maxUint64, ValidAfter: maxUint64 - 1, ValidBefore: maxUint64,
	}
	s.Kept = make([]KeptRow, MaxKeptRows)
	for i := range s.Kept {
		s.Kept[i] = row
	}
	s.RoutineCAs, s.DropBounds = nil, nil
	for i := range 256 {
		fp := fingerprint(i)
		s.RoutineCAs = append(s.RoutineCAs, RoutineCA{Fingerprint: fp, Operator: "customer"})
		s.DropBounds = append(s.DropBounds, DropBound{Fingerprint: fp, Bounded: true, Seq: maxInt53})
	}
	s.Hosts = make([]Host, MaxHosts)
	for i := range s.Hosts {
		s.Hosts[i] = Host{
			Name: maxHostName(i), Key: pad("ssh-ed25519 ", maxKeyText), DropMark: maxUint64, ProofSeen: true,
			LastJudgedSeq: maxInt53, LastJudgedTS: maxInt53, JudgedThrough: maxInt53, ReusedNumbers: true, ReusedFrom: maxInt53,
			Applied:      &Applied{TS: maxInt53, LoginSeq: maxInt53, Proof: true},
			ProofApplied: &Applied{TS: maxInt53, LoginSeq: maxInt53, Proof: true},
			Listed:       make([]Listed, MaxListed/MaxHosts),
		}
		for j := range s.Hosts[i].Listed {
			s.Hosts[i].Listed[j] = Listed{Seq: maxInt53 - uint64(j), TS: maxInt53}
		}
	}
	judged := &s.Hosts[0]
	for r := range 2 {
		judged.Pending = append(judged.Pending, Pending{Seq: maxInt53 - uint64(r), NamedTS: maxInt53, VerifiedAt: maxInt53})
		judged.Judged = append(judged.Judged, Judged{Seq: maxInt53 - uint64(r), TS: maxInt53, PrevNonempty: maxInt53, PrevNonemptyTS: maxInt53})
		for l := range loginsPerReport {
			id := maxLoginID(r*loginsPerReport + l)
			judged.Counts = append(judged.Counts, LoginCount{ID: id, Times: loginsPerReport})
		}
	}
	return s
}

func maxLoginID(n int) string {
	fields := []string{maxHostName(0), "9007199254740991", testFP, testFP, pad("2001:db8::", 45), pad("key", 128), "65535", "18446744073709551615", pad("user", 32)}
	fields[1] = strconv.Itoa(n)
	var id strings.Builder
	for _, f := range fields {
		id.WriteString(strconv.Itoa(len(f)) + ":" + f)
	}
	return id.String()
}

// Under the race detector the test peaks at 4.0 GB, past a CI job VM, and the sizes it measures are the same without it, so
// the race run skips it and make memtest runs it.
func TestFullSizeStateSetsTheReadCap(t *testing.T) {
	testtier.Heavy(t)
	if raceflag.On {
		t.Skip("make memtest measures the state without the race detector, which peaks at 4.0 GB with it")
	}
	s := fullSizeState(t)
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	raw := canonical(t, s)
	roomy := canon.Limits{MaxBytes: 1 << 30, MaxDepth: stateLimits.MaxDepth, MaxKey: stateLimits.MaxKey, MaxString: stateLimits.MaxString, MaxEntries: stateLimits.MaxEntries, MaxValues: 1 << 30, MaxHeld: 4 << 30}
	var got State
	charged, err := canon.Decode(raw, roomy, &got)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the largest legal state is %d bytes, and its decode charges %d bytes", len(raw), charged)
	if len(raw) > maxStateBytes || maxStateBytes > len(raw)+len(raw)/4 {
		t.Errorf("maxStateBytes is %d, and the largest legal state is %d bytes: the cap is below it, or over 25%% above it", maxStateBytes, len(raw))
	}
	if charged > maxStateHeld || maxStateHeld > charged+charged/4 {
		t.Errorf("maxStateHeld is %d, and the decode of the largest legal state charges %d bytes: the cap is below it, or over 25%% above it", maxStateHeld, charged)
	}

	owner := t.TempDir()
	st, _, err := Open(owner)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := st.Save(s); err != nil {
		t.Fatal(err)
	}
	saved := time.Since(start)
	start = time.Now()
	if _, _, err := Open(owner); err != nil {
		t.Fatal(err)
	}
	t.Logf("saved in %v and opened in %v", saved, time.Since(start))
}
