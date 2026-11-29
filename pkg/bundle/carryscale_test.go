package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func generatedServers(count int) []CarryServer {
	kinds := []func(name string) CarryServer{
		both,
		func(name string) CarryServer {
			return CarryServer{Name: name, InHead: true, InNext: true, Head: headDoc(name)}
		},
		func(name string) CarryServer {
			return CarryServer{Name: name, InHead: true, InNext: true, Next: nextDoc(name)}
		},
		func(name string) CarryServer { return CarryServer{Name: name, InNext: true, Next: nextDoc(name)} },
		func(name string) CarryServer { return CarryServer{Name: name, InHead: true, Head: headDoc(name)} },
	}
	servers := make([]CarryServer, count)
	for i := range servers {
		servers[i] = kinds[(i+1)%len(kinds)](fmt.Sprintf("s%d", i+1))
	}
	return servers
}

func opsOn(n int) Target { return Target{CA: testKey(5), Principal: fmt.Sprintf("ops@s%d", n)} }

func generatedRecords(t testing.TB, servers int) []Stored {
	t.Helper()
	scope := func(n int) string {
		if n%4 == 3 {
			return fmt.Sprintf("server:s%d", n%servers+1)
		}
		return "tenant"
	}
	targetSigners := [][]int{{1}, {1}, {1, 2}, {1, 10}, {2}}
	recs := make([]Stored, 0, 16+4+24)
	for n := range 16 {
		add := []Target{routineSerial(uint64(n + 1))}
		if n%2 == 1 {
			add = append(add, opsOn(n%servers+1))
		}
		if n%4 == 2 {
			add = append(add, Target{Key: testKey(2)})
		}
		recs = append(recs, carryStored(t, carryRev("owner", scope(n), uint64(n+1), add...), targetSigners[n%len(targetSigners)]...))
	}
	for n := range 4 {
		rev := carryRev("narrowing", "tenant", uint64(n+1), opsOn(n*3%servers+1), narrowingSerial(uint64(n+1)))
		recs = append(recs, carryStored(t, rev, 6))
	}
	targets := len(recs)
	retirerSigners := [][]int{{1}, {1, 2}, {2}, {1, 2, 10}, {1, 10}, {99}}
	for n := range 24 {
		ids := make([]string, 0, 6)
		for k := range 4 {
			if k%2 == 1 {
				ids = append(ids, retireID(n*4+k))
			} else {
				ids = append(ids, recs[(n*7+k*13+n*k*3)%targets].ID)
			}
		}
		ids = append(ids, ids[0])
		if n >= 12 {
			ids = append(ids, recs[targets+n-12].ID)
		}
		at := n * 4
		if n%3 != 0 {
			at += 3
		}
		rev := retiring(carryRev("owner", scope(at), uint64(100+n)), ids...)
		recs = append(recs, carryStored(t, rev, retirerSigners[(n+n/6)%len(retirerSigners)]...))
	}
	return recs
}

const (
	classRootAccount       = "sysop"
	classBreakGlassAccount = "rescue"
)

func classRecords(t testing.TB, servers int) []Stored {
	t.Helper()
	on := func(account string, server int) Target {
		return Target{CA: testKey(5), Principal: fmt.Sprintf("%s@s%d", account, server)}
	}
	owner := []Target{
		routineSerial(1), routineSerial(2), routineSerial(3), opsOn(1), opsOn(2), opsOn(servers), on("guest", 1), on("guest", 2),
		on(classRootAccount, 1), on(classBreakGlassAccount, 2),
		{Key: testKey(2)}, {Key: testKey(4)}, {Key: testKey(10)}, {Key: testKey(11)}, {Key: testKey(12)},
		{CA: testKey(5), ID: "agent-m"}, {CA: testKey(5), ID: "build-1"}, {CA: testKey(5), ID: "build-2"},
		{CA: testKey(1), Serial: 7}, {CA: testKey(8), Serial: 8}, {CA: testKey(13), Serial: 9}, {CA: testKey(14), Serial: 9},
	}
	narrowing := []Target{
		narrowingSerial(1), narrowingSerial(2), routineSerial(4), routineSerial(5), opsOn(1), opsOn(3), on("guest", 1), on("guest", 3),
		on(classRootAccount, 3), on(classBreakGlassAccount, 1), {CA: testKey(13), Serial: 2},
	}
	agent := []Target{{Key: testKey(4)}, {Key: testKey(11)}, {CA: testKey(5), ID: "agent-m"}, {CA: testKey(5), ID: "build-1"}}
	recs := []Stored{
		carryStored(t, carryRev("owner", "tenant", 1, owner...), 1),
		carryStored(t, carryRev("owner", "server:s2", 2, owner...), 1),
		carryStored(t, carryRev("owner", "tenant", 3, owner[:10]...), 1, 2),
		carryStored(t, carryRev("narrowing", "tenant", 4, narrowing...), 6),
		carryStored(t, carryRev("agent", "tenant", 5, agent...), 3),
	}
	ids := make([]string, len(recs))
	for i, r := range recs {
		ids[i] = r.ID
	}
	return append(recs,
		carryStored(t, retiring(carryRev("owner", "tenant", 10), ids...), 1, 2),
		carryStored(t, retiring(carryRev("owner", "server:s3", 11), ids...), 1),
	)
}

func classVerdicts(t testing.TB) string {
	t.Helper()
	at := func(head, next uint64) string { return verdictsOf(t, withThresholds(classInput(t, 20), head, next)) }
	return at(1, 1) + at(2, 1) + at(1, 2)
}

func classInput(t testing.TB, servers int) CarryInput {
	t.Helper()
	in := generatedInput(t, classRecords, servers)
	in.Change.Dropped = append(in.Change.Dropped, DroppedKey{Role: "agent", Key: pub(3)})
	in.Change.NextKeys.ReadKeys = NewList(testKey(15))
	for _, s := range in.Servers {
		for _, g := range []*Grants{s.Head, s.Next} {
			if g != nil {
				g.RootAccount, g.BreakGlassAccount = classRootAccount, classBreakGlassAccount
			}
		}
		if s.Next != nil {
			s.Next.ReadKeys = NewList(testKey(15))
		}
	}
	return in
}

func generatedInput(t testing.TB, records func(testing.TB, int) []Stored, servers int) CarryInput {
	t.Helper()
	return CarryInput{Change: carryChange(), Records: records(t, servers), Servers: generatedServers(servers)}
}

func planVerdicts(t testing.TB, records func(testing.TB, int) []Stored, servers int, head, next uint64) string {
	t.Helper()
	return verdictsOf(t, withThresholds(generatedInput(t, records, servers), head, next))
}

// verdictsOf are the verdicts of the plan of in, as text. It names each field it reads, so that a field that Plan gains
// leaves the text as it was.
func verdictsOf(t testing.TB, in CarryInput) string {
	t.Helper()
	p, err := PlanCarry(in)
	if err != nil {
		t.Fatalf("PlanCarry: %v", err)
	}
	if len(p.Records) == 0 {
		t.Fatal("the plan lists no record, so the row compares nothing")
	}
	var out strings.Builder
	for _, r := range p.Records {
		fmt.Fprintf(&out, "record %s case %d\n", r.ID, r.Case)
		for i, e := range r.Entries {
			fmt.Fprintf(&out, "entry %d %s\n", i, verdictText(e.Verdict))
		}
		for i, rv := range r.Retires {
			fmt.Fprintf(&out, "retire %d of %s %s\n", i, rv.Target, verdictText(rv.Verdict))
		}
	}
	return out.String()
}

// verdictText is the fields of v that the pinned sums were taken over, as text. It names each, so that LapsesOn and any
// field that Verdict gains leave the sums as they were.
func verdictText(v Verdict) string {
	return fmt.Sprintf("carried %t on %v acted on %v reason %d at %q", v.Carried, v.CarryOn, v.ActedOn, v.Reason, v.ReasonServer)
}

func pairAnswers(t testing.TB) string {
	t.Helper()
	const servers = 8
	server := func(n int) string { return fmt.Sprintf("server:s%d", n) }
	recs := make([]Stored, 0, 26+servers)
	for n := range 24 {
		add := []Target{routineSerial(uint64(n%4 + 1))}
		if n%2 == 1 {
			add = append(add, opsOn(n%servers+1))
		}
		scope := server(n%servers + 1)
		if n%3 == 0 {
			scope = "tenant"
		}
		recs = append(recs, carryStored(t, carryRev("owner", scope, uint64(n+1), add...), 1))
	}
	for i, s := range []int{3, 5} {
		recs = append(recs, carryStored(t, carryRev("owner", server(s), uint64(50+i), routineSerial(9)), 1))
	}
	for n := range servers {
		scope := "tenant"
		if n%2 == 1 {
			scope = server(n + 1)
		}
		ids := []string{recs[n].ID, recs[n].ID, recs[n*3%24].ID, otherID}
		recs = append(recs, carryStored(t, retiring(carryRev("owner", scope, uint64(100+n)), ids...), 1))
	}
	in := CarryInput{Change: carryChange(), Records: recs, Servers: generatedServers(servers)}
	if err := CheckCarry(in, nil); err != nil {
		t.Fatalf("CheckCarry with no pairs = %v; want nil, so that the pairs reach the fit", err)
	}
	var pairs []Revocation
	for n := 1; n <= servers+2; n++ {
		scope := server(n)
		if n == servers+2 {
			scope = "tenant"
		}
		for _, s := range []uint64{1, 2, 3, 4, 5, 9} {
			pairs = append(pairs, pairOf(scope, routineSerial(s)))
		}
		for s := 1; s <= servers; s++ {
			pairs = append(pairs, pairOf(scope, opsOn(s)))
		}
		for _, r := range recs {
			pairs = append(pairs, retiring(pairOf(scope), r.ID))
		}
		pairs = append(pairs, retiring(pairOf(scope), otherID))
	}
	answers := make([]string, len(pairs))
	for i, p := range pairs {
		answers[i] = fmt.Sprint(CheckCarry(in, []Revocation{p}))
	}
	if !slices.Contains(answers, "<nil>") || !slices.ContainsFunc(answers, func(a string) bool { return strings.Contains(a, "carries it") }) {
		t.Fatal("no pair passes or none is refused for where it is carried, so the row compares nothing")
	}
	return strings.Join(answers, "\n")
}

func TestCarryKeepsTheVerdictsOfEe53bbb1OnGeneratedInputs(t *testing.T) {
	for _, row := range []struct {
		name     string
		verdicts func(testing.TB) string
		want     string
	}{
		{"retires of held targets beside retires of records the input lacks", func(t testing.TB) string { return planVerdicts(t, generatedRecords, 20, 1, 1) }, "67a5fb7da0fdff9e5ab0e81b9788f035df39653d324ffa885a8276c49f7f80c8"},
		{"targets whose price by head differs from server to server", func(t testing.TB) string { return planVerdicts(t, generatedRecords, 28, 2, 1) }, "7334225a0c2b1c1b64cbe57275b420e93fa81746973a48f0277f96decc02de80"},
		{"records at and below next's threshold", func(t testing.TB) string { return planVerdicts(t, generatedRecords, 20, 1, 2) }, "e5fcbde54f74366aef808a75865476a2d60ba0f83412d96b693bccf7e2dd5d5a"},
		{"targets that retirers of different signatures name", func(t testing.TB) string { return planVerdicts(t, generatedRecords, 16, 2, 2) }, "734df25c916612eb7a76e676600a6acefba8a5f594539f3be5e1409adacac42f"},
		{"entries that act on some of the servers", func(t testing.TB) string { return planVerdicts(t, generatedRecords, 32, 1, 1) }, "02686807661db3f7216000d2e122192fbb9d65e054531b1781488b9456f0f256"},
		{"pairs of each scope for items carried on some servers", pairAnswers, "0b5d08d22018a37cd33954bae1f74dd8acf4ef0b9fe6e46d0d18f54c35b783a4"},
		{"entries of 1 class beside entries that some document tells apart", classVerdicts, "20e8e5408c7c9758a60749564de658369a51f873ad2af3fcb53968077f249f31"},
	} {
		t.Run(row.name, func(t *testing.T) {
			sum := sha256.Sum256([]byte(row.verdicts(t)))
			if got := hex.EncodeToString(sum[:]); got != row.want {
				t.Errorf("the verdicts hash to %s; want %s, the hash of the verdicts before the change that the row names", got, row.want)
			}
		})
	}
}

const (
	scaleRetires   = 225_209
	targetEntries  = 606
	distinctServed = 10_000
)

var (
	listedSigners   = []int{1}
	unlistedSigners = []int{1, 2}
)

func scaleServers(count int) []CarryServer {
	servers := make([]CarryServer, count)
	for i := range servers {
		servers[i] = both(fmt.Sprintf("s%d", i+1))
	}
	return servers
}

func servedTarget(t testing.TB) Stored {
	t.Helper()
	add := make([]Target, targetEntries)
	for i := range add {
		add[i] = routineSerial(uint64(i + 1))
	}
	return carryStored(t, carryRev("owner", "tenant", 1, add...), 2)
}

func servedTargets(t testing.TB, n int) []Stored {
	t.Helper()
	out := make([]Stored, n)
	for i := range out {
		out[i] = carryStored(t, carryRev("owner", "tenant", uint64(i+1), routineSerial(uint64(i+1))), 2)
	}
	return out
}

func oneServedTarget(t testing.TB) []Stored { return []Stored{servedTarget(t)} }

func distinctServedTargets(t testing.TB) []Stored { return servedTargets(t, distinctServed) }

func retirers(t testing.TB, n int, id, scope func(int) string, signers []int) []Stored {
	t.Helper()
	perRecord := retiresFit(t, limitsFor(KindRevokeOwner).MaxBytes)
	var recs []Stored
	for first := 0; first < n; first += perRecord {
		ids := make([]string, min(perRecord, n-first))
		for i := range ids {
			ids[i] = id(first + i)
		}
		rev := retiring(carryRev("owner", scope(len(recs)), uint64(100+len(recs))), ids...)
		recs = append(recs, carryStored(t, rev, signers...))
	}
	return recs
}

func tenantScope(int) string { return "tenant" }

func BenchmarkPlanCarry(b *testing.B) {
	for _, shape := range []struct {
		name    string
		retires int
		targets func(testing.TB) []Stored
		served  bool
		signers []int
		servers int
	}{
		{"300 retires of 1 served target, unlisted", 300, oneServedTarget, true, unlistedSigners, maxCarryServers},
		{"800 retires of 1 served target, listed", 800, oneServedTarget, true, listedSigners, maxCarryServers},
		{"225,209 retires of unserved targets, unlisted", scaleRetires, oneServedTarget, false, unlistedSigners, maxCarryServers},
		{"225,209 retires of unserved targets, listed", scaleRetires, oneServedTarget, false, listedSigners, maxCarryServers},
		{"225,209 retires of 1 served target, listed", scaleRetires, oneServedTarget, true, listedSigners, maxCarryServers},
		{"10,000 retires of 10,000 served targets, listed", distinctServed, distinctServedTargets, true, listedSigners, maxCarryServers},
	} {
		b.Run(shape.name, func(b *testing.B) {
			targets := shape.targets(b)
			id := retireID
			if shape.served {
				id = func(i int) string { return targets[i%len(targets)].ID }
			}
			recs := append(retirers(b, shape.retires, id, tenantScope, shape.signers), targets...)
			in := carryInput(recs, scaleServers(shape.servers)...)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := PlanCarry(in); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCheckCarry(b *testing.B) {
	for _, shape := range []struct {
		name  string
		input func(b *testing.B) (CarryInput, []Revocation)
	}{
		{"1 entry, 1 pair per server", func(b *testing.B) (CarryInput, []Revocation) {
			rec := carryStored(b, carryRev("owner", "tenant", 1, routineSerial(1)), listedSigners...)
			in := carryInput([]Stored{rec}, scaleServers(maxCarryServers)...)
			pairs := make([]Revocation, len(in.Servers))
			for i, s := range in.Servers {
				pairs[i] = pairOf(scopeServerPrefix+s.Name, routineSerial(1))
			}
			return in, pairs
		}},
		{"225,209 server retires, 8,192 pairs for the last holder", func(b *testing.B) (CarryInput, []Revocation) {
			target := servedTarget(b)
			scope := func(k int) string { return fmt.Sprintf("server:s%d", k+1) }
			recs := retirers(b, scaleRetires, func(int) string { return target.ID }, scope, listedSigners)
			last := 0
			for k, r := range recs {
				if r.ID > recs[last].ID {
					last = k
				}
			}
			pairs := make([]Revocation, maxCarryServers)
			for i := range pairs {
				pairs[i] = retiring(pairOf(scope(last)), target.ID)
			}
			return carryInput(append(recs, target), scaleServers(maxCarryServers)...), pairs
		}},
	} {
		b.Run(shape.name, func(b *testing.B) {
			in, pairs := shape.input(b)
			b.ReportAllocs()
			for b.Loop() {
				if err := CheckCarry(in, pairs); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

const listedBytes = 16 << 20

func listedSerials(t testing.TB) []Stored {
	t.Helper()
	serials := func(first, n int) []Target {
		out := make([]Target, n)
		for i := range out {
			out[i] = routineSerial(uint64(1_000_000 + first + i)) //nolint:gosec // both are not negative
		}
		return out
	}
	limit := limitsFor(KindRevokeOwner).MaxBytes
	perRecord := sort.Search(limitsFor(KindRevokeOwner).MaxEntries, func(n int) bool {
		return ownerRecordSize(t, serials(0, n+1), nil) > limit
	})
	records := listedBytes / ownerRecordSize(t, serials(0, perRecord), nil)
	recs := make([]Stored, records)
	for k := range recs {
		recs[k] = carryStored(t, carryRev("owner", "tenant", uint64(k+1), serials(k*perRecord, perRecord)...), listedSigners...)
	}
	return recs
}

func listedTargets(t testing.TB) []Stored {
	t.Helper()
	targets := make([]Stored, distinctServed)
	for i := range targets {
		targets[i] = carryStored(t, carryRev("owner", "tenant", uint64(i+1), routineSerial(uint64(i+1))), listedSigners...)
	}
	id := func(i int) string { return targets[i].ID }
	return append(retirers(t, distinctServed, id, tenantScope, listedSigners), targets...)
}

// BenchmarkCarryListed reports the process's peak resident memory as peak-MiB. A process's peak covers every benchmark that
// it ran, so run 1 to a process.
func BenchmarkCarryListed(b *testing.B) {
	for _, shape := range []struct {
		name    string
		records func(testing.TB) []Stored
	}{
		{"16 MiB of serial entries", listedSerials},
		{"10,000 served targets that 12 retirers name once", listedTargets},
	} {
		for _, step := range []struct {
			name string
			run  func(CarryInput) error
		}{
			{"plan", func(in CarryInput) error { _, err := PlanCarry(in); return err }},
			{"check", func(in CarryInput) error { return CheckCarry(in, nil) }},
		} {
			b.Run(step.name+"/"+shape.name, func(b *testing.B) {
				in := carryInput(shape.records(b), scaleServers(maxCarryServers)...)
				for b.Loop() {
					if err := step.run(in); err != nil {
						b.Fatal(err)
					}
				}
				reportPeak(b)
			})
		}
	}
}

func reportPeak(b *testing.B) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		b.Logf("no peak memory: %v", err)
		return
	}
	for line := range strings.Lines(string(status)) {
		field, ok := strings.CutPrefix(line, "VmHWM:")
		if !ok {
			continue
		}
		kib, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(field), " kB"))
		if err != nil {
			b.Fatalf("VmHWM %q: %v", field, err)
		}
		b.ReportMetric(float64(kib)/1024, "peak-MiB")
	}
}
