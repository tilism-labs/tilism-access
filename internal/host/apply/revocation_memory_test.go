package apply

import (
	"bufio"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/raceflag"
	"github.com/tilism-labs/tilism-access/internal/testtier"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

const (
	// grantsAndSlack is what apply's heap holds beside the revocation pass: the applied grants document that state.Store
	// caches for the run (16 MiB) and slack. The pass is held to the unit's GOMEMLIMIT less this, which is policyPassBound at
	// the limit of 80 MiB.
	grantsAndSlack = 24 << 20
	recordBudget   = 64<<10 - 1<<10
	recordOverhead = 512
	newRecordBytes = 1 << 10
	// serialsPerBitmap is how many serials of 1 CA the serial shape puts in 1 stretch of 16,000, which ssh-keygen writes as 1
	// bitmap that it reads back only up to a span of 16,384 serials. So every other serial of a stretch is revoked and the
	// stretches sit 1,000,000 apart.
	serialsPerBitmap = 8000
)

// answerKeyProbes has the rig answer each `ssh-keygen -Q` about a revoked key from the key files, since ssh-keygen takes
// seconds on a list of thousands and the answers change no heap.
const answerKeyProbes = true

type entryShape struct {
	name   string
	ca     string
	target func(n int) bundle.Target
	bytes  int
}

var fills = []fill{uniform(rsaCASerials), {rsaKeys, rsaCASerials}, {rsaKeys, edCASerials}, {ecdsaKeys, edCASerials}, uniform(certNames)}

var (
	ecdsaKeys    = entryShape{name: "ECDSA P-256 keys", target: func(int) bundle.Target { return bundle.Target{Key: ecdsaLine(elliptic.P256())} }, bytes: len(`{"key":""},`) + len(ecdsaLine(elliptic.P256()))}
	rsaKeys      = entryShape{name: "RSA keys", target: func(n int) bundle.Target { return bundle.Target{Key: rsaLine(n)} }, bytes: len(`{"key":""},`) + len(rsaLine(0))}
	rsaCA        = rsaLine(1 << 30)
	rsaCASerials = entryShape{name: "serials of an RSA CA", ca: rsaCA, bytes: len(`{"ca":"","serial":"12345678901"},`) + len(rsaLine(0)),
		target: func(n int) bundle.Target { return bundle.Target{CA: rsaCA, Serial: serialOf(n)} }}
	edCA        = ed25519Line(1 << 30)
	edCASerials = entryShape{name: "serials of an ed25519 CA", ca: edCA, bytes: len(`{"ca":"","serial":"12345678901"},`) + len(ed25519Line(0)),
		target: func(n int) bundle.Target { return bundle.Target{CA: edCA, Serial: serialOf(n)} }}
	certNames = entryShape{name: "IDs, principals and lines of an ed25519 CA", ca: edCA, bytes: len(`{"ca":"","command":"","principal":""},`) + len(ed25519Line(0)) + len(principalOf(0)) + len(commandOf(0)),
		target: func(n int) bundle.Target {
			switch n % 3 {
			case 0:
				return bundle.Target{CA: edCA, ID: fmt.Sprintf("id-%0125d", n)}
			case 1:
				return bundle.Target{CA: edCA, Principal: principalOf(n)}
			}
			return bundle.Target{CA: edCA, Principal: principalOf(n), Command: commandOf(n)}
		}}
)

func principalOf(n int) string { return fmt.Sprintf("u%031d@%s", n, server) }

func commandOf(n int) string { return fmt.Sprintf("/usr/bin/run %0600d", n) }

func wireString(s []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), s...) //nolint:gosec // G115: a key's field is under 4 GiB
}

func ed25519Line(n int) string {
	h := sha256.Sum256(fmt.Appendf(nil, "tlmaccess apply test ed25519 %d", n))
	wire := append(wireString([]byte("ssh-ed25519")), wireString(h[:])...)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire)
}

func ecdsaLine(curve elliptic.Curve) string {
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func rsaLine(n int) string { return rsaLineOf(n, rsaModulusBytes()) }

var rsaModulusBytes = sync.OnceValue(func() int {
	size := 760
	for len(rsaLineOf(0, size)) > 1024 {
		size--
	}
	return size
})

func rsaLineOf(n, size int) string {
	modulus := make([]byte, 0, size+sha256.Size)
	for block := 0; len(modulus) < size; block++ {
		h := sha256.Sum256(fmt.Appendf(nil, "tlmaccess apply test rsa %d block %d", n, block))
		modulus = append(modulus, h[:]...)
	}
	modulus = modulus[:size]
	modulus[0] |= 0x80
	modulus[size-1] |= 1
	wire := append(wireString([]byte("ssh-rsa")), wireString([]byte{1, 0, 1})...)
	wire = append(wire, wireString(append([]byte{0}, modulus...))...)
	return "ssh-rsa " + base64.StdEncoding.EncodeToString(wire)
}

func serialOf(n int) uint64 {
	return uint64(n/serialsPerBitmap)*1_000_000 + uint64(n%serialsPerBitmap)*2 + 1 //nolint:gosec // not negative
}

type room struct {
	role, namespace string
	signers         []ssh.PublicKey
	shape           entryShape
	inForce         int
	refused         int
}

type fill struct {
	keys, rest entryShape
}

func uniform(shape entryShape) fill { return fill{shape, shape} }

func (f fill) name() string {
	if f.keys.name == f.rest.name {
		return f.keys.name
	}
	return f.keys.name + " beside " + f.rest.name
}

func (f fill) shapeOf(role string) entryShape {
	if role == "owner" || role == "agent" {
		return f.keys
	}
	return f.rest
}

func (f fill) rooms(admins, delegates []ssh.PublicKey, narrowing, read ssh.PublicKey) []room {
	capacity := func(role string, spare int) (all, force int) {
		shape := f.shapeOf(role)
		entries, records, roomBytes := bundle.SafetyNetRoom(role)
		per := recordBudget / shape.bytes
		all = min(entries, records*per, (roomBytes-spare)/(shape.bytes+recordOverhead/per+1))
		force = all
		if cap := bundle.InForceCap(role); cap != 0 {
			force = min(all, cap)
		}
		return all, force
	}
	totalBytes, totalRecords := bundle.MaxHostBytes-recordBudget, bundle.MaxHostRecords-1
	afford := func(shape entryShape, entries int) int {
		record := recordBudget / shape.bytes
		n := max(min(entries, totalBytes/(shape.bytes+recordOverhead/record+1), totalRecords*record), 0)
		totalBytes -= n*shape.bytes + (n/record+1)*recordOverhead
		totalRecords -= n/record + 1
		return n
	}
	var rooms []room
	for _, outside := range []room{
		{role: "owner", namespace: bundle.NamespaceRevokeOwner, signers: admins},
		{role: "agent", namespace: bundle.NamespaceRevokeAgent, signers: []ssh.PublicKey{read}},
	} {
		all, force := capacity(outside.role, 0)
		outside.shape, outside.inForce, outside.refused = f.shapeOf(outside.role), force, all-force
		rooms = append(rooms, outside)
	}
	inTotal := []room{
		{role: "owner", namespace: bundle.NamespaceRevokeOwner, signers: admins[:1]},
		{role: "narrowing", namespace: bundle.NamespaceRevokeNarrowing, signers: []ssh.PublicKey{narrowing}},
	}
	for i, key := range delegates {
		inTotal = append(inTotal, room{role: bundle.DelegatedRole(delegateID(i)), namespace: bundle.NamespaceRevokeDelegated, signers: []ssh.PublicKey{key}})
	}
	for i := range inTotal {
		spare := 0
		if i == 0 {
			spare = newRecordBytes
		}
		all, force := capacity(inTotal[i].role, spare)
		inTotal[i].shape = f.shapeOf(inTotal[i].role)
		inTotal[i].inForce, inTotal[i].refused = afford(inTotal[i].shape, force), all-force
	}
	inTotal[0].inForce, inTotal[0].refused = max(inTotal[0].inForce-1, 0), 0
	for i := range inTotal {
		inTotal[i].refused = afford(inTotal[i].shape, inTotal[i].refused)
		if inTotal[i].inForce > 0 {
			rooms = append(rooms, inTotal[i])
		}
	}
	return rooms
}

func delegateID(i int) string { return fmt.Sprintf("d%02d", i) }

func (f fill) write(t *testing.T, r *rig, rooms []room) (records, entries, size int) {
	t.Helper()
	dir := filepath.Join(r.stateDir, "records")
	must(t, os.Mkdir(dir, 0o700))
	next := 0
	keep := func(rm room, n int, refused bool) {
		per := recordBudget / rm.shape.bytes
		for left := n; left > 0; left -= per {
			add := make([]bundle.Target, 0, per)
			for range min(left, per) {
				add = append(add, rm.shape.target(next))
				next++
			}
			rev := bundle.Revocation{Tenant: tenant, Role: rm.role, Scope: "server:" + server, TS: uint64(records), Add: bundle.NewList(add...)} //nolint:gosec // not negative
			raw, err := canon.Encode(&rev)
			must(t, err)
			if len(raw) > 64<<10 {
				t.Fatalf("a record of %d entries is %d bytes, over the 64 KiB that a record may have", len(add), len(raw))
			}
			id, b, err := verify.EncodeKept(verify.Kept{Signed: verify.Signed{Raw: raw}, Namespace: rm.namespace, Signers: rm.signers, Refused: refused})
			must(t, err)
			must(t, os.WriteFile(filepath.Join(dir, id+".json"), b, 0o600))
			records, entries, size = records+1, entries+len(add), size+len(raw)
		}
	}
	for _, rm := range rooms {
		keep(rm, rm.inForce, false)
		keep(rm, rm.refused, true)
	}
	return records, entries, size
}

type passClock struct {
	keygen  map[string]time.Duration
	phases  []phase
	sampler *heapPeak
	name    string
	began   time.Time
}

type phase struct {
	name     string
	took     time.Duration
	raw, net uint64
}

func (p *passClock) enter(name string) {
	if p.sampler != nil {
		raw, net, _ := p.sampler.end()
		p.phases = append(p.phases, phase{p.name, time.Since(p.began), raw, net})
		p.sampler = nil
	}
	p.name, p.began = name, time.Now()
	if name != "" {
		p.sampler = startHeapPeak()
	}
}

func (p *passClock) script(inner func(runner.Cmd) ([]byte, error)) func(runner.Cmd) ([]byte, error) {
	return func(c runner.Cmd) ([]byte, error) {
		if c.Name != "ssh-keygen" || len(c.Args) == 0 {
			return inner(c)
		}
		began := time.Now()
		out, err := inner(c)
		p.keygen[c.Args[0]] += time.Since(began)
		return out, err
	}
}

type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitStatus) ExitCode() int { return int(e) }

type unloggedFiles struct{ *runnertest.Fake }

func (unloggedFiles) WriteFile(path string, data []byte, mode os.FileMode) error {
	return (&runner.Host{}).WriteFile(path, data, mode)
}

func (unloggedFiles) WriteTemp(dir, prefix string, data []byte, mode os.FileMode) (string, error) {
	return (&runner.Host{}).WriteTemp(dir, prefix, data, mode)
}

func (r *rig) publishRunner() generation.Runner {
	if r.unlogged {
		return unloggedFiles{r.fake}
	}
	return r.fake
}

func (r *rig) forgetCommands() {
	inner := r.fake.Script
	r.fake.Script = func(c runner.Cmd) ([]byte, error) {
		out, err := inner(c)
		r.fake.Reset()
		return out, err
	}
}

func (r *rig) answerProbes() {
	if !answerKeyProbes {
		return
	}
	control := string(ssh.MarshalAuthorizedKey(r.admins[0].PublicKey()))
	inner := r.fake.Script
	r.fake.Script = func(c runner.Cmd) ([]byte, error) {
		if c.Name != "ssh-keygen" || len(c.Args) < 3 || c.Args[0] != "-Q" || c.Args[1] != "-f" {
			return inner(c)
		}
		var out []byte
		var err error
		for _, path := range c.Args[3:] {
			key, rerr := os.ReadFile(path) //nolint:gosec // G304: a file that the check just wrote in the staged directory
			if rerr != nil {
				return nil, rerr
			}
			verdict := "REVOKED"
			if string(key) == control {
				verdict = "ok"
			} else {
				err = exitStatus(1)
			}
			out = fmt.Appendf(out, "%s (%s): %s\n", path, path, verdict)
		}
		return out, err
	}
}

func atCaps(t *testing.T, g *bundle.Grants) {
	t.Helper()
	next := 1 << 29
	key := func() string {
		next++
		return rsaLine(next)
	}
	fill := func(l bundle.List[string], to int) bundle.List[string] {
		var keys []string
		for _, k := range l.All() {
			keys = append(keys, k)
		}
		for len(keys) < to {
			keys = append(keys, key())
		}
		return bundle.NewList(keys...)
	}
	caps := canon.Caps(reflect.TypeFor[bundle.Grants]())
	g.AdminKeys, g.ReadKeys, g.BreakGlass = fill(g.AdminKeys, caps[".admin_keys"]), fill(g.ReadKeys, caps[".read_keys"]), fill(g.BreakGlass, caps[".break_glass"])
	var agents []bundle.Entry[bundle.Agent]
	for i := range caps[".agents"] {
		agents = append(agents, bundle.Entry[bundle.Agent]{Name: fmt.Sprintf("agent%03d", i), Value: bundle.Agent{Keys: fill(bundle.NewList[string](), caps[".agents[].keys"])}})
	}
	var delegations []bundle.Entry[bundle.Delegation]
	for d := range g.Delegations.All() {
		d.Value.Keys = fill(d.Value.Keys, caps[".delegations[].keys"])
		delegations = append(delegations, d)
	}
	var err error
	g.Agents, err = bundle.NewEntries(agents...)
	must(t, err)
	g.Delegations, err = bundle.NewEntries(delegations...)
	must(t, err)

	keyed := *g
	at := func(percent int) (bundle.Grants, int, bool) {
		principals := 0
		list := func(path string) []string {
			out := make([]string, caps[path]*percent/100)
			for i := range out {
				principals++
				out[i] = fmt.Sprintf("p%031d@%s", principals, server)
			}
			return out
		}
		accounts := slices.Collect(keyed.Accounts.All())
		for i := len(accounts); i < caps[".accounts"]; i++ {
			var lines []bundle.Line
			for _, p := range list(".accounts[].bounded") {
				lines = append(lines, bundle.Line{CA: "routine", Principal: p})
			}
			accounts = append(accounts, bundle.Entry[bundle.Account]{Name: fmt.Sprintf("a%03d", i), Value: bundle.Account{
				AdminPrincipals: bundle.NewList(list(".accounts[].admin_principals")...), RoutinePrincipals: bundle.NewList(list(".accounts[].routine_principals")...),
				Bounded: bundle.NewList(lines...)}})
		}
		c := keyed
		var err error
		c.Accounts, err = bundle.NewEntries(accounts...)
		must(t, err)
		_, raw, err := bundle.NewGrantsDraft(c)
		if errors.Is(err, bundle.ErrLimit) {
			return c, 0, false
		}
		must(t, err)
		return c, len(raw), len(raw) <= commonv1.MaxGrantsObject-64<<10
	}
	best := 0
	for lo, hi := 1, 100; lo <= hi; {
		mid := (lo + hi) / 2
		if _, _, fits := at(mid); fits {
			best, lo = mid, mid+1
		} else {
			hi = mid - 1
		}
	}
	if best == 0 {
		t.Fatal("no grants document of RSA keys fits the byte cap")
	}
	var size int
	*g, size, _ = at(best)
	t.Logf("the grants document is %.2f MiB, with %d%% of the principals and bounded lines that its accounts may hold", float64(size)/mib, best)
}

func fullRooms(t *testing.T, f fill, largest bool) (*rig, verify.Signed) {
	t.Helper()
	r := newRig(t)
	r.unlogged = true
	r.admins = []ssh.Signer{signer(t, "admin"), signer(t, "second admin")}
	r.answerProbes()
	r.forgetCommands()
	r.enrol()
	narrowing, read := signer(t, "narrowing"), p384Signer("read")
	var delegates []ssh.PublicKey
	var entries []bundle.Entry[bundle.Delegation]
	for i := range bundle.MaxDelegations {
		key := signer(t, "delegate "+delegateID(i)).PublicKey()
		delegates = append(delegates, key)
		entries = append(entries, bundle.Entry[bundle.Delegation]{Name: delegateID(i), Value: bundle.Delegation{
			Keys: bundle.NewList(line(key)), Quorum: 1, Expires: nowUnix + 86400,
			Scope: bundle.DelegationScope{Hosts: bundle.NewList(server), Kinds: bundle.NewList("cert")}}})
	}
	all, err := bundle.NewEntries(entries...)
	must(t, err)
	grants := func(g *bundle.Grants) {
		g.AdminThreshold, g.NarrowingKey, g.ReadKeys, g.Delegations, g.RoutineCA = 2, line(narrowing.PublicKey()), bundle.NewList(line(read.PublicKey())), all, cmp.Or(f.rest.ca, f.keys.ca)
		if largest {
			atCaps(t, g)
		}
	}
	doc := r.doc(1, "", grants, "ops")
	r.enrolFor(doc)
	_, _, err = r.apply(Options{}, doc)
	must(t, err)

	rooms := f.rooms([]ssh.PublicKey{r.admins[0].PublicKey(), r.admins[1].PublicKey()}, delegates, narrowing.PublicKey(), read.PublicKey())
	start := time.Now()
	records, entryCount, size := f.write(t, r, rooms)
	inForce, byRole := 0, map[string]int{}
	for _, rm := range rooms {
		inForce += rm.inForce
		byRole[strings.SplitN(rm.role, ":", 2)[0]] += rm.inForce
	}
	t.Logf("the store: %d rooms, %d records, %d entries of which %d in force, %.1f MiB of records, written in %.1f s",
		len(rooms), records, entryCount, inForce, float64(size)/mib, time.Since(start).Seconds())
	t.Logf("in force by role: %v", byRole)

	must(t, r.store().MarkUnrendered(t.Context()))
	start = time.Now()
	_, rep, err := r.walk(newInbox(t))
	must(t, err)
	t.Logf("the first render of the full store took %.1f s, with %d dangers, and carries %d things", time.Since(start).Seconds(), len(rep.Dangers), carriedThings(t, r))
	return r, r.doc(2, hash(doc), grants, "ops")
}

func carriedThings(t *testing.T, r *rig) int {
	t.Helper()
	file, err := os.Open(filepath.Join(r.liveDir(), render.RevokedFile))
	must(t, err)
	defer file.Close() //nolint:errcheck // read only
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<20)
	n := 0
	for lines.Scan() {
		n++
	}
	must(t, lines.Err())
	return n - 1
}

func quarantine(t *testing.T, r *rig) {
	t.Helper()
	names, err := os.ReadDir(filepath.Join(r.stateDir, "records"))
	must(t, err)
	if len(names) == 0 {
		t.Fatal("the store holds no record")
	}
	must(t, os.WriteFile(filepath.Join(r.stateDir, "records", names[len(names)/2].Name()), []byte("{"), 0o600))
}

func TestTheRevocationPassAtFullRoomsStaysWithinApplysMemoryLimit(t *testing.T) {
	testtier.Heavy(t)
	if raceflag.On {
		t.Skip("make memtest measures the pass without the race detector, where the heap is the same and the run takes a fraction of the time")
	}
	limit := applyMemoryLimit(t)
	bound := uint64(limit - grantsAndSlack) //nolint:gosec // the limit is 80 MiB
	for _, f := range fills {
		t.Run(f.name(), func(t *testing.T) { measurePass(t, f, passOf{}, limit, bound) })
	}
	t.Run("2 grants documents at their caps beside "+fills[1].name(), func(t *testing.T) { measurePass(t, fills[1], passOf{publish: true}, limit, uint64(limit)) }) //nolint:gosec // the limit is 80 MiB
	t.Run(fills[1].name()+" beside hashed keys to the bound", func(t *testing.T) { measurePass(t, fills[1], passOf{pad: paddingKey}, limit, bound) })
	t.Run(fills[1].name()+" beside the longest lines to the bound", func(t *testing.T) { measurePass(t, fills[1], passOf{pad: paddingLine}, limit, bound) })
}

func paddingLine(i int) bundle.ThingLine {
	ca, secret := sha256.Sum256([]byte("padding CA")), sha256.Sum256([]byte("padding CA's secret"))
	host := strings.Repeat(strings.Repeat("h", 63)+".", 3) + strings.Repeat("h", 61)
	named := bundle.LineDigest(fmt.Sprintf("u%040d@%s", i, host), fmt.Sprintf("/%0*d", bundle.MaxString-1, i))
	return bundle.ThingLine{CA: hex.EncodeToString(ca[:]), Secret: hex.EncodeToString(secret[:]), Line: hex.EncodeToString(named[:])}
}

type passOf struct {
	publish bool
	pad     func(i int) bundle.ThingLine
}

func measurePass(t *testing.T, f fill, of passOf, limit int64, bound uint64) {
	t.Helper()
	r, next := fullRooms(t, f, of.publish)
	if of.pad != nil {
		held := carriedThings(t, r)
		r.padRevokedSetWith(bundle.MaxRevoked-2, of.pad)
		t.Logf("the live revoked set holds %d things, %d of them padding that no record names", carriedThings(t, r), bundle.MaxRevoked-2-held)
	}
	quarantine(t, r)
	live := filepath.Base(r.liveDir())
	b := newInbox(t)
	want := r.appliedHash()
	if of.publish {
		b.put(wire.KindGrants, next)
		want = hash(next)
	}
	b.put(wire.KindRevocation, r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(signer(t, "new").PublicKey())})}, r.admins[0]))

	clock := &passClock{keygen: map[string]time.Duration{}}
	r.fake.Script = clock.script(r.fake.Script)
	r.begin = func(context.Context) { clock.enter("the revocation pass") }
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(limit))
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	_, rep, err := r.walk(b)
	clock.enter("")
	must(t, err)
	if rep.Kept != 1 || !said(rep.Dangers, "is quarantined") || filepath.Base(r.liveDir()) == live || r.appliedHash() != want {
		t.Fatalf("the run kept %d records, with dangers %q, left %s live and applied %s; want 1, the line of the record that does not load, a new "+
			"generation, since a pass that renders nothing measures nothing, and %s applied", rep.Kept, rep.Dangers, live, r.appliedHash(), want)
	}
	if got := carriedThings(t, r); of.pad != nil && got != bundle.MaxRevoked {
		t.Fatalf("the pass's render holds %d things; want the %d of the bound", got, bundle.MaxRevoked)
	}
	var peak uint64
	for _, p := range clock.phases {
		peak = max(peak, p.raw)
		t.Logf("%-28s %6.1f s, peak live %5.1f MiB (grew %.1f, net of what the run allocated during the collections %.1f)", p.name, p.took.Seconds(),
			float64(p.raw)/mib, float64(max(p.raw, before.HeapAlloc)-before.HeapAlloc)/mib, float64(max(p.net, before.HeapAlloc)-before.HeapAlloc)/mib)
	}
	t.Logf("ssh-keygen took %.1f s to check the KRL; baseline %.1f MiB", clock.keygen["-Q"].Seconds(), float64(before.HeapAlloc)/mib)
	if grew := max(peak, before.HeapAlloc) - before.HeapAlloc; grew > bound {
		t.Errorf("the revocation pass grew the live heap by %.1f MiB, over the %d MiB that apply's limit leaves it", float64(grew)/mib, bound/mib)
	}
}
