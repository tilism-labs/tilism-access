package kept

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const keyLine = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB7m1k6G0Q2sFvH0yR3mVY9rC1Wf1pQhYk4d6r7a0n8A"

func listed(ns, scope string, i int) Record {
	obj := fmt.Appendf(nil, "record %d of %s in %s", i, scope, ns)
	return Record{ID: bundle.RecordID(obj), Scope: scope, Namespace: ns, Keys: []string{keyLine}, Object: obj}
}

func TestThePoolsAndTheirStubRoomsLeaveTheFileItsHosts(t *testing.T) {
	t.Parallel()
	total := 0
	for pool := range pools {
		total += pools[pool].bytes + stubRoom(pool).bytes
	}
	if total > 30<<20 {
		t.Errorf("the pools and their stub rooms take %d bytes, want at most %d", total, 30<<20)
	}
	honest := Record{
		ID: "sha256:" + strings.Repeat("f", 64), Scope: names.ScopeServerPrefix + strings.Repeat("a", 64), Namespace: bundle.NamespaceRevokeNarrowing,
		Keys: []string{strings.Repeat("k", names.MaxKeyLine)}, Object: make([]byte, TenantNarrowingBytes/TenantNarrowingRecords),
	}
	if b, size := pools[PoolNarrowing], TenantNarrowingRecords*encodedSize(honest); TenantNarrowingRecords > b.records || size > b.bytes {
		t.Errorf("the coordinator's bound of %d records takes %d bytes of kept state, want them within the narrowing pool's %d and %d", TenantNarrowingRecords, size, b.records, b.bytes)
	}
}

func TestTheFileIsSizedForTheMostServersOfAHead(t *testing.T) {
	t.Parallel()
	field, ok := reflect.TypeFor[policydoc.Doc]().FieldByName("Hosts")
	if !ok {
		t.Fatal("policydoc.Doc has no Hosts field")
	}
	_, bound, ok := strings.Cut(field.Tag.Get("bundle"), ",max=")
	if n, err := strconv.Atoi(bound); !ok || err != nil || n != MaxServers {
		t.Errorf("a policy document holds up to %q hosts, and the kept file is sized for %d servers", bound, MaxServers)
	}
}

func TestAPoolPastItsBoundKeepsItsStubsAndThenAnOverMarkAndNoOtherPool(t *testing.T) {
	t.Parallel()
	owner := t.TempDir()
	set, err := Load(owner)
	if err != nil {
		t.Fatal(err)
	}
	head := []string{"web1", "web2"}
	scope := names.ScopeServerPrefix + "web1"
	i := 0
	for set.Put(listed(bundle.NamespaceRevokeAgent, scope, i), head) {
		i++
	}
	if stub, ok := set.Get(listed(bundle.NamespaceRevokeAgent, scope, i).ID); !ok || stub.Whole() || i != pools[PoolAgent].records {
		t.Fatalf("the pool took %d records and keeps the next as %+v, %v, want %d and its stub", i, stub, ok, pools[PoolAgent].records)
	}
	if evidence, full := set.PastRoom("web1"); len(evidence) != 0 || !slices.Equal(full, []Filled{{Pool: PoolAgent}}) || len(set.over) != 0 {
		t.Errorf("web1 is past %v as evidence and %v as full, and the over marks are %v, want web1's agent pool full alone and no mark", evidence, full, set.over)
	}
	if evidence, full := set.PastRoom("web2"); len(evidence)+len(full) != 0 {
		t.Errorf("web2 is past %v and %v, want no pool", evidence, full)
	}
	for len(set.over) == 0 {
		i++
		set.Put(listed(bundle.NamespaceRevokeAgent, scope, i), head)
	}
	if got := set.over[PoolAgent]; !slices.Equal(got.Scopes, []string{scope}) || !slices.Equal(got.Keys, []string{keyLine}) {
		t.Errorf("the agent pool's over mark is %+v, want web1's scope and the key that signed past the room", got)
	}
	if !set.Put(listed(bundle.NamespaceRevokeNarrowing, scope, 0), head) {
		t.Error("a full agent pool refused a narrowing record")
	}
	if err := Save(owner, set); err != nil {
		t.Fatal(err)
	}
	back, err := Load(owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, full := back.PastRoom("web1"); back.Len() != set.Len() || !slices.Equal(full, []Filled{{Pool: PoolAgent, Over: true}}) {
		t.Errorf("the saved set loads with %d records, want %d and web1 past the agent pool", back.Len(), set.Len())
	}
}

func TestAStubRoomFilledToItsLastByteSavesAndLoadsAgain(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	set, head := newSet(), []string{"web1"}
	i := 0
	for set.Put(listed(bundle.NamespaceRevokeNarrowing, names.ScopeTenant, i), head) {
		i++
	}
	n := 0
	stub := func(letters int) Record {
		obj := fmt.Appendf(nil, "an RSA-signed record %d", n)
		scope := names.ScopeServerPrefix + strings.Repeat("a", letters)
		return Record{ID: bundle.RecordID(obj), Scope: scope, Namespace: bundle.NamespaceRevokeNarrowing, Keys: []string{rsaLine}, Object: obj}
	}
	size := func(r Record) int {
		s := r.stub()
		s.Full = true
		return encodedSize(s)
	}
	least, most := size(stub(1)), size(stub(63))
	put := func(r Record) {
		n++
		if set.Put(r, []string{strings.TrimPrefix(r.Scope, names.ScopeServerPrefix)}) {
			t.Fatalf("the pool took record %d whole", n)
		}
	}
	stubs := room{pool: PoolNarrowing, stub: true}
	left := func() int { return stubs.bound().bytes - set.filled[stubs].bytes }
	for left() > 20*most {
		put(stub(1))
	}
	share := left() + len(`,"full":true`)
	for k := (share + most - 1) / most; k > 0; k-- {
		want := share / k
		if want < least || want > most {
			t.Fatalf("%d bytes do not split into %d stubs of %d to %d", share, k, least, most)
		}
		put(stub(1 + want - least))
		share -= want
	}
	if left() > most {
		t.Fatalf("the stub room has %d of its %d bytes left, want it full to its last stub", left(), stubs.bound().bytes)
	}
	owner := t.TempDir()
	if err := Save(owner, set); err != nil {
		t.Fatalf("Save = %v, want the set written", err)
	}
	back, err := Load(owner)
	if err != nil {
		t.Fatalf("Load = %v, want the set that was saved", err)
	}
	if back.Len() != set.Len() {
		t.Fatalf("Load has %d records, want the %d that were saved", back.Len(), set.Len())
	}
	set.put(stub(1))
	if err := Save(owner, set); err == nil {
		t.Error("Save of a stub room past its bound = nil, want an error")
	}
	again, err := Load(owner)
	if err != nil {
		t.Fatalf("Load after the refused save = %v, want the file before it", err)
	}
	if again.Len() != back.Len() {
		t.Errorf("Load after the refused save has %d records, want the %d of the file before it", again.Len(), back.Len())
	}
}

func TestRetainHoldsTheSetToTheHead(t *testing.T) {
	t.Parallel()
	signs, signsNone := headLines{keyLine}, headLines{}
	alsoOutside := listed(bundle.NamespaceRevokeNarrowing, names.ScopeTenant, 0).stub()
	alsoOutside.Keys = []string{keyLine, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAoutsideTheHead"}
	delegates := make([]string, maxOverKeys)
	for i := range delegates {
		delegates[i] = fmt.Sprintf("ssh-ed25519 delegate%02d", i)
	}
	rotating := listed(bundle.NamespaceRevokeNarrowing, names.ScopeTenant, 0)
	rotating.Keys = []string{generatedLine(t)}
	rotated := make([]string, sshsig.MaxSignatures+1)
	for i := range rotated {
		rotated[i] = generatedLine(t)
	}
	rotated[len(rotated)-1] = keyLine
	tests := []struct {
		name    string
		r       Record
		before  []string
		rotated []string
		servers []string
		head    headLines
		stays   bool
	}{
		{"a record that a key of the head signed", listed(bundle.NamespaceRevokeNarrowing, names.ScopeTenant, 0), nil, nil, []string{"web1"}, signs, true},
		{"a record that no key of the head signed", listed(bundle.NamespaceRevokeNarrowing, names.ScopeTenant, 0), nil, nil, []string{"web1"}, signsNone, false},
		{"a stub that no key of the head signed", listed(bundle.NamespaceRevokeNarrowing, names.ScopeTenant, 0).stub(), nil, nil, []string{"web1"}, signsNone, false},
		{"a record of a server that the head does not name", listed(bundle.NamespaceRevokeNarrowing, names.ScopeServerPrefix+"web2", 0), nil, nil, []string{"web1"}, signs, false},
		{"a record of the tenant under a head of no server", listed(bundle.NamespaceRevokeNarrowing, names.ScopeTenant, 0), nil, nil, nil, signs, true},
		{"a stub that a key outside the head also signed", alsoOutside, nil, nil, []string{"web1"}, signs, true},
		{"a whole record that 17 rotations of the narrowing key each sign again", rotating, nil, rotated, []string{"web1"}, signs, true},
		{"an over mark of 65 keys under a head that drops the 64 that it holds", listed(bundle.NamespaceRevokeNarrowing, names.ScopeTenant, 0), delegates, nil, []string{"web1"}, signs, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			owner, set := t.TempDir(), newSet()
			set.put(tc.r)
			for i, next := range tc.rotated {
				r, _ := set.Get(tc.r.ID)
				r.Keys = append(slices.Clone(r.Keys), next)
				set.Put(r, tc.servers)
				set.Retain(tc.servers, headLines{next})
				if err := Save(owner, set); err != nil {
					t.Fatalf("Save after rotation %d = %v, want the set written", i+1, err)
				}
				var err error
				if set, err = Load(owner); err != nil {
					t.Fatal(err)
				}
			}
			r, _ := set.Get(tc.r.ID)
			set.markOver(PoolOf(r), r.Scope, append(slices.Clone(tc.before), r.Keys...))
			set.Retain(tc.servers, tc.head)
			got, ok := set.Get(tc.r.ID)
			if ok != tc.stays || (len(set.over) == 1) != tc.stays {
				t.Errorf("the record stays %v and the over marks are %v, want both to stay %v", ok, set.over, tc.stays)
			}
			if over := set.over[PoolNarrowing]; ok && (!slices.Equal(got.Keys, []string{keyLine}) || (len(tc.before) < maxOverKeys && !slices.Equal(over.Keys, []string{keyLine}))) {
				t.Errorf("the record keeps the keys %v and its over mark %v, want only the head's %s", got.Keys, over.Keys, keyLine)
			}
		})
	}
}

func generatedLine(t *testing.T) string {
	t.Helper()
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

type headLines []string

func (h headLines) Signs(_, line string) bool { return slices.Contains(h, line) }
func (h headLines) HasRole(string) bool       { return len(h) > 0 }

func TestLoadRefusesAFileThatSaveWouldNotWrite(t *testing.T) {
	t.Parallel()
	stubs := func(n int) []Record {
		out := make([]Record, n)
		for i := range out {
			out[i] = Record{ID: bundle.RecordID(fmt.Appendf(nil, "record %d", i)), Scope: names.ScopeTenant, Namespace: bundle.NamespaceRevokeAgent}
		}
		return slices.SortedFunc(slices.Values(out), func(a, b Record) int { return cmp.Compare(a.ID, b.ID) })
	}
	two := stubs(2)
	tests := []struct {
		name    string
		records []Record
		over    map[Pool]Over
		v       int
		inSet   bool
	}{
		{"a file past the bound on records", stubs(maxRecords() + 1), nil, 2, true},
		{"a pool's stub room past its records", stubs(stubRoom(PoolAgent).records + 1), nil, 2, true},
		{"records that do not ascend by ID", []Record{two[1], two[0]}, nil, 2, false},
		{"a whole record whose bytes are not those of its ID", []Record{{ID: two[0].ID, Scope: names.ScopeTenant, Namespace: bundle.NamespaceRevokeAgent, Object: []byte("a record")}}, nil, 2, true},
		{"a record of no record namespace", []Record{{ID: two[0].ID, Scope: names.ScopeTenant}}, nil, 2, true},
		{"an over mark of no pool", nil, map[Pool]Over{"ca": {Scopes: []string{names.ScopeTenant}}}, 2, true},
		{"a version that this build does not write", []Record{}, nil, 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			owner := t.TempDir()
			raw, err := json.Marshal(file{V: tc.v, Records: tc.records, Over: tc.over})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(owner, localstate.KeptFile), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(owner); !errors.Is(err, ErrUnreadable) {
				t.Errorf("Load = %v, want ErrUnreadable", err)
			}
			if !tc.inSet {
				return
			}
			set := newSet()
			for _, r := range tc.records {
				set.put(r)
			}
			maps.Copy(set.over, tc.over)
			if err := Save(t.TempDir(), set); err == nil {
				t.Error("Save of the set = nil, want the refusal that Load gives the file")
			}
		})
	}
}
