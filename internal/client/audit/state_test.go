package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/auditlog"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	testFP     = "SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M"
	testTenant = "00000000-0000-4000-8000-00000000000b"
	testHash   = "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e"
	testKey    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testAt     = uint64(1_795_737_600_000_000)
)

func heldHead(t testing.TB) *HeldHead {
	t.Helper()
	h := auditlog.Head{Hash: testHash, Seq: 7, Tenant: testTenant, TS: testAt}
	payload, err := auditlog.EncodeHead(h)
	if err != nil {
		t.Fatal(err)
	}
	return &HeldHead{
		Floor: 3, Hash: h.Hash, Seq: h.Seq, Tenant: h.Tenant, TS: h.TS,
		Signed: SignedHead{Key: testKey, Payload: string(payload), Sig: "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"},
	}
}

func filledState(t testing.TB) State {
	t.Helper()
	s := New()
	s.Held = heldHead(t)
	s.RefusedFirst = &SignedHead{Key: testKey, Payload: "{}", Sig: "sig"}
	s.RefusedLatest = &SignedHead{Key: testKey, Payload: "{}", Sig: "sig"}
	s.RefusalStands = true
	s.Checked, s.FirstCheckSeq, s.Start, s.LastRun = true, 2, testAt, testAt
	s.AnchorVersion, s.AnchorHash = 3, testAnchorHash
	s.RoutineCAs = []RoutineCA{{Fingerprint: testFP}, {Fingerprint: testFP, Operator: "customer"}}
	s.DropBounds = []DropBound{{Fingerprint: testFP, Bounded: true, Seq: 5}}
	s.Kept = []KeptRow{{CA: testFP, CertFP: testFP, KeyID: "agent-m", Passed: true, ScopeFrom: 1, ScopeTo: 3, Serial: 42, ValidAfter: 100, ValidBefore: 3700}}
	s.Hosts = []Host{{
		Name: "s2", Key: testKey, ProofSeen: true, LastJudgedSeq: 4, LastJudgedTS: testAt, JudgedThrough: testAt,
		Applied:      &Applied{TS: testAt, LoginSeq: 5, Proof: true},
		ProofApplied: &Applied{TS: testAt, LoginSeq: 5, Proof: true},
		Pending:      []Pending{{Seq: 5, NamedTS: testAt, VerifiedAt: testAt}},
		Judged:       []Judged{{Seq: 6, TS: testAt, PrevNonempty: 5, PrevNonemptyTS: testAt}},
		Listed:       []Listed{{Seq: 3, TS: testAt}},
		Counts:       []LoginCount{{ID: "2:s2", Times: 2}},
		DropMark:     3700,
	}}
	if err := s.Open.Add("s2", KindLoginAlarm, Entry{At: testAt, Account: "deploy", KeyID: "agent-m"}); err != nil {
		t.Fatal(err)
	}
	return s
}

func statePath(owner string) string {
	return filepath.Join(owner, localstate.AuditDir, StateFile)
}

func mustSave(t *testing.T, owner string, s State) {
	t.Helper()
	st, _, err := Open(owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Save(s); err != nil {
		t.Fatal(err)
	}
}

func TestSaveThenOpenKeepsEveryMember(t *testing.T) {
	owner := t.TempDir()
	want := filledState(t)
	mustSave(t, owner, want)
	_, got, err := Open(owner)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the state read is not the state written:\n got %+v\nwant %+v", got, want)
	}
}

func TestOpenOfNoFileIsAFreshState(t *testing.T) {
	_, got, err := Open(t.TempDir())
	if err != nil || !reflect.DeepEqual(got, New()) || got.Checked {
		t.Fatalf("Open of an owner directory with no state = %+v, %v; want the fresh state", got, err)
	}
}

func canonical(t *testing.T, s State) []byte {
	t.Helper()
	raw, err := canon.Encode(&s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOpenRefusesAFileItCannotReadWholeAndLeavesItAlone(t *testing.T) {
	good := canonical(t, filledState(t))
	flipped := bytes.Clone(good)
	// A flipped digit of a value is still a state, since the file has no checksum, so the flip is in a member's name.
	flipped[bytes.Index(flipped, []byte(`"version"`))+1] ^= 0x01
	wrongVersion := func(v int64) []byte { s := filledState(t); s.Version = v; return canonical(t, s) }
	cases := []struct {
		name string
		raw  []byte
	}{
		{"one byte flipped", flipped},
		{"truncated", good[:len(good)-1]},
		{"a space after a colon", bytes.Replace(good, []byte(`"version":1`), []byte(`"version": 1`), 1)},
		{"version 0", wrongVersion(0)},
		{"version 2", wrongVersion(2)},
		{"empty", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			owner := t.TempDir()
			if err := os.MkdirAll(filepath.Dir(statePath(owner)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(statePath(owner), c.raw, 0o600); err != nil {
				t.Fatal(err)
			}
			st, got, err := Open(owner)
			if err == nil || st != nil || !reflect.DeepEqual(got, State{}) {
				t.Fatalf("Open = %v, %+v, %v; want an error and no store and no state", st, got, err)
			}
			if after, _ := os.ReadFile(statePath(owner)); !bytes.Equal(after, c.raw) {
				t.Fatal("a refused file was changed")
			}
		})
	}
}

func TestOpenRefusesAFileOverTheReadCap(t *testing.T) {
	owner := t.TempDir()
	mustSave(t, owner, filledState(t))
	size := int64(len(canonical(t, filledState(t))))
	if _, _, err := openCapped(owner, size); err != nil {
		t.Fatalf("a read capped at the file's size refused it: %v", err)
	}
	if _, _, err := openCapped(owner, size-1); !errors.Is(err, localstate.ErrTooLarge) {
		t.Fatalf("a read capped 1 byte under the file's size = %v, want ErrTooLarge", err)
	}
}

func TestSaveRefusesAStateThatOpenWouldRefuse(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*State)
	}{
		{"another version", func(s *State) { s.Version = 2 }},
		{"an anchor version with no hash", func(s *State) { s.AnchorHash = "" }},
		{"an anchor hash that is no hash", func(s *State) { s.AnchorHash = "sha256:x" }},
		{"a first check seq without a completed check", func(s *State) { s.Checked = false }},
		{"a completed check without a first check seq", func(s *State) { s.FirstCheckSeq = 0 }},
		{"a held head whose members are not its payload", func(s *State) { s.Held.Seq++ }},
		{"a held head with no floor version", func(s *State) { s.Held.Floor = 0 }},
		{"a refused head with no signature", func(s *State) { s.RefusedLatest.Sig = "" }},
		{"a routine CA that is no fingerprint", func(s *State) { s.RoutineCAs[0].Fingerprint = "x" }},
		{"a routine CA operator that is none", func(s *State) { s.RoutineCAs[0].Operator = "vendor" }},
		{"a routine CA twice", func(s *State) { s.RoutineCAs[1] = s.RoutineCAs[0] }},
		{"a drop bound that has a seq and no bound", func(s *State) { s.DropBounds[0].Bounded = false }},
		{"a kept row that ends before it starts", func(s *State) { s.Kept[0].ValidBefore = s.Kept[0].ValidAfter }},
		{"a kept row of an empty scope", func(s *State) { s.Kept[0].ScopeFrom = 4 }},
		{"a host whose name is no host name", func(s *State) { s.Hosts[0].Name = "-s2" }},
		{"a host with reused numbers and no time", func(s *State) { s.Hosts[0].ReusedNumbers = true }},
		{"a newest report with login-proof that has none", func(s *State) { s.Hosts[0].ProofApplied.Proof = false }},
		{"2 host entries of 1 name and 1 key", func(s *State) { s.Hosts = append(s.Hosts, s.Hosts[0]) }},
		{"listed reports over the cap", func(s *State) { s.Hosts[0].Listed = make([]Listed, MaxListed+1) }},
		{"a group of a kind that is none", func(s *State) { s.Open.Groups[0].Kind = "login-wrong" }},
		{"a group whose count is under its details", func(s *State) { s.Open.Groups[0].Count = 0 }},
		{"a group holding an entry of another day", func(s *State) { s.Open.Groups[0].Entries[0].At += 86_400_000_000 }},
		{"2 groups of 1 key", func(s *State) { s.Open.Groups = append(s.Open.Groups, s.Open.Groups[0]) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			owner := t.TempDir()
			st, _, err := Open(owner)
			if err != nil {
				t.Fatal(err)
			}
			s := filledState(t)
			c.mutate(&s)
			if err := st.Save(s); err == nil {
				t.Fatal("Save accepted the state")
			}
			if _, err := os.Lstat(statePath(owner)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused state left a file: %v", err)
			}
		})
	}
}

func TestFailedSaveLeavesTheOldState(t *testing.T) {
	owner := t.TempDir()
	old := filledState(t)
	mustSave(t, owner, old)
	dir := filepath.Dir(statePath(owner))
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: a directory, which needs its search bit
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // G302: a directory, which needs its search bit
	st, _, err := Open(owner)
	if err != nil {
		t.Fatal(err)
	}
	next := old
	next.LastRun++
	if os.Geteuid() != 0 && st.Save(next) == nil {
		t.Fatal("Save succeeded in a read-only directory")
	}
	if _, got, err := Open(owner); err != nil || !reflect.DeepEqual(got, old) {
		t.Fatalf("after a failed write the state is %+v, %v; want the old state", got, err)
	}
}

func TestEveryListIsCapped(t *testing.T) {
	want := map[string]int{
		".drop_bounds": MaxKeptRows, ".hosts": MaxHosts, ".kept": MaxKeptRows, ".routine_cas": MaxKeptRows,
		".open.groups": MaxGroups, ".open.groups[].entries": MaxDetails, ".open.groups[].entries[].late": MaxLatePerEntry,
		".hosts[].counts": MaxKeptRows, ".hosts[].judged": MaxKeptRows, ".hosts[].listed": MaxListed, ".hosts[].pending": MaxKeptRows,
	}
	if got := canon.Caps(reflect.TypeFor[State]()); !reflect.DeepEqual(got, want) {
		t.Fatalf("the caps of the state's lists are\n%v\nwant\n%v", got, want)
	}
	if got := canon.Caps(reflect.TypeFor[policydoc.Doc]())[".hosts"]; got != MaxHosts {
		t.Fatalf("the policy holds %d hosts, and the state keeps %d host entries", got, MaxHosts)
	}
}

func TestOverflowIDIsTheOneThatTheDocumentGives(t *testing.T) {
	if got, want := OverflowID(), "a-2f38017c792a0e2f657a587b55210865"; got != want {
		t.Fatalf("OverflowID = %s, want %s", got, want)
	}
	if !ValidGroupID(OverflowID()) || ValidGroupID(strings.ToUpper(OverflowID())) || ValidGroupID("a-12") {
		t.Fatal("ValidGroupID does not hold an ID to its grammar")
	}
}
