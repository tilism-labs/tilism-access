package policydoc

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

func TestParseTakesOnlyThePolicyNamespace(t *testing.T) {
	raw := encoded(t, baseDoc())
	trusted := []int{1, 2}
	t.Run("a signed document that breaks a rule", func(t *testing.T) {
		bad := baseDoc()
		bad.Version = 0
		v := verified(t, Namespace, encoded(t, bad), []ssh.PublicKey{signerN(1).PublicKey()}, signerN(1))
		if _, err := Parse(v); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse = %v; want ErrInvalid", err)
		}
	})
	t.Run("the policy namespace", func(t *testing.T) {
		p := parsed(t, baseDoc(), trusted, trusted)
		if !reflect.DeepEqual(p.Doc(), baseDoc()) || !bytes.Equal(p.Bytes(), raw) || p.Hash() != Hash(raw) || len(p.Keys()) != 2 {
			t.Errorf("Parsed lost what the verifier found: %d keys, hash %s", len(p.Keys()), p.Hash())
		}
	})
}

func TestParseHashReadsWhatHashWritesAndNothingElse(t *testing.T) {
	raw := encoded(t, baseDoc())
	got, err := ParseHash(Hash(raw))
	if want := sha256.Sum256(raw); err != nil || got != want {
		t.Errorf("ParseHash(Hash(raw)) = %x and %v, want %x", got, err, want)
	}
	digits := strings.Repeat("ab", 32)
	for name, s := range map[string]string{
		"no prefix":                    digits,
		"another algorithm":            "sha512:" + digits,
		"63 digits":                    "sha256:" + digits[1:],
		"65 digits":                    "sha256:" + digits + "a",
		"upper-case digits":            "sha256:" + strings.ToUpper(digits),
		"a character that is no digit": "sha256:" + digits[:63] + "g",
		"empty":                        "",
	} {
		if _, err := ParseHash(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
}

func TestTheZeroParsedAndDraftPanic(t *testing.T) {
	for name, use := range map[string]func(){
		"Parsed.Doc":   func() { Parsed{}.Doc() },
		"Parsed.Keys":  func() { Parsed{}.Keys() },
		"Parsed.Bytes": func() { Parsed{}.Bytes() },
		"Parsed.Hash":  func() { Parsed{}.Hash() },
		"Draft.Doc":    func() { Draft{}.DraftDoc() },

		"Parsed.CheckDeviceRoom": func() { _ = Parsed{}.CheckDeviceRoom("tablet") },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			use()
		})
	}
}

func TestDraftAndParsedShareNoMethod(t *testing.T) {
	parsed := map[string]bool{}
	for m := range reflect.TypeFor[Parsed]().Methods() {
		parsed[m.Name] = true
	}
	for m := range reflect.TypeFor[Draft]().Methods() {
		if parsed[m.Name] {
			t.Errorf("Draft and Parsed both have the method %s", m.Name)
		}
	}
}

func TestADocHoldsNothingThatACopyCanWriteThrough(t *testing.T) {
	for _, shared := range canon.Shared("Doc", reflect.TypeFor[Doc]()) {
		t.Errorf("%s, which a copy of the document shares with the original", shared)
	}
}

func TestEveryListAndObjectOfADocHasACap(t *testing.T) {
	for path, n := range canon.Caps(reflect.TypeFor[Doc]()) {
		if n == 0 {
			t.Errorf("Doc%s has no cap", path)
		}
	}
}

func addr(n int) string {
	b := netip.MustParseAddr("2001:db8::").As16()
	b[12], b[13], b[14], b[15] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n) //nolint:gosec // the low 8 bits of each shift are the point
	return netip.AddrFrom16(b).String()
}

func largeDoc(t testing.TB) Doc {
	t.Helper()
	caps := canon.Caps(reflect.TypeFor[Doc]())
	key := 1000
	nextKey := func() string { key++; return keyN(key) }
	keys := func(path string) List[string] {
		out := make([]string, caps[path])
		for i := range out {
			out[i] = nextKey()
		}
		return NewList(out...)
	}
	d := baseDoc()
	admins := make([]AdminKey, caps[".admin_keys"])
	for i := range admins {
		admins[i] = AdminKey{Key: nextKey(), Label: fmt.Sprintf("k%02d", i), Kind: "se"}
	}
	d.AdminKeys, d.AdminThreshold = NewList(admins...), 15
	reads := make([]ReadKey, caps[".read_keys"])
	for i := range reads {
		reads[i] = ReadKey{Key: nextKey(), Device: fmt.Sprintf("k%02d", i)}
	}
	d.ReadKeys = NewList(reads...)
	d.RoutineCA, d.NarrowingKey, d.CAHost.RelayKey = nextKey(), nextKey(), nextKey()
	d.SyncKeys, d.BreakGlass, d.RevokedHostKeys = keys(".sync_keys"), keys(".break_glass"), keys(".revoked_host_keys")

	tags := make([]string, caps[".hosts[].tags"])
	for i := range tags {
		tags[i] = fmt.Sprintf("t%02d", i)
	}
	var hosts []Entry[Host]
	for i := range caps[".hosts"] {
		names, addrs := make([]string, caps[".hosts[].names"]), make([]string, caps[".hosts[].addrs"])
		for j := range names {
			names[j] = fmt.Sprintf("h%04d-%02d", i, j)
		}
		for j := range addrs {
			addrs[j] = addr(i*len(addrs) + j)
		}
		hosts = append(hosts, Entry[Host]{Name: fmt.Sprintf("h%04d", i), Value: Host{Names: NewList(names...), Addrs: NewList(addrs...), Tags: NewList(tags...)}})
	}
	d.Hosts = ents(hosts...)

	var agents []Entry[Agent]
	for i := range caps[".agents"] {
		agents = append(agents, Entry[Agent]{Name: fmt.Sprintf("a%03d", i), Value: Agent{Key: nextKey(), From: "192.0.2.0/24"}})
	}
	d.Agents = ents(agents...)
	var roles []Entry[Role]
	for i := range caps[".roles"] {
		groups := make([]string, caps[".roles[].groups"])
		for j := range groups {
			groups[j] = fmt.Sprintf("g%02d", j)
		}
		sudo := make([]string, 16)
		for j := range sudo {
			sudo[j] = fmt.Sprintf("/a%d", j)
		}
		roles = append(roles, Entry[Role]{Name: fmt.Sprintf("r%03d", i), Value: Role{Account: fmt.Sprintf("u%03d", i), Groups: NewList(groups...), Sudo: NewList(sudo...)}})
	}
	d.Roles = ents(roles...)
	grants := make([]Grant, caps[".grants"])
	for i := range grants {
		grants[i] = Grant{Who: fmt.Sprintf("a%03d", i%len(agents)), As: fmt.Sprintf("r%03d", i%len(roles)), On: "tag:t00", TTL: 60, Command: "/a"}
	}
	d.Grants = NewList(grants...)
	var delegations []Entry[Delegation]
	for i := range caps[".delegations"] {
		hostsOn := make([]string, caps[".delegations[].scope.hosts"])
		for j := range hostsOn {
			hostsOn[j] = fmt.Sprintf("h%04d", j)
		}
		accounts := make([]string, caps[".delegations[].scope.accounts"])
		for j := range accounts {
			accounts[j] = fmt.Sprintf("u%03d", j)
		}
		agentsOn := make([]string, caps[".delegations[].scope.agents"])
		for j := range agentsOn {
			agentsOn[j] = fmt.Sprintf("a%03d", j)
		}
		commands := make([]string, caps[".delegations[].scope.commands"])
		for j := range commands {
			commands[j] = fmt.Sprintf("/a%d", j)
		}
		delegations = append(delegations, Entry[Delegation]{Name: fmt.Sprintf("d%02d", i), Value: Delegation{
			Keys: keys(".delegations[].keys"), Quorum: 15, Expires: 1_900_000_000,
			Scope: Scope{Hosts: NewList(hostsOn...), Kinds: NewList("cert", "policy"), Accounts: NewList(accounts...), Agents: NewList(agentsOn...), Commands: NewList(commands...), MaxTTL: 60},
		}})
	}
	d.Delegations = ents(delegations...)
	return d
}

func TestTheLargestLegalDocumentParsesInsideItsLimits(t *testing.T) {
	raw := encoded(t, largeDoc(t))
	if len(raw) > limits.MaxBytes {
		t.Fatalf("the largest document is %d bytes, over the byte cap of %d", len(raw), limits.MaxBytes)
	}
	_, charged, err := decode(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	t.Logf("the largest legal document is %d bytes and is charged %d of the %d byte budget", len(raw), charged, limits.MaxHeld)
	if charged > limits.MaxHeld*3/4 {
		t.Errorf("charged %d bytes, over 3/4 of the budget of %d", charged, limits.MaxHeld)
	}
	tight := limits
	tight.MaxValues /= 2
	if _, err := canon.Decode(raw, tight, new(Doc)); !errors.Is(err, ErrLimit) {
		t.Errorf("decoding under half the cap on values = %v; want ErrLimit, so that the cap is within a factor of 2 of the largest legal document", err)
	}
}

func FuzzParseDraft(f *testing.F) {
	doc := baseDoc()
	seed := encoded(f, doc)
	f.Add(seed)
	f.Add(append([]byte(" "), seed...))
	for _, sw := range [][2]string{
		{`"admin_threshold":2`, `"admin_threshold":4`},
		{`"as":"logs"`, `"as":"toor"`},
		{`"version":1`, `"version":0`},
		{`"tenant":"` + tenantA + `"`, `"tenant":".."`},
		{`"approval":"required"`, `"approval":"x"`},
		{`"kinds":["cert"]`, `"kinds":["policy","cert"]`},
		{`"port":2222`, `"port":70000`},
	} {
		f.Add(bytes.Replace(seed, []byte(sw[0]), []byte(sw[1]), 1))
	}
	f.Add([]byte(`{"expires":1,"expires":1}`))
	f.Add([]byte(`{"Expires":1}`))
	f.Add([]byte(`{"tenant":"\ud800"}`))
	sentinels := []error{ErrNotCanonical, ErrDuplicateKey, ErrUnknownField, ErrMissingField, ErrFieldType, ErrLimit, ErrName, ErrKey, ErrInvalid}
	f.Fuzz(func(t *testing.T, raw []byte) {
		d, err := ParseDraft(raw)
		if err != nil {
			for _, s := range sentinels {
				if errors.Is(err, s) {
					return
				}
			}
			t.Fatalf("a refusal that wraps no sentinel: %v", err)
		}
		got := d.DraftDoc()
		out, err := canon.Encode(&got)
		if err != nil || !bytes.Equal(out, raw) {
			t.Fatalf("accepted %q, which encodes back to %q, %v", raw, out, err)
		}
	})
}
