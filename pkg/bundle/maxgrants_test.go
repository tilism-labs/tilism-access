package bundle

import (
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

func maxGrants(t testing.TB, spread bool, percent, pad int) Grants {
	t.Helper()
	return maxGrantsOfKeys(t, spread, percent, pad, testKey)
}

// maxGrantsOfKeys is maxGrants with the key lines made by newKey, which is given the number of the key. A line it
// returns is padded with a comment of pad bytes, so a newKey that returns the longest line a key may have takes pad 0.
func maxGrantsOfKeys(t testing.TB, spread bool, percent, pad int, newKey func(n int) string) Grants {
	t.Helper()
	caps := canon.Caps(reflect.TypeFor[Grants]())
	comment := strings.Repeat("c", pad)
	next := 1000
	key := func() string {
		next++
		return newKey(next) + comment
	}
	word := func(i int) string {
		if spread {
			return "abcdefghi"[:8+i%2]
		}
		return "a"
	}
	principal := func(i int) string {
		if spread {
			return word(i)[:len(word(i))-2] + "@s"
		}
		return "a@s"
	}
	command := func(i int) string {
		if spread {
			return "/" + word(i)[:len(word(i))-1]
		}
		return "/a"
	}
	keys := func(path string) List[string] {
		var out []string
		for range caps[path] {
			if path == ".sync_keys" {
				next++
				out = append(out, testSyncKey(next)+comment)
				continue
			}
			out = append(out, key())
		}
		return NewList(out...)
	}
	count := func(path string) int { return caps[path] * percent / 100 }
	strs := func(path string, f func(int) string) List[string] {
		out := make([]string, count(path))
		for i := range out {
			out[i] = f(i)
		}
		return NewList(out...)
	}

	g := Grants{
		Tenant: tenantA, Server: "s", Version: 2, Previous: "sha256:" + strings.Repeat("0", 64), Expires: 2_000_000_000,
		AdminKeys: keys(".admin_keys"), ReadKeys: keys(".read_keys"), SyncKeys: keys(".sync_keys"), BreakGlass: keys(".break_glass"),
		RoutineCA: key(), NarrowingKey: key(), RoutineCAOperator: names.OperatorCustomer, RoutineSyncHours: 1, ConfirmBy: 2_000_000_000,
		AdminThreshold: 15,
	}
	var agents []Entry[Agent]
	for i := range caps[".agents"] {
		agents = append(agents, Entry[Agent]{Name: fmt.Sprintf("a%03d", i), Value: Agent{Keys: keys(".agents[].keys")}})
	}
	g.Agents = ents(agents...)

	const firstDelegated = 128
	var delegations []Entry[Delegation]
	for i := range caps[".delegations"] {
		hosts, accounts := strs(".delegations[].scope.hosts", word), strs(".delegations[].scope.accounts", word)
		as := make([]string, 0, accounts.Len())
		for j := firstDelegated; j < caps[".accounts"]; j++ {
			as = append(as, fmt.Sprintf("a%03d", j))
		}
		for j := len(as); j < accounts.Len(); j++ {
			as = append(as, accounts.At(j))
		}
		accounts = NewList(as...)
		hs := []string{"s"}
		for j := 1; j < hosts.Len(); j++ {
			hs = append(hs, hosts.At(j))
		}
		hosts = NewList(hs...)
		delegations = append(delegations, Entry[Delegation]{Name: fmt.Sprintf("d%02d", i), Value: Delegation{
			Keys: keys(".delegations[].keys"), Quorum: 15, Expires: 4_000_000_000,
			Scope: DelegationScope{
				Hosts: hosts, Kinds: NewList("cert", "policy"), Accounts: accounts,
			},
		}})
	}
	g.Delegations = ents(delegations...)

	var accounts []Entry[Account]
	for i := range caps[".accounts"] {
		ca := "routine"
		if i >= firstDelegated {
			ca = "d00"
		}
		var lines []Line
		for range count(".accounts[].bounded") {
			lines = append(lines, Line{CA: ca, Principal: principal(len(lines))})
		}
		var delegated []Entry[List[string]]
		if i >= firstDelegated {
			for j := range count(".accounts[].delegated") {
				delegated = append(delegated, Entry[List[string]]{Name: fmt.Sprintf("d%02d", j), Value: strs(".accounts[].delegated[]", principal)})
			}
		}
		accounts = append(accounts, Entry[Account]{Name: fmt.Sprintf("a%03d", i), Value: Account{
			AdminPrincipals: strs(".accounts[].admin_principals", principal), RoutinePrincipals: strs(".accounts[].routine_principals", principal), Bounded: NewList(lines...),
			Delegated: ents(delegated...),
		}})
	}
	g.Accounts = ents(accounts...)

	var roles []Entry[AccessRole]
	for i := range caps[".roles"] {
		var runAs []Entry[List[string]]
		for j := range count(".roles[].sudo_as") {
			runAs = append(runAs, Entry[List[string]]{Name: fmt.Sprintf("u%02d", j), Value: strs(".roles[].sudo_as[]", command)})
		}
		roles = append(roles, Entry[AccessRole]{Name: fmt.Sprintf("r%03d", i), Value: AccessRole{
			Account: fmt.Sprintf("a%03d", i), Groups: strs(".roles[].groups", word), Sudo: strs(".roles[].sudo", command), SudoAs: ents(runAs...),
		}})
	}
	g.Roles = ents(roles...)
	return g
}

func maxGrantsBytes(t testing.TB, spread bool, percent, pad int) []byte {
	t.Helper()
	g := maxGrants(t, spread, percent, pad)
	raw, err := canon.Encode(&g)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return raw
}

func rsaMaxGrants(t testing.TB) (Grants, []byte) {
	t.Helper()
	for percent := 100; percent > 0; percent -= 5 {
		g := maxGrantsOfKeys(t, false, percent, 0, testRSAKey)
		raw, err := canon.Encode(&g)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		if len(raw) <= limitsFor(KindGrants).MaxBytes-64<<10 {
			t.Logf("the RSA document keeps %d%% of the strings of the lists inside accounts, roles and delegations", percent)
			return g, raw
		}
	}
	t.Fatal("no document of RSA keys fits the byte cap")
	return Grants{}, nil
}

func rsaMaxGrantsRaw(t testing.TB) []byte {
	t.Helper()
	_, raw := rsaMaxGrants(t)
	return raw
}

func decodeGrantsAny(kind Kind, raw []byte) (any, int, error) {
	g, charged, err := decodeGrants(kind, raw)
	return g, charged, err
}

func paddedMaxGrants(t testing.TB) []byte {
	t.Helper()
	g := maxGrants(t, false, 100, 0)
	keys := g.AdminKeys.Len() + g.ReadKeys.Len() + g.SyncKeys.Len() + g.BreakGlass.Len() + 2
	for a := range g.Agents.All() {
		keys += a.Value.Keys.Len()
	}
	for d := range g.Delegations.All() {
		keys += d.Value.Keys.Len()
	}
	room := limitsFor(KindGrants).MaxBytes - len(maxGrantsBytes(t, false, 100, 0)) - 64<<10
	if room < keys {
		t.Fatalf("the largest document is %d bytes without padding, which leaves no room for a comment on each of its %d keys", limitsFor(KindGrants).MaxBytes-room, keys)
	}
	raw := maxGrantsBytes(t, false, 100, min(room/keys, names.MaxKeyLine-100))
	if len(raw) > limitsFor(KindGrants).MaxBytes {
		t.Fatalf("the padded document is %d bytes, over the byte cap", len(raw))
	}
	return raw
}

func testRSAKey(n int) string {
	return rsaLine(n, rsaModulusSize())
}

var rsaModulusSize = sync.OnceValue(func() int {
	size := 760
	for len(rsaLine(0, size)) > names.MaxKeyLine {
		size--
	}
	return size
})

func rsaLine(n, size int) string {
	modulus := make([]byte, 0, size)
	for block := 0; len(modulus) < size; block++ {
		h := sha256.Sum256(fmt.Appendf(nil, "tlmaccess bundle test rsa key %d block %d", n, block))
		modulus = append(modulus, h[:]...)
	}
	modulus = modulus[:size]
	modulus[0] |= 0x80
	modulus[size-1] |= 1
	pub, err := ssh.NewPublicKey(&rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537})
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}
