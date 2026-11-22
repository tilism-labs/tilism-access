package policy

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const hostsTenant = "123e4567-e89b-42d3-a456-426614174000"

func inTenant(s *Sources) { s.Tenant = hostsTenant }

func hostDelegationYAML(id, keys, host, scopeHost string) string {
	return fmt.Sprintf("  %s:\n    keys: [%s]\n    quorum: 1\n    expires: 2027-03-01T00:00:00Z\n    scope: {hosts: [%s], kinds: [cert]}\n    host: %s\n", id, keys, scopeHost, host)
}

func hostDelegationLine(id, key, host, expires string) string {
	return fmt.Sprintf("  %s: {keys: [%q], quorum: 1, expires: %s, scope: {hosts: [%s], kinds: [cert]}, host: %s}\n", id, key, expires, host, host)
}

type hostFixture struct {
	example, k1, k2, agent string
}

const laterExpiry = "2027-03-01T00:00:00Z"

func (f hostFixture) withDelegations(entries ...string) string {
	return strings.Replace(f.example, "delegations:\n", "delegations:\n"+strings.Join(entries, ""), 1)
}

func (f hostFixture) head() string {
	return f.withDelegations(hostDelegationLine("web1", f.k1, "web1", laterExpiry))
}

func (f hostFixture) headWith(old, now string) string { return strings.Replace(f.head(), old, now, 1) }

func recorded(t *testing.T, lines map[string]string) map[string]ssh.PublicKey {
	t.Helper()
	out := map[string]ssh.PublicKey{}
	for host, line := range lines {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		out[host] = key
	}
	return out
}

func TestHostDelegationsCarryForwardOnlyAsTheRecordOrTheHeadAllows(t *testing.T) {
	const (
		r1 = `this device recorded "web1"'s delegate key`
		r2 = "has no record of host"
	)
	renamed := "  web1-old:\n    target: ops@web1.example.test\n    sudo: true\n    tags: [web]\n  web1:\n    target: ops@web1.example.test\n    sudo: true\n    tags: [web]\n    addrs: [192.0.2.10]\n"
	web1 := "  web1:\n    target: ops@web1.example.test\n    sudo: true\n    tags: [web]\n"
	nothing := func(hostFixture) map[string]string { return nil }
	web1K1 := func(f hostFixture) map[string]string { return map[string]string{"web1": f.k1} }
	rows := []struct {
		name   string
		next   func(f hostFixture) string
		record func(f hostFixture) map[string]string
		want   string
	}{
		{"C1 an agent is added, and this device has no record", func(f hostFixture) string {
			return f.headWith("agents:\n", "agents:\n  extra: {key: "+f.agent+"}\n")
		}, nothing, ""},
		{"C2 a tag is added to the host, and this device recorded its key", func(f hostFixture) string { return f.headWith("tags: [web]", "tags: [web, extra]") }, web1K1, ""},
		{"C3 the delegation gives the host another key than the record", func(f hostFixture) string {
			return f.withDelegations(hostDelegationLine("web1", f.k2, "web1", laterExpiry))
		}, web1K1, r1},
		{"C4 the head again, with no record", func(f hostFixture) string { return f.head() }, nothing, ""},
		{"C5 a tag is added to the host, with no record", func(f hostFixture) string { return f.headWith("tags: [web]", "tags: [web, extra]") }, nothing, r2},
		{"C6 the host's entry is moved aside and a new web1 takes the name, with no record", func(f hostFixture) string { return f.headWith(web1, renamed) }, nothing, r2},
		{"C7 the same rename, after host add on this device recorded the new machine's key", func(f hostFixture) string { return f.headWith(web1, renamed) },
			func(f hostFixture) map[string]string { return map[string]string{"web1": f.k2} }, r1},
		{"C8 a delegation of another host that the head lacks, with no record", func(f hostFixture) string {
			return f.withDelegations(hostDelegationLine("web1", f.k1, "web1", laterExpiry), hostDelegationLine("db1", f.k2, "db1", laterExpiry))
		}, nothing, r2},
		{"C9 the delegation is removed, with no record", func(f hostFixture) string { return f.example }, nothing, ""},
		{"C10 the delegation and its host are removed, with no record", func(hostFixture) string { return "hosts:\n  db1:\n    target: ops@db1.example.test\n" }, nothing, ""},
		{"C11 the delegation expires earlier, with no record", func(f hostFixture) string {
			return f.withDelegations(hostDelegationLine("web1", f.k1, "web1", "2027-01-01T00:00:00Z"))
		}, nothing, r2},
		{"C12 the delegation's bytes under another ID, with no record", func(f hostFixture) string {
			return f.withDelegations(hostDelegationLine("w1", f.k1, "web1", laterExpiry))
		}, nothing, r2},
		{"C14 the delegation gives the host the key that another host recorded", func(f hostFixture) string {
			return f.withDelegations(hostDelegationLine("web1", f.k2, "web1", laterExpiry))
		}, func(f hostFixture) map[string]string { return map[string]string{"web1": f.k1, "db1": f.k2} }, r1},
		{"C15 the key of the record, with another comment", func(f hostFixture) string {
			return f.withDelegations(hostDelegationLine("web1", f.k1+" in-policy", "web1", laterExpiry))
		}, func(f hostFixture) map[string]string { return map[string]string{"web1": f.k1 + " web1-tpm"} }, ""},
		{"C16 the head again, after host add on this device recorded a replaced TPM's key", func(f hostFixture) string { return f.head() },
			func(f hostFixture) map[string]string { return map[string]string{"web1": f.k2} }, r1},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			f := hostFixture{example: readExample(t), k1: p256Line(t), k2: p256Line(t), agent: keyN(t, 21)}
			_, head := compileFile(t, f.head(), inTenant)
			_, next := compileFile(t, tc.next(f), inTenant)
			err := CheckHostDelegations(head, next, recorded(t, tc.record(f)))
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("CheckHostDelegations = %v, want it to accept", err)
			case tc.want != "" && (!errors.Is(err, ErrHostDelegation) || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("CheckHostDelegations = %v, want ErrHostDelegation with %q", err, tc.want)
			}
		})
	}
}
