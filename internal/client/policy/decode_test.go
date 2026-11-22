package policy

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func bundleTags(t reflect.Type) (all, required []string) {
	for i := range t.NumField() {
		name, opts, _ := strings.Cut(t.Field(i).Tag.Get("bundle"), ",")
		all = append(all, name)
		if !slices.Contains(strings.Split(opts, ","), "omitempty") {
			required = append(required, name)
		}
	}
	return all, required
}

func TestFileSchemaFollowsThePolicyDocument(t *testing.T) {
	doc, _ := bundleTags(reflect.TypeFor[policydoc.Doc]())
	for _, name := range doc {
		if name == "hosts" {
			continue
		}
		_, found := Decode([]byte("hosts: {}\n" + name + ": {}\n"))
		if unknown := `unknown field "` + name + `"`; len(found) > 0 && strings.Contains(found[0].Message, unknown) && !strings.HasSuffix(found[0].Message, ")") {
			t.Errorf("the file refuses %s with no source of record: %s", name, found[0].Message)
		}
	}
	kinds := map[string]reflect.Type{"file": reflect.TypeFor[policydoc.Doc](), "grant": reflect.TypeFor[policydoc.Grant](), "scope": reflect.TypeFor[policydoc.Scope]()}
	for key := range hints {
		kind, field, _ := strings.Cut(key, ".")
		typ, ok := kinds[kind]
		if !ok {
			t.Fatalf("the hint for %s is for a kind that this test does not know", key)
		}
		if all, _ := bundleTags(typ); !slices.Contains(all, field) {
			t.Errorf("the hint for %s names a field that the document has none of", key)
		}
	}
	empties := map[string]struct {
		file string
		typ  reflect.Type
	}{
		"agent":      {"agents: {a: {}}\n", reflect.TypeFor[policydoc.Agent]()},
		"role":       {"roles: {r: {}}\n", reflect.TypeFor[policydoc.Role]()},
		"grant":      {"grants: [{}]\n", reflect.TypeFor[policydoc.Grant]()},
		"delegation": {"delegations: {d: {}}\n", reflect.TypeFor[policydoc.Delegation]()},
		"scope":      {"delegations: {d: {keys: [k], quorum: 1, expires: 2027-03-01T00:00:00Z, scope: {}}}\n", reflect.TypeFor[policydoc.Scope]()},
	}
	needs := regexp.MustCompile(`needs the field "(\w+)"`)
	for kind, e := range empties {
		_, found := Decode([]byte("hosts: {}\n" + e.file))
		var got []string
		for _, f := range found {
			if m := needs.FindStringSubmatch(f.Message); m != nil {
				got = append(got, m[1])
			}
		}
		_, want := bundleTags(e.typ)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("a %s needs the fields %v of the file, and the document always writes %v", kind, got, want)
		}
	}
	inside := map[string]struct {
		typ  reflect.Type
		file string
	}{
		"delegation": {reflect.TypeFor[policydoc.Delegation](), "delegations: {d: {%s: x}}\n"},
		"scope":      {reflect.TypeFor[policydoc.Scope](), "delegations: {d: {scope: {%s: x}}}\n"},
	}
	for kind, e := range inside {
		tags, _ := bundleTags(e.typ)
		for _, tag := range tags {
			if _, spelledOtherwise := hints[kind+"."+tag]; spelledOtherwise {
				continue
			}
			_, found := Decode([]byte("hosts: {}\n" + fmt.Sprintf(e.file, tag)))
			for _, f := range found {
				if strings.Contains(f.Message, `unknown field "`+tag+`"`) {
					t.Errorf("a %s may have the field %s in the document, and the file refuses it: %s", kind, tag, f.Message)
				}
			}
		}
	}
}

func strs(found []Finding) []string {
	var out []string
	for _, f := range found {
		out = append(out, f.String())
	}
	return out
}

func TestDecodeRefusesWhatTheFileMayNotSay(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"an empty file", "", []string{"policy.yaml:1: the file is empty. Write hosts: {} for no servers, then add them"}},
		{"a document with nothing in it", "---\n", []string{"policy.yaml:2: the top level of the file can't be null, ~ or no value"}},
		{"a file over 1 MiB", "hosts: {}\n#" + strings.Repeat("x", MaxFileBytes), []string{"policy.yaml:1: the file is over 1 MiB. Delete the servers, grants and agents you no longer use"}},
		{"a byte order mark", "\xef\xbb\xbfhosts: {}\n", []string{"policy.yaml:1: the file has a byte order mark. Save it as UTF-8 without one"}},
		{"text that is not UTF-8, which includes a UTF-16 file", "hosts: {}\n#\xff\n", []string{"policy.yaml:1: the file is not UTF-8 text. Save it as UTF-8, without a byte order mark"}},
		{"a byte order mark after the first line", "hosts: {}\n\xef\xbb\xbfgrants: []\n", []string{"policy.yaml:2: the file has a byte order mark. Save it as UTF-8 without one"}},
		{"an alias with no anchor before it, whose long name is clipped", "hosts:\n  web1: *" + strings.Repeat("h", 40) + "\n", []string{
			`policy.yaml:1: the alias "*hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"... (41 bytes) has no anchor before it, and aliases are not allowed. Write the value out where it is used`,
		}},
		{"a second document", "hosts: {}\n---\nhosts: {}\n", []string{"policy.yaml:2: a second YAML document starts here. Keep 1 document and delete the --- line"}},
		{"an alias", "hosts:\n  web1: &h {}\n  web2: *h\n", []string{
			`policy.yaml:2: the anchor "&h" is not allowed. Write the value out where it is used`,
			`policy.yaml:3: the alias "*h" is not allowed. Write the value out where it is used`,
		}},
		{"an explicit tag", "hosts: {}\nbreak_glass:\n  - !!str ssh-ed25519\n", []string{
			`policy.yaml:3: the tag "!!str" is not allowed. Delete it, and quote a string that YAML would read as another type`,
		}},
		{"a merge key", "hosts:\n  web1: &base {tags: [a]}\n  web2:\n    <<: *base\n", []string{
			`policy.yaml:2: the anchor "&base" is not allowed. Write the value out where it is used`,
			`policy.yaml:4: the merge key << is not allowed. Write each key out`,
			`policy.yaml:4: the alias "*base" is not allowed. Write the value out where it is used`,
		}},
		{"a key twice", "hosts:\n  web1: {}\n  web1: {}\n", []string{`policy.yaml:3: key "web1" appears twice, first at line 2`}},
		{"a field that has another source of record", "hosts: {}\nadmin_keys: []\n", []string{
			`policy.yaml:2: unknown field "admin_keys" in the top level of the file (admin keys come from "tilism key add")`,
		}},
		{"the document's spelling of a duration", "hosts: {}\ngrants:\n  - {who: owner, as: ops, on: \"*\", ttl_s: 3600}\n", []string{
			`policy.yaml:3: unknown field "ttl_s" in grants[0] (write "ttl" as a duration, such as 1h)`,
		}},
		{"an unknown field with no source of record", "hosts: {}\nroles:\n  r: {account: a, bogus: 1}\n", []string{`policy.yaml:3: unknown field "bogus" in role "r"`}},
		{"null in each of its forms", "hosts:\n  web1:\n  web2:\n    port: null\n    target: ~\n    root_account:\n", []string{
			`policy.yaml:2: host "web1" has no value. Write {} after the name for a host with no settings`,
			`policy.yaml:4: port can't be null, ~ or no value. Delete the key, which means 22`,
			`policy.yaml:5: target can't be null, ~ or no value. Delete the key, which means none`,
			`policy.yaml:6: root_account can't be null, ~ or no value. Delete the key, which means root logs in directly`,
		}},
		{"an empty value in each type", "hosts:\n  web1:\n    tags: []\n    roles: {}\n    target: \"\"\n    sudo: false\n    port: 0\n" +
			"grants:\n  - {who: a, as: b, on: c, ttl: 0s, commands: []}\n" +
			"delegations:\n  ci:\n    keys: [k]\n    quorum: 1\n    expires: 2027-03-01T00:00:00Z\n    scope: {hosts: [web1], kinds: [cert], accounts: []}\n", []string{
			`policy.yaml:3: tags can't be []. Delete the key, which means none`,
			`policy.yaml:4: roles can't be {}. Delete the key, which means none`,
			`policy.yaml:5: target can't be "". Delete the key, which means none`,
			`policy.yaml:6: sudo can't be false. Delete the key, which means none`,
			`policy.yaml:7: port can't be 0. Delete the key, which means 22`,
			`policy.yaml:9: ttl can't be 0s. Delete the key, which means 1h on a routine grant`,
			`policy.yaml:9: commands can't be []. Delete the key, which means none on a routine grant, and an envelope grant must list at least 1`,
			`policy.yaml:15: accounts can't be []. Delete the key, which means no account`,
		}},
		{"a delegation whose host is empty or null", "hosts: {web1: {}, db1: {}}\ndelegations:\n" +
			"  web1: {keys: [k], quorum: 1, expires: 2027-03-01T00:00:00Z, scope: {hosts: [web1], kinds: [cert]}, host: \"\"}\n" +
			"  db1: {keys: [k], quorum: 1, expires: 2027-03-01T00:00:00Z, scope: {hosts: [db1], kinds: [cert]}, host: ~}\n", []string{
			`policy.yaml:3: host can't be "". Delete the key, which means none`,
			`policy.yaml:4: host can't be null, ~ or no value. Delete the key, which means none`,
		}},
		{"a host's own object and the hosts section may be empty", "hosts:\n  web1: {}\n", nil},
		{"an integer in a spelling other than plain decimal", "hosts:\n  a: {port: 022}\n  b: {port: 0x16}\n  c: {port: +22}\n  d: {port: 1_000}\n  e: {port: \"22\"}\n  f: {port: 22.5}\n  h: {port: 99999999999999999999}\n  g: {port: 22}\n", []string{
			"policy.yaml:2: port must be a whole number in plain decimal digits, with no sign, underscore, leading zero or quotes, such as 22",
			"policy.yaml:3: port must be a whole number in plain decimal digits, with no sign, underscore, leading zero or quotes, such as 22",
			"policy.yaml:4: port must be a whole number in plain decimal digits, with no sign, underscore, leading zero or quotes, such as 22",
			"policy.yaml:5: port must be a whole number in plain decimal digits, with no sign, underscore, leading zero or quotes, such as 22",
			"policy.yaml:6: port must be a whole number in plain decimal digits, with no sign, underscore, leading zero or quotes, such as 22",
			"policy.yaml:7: port must be a whole number in plain decimal digits, with no sign, underscore, leading zero or quotes, such as 22",
			"policy.yaml:8: port must be a whole number in plain decimal digits, with no sign, underscore, leading zero or quotes, such as 22",
		}},
		{"an integer over the largest that the document holds", "hosts:\n  a: {port: 9007199254740993}\n  b: {port: 9007199254740991}\n", []string{
			"policy.yaml:2: port is over 9007199254740991, the largest number the file holds",
		}},
		{"a boolean other than the word true", "hosts:\n  a: {sudo: yes}\n  b: {sudo: True}\n  c: {sudo: \"true\"}\n  d: {sudo: true}\n", []string{
			"policy.yaml:2: sudo must be true. Delete the key for false",
			"policy.yaml:3: sudo must be true. Delete the key for false",
			"policy.yaml:4: sudo must be true. Delete the key for false",
		}},
		{"a string that YAML reads as another type", "hosts:\n  a: {target: 123}\n  b: {target: true}\n  c: {target: 2027-03-01}\n  d: {target: \"123\"}\n", []string{
			`policy.yaml:2: target must be text, but YAML reads it as int. Write it in quotes: "123"`,
			`policy.yaml:3: target must be text, but YAML reads it as bool. Write it in quotes: "true"`,
			`policy.yaml:4: target must be text, but YAML reads it as timestamp. Write it in quotes: "2027-03-01"`,
		}},
		{"a block scalar", "hosts:\n  a:\n    target: |\n      ops@web1\n", []string{"policy.yaml:3: target is a block scalar. Write it on one line, plain or in quotes"}},
		{"a time other than an RFC 3339 timestamp with a zone and no fraction", "hosts: {}\ndelegations:\n" +
			"  a: {keys: [k], quorum: 1, expires: 2027-03-01, scope: {hosts: [a], kinds: [cert]}}\n" +
			"  b: {keys: [k], quorum: 1, expires: 2027-03-01T00:00:00, scope: {hosts: [a], kinds: [cert]}}\n" +
			"  c: {keys: [k], quorum: 1, expires: 2027-03-01T00:00:00.5Z, scope: {hosts: [a], kinds: [cert]}}\n" +
			"  e: {keys: [k], quorum: 1, expires: \"2027-03-01T00:00:00,5Z\", scope: {hosts: [a], kinds: [cert]}}\n" +
			"  f: {keys: [k], quorum: 1, expires: \"2027-03-01T1:00:00Z\", scope: {hosts: [a], kinds: [cert]}}\n" +
			"  d: {keys: [k], quorum: 1, expires: 2027-03-01T00:00:00Z, scope: {hosts: [a], kinds: [cert]}}\n", []string{
			`policy.yaml:3: "2027-03-01" is not a time, write an RFC 3339 timestamp with a zone and no fraction, such as 2027-03-01T00:00:00Z`,
			`policy.yaml:4: "2027-03-01T00:00:00" is not a time, write an RFC 3339 timestamp with a zone and no fraction, such as 2027-03-01T00:00:00Z`,
			`policy.yaml:5: "2027-03-01T00:00:00.5Z" is not a time, write an RFC 3339 timestamp with a zone and no fraction, such as 2027-03-01T00:00:00Z`,
			`policy.yaml:6: "2027-03-01T00:00:00,5Z" is not a time, write an RFC 3339 timestamp with a zone and no fraction, such as 2027-03-01T00:00:00Z`,
			`policy.yaml:7: "2027-03-01T1:00:00Z" is not a time, write an RFC 3339 timestamp with a zone and no fraction, such as 2027-03-01T00:00:00Z`,
		}},
		{"a duration that is not a whole number and 1 unit", "hosts: {}\ngrants:\n  - {who: a, as: b, on: c, ttl: 1h30m}\n  - {who: a, as: b, on: c, ttl: 1.5h}\n  - {who: a, as: b, on: c, ttl: 90}\n  - {who: a, as: b, on: c, ttl: 1h}\n  - {who: a, as: b, on: c, ttl: 01h}\n  - {who: a, as: b, on: c, ttl: 500ms}\n  - {who: a, as: b, on: c, ttl: -1h}\n  - {who: a, as: b, on: c, ttl: 9999999999999999d}\n  - {who: a, as: b, on: c, ttl: 1m30s}\n  - {who: a, as: b, on: c, ttl: 104249991375d}\n  - {who: a, as: b, on: c, ttl: 104249991374d}\n", []string{
			`policy.yaml:3: "1h30m" is not a duration, write 90m`,
			`policy.yaml:4: "1.5h" is not a duration, write 90m`,
			`policy.yaml:5: "90" is not a duration, write a whole number and 1 unit (s, m, h or d), such as 90s, 30m, 1h or 2d`,
			`policy.yaml:7: "01h" is not a duration, write 1h`,
			`policy.yaml:8: "500ms" is not a duration, write a whole number and 1 unit (s, m, h or d), such as 90s, 30m, 1h or 2d`,
			`policy.yaml:9: "-1h" is not a duration, write a whole number and 1 unit (s, m, h or d), such as 90s, 30m, 1h or 2d`,
			`policy.yaml:10: "9999999999999999d" is not a duration, write a whole number and 1 unit (s, m, h or d), such as 90s, 30m, 1h or 2d`,
			`policy.yaml:11: "1m30s" is not a duration, write 90s`,
			`policy.yaml:12: "104249991375d" is not a duration, write a whole number and 1 unit (s, m, h or d), such as 90s, 30m, 1h or 2d`,
		}},
		{"keys that YAML reads as numbers", "hosts:\n  2024: {}\n  2025: {}\n", []string{
			`policy.yaml:2: a key of hosts must be text, but YAML reads it as int. Write it in quotes: "2024"`,
			`policy.yaml:3: a key of hosts must be text, but YAML reads it as int. Write it in quotes: "2025"`,
		}},
		{"an unquoted star", "hosts: {}\ngrants:\n  - {who: owner, as: ops, on: *}\n", []string{
			`policy.yaml:3: did not find expected alphabetic or numeric character. An unquoted * or & starts an alias or an anchor, so quote a host wildcard as "*"`,
		}},
		{"a top level that is not a mapping", "- a\n", []string{"policy.yaml:1: the top level of the file must be a mapping, written as key: value lines"}},
		{"a required field that is missing", "routine_sync_hours: 24\ngrants:\n  - {who: owner, as: ops}\n", []string{
			`policy.yaml:1: the top level of the file needs the field "hosts"`,
			`policy.yaml:3: grants[0] needs the field "on"`,
		}},
		{"a value of the wrong shape", "hosts: [a]\nagents:\n  a: {key: [k]}\n  b: {key: k, from: {x: 1}}\nroles:\n  r: {account: x, groups: abc}\n", []string{
			"policy.yaml:1: hosts must be a mapping, written as key: value lines",
			"policy.yaml:3: key must be a single value, not a list or a mapping",
			"policy.yaml:4: from must be a single value, not a list or a mapping",
			"policy.yaml:6: groups must be a list, written [a, b] or with one - item on each line",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, found := Decode([]byte(tt.in))
			if got := strs(found); !slices.Equal(got, tt.want) {
				t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}
