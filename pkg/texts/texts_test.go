package texts

import (
	"errors"
	"io/fs"
	"maps"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

func TestTemplatesHoldEveryTextThatAClientShows(t *testing.T) {
	want := map[string]string{
		"reuse-live":        "Works until {until}. A second login on it raises an alarm.",
		"reuse-unavailable": "Works until {until}. Reuse detection is unavailable on {host}, so a second login on it may not raise an alarm.",
		"reuse-unchecked":   "Works until {until}. Whether a second login on it raises an alarm could not be checked.",
		"publish-next":      "This publishes version {version} of the policy for {tenant}, which follows the stored version {stored_version}.",
		"publish-first":     "This publishes version {version} of the policy for {tenant}, which is the first, with no policy stored here before it.",
		"host-certs":        "It signs the host certificates of {count} servers.",
		"login-principal":   "Log in as {principal} on {host} until {until}.",
		"login-principals":  "Log in as any of the {count} principals listed below on {host} until {until}.",
		"agent-adds":        "It adds agent {agent}, key {key}, to role {role} on {targets}.",
		"logins-owner":      "The owner can log in as {account}.",
		"logins-agent":      "Agent {agent} can log in as {account}.",
		"logins-delegate":   "Delegate {delegation} can log in as {account} until {expires}.",
		"logins-none-held":  "This device cannot show yet who can log in to {host}.",
	}
	got, err := Templates()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Errorf("Templates has %d texts; want %d", len(got), len(want))
	}
	for id, text := range want {
		if got[id] != text {
			t.Errorf("text %q = %q; want %q", id, got[id], text)
		}
	}
}

func TestTemplatesRefuseAFileItCannotTrust(t *testing.T) {
	for _, row := range []struct {
		name string
		fsys fs.FS
		is   error
	}{
		{"no file", fstest.MapFS{}, fs.ErrNotExist},
		{"a field that the schema lacks", stringsOf(`[{"id":"a","note":"x","text":"t"}]`), canon.ErrUnknownField},
		{"an id used twice", stringsOf(`[{"id":"a","text":"t"},{"id":"a","text":"u"}]`), ErrDuplicateID},
		{"a placeholder of a name that is not a slot", stringsOf(`[{"id":"a","text":"Until {when}."}]`), ErrPlaceholder},
		{"a } that closes nothing", stringsOf(`[{"id":"a","text":"{until}}"}]`), ErrPlaceholder},
		{"a { that no } closes", stringsOf(`[{"id":"a","text":"Until {until."}]`), ErrPlaceholder},
		{"a { that another { follows before a }", stringsOf(`[{"id":"a","text":"Until {until{."}]`), ErrPlaceholder},
		{"an empty id", stringsOf(`[{"id":"","text":"t"}]`), ErrText},
		{"an empty text", stringsOf(`[{"id":"a","text":""}]`), ErrText},
		{"a text with a control character", stringsOf(`[{"id":"a","text":"x\ty"}]`), ErrText},
		{"a text with a printable character beyond ASCII", stringsOf(`[{"id":"a","text":"café"}]`), ErrText},
		{"a text over the limit of the templates file", stringsOf(`[{"id":"a","text":"` + strings.Repeat("x", 513) + `"}]`), canon.ErrLimit},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := readTemplates(row.fsys); !errors.Is(err, row.is) {
				t.Errorf("readTemplates error = %v; want %v", err, row.is)
			}
		})
	}
}

func stringsOf(texts string) fs.FS {
	return fstest.MapFS{"strings.json": {Data: []byte(`{"strings":` + texts + `}`)}}
}

func TestFillRefusesValuesThatDoNotMatchTheText(t *testing.T) {
	agent := map[string]string{"agent": "a", "key": "SHA256:x", "role": "logs"}
	with := func(name, value string) map[string]string {
		out := maps.Clone(agent)
		out[name] = value
		return out
	}
	for _, row := range []struct {
		name   string
		id     string
		values map[string]string
		lists  map[string][]string
		is     error
	}{
		{"an id that the templates lack", "reuse-gone", map[string]string{"until": "15:04"}, nil, ErrNoText},
		{"a slot with no value", "reuse-unavailable", map[string]string{"until": "15:04"}, nil, ErrSlots},
		{"a value for a slot that the text lacks", "reuse-live", map[string]string{"until": "15:04", "host": "s1"}, nil, ErrSlots},
		{"a list for a slot that the text lacks", "reuse-live", map[string]string{"until": "15:04"}, map[string][]string{"targets": {"host s1"}}, ErrSlots},
		{"1 value for a slot that takes a list", "agent-adds", with("targets", "host s1"), nil, ErrSlots},
		{"a value and a list for 1 slot", "agent-adds", with("targets", "host s1"), map[string][]string{"targets": {"host s1"}}, ErrSlots},
		{"a value that is not valid UTF-8", "reuse-live", map[string]string{"until": "\xff"}, nil, ErrValue},
		{"an empty value", "reuse-live", map[string]string{"until": ""}, nil, ErrValue},
		{"a list with no item", "agent-adds", agent, map[string][]string{"targets": {}}, ErrValue},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got, err := FillList(row.id, row.values, row.lists); !errors.Is(err, row.is) {
				t.Errorf("FillList = %q, %v; want %v", got, err, row.is)
			}
		})
	}
}

func TestFillListJoinsTheItemsOfAListAfterEscapingEach(t *testing.T) {
	values := map[string]string{"agent": "a", "key": "SHA256:x", "role": "logs"}
	for _, row := range []struct {
		name  string
		items []string
		want  string
	}{
		{"1 item", []string{"host s1"}, "host s1"},
		{"2 items", []string{"host s1", "tag:web"}, "host s1 and tag:web"},
		{"3 items, 1 of which is escaped", []string{"host s1", "host sé", "tag:web"}, `host s1, host s\u{00E9} and tag:web`},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := FillList("agent-adds", values, map[string][]string{"targets": row.items})
			if want := "It adds agent a, key SHA256:x, to role logs on " + row.want + "."; err != nil || got != want {
				t.Errorf("FillList = %q, %v; want %q", got, err, want)
			}
		})
	}
}
