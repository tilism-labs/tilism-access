package hostanchor

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var policyHash = "sha256:" + strings.Repeat("a", 64)

// wide is the key line of the key named name, with a comment of fill to the longest that [names.MaxKeyLine] allows. A fill of
// a backslash is the worst legal line, since canon writes each backslash as 2 bytes.
func wide(t *testing.T, name, fill string) string {
	t.Helper()
	line := keyLine(key(t, name))
	return line + " " + strings.Repeat(fill, names.MaxKeyLine-len(line)-1)
}

func anchorJSON(t *testing.T, keys []string, hash string, threshold, version uint64) string {
	t.Helper()
	k, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"admin_keys":%s,"hash":%q,"threshold":%d,"version":%d}`, k, hash, threshold, version)
}

func TestAPolicyAnchorReadsBackAsItWasWritten(t *testing.T) {
	var widest []string
	for i := range bundle.MaxAdminKeys {
		widest = append(widest, wide(t, fmt.Sprintf("admin %d", i), `\`))
	}
	one := keyLine(key(t, "admin"))
	for _, c := range []struct {
		name string
		a    policydoc.Anchor
		want string
	}{
		{"1 key", policydoc.Anchor{Keys: []string{one}, Threshold: 1, Version: 3, Hash: policyHash},
			`{"admin_keys":["` + one + `"],"hash":"` + policyHash + `","threshold":1,"version":3}`},
		{"16 key lines of the longest length with backslash comments", policydoc.Anchor{Keys: widest, Threshold: 15, Version: 1<<53 - 1, Hash: policyHash}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := EncodePolicyAnchor(c.a)
			if err != nil || (c.want != "" && string(b) != c.want) {
				t.Fatalf("EncodePolicyAnchor = %.200s, %v; want %.200s", b, err, c.want)
			}
			if len(b) > MaxPolicyAnchor {
				t.Errorf("the anchor is %d bytes, over the %d that the host reads", len(b), MaxPolicyAnchor)
			}
			if got, err := DecodePolicyAnchor(b); err != nil || !reflect.DeepEqual(got, c.a) {
				t.Errorf("DecodePolicyAnchor = %+v, %v; want the anchor that was written", got, err)
			}
		})
	}
}

func TestDecodePolicyAnchorRefusesWhatTheHostMustNotStore(t *testing.T) {
	good := []string{keyLine(key(t, "admin"))}
	seventeen := make([]string, bundle.MaxAdminKeys+1)
	for i := range seventeen {
		seventeen[i] = keyLine(key(t, fmt.Sprintf("admin %d", i)))
	}
	for _, c := range []struct {
		name string
		raw  string
		is   error
		msg  string
	}{
		{"a threshold that no quorum can meet", anchorJSON(t, good, policyHash, 0, 3), policydoc.ErrQuorum, ""},
		{"a threshold above the keys that an anchor may hold", anchorJSON(t, good, policyHash, 1<<40, 3), nil, "above the 16 keys"},
		{"no version and no hash, which names no document", anchorJSON(t, good, "", 1, 0), nil, "names no document"},
		{"17 keys", anchorJSON(t, seventeen, policyHash, 1, 3), canon.ErrLimit, ""},
		{"a field that the format does not have", `{"admin_keys":["` + good[0] + `"],"hash":"` + policyHash + `","threshold":1,"v":1,"version":3}`, canon.ErrUnknownField, ""},
		{"a space after a colon", strings.Replace(anchorJSON(t, good, policyHash, 1, 3), `"threshold":1`, `"threshold": 1`, 1), canon.ErrNotCanonical, ""},
		{"more bytes than a host reads", anchorJSON(t, good, policyHash, 1, 3) + strings.Repeat(" ", MaxPolicyAnchor), canon.ErrLimit, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, err := DecodePolicyAnchor([]byte(c.raw))
			if !errors.Is(err, ErrPolicyAnchor) || (c.is != nil && !errors.Is(err, c.is)) || (err != nil && !strings.Contains(err.Error(), c.msg)) {
				t.Errorf("DecodePolicyAnchor = %v, want ErrPolicyAnchor wrapping %v and saying %q", err, c.is, c.msg)
			}
			if !reflect.DeepEqual(a, policydoc.Anchor{}) {
				t.Errorf("the decoder kept %+v of a refused anchor", a)
			}
		})
	}
}
