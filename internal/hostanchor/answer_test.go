package hostanchor

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func policyOf(a Anchor) policydoc.Anchor {
	lines := make([]string, 0, len(a.AdminKeys))
	for _, k := range a.AdminKeys {
		lines = append(lines, keyLine(k))
	}
	return policydoc.Anchor{Keys: lines, Threshold: a.Threshold, Version: 9, Hash: "sha256:" + strings.Repeat("ab", 32)}
}

func goodAnswer(t *testing.T) Answer {
	t.Helper()
	a := good(t)
	return Answer{Server: a.Server, Tenant: a.Tenant, Anchor: a, Labels: []string{"laptop", "phone"}, Policy: policyOf(a)}
}

func answerFields(t *testing.T, a Answer) answerFile {
	t.Helper()
	raw, err := EncodeAnswer(a)
	if err != nil {
		t.Fatal(err)
	}
	var f answerFile
	if _, err := canon.Decode(raw, answerLimits, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAnAnswerCarriesTheAnchorAndThePolicyAnchorAndReadsBack(t *testing.T) {
	a := goodAnswer(t)
	a.Policy.Keys[0], a.Policy.Keys[1] = a.Policy.Keys[1], a.Policy.Keys[0]
	anchor, err := Encode(a.Anchor)
	if err != nil {
		t.Fatal(err)
	}
	pa, err := EncodePolicyAnchor(a.Policy)
	if err != nil {
		t.Fatal(err)
	}
	got, err := EncodeAnswer(a)
	want := `{"anchor":` + string(anchor) + `,"labels":["laptop","phone"],"policy":` + string(pa) + `,"server":"web1","tenant":"` + testTenant + `","v":1}`
	if err != nil || string(got) != want {
		t.Fatalf("EncodeAnswer = %s, %v, want %s", got, err, want)
	}
	back, err := DecodeAnswer(got)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := EncodeAnswer(back); err != nil || string(again) != want {
		t.Errorf("EncodeAnswer(DecodeAnswer(b)) = %s, %v, want b", again, err)
	}
}

func TestTheLargestLegalAnswerReads(t *testing.T) {
	f := answerFields(t, goodAnswer(t))
	var keys, labels []string
	for i := range bundle.MaxAdminKeys {
		keys = append(keys, wide(t, fmt.Sprintf("admin %d", i), `\`))
		labels = append(labels, fmt.Sprintf("%s%02d", strings.Repeat("a", 30), i))
	}
	root, pin := rootAtLeast(t, MaxCA-180)
	server := strings.Repeat("a", 62) + ".a"
	f.Anchor.AdminKeys, f.Anchor.Threshold, f.Anchor.Version = keys, bundle.MaxThreshold, 1<<53-1
	f.Anchor.CoordinatorCA, f.Anchor.CoordinatorPin, f.Anchor.Server, f.Server = root, pin, server, server
	f.Labels = labels
	f.Policy = policyFile{AdminKeys: keys, Hash: policyHash, Threshold: bundle.MaxThreshold, Version: 1<<53 - 1}
	if n, err := canon.WrittenLen(root); err != nil || n > MaxCA || n <= MaxCA-100 {
		t.Fatalf("the root is %d bytes as written, %v, want %d to %d", n, err, MaxCA-99, MaxCA)
	}
	raw, err := canon.Encode(&f)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) >= 76_000 {
		t.Errorf("the largest answer is %d bytes, and hostjoin.md says under 76,000", len(raw))
	}
	if _, err := DecodeAnswer(raw); err != nil {
		t.Errorf("DecodeAnswer of the largest legal answer: %v", err)
	}
}

func TestDecodeAnswerRefusesEachRuleWithItsReason(t *testing.T) {
	for _, row := range []struct {
		name   string
		change func(*answerFile)
		want   []error
		not    error
	}{
		{"v 2", func(f *answerFile) { f.V = 2 }, []error{bundle.ErrInvalid}, nil},
		{"a tenant that is no tenant ID", func(f *answerFile) { f.Tenant = "acme" }, []error{bundle.ErrName}, nil},
		{"a server that is no server name", func(f *answerFile) { f.Server = "Web1" }, []error{bundle.ErrName}, nil},
		{"a label that is no account name", func(f *answerFile) { f.Labels[1] = "My Phone" }, []error{bundle.ErrName}, nil},
		{"a label twice", func(f *answerFile) { f.Labels[1] = f.Labels[0] }, []error{bundle.ErrInvalid}, nil},
		{"a label for each key but 1", func(f *answerFile) { f.Labels = f.Labels[:1] }, []error{bundle.ErrInvalid}, nil},
		{"17 labels", func(f *answerFile) {
			for i := range 15 {
				f.Labels = append(f.Labels, fmt.Sprintf("key%d", i))
			}
		}, []error{bundle.ErrLimit}, nil},
		{"an anchor whose admin key does not parse", func(f *answerFile) { f.Anchor.AdminKeys[0] = "ssh-ed25519 !AAA" }, []error{ErrAnchor}, bundle.ErrKey},
		{"an anchor of another server", func(f *answerFile) { f.Anchor.Server = "web2" }, []error{ErrAnchor}, nil},
		{"an anchor of another tenant", func(f *answerFile) { f.Anchor.Tenant = strings.Replace(testTenant, "6f", "7f", 1) }, []error{ErrAnchor}, nil},
		{"a policy anchor of a threshold above 16", func(f *answerFile) { f.Policy.Threshold = 17 }, []error{ErrPolicyAnchor, policydoc.ErrQuorum}, nil},
		{"a policy anchor that names no document", func(f *answerFile) { f.Policy.Version, f.Policy.Hash = 0, "" }, []error{ErrPolicyAnchor, policydoc.ErrInvalid}, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := answerFields(t, goodAnswer(t))
			row.change(&f)
			raw, err := canon.Encode(&f)
			if err != nil {
				t.Fatal(err)
			}
			_, err = DecodeAnswer(raw)
			if !errors.Is(err, ErrAnswer) || slices.ContainsFunc(row.want, func(w error) bool { return !errors.Is(err, w) }) ||
				(row.not != nil && errors.Is(err, row.not)) {
				t.Errorf("DecodeAnswer = %v, want ErrAnswer wrapping %v and not %v", err, row.want, row.not)
			}
		})
	}
	over := strings.Repeat(" ", MaxAnswer+1)
	if _, err := DecodeAnswer([]byte(over)); !errors.Is(err, bundle.ErrLimit) {
		t.Errorf("DecodeAnswer of %d bytes = %v, want ErrLimit", len(over), err)
	}
}

func TestCheckPolicyKeysRefusesAPolicyAnchorOfOtherKeys(t *testing.T) {
	for _, row := range []struct {
		name   string
		change func(*policydoc.Anchor)
	}{
		{"another threshold", func(p *policydoc.Anchor) { p.Threshold = 1 }},
		{"another key", func(p *policydoc.Anchor) { p.Keys[1] = keyLine(key(t, "c")) }},
		{"a line that is no key", func(p *policydoc.Anchor) { p.Keys[1] = "ssh-ed25519 !AAA" }},
	} {
		t.Run(row.name, func(t *testing.T) {
			a := goodAnswer(t)
			row.change(&a.Policy)
			if err := a.CheckPolicyKeys(); !errors.Is(err, ErrAnchor) {
				t.Errorf("CheckPolicyKeys = %v, want ErrAnchor", err)
			}
		})
	}
}

func TestEncodeAnswerRefusesWhatTheServerRefuses(t *testing.T) {
	for _, row := range []struct {
		name   string
		change func(*Answer)
	}{
		{"a label twice, which step 3 refuses", func(a *Answer) { a.Labels[1] = a.Labels[0] }},
		{"a policy anchor of another threshold, which step 5 refuses", func(a *Answer) { a.Policy.Threshold = 1 }},
	} {
		t.Run(row.name, func(t *testing.T) {
			a := goodAnswer(t)
			row.change(&a)
			if got, err := EncodeAnswer(a); !errors.Is(err, ErrAnswer) {
				t.Errorf("EncodeAnswer = %s, %v, want ErrAnswer", got, err)
			}
		})
	}
}
