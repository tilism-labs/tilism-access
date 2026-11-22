package sshsig

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/testvectors"
)

func verdictName(v Verdict) string {
	switch v {
	case VerdictGood:
		return "VerdictGood"
	case VerdictRefused:
		return "VerdictRefused"
	case VerdictNone:
		return "VerdictNone"
	}
	return fmt.Sprintf("Verdict(%d)", v)
}

func TestJudgeGivesTheVerdictOfEachOutcome(t *testing.T) {
	panics := func([]ssh.PublicKey, string, []byte, []byte) (ssh.PublicKey, error) {
		panic("secret " + probeKey)
	}
	failsWith := func(err error) func([]ssh.PublicKey, string, []byte, []byte) (ssh.PublicKey, error) {
		return func([]ssh.PublicKey, string, []byte, []byte) (ssh.PublicKey, error) {
			return nil, err
		}
	}
	changed := append([]byte(probeMessage), '!')
	for _, row := range []struct {
		name    string
		verify  func([]ssh.PublicKey, string, []byte, []byte) (ssh.PublicKey, error)
		message []byte
		keyLine string
		want    Verdict
		reason  string
	}{
		{name: "the start probe vector is good with no reason", message: []byte(probeMessage), keyLine: probeKey, want: VerdictGood},
		{name: "the start probe vector over another message is refused as BadSignature", message: changed, keyLine: probeKey, want: VerdictRefused, reason: "BadSignature"},
		{name: "a key line that does not parse is refused as KeyLine", message: []byte(probeMessage), keyLine: "not a key", want: VerdictRefused, reason: "KeyLine"},
		{name: "a panic in the check is none with the reason internal", verify: panics, message: []byte(probeMessage), keyLine: probeKey, want: VerdictNone, reason: "internal"},
		{name: "an error that is no refusal is none with the reason internal", verify: failsWith(errors.New("secret " + probeKey)), message: []byte(probeMessage), keyLine: probeKey, want: VerdictNone, reason: "internal"},
		{name: "CannotVerify is none with the reason internal, as no verdict on the signature", verify: failsWith(fmt.Errorf("detail: %w", ErrCannotVerify)), message: []byte(probeMessage), keyLine: probeKey, want: VerdictNone, reason: "internal"},
		{name: "OpenSSHMissing is none with the reason internal, as no verdict on the signature", verify: failsWith(fmt.Errorf("detail: %w", ErrOpenSSHMissing)), message: []byte(probeMessage), keyLine: probeKey, want: VerdictNone, reason: "internal"},
		{name: "OpenSSHUnsupported is none with the reason internal, as no verdict on the signature", verify: failsWith(fmt.Errorf("detail: %w", ErrOpenSSHUnsupported)), message: []byte(probeMessage), keyLine: probeKey, want: VerdictNone, reason: "internal"},
		{name: "an error that matches 2 reasons is none with the reason internal", verify: failsWith(errors.Join(ErrBadSignature, ErrArmor)), message: []byte(probeMessage), keyLine: probeKey, want: VerdictNone, reason: "internal"},
	} {
		t.Run(row.name, func(t *testing.T) {
			var got Verdict
			var reason string
			if row.verify == nil {
				got, reason = Judge([]byte(probeSignature), row.message, probeNamespace, row.keyLine)
			} else {
				got, reason = judge(row.verify, []byte(probeSignature), row.message, probeNamespace, row.keyLine)
			}
			if got != row.want || reason != row.reason {
				t.Errorf("Judge gave %s with the reason %q, want %s with the reason %q", verdictName(got), reason, verdictName(row.want), row.reason)
			}
		})
	}
}

func TestJudgeRefusesEveryRefusalCaseOfTheCorpusWithItsReason(t *testing.T) {
	refusals := 0
	for _, c := range corpusCases(t) {
		if c.Want != testvectors.Refuse {
			continue
		}
		refusals++
		t.Run(c.ID, func(t *testing.T) {
			got, reason := Judge(c.File("sig"), c.File("msg"), c.Namespace, string(c.File("pub")))
			if got != VerdictRefused || reason != c.Reason {
				t.Errorf("Judge gave %s with the reason %q, want VerdictRefused with the reason %q", verdictName(got), reason, c.Reason)
			}
		})
	}
	if refusals == 0 {
		t.Fatal("the corpus has no refusal case, so this test checks nothing")
	}
}

func TestZeroVerdictIsNotGood(t *testing.T) {
	var v Verdict
	if v == VerdictGood || v != VerdictNone {
		t.Errorf("the zero Verdict is %s, want VerdictNone and not VerdictGood", verdictName(v))
	}
}

var specReasonRow = regexp.MustCompile("(?m)^\\| `([^`]+)` \\|")

func specRefusals(t *testing.T) []string {
	t.Helper()
	spec, err := os.ReadFile("../../spec/sshsig.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(spec), "\n## Refusals\n")
	if !ok {
		t.Fatal(`spec/sshsig.md has no section "Refusals"`)
	}
	table, _, _ = strings.Cut(table, "\n## ")
	var names []string
	for _, m := range specReasonRow.FindAllStringSubmatch(table, -1) {
		names = append(names, m[1])
	}
	return names
}

func TestReasonsAreTheRowsOfTheSpecTable(t *testing.T) {
	rows := specRefusals(t)
	if len(rows) == 0 {
		t.Fatal(`the table "Refusals" has no rows that this test can read`)
	}
	var entries []string
	for _, r := range reasons {
		entries = append(entries, r.name)
	}
	for _, name := range rows {
		if !slices.Contains(entries, name) {
			t.Errorf("the spec row %q has no entry in reasons", name)
		}
	}
	for _, name := range entries {
		if !slices.Contains(rows, name) {
			t.Errorf("the entry %q names no row of the spec table", name)
		}
	}
	if len(slices.Compact(slices.Sorted(slices.Values(entries)))) != len(entries) {
		t.Errorf("reasons names a row twice: %v", entries)
	}
}
