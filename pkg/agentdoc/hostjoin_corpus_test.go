package agentdoc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/testvectors"
)

var hostJoinValueRunners = map[string]func(t *testing.T, c testvectors.Case){
	"reader": runReaderCase,
	"check":  runCheckCase,
}

func TestHostJoinCorpusCodeReaderAndAccountCheckCasesAreWhatAgentdocComputes(t *testing.T) {
	cases, err := testvectors.Load("hostjoin")
	if err != nil {
		t.Fatal(err)
	}
	ran := map[string]int{}
	for _, c := range cases {
		first, _, _ := strings.Cut(c.ID, "-")
		run, ok := hostJoinValueRunners[first]
		if !ok {
			continue
		}
		ran[first]++
		t.Run(c.ID, func(t *testing.T) { run(t, c) })
	}
	for first := range hostJoinValueRunners {
		if ran[first] == 0 {
			t.Errorf("the hostjoin family has no %s case", first)
		}
	}
}

func decodeCaseFile(t *testing.T, c testvectors.Case, role string, v any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(c.File(role)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("the %s file: %v", role, err)
	}
}

func runReaderCase(t *testing.T, c testvectors.Case) {
	t.Helper()
	var f struct {
		Code  *struct{ Handle, PRS, Secret string } `json:"code"`
		Typed []string                              `json:"typed"`
	}
	decodeCaseFile(t, c, "reader", &f)
	if len(f.Typed) == 0 {
		t.Fatal("the case types nothing")
	}
	for _, typed := range f.Typed {
		got, err := ReadJoinCode([]byte(typed))
		if c.Want == testvectors.Refuse {
			if !errors.Is(err, ErrTypo) || c.Reason != "Typo" {
				t.Errorf("%q gives %v, and the case's reason is %q, want ErrTypo and Typo", typed, err, c.Reason)
			}
			continue
		}
		if err != nil || f.Code == nil || got.Handle != f.Code.Handle || got.Secret() != f.Code.Secret || hex.EncodeToString(got.PRS()) != f.Code.PRS {
			t.Errorf("%q gives %s %s %x and %v, want %+v", typed, got.Handle, got.Secret(), got.PRS(), err, f.Code)
		}
	}
}

func runCheckCase(t *testing.T, c testvectors.Case) {
	t.Helper()
	var f struct {
		Check     string   `json:"check"`
		Keys      []string `json:"keys"`
		Tenant    string   `json:"tenant"`
		Threshold int      `json:"threshold"`
	}
	decodeCaseFile(t, c, "check", &f)
	keys := make([]ssh.PublicKey, len(f.Keys))
	for i, line := range f.Keys {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			t.Fatalf("key %d: %v", i+1, err)
		}
		keys[i] = key
	}
	got, err := AccountCheck(f.Tenant, f.Threshold, keys)
	if c.Want == testvectors.Refuse {
		if err == nil || got != "" {
			t.Errorf("AccountCheck = %q and %v, want an error and no check", got, err)
		}
		return
	}
	if err != nil || got != f.Check {
		t.Errorf("AccountCheck = %q and %v, want %q", got, err, f.Check)
	}
}
