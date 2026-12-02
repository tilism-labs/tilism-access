package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/tilism-labs/tilism-access/testvectors"
)

const hostJoinFamily = "hostjoin"

const hostJoinRunFile = "profile-full-run.json"

const hostJoinRunRole = "run"

const hostJoinRunID = "run-accept-full-run"

var wrongCodeSecret = []byte{0x12, 0x6e, 0xda, 0x0f, 0xb7}

const strangerTenant = "00000000-0000-4000-8000-00000000000b"

type hostJoinChange struct {
	id, reason string
	values     map[string][]byte
}

func (g *gen) hostJoinCases() ([]*rec, error) {
	run, err := g.hostJoinRun()
	if err != nil {
		return nil, err
	}
	changes, err := hostJoinChanges(run)
	if err != nil {
		return nil, err
	}
	recs := []*rec{{id: hostJoinRunID, source: testvectors.SourceAuthored, want: testvectors.Accept, files: map[string]string{hostJoinRunRole: hostJoinRunFile}}}
	for _, c := range changes {
		files := map[string]string{hostJoinRunRole: hostJoinRunFile}
		for name, b := range c.values {
			files[name] = path.Join(c.id, hostJoinValueFile(name))
			g.writes[path.Join(hostJoinFamily, files[name])] = b
		}
		recs = append(recs, &rec{id: c.id, source: testvectors.SourceAuthored, want: testvectors.Refuse, reason: c.reason, files: files})
	}
	valueRecs, err := g.hostJoinValueCases()
	if err != nil {
		return nil, err
	}
	return append(recs, valueRecs...), nil
}

func hostJoinChanges(run map[string][]byte) ([]hostJoinChange, error) {
	var offer struct {
		HostPub   string `json:"host_pub"`
		ReportPub string `json:"report_pub"`
	}
	var answer struct {
		Tenant string `json:"tenant"`
	}
	if err := json.Unmarshal(run["ADa"], &offer); err != nil {
		return nil, fmt.Errorf("the run's offer: %w", err)
	}
	if err := json.Unmarshal(run["ADb"], &answer); err != nil {
		return nil, fmt.Errorf("the run's answer: %w", err)
	}
	// A coordinator swaps the server's keys in the offer, so that the owner would certify the report key as the host key.
	swappedOffer, err := rewritten(run["ADa"], 1, offer.HostPub, offer.ReportPub, offer.ReportPub, offer.HostPub)
	if err != nil {
		return nil, fmt.Errorf("the run's offer: %w", err)
	}
	strangerAnswer, err := rewritten(run["ADb"], 2, answer.Tenant, strangerTenant)
	if err != nil {
		return nil, fmt.Errorf("the run's answer: %w", err)
	}
	return []hostJoinChange{
		{id: "server-refuse-wrong-code", reason: "Confirm", values: map[string][]byte{"PRS": wrongCodeSecret}},
		{id: "device-refuse-swapped-ada", reason: "Confirm", values: map[string][]byte{"ADa": swappedOffer}},
		{id: "server-refuse-swapped-adb", reason: "Confirm", values: map[string][]byte{"ADb": strangerAnswer}},
		// The device's own Tb, returned as the server's Ta. The tags carry no role label, and their inputs hold the roles
		// apart.
		{id: "device-refuse-role-swap", reason: "Confirm", values: map[string][]byte{"Ta": run["Tb"]}},
		{id: "server-refuse-reflected-y", reason: "Point", values: map[string][]byte{"Yb": run["Ya"]}},
		// The encoding of the identity, so that K is the identity whatever the device's scalar.
		{id: "device-refuse-identity-y", reason: "Point", values: map[string][]byte{"Ya": make([]byte, 32)}},
	}, nil
}

func (g *gen) hostJoinRun() (map[string][]byte, error) {
	raw, err := os.ReadFile(filepath.Join(g.root, hostJoinFamily, hostJoinRunFile))
	if err != nil {
		return nil, err
	}
	var f struct {
		Cases []struct {
			Inputs  map[string]string `json:"inputs"`
			Outputs map[string]string `json:"outputs"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", hostJoinRunFile, err)
	}
	if len(f.Cases) != 1 {
		return nil, fmt.Errorf("%s holds %d cases, want 1", hostJoinRunFile, len(f.Cases))
	}
	run := map[string][]byte{}
	for _, values := range []map[string]string{f.Cases[0].Inputs, f.Cases[0].Outputs} {
		for name, h := range values {
			if _, ok := run[name]; ok {
				return nil, fmt.Errorf("%s names %q as an input and an output", hostJoinRunFile, name)
			}
			if run[name], err = hex.DecodeString(h); err != nil {
				return nil, fmt.Errorf("%s, %q: %w", hostJoinRunFile, name, err)
			}
		}
	}
	return run, nil
}

// rewritten is b with each old of oldnew replaced by the new after it, as strings.Replacer does. It fails unless each
// old occurs in b exactly want times, so that a run file of another shape can't give a case that changes nothing.
func rewritten(b []byte, want int, oldnew ...string) ([]byte, error) {
	for i := 0; i < len(oldnew); i += 2 {
		if n := bytes.Count(b, []byte(oldnew[i])); oldnew[i] == "" || n != want {
			return nil, fmt.Errorf("%q occurs %d times, want %d", oldnew[i], n, want)
		}
	}
	return []byte(strings.NewReplacer(oldnew...).Replace(string(b))), nil
}

func hostJoinValueFile(name string) string {
	if name == "ADa" || name == "ADb" {
		return name + ".json"
	}
	return name + ".bin"
}
