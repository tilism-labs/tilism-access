package main

import (
	"encoding/json"
	"fmt"
	"path"

	"github.com/tilism-labs/tilism-access/testvectors"
)

const (
	hostJoinReaderRole = "reader"
	hostJoinCheckRole  = "check"
)

const (
	exampleHandle = "4F7K"
	exampleSecret = "29QDM3XP"
	examplePRS    = "126eda0fb6"
)

type readerFile struct {
	Code  *readerCode `json:"code,omitempty"`
	Typed []string    `json:"typed"`
}

type readerCode struct {
	Handle string `json:"handle"`
	PRS    string `json:"prs"`
	Secret string `json:"secret"`
}

const (
	accountTenant    = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	accountThreshold = 2
)

var accountKeys = []string{
	"ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIv2Fw8GulN7aoC4EC3wIkL+ijzbltzxZeMf4aqi795Clqe5f2hRYDpd8yCRtBihAjO8PXI2u8gvEdbdFLVul0qd1k67qp0HZNwKZxKbFu6L58AANXMhuYDrLKc9bDV8rA==",
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs",
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqHX/8es4RRV3rNWv7kBUVlaN18ieCQhjoFV7x69J8X",
}

type checkFile struct {
	Check     string   `json:"check,omitempty"`
	Keys      []string `json:"keys"`
	Tenant    string   `json:"tenant"`
	Threshold int      `json:"threshold"`
}

func (g *gen) hostJoinValueCases() ([]*rec, error) {
	exampleCode := &readerCode{Handle: exampleHandle, PRS: examplePRS, Secret: exampleSecret}
	// The anchor lists key 1 first, and the check sorts by wire() bytes, so its order is key 3, key 2, key 1.
	cases := []valueCase{
		{id: "reader-accept-3-spellings", role: hostJoinReaderRole, want: testvectors.Accept,
			file: readerFile{Code: exampleCode, Typed: []string{"4F7K-29QD-M3XP", "4f7k-29qd-m3xp", "4F7K29QDM3XP"}}},
		{id: "reader-refuse-1-of-2-hyphens", role: hostJoinReaderRole, want: testvectors.Refuse, reason: "Typo",
			file: readerFile{Typed: []string{"4F7K-29QDM3XP"}}},
		{id: "check-accept-threshold-2", role: hostJoinCheckRole, want: testvectors.Accept,
			file: checkFile{Check: "9K3K-9CYS-05KH-GE7Z", Keys: accountKeys, Tenant: accountTenant, Threshold: accountThreshold}},
		{id: "check-accept-threshold-3", role: hostJoinCheckRole, want: testvectors.Accept,
			file: checkFile{Check: "NAG4-6BNK-KXPD-2Y7E", Keys: accountKeys, Tenant: accountTenant, Threshold: 3}},
		{id: "check-accept-keys-2-and-3", role: hostJoinCheckRole, want: testvectors.Accept,
			file: checkFile{Check: "SZHY-EJ56-JHW5-V9DS", Keys: accountKeys[1:], Tenant: accountTenant, Threshold: accountThreshold}},
		// The same tenant in upper case, which is no tenant ID, so that no 2 spellings of 1 tenant give 2 checks.
		{id: "check-refuse-upper-case-tenant", role: hostJoinCheckRole, want: testvectors.Refuse,
			file: checkFile{Keys: accountKeys, Tenant: "0B9C7A0E-5D41-4C1E-9A3B-2F6D8E1C4A77", Threshold: accountThreshold}},
	}
	recs := make([]*rec, 0, len(cases))
	for _, c := range cases {
		r, err := g.addValueCase(c)
		if err != nil {
			return nil, err
		}
		recs = append(recs, r)
	}
	return recs, nil
}

type valueCase struct {
	id, role, want, reason string
	file                   any
}

func (g *gen) addValueCase(c valueCase) (*rec, error) {
	b, err := json.Marshal(c.file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.id, err)
	}
	file := path.Join(c.id, c.role+".json")
	g.writes[path.Join(hostJoinFamily, file)] = b
	return &rec{id: c.id, source: testvectors.SourceAuthored, want: c.want, reason: c.reason, files: map[string]string{c.role: file}}, nil
}
