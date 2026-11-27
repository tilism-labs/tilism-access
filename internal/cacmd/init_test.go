package cacmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/internal/tpmkey/tpmtest"
)

func emptySetup(t *testing.T, custody string) *setup {
	t.Helper()
	s := newSetup(t)
	for _, p := range []string{s.cfg.CAKeyFile, s.cfg.RelayKeyFile} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	s.cfg.KeyCustody = custody
	s.cfg.CAKeyFile = filepath.Join(s.cfg.StateDir, "ca.key")
	s.cfg.RelayKeyFile = filepath.Join(s.cfg.StateDir, "relay.key")
	return s
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a key file of the test
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestInitMakesEachKeyOnceAndKeepsItOnARerun(t *testing.T) {
	for _, custody := range []string{CustodyFile, CustodyTPM} {
		t.Run(custody, func(t *testing.T) {
			s := emptySetup(t, custody)
			opts := Options{Chip: tpmtest.New()}
			anchor := newAnchor(t)
			first, err := Init(t.Context(), s.cfg, anchor, opts)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseKeys([]byte(first.String())); err != nil {
				t.Fatalf("the lines of the first run are not what ParseKeys reads: %v", err)
			}
			caBefore, relayBefore := read(t, s.cfg.CAKeyFile), read(t, s.cfg.RelayKeyFile)
			second, err := Init(t.Context(), s.cfg, anchor, opts)
			if err != nil {
				t.Fatal(err)
			}
			if second != first {
				t.Errorf("the second run made other keys: %q, then %q", first, second)
			}
			if !bytes.Equal(read(t, s.cfg.CAKeyFile), caBefore) || !bytes.Equal(read(t, s.cfg.RelayKeyFile), relayBefore) {
				t.Error("the second run rewrote a key file")
			}
		})
	}
}

func TestInitNeverSwapsAFileKeyForATPMKey(t *testing.T) {
	chip := tpmtest.New()
	for _, row := range []struct {
		name    string
		made    string
		config  string
		samePth bool
		want    error
	}{
		{"a file key under a TPM config", CustodyFile, CustodyTPM, false, tpmkey.ErrBlob},
		{"a TPM blob under a file config", CustodyTPM, CustodyFile, false, nil},
		{"a relay key that is the CA key", CustodyFile, CustodyFile, true, ErrConfig},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := emptySetup(t, row.made)
			anchor := newAnchor(t)
			if _, err := Init(t.Context(), s.cfg, anchor, Options{Chip: chip}); err != nil {
				t.Fatal(err)
			}
			before := read(t, s.cfg.CAKeyFile)
			s.cfg.KeyCustody = row.config
			if row.samePth {
				s.cfg.RelayKeyFile = s.cfg.CAKeyFile
			}
			keys, err := Init(t.Context(), s.cfg, anchor, Options{Chip: chip})
			if err == nil || (row.want != nil && !errors.Is(err, row.want)) || keys != (Keys{}) {
				t.Errorf("Init = %q, %v; want a refusal that returns no key", keys, err)
			}
			if !bytes.Equal(read(t, s.cfg.CAKeyFile), before) {
				t.Error("Init rewrote the CA key file")
			}
		})
	}
}

func TestParseKeysReadsOnlyTheTwoLinesThatInitPrints(t *testing.T) {
	s := emptySetup(t, CustodyFile)
	keys, err := Init(t.Context(), s.cfg, newAnchor(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name string
		out  string
		ok   bool
	}{
		{"the 2 lines", keys.String(), true},
		{"no output", "", false},
		{"the CA line only", keys.CA + "\n", false},
		{"3 lines", keys.String() + keys.CA + "\n", false},
		{"a line that is no key", keys.CA + "\nnot a key\n", false},
		{"1 key as both", keys.CA + "\n" + keys.CA + "\n", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := ParseKeys([]byte(row.out)); (err == nil) != row.ok {
				t.Errorf("ParseKeys(%q) = %v, want ok %v", row.name, err, row.ok)
			}
		})
	}
}
