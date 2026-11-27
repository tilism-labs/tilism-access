//go:build unix

package delegateconf

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/delegatecheck"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
)

func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		fmt.Fprintln(os.Stderr, "delegateconf tests:", err)
		os.Exit(1)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

var rule = delegatecheck.RuleConfig{Agent: "agent-m", Host: "s1", Account: "deploy", MaxTTL: "1h", Commands: []string{"id"}}

func encoded(t *testing.T, c delegatecheck.Config) []byte {
	t.Helper()
	b, err := delegatecheck.Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fullConfig(t *testing.T, size int) []byte {
	t.Helper()
	dense := delegatecheck.RuleConfig{Agent: "a", Host: "h", Account: "b", MaxTTL: "1m", Commands: strings.Split(strings.Repeat("c,", 64), ",")[:64]}
	of := func(n int) delegatecheck.Config {
		c := delegatecheck.Config{}
		for range n {
			c.Rules = append(c.Rules, dense)
		}
		return c
	}
	one, two := len(encoded(t, of(1))), len(encoded(t, of(2)))
	c := of(1 + (size-one)/(two-one))
	c.Rules[0].Agent += strings.Repeat("a", size-len(encoded(t, c)))
	if b := encoded(t, c); len(b) != size {
		t.Fatalf("the config is %d bytes, want %d", len(b), size)
	}
	return encoded(t, c)
}

func put(t *testing.T, raw []byte, mode os.FileMode) string {
	t.Helper()
	etc := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(etc, 0o750); err != nil {
		t.Fatal(err)
	}
	if raw != nil {
		path := filepath.Join(etc, Name)
		if err := os.WriteFile(path, raw, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	return etc
}

func TestLoadTellsAMissingFileFromOneThatCannotBeUsed(t *testing.T) {
	good := encoded(t, delegatecheck.Config{Rules: []delegatecheck.RuleConfig{rule}, WindowHours: "08-17"})
	for _, c := range []struct {
		name    string
		etc     func(t *testing.T) string
		missing bool
		ok      bool
	}{
		{name: "a file that someone root trusts wrote", etc: func(t *testing.T) string { return put(t, good, 0o600) }, ok: true},
		{name: "a file of exactly the cap", etc: func(t *testing.T) string { return put(t, fullConfig(t, delegatecheck.MaxConfig), 0o600) }, ok: true},
		{name: "no file", etc: func(t *testing.T) string { return put(t, nil, 0) }, missing: true},
		{name: "a file that the group may write", etc: func(t *testing.T) string { return put(t, good, 0o664) }},
		{name: "a file that is not a config", etc: func(t *testing.T) string { return put(t, []byte(`{"rules":[]}`), 0o600) }},
		{name: "a link to a file that is a config", etc: func(t *testing.T) string {
			etc := put(t, nil, 0)
			if err := os.WriteFile(filepath.Join(etc, "other.json"), good, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(etc, "other.json"), filepath.Join(etc, Name)); err != nil {
				t.Fatal(err)
			}
			return etc
		}},
		{name: "a directory", etc: func(t *testing.T) string {
			etc := put(t, nil, 0)
			if err := os.Mkdir(filepath.Join(etc, Name), 0o750); err != nil {
				t.Fatal(err)
			}
			return etc
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := Load(c.etc(t))
			switch {
			case c.ok && (err != nil || len(got.Rules) == 0):
				t.Errorf("Load = a config of %d rules, %v; want the config", len(got.Rules), err)
			case !c.ok && err == nil:
				t.Errorf("Load = a config of %d rules and no error; want an error", len(got.Rules))
			case !c.ok && errors.Is(err, fs.ErrNotExist) != c.missing:
				t.Errorf("Load error %v is fs.ErrNotExist = %v, want %v", err, errors.Is(err, fs.ErrNotExist), c.missing)
			}
		})
	}
}

func TestLoadReadsAtMostTheCapOfAHugeFile(t *testing.T) {
	etc := put(t, nil, 0)
	f, err := os.OpenFile(filepath.Join(etc, Name), os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: a path of the test's own fixture
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 30); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err = Load(etc)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Error("Load accepted a file of 1 GiB of zeros")
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 8<<20 {
		t.Errorf("Load allocated %d bytes for a file of 1 GiB, want at most the cap's worth (under 8 MiB)", grew)
	}
}

func TestWriteWritesTheFileAtMode0600InTheFormLoadReads(t *testing.T) {
	etc := filepath.Join(t.TempDir(), "etc")
	c := delegatecheck.Config{Rules: []delegatecheck.RuleConfig{rule}, WindowHours: "22-06"}
	if err := Write(&runnertest.Fake{}, etc, encoded(t, c)); err != nil {
		t.Fatal(err)
	}
	got, err := Load(etc)
	if err != nil || len(got.Rules) != len(c.Rules) || got.WindowHours != c.WindowHours {
		t.Errorf("Load after Write = %+v, %v; want %+v", got, err, c)
	}
	fi, err := os.Stat(filepath.Join(etc, Name))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("delegate.json has mode %04o, want 0600", fi.Mode().Perm())
	}
}
