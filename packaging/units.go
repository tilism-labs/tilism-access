// Package packaging holds what a release ships beside the binaries: the 5 systemd units and the pinned release key.
package packaging

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

// LinuxSbin is the directory of the binaries on a Linux host, whatever its init. It is /usr/sbin, not Debian's root:staff
// 2775 /usr/local/sbin, whose group could replace a binary that root runs.
const LinuxSbin = "/usr/sbin"

// CAStatusFile is where the routine CA says which head it holds: the 1 file of the CA unit's RuntimeDirectory, which the
// CA writes and apply reads. It lives here because apply links nothing of the CA's code.
const CAStatusFile = "/run/tlmaccess-ca/status.json"

// systemd holds the units exactly as installed, each under systemd/ with its unit name as the file name. The var is
// unexported, so that no linked package can reassign it.
//
//go:embed systemd
var systemd embed.FS

// Units is the units, each a file at the root named for its unit, holding the bytes a host gets with no specifier or
// rendering, so that an installed unit is told from a stale one by comparing bytes. The file system is read-only, so
// every caller shares it.
func Units() fs.FS {
	units, err := fs.Sub(systemd, "systemd")
	if err != nil {
		panic("packaging: the embedded systemd directory is missing: " + err.Error())
	}
	return units
}

type Directive struct{ Section, Key, Value string }

var (
	errContinuation = errors.New("a trailing backslash continues the line, which can hide a directive")
	errNoSection    = errors.New("a directive before any section")
	errRepeatedKey  = errors.New("a key repeated in 1 section, where a later line would override an earlier one")
	errSyntax       = errors.New("not a blank line, comment, [Section] or Key=Value")
	errListReset    = errors.New("an empty value resets a list key, which would hide the lines before it")
)

// listKeys are the keys that systemd merges over repeated lines, so that a repeat adds to the earlier lines and does not
// override them. SystemCallFilter is 1, since a `~name` line takes a call out of an allow-list that an earlier line gave.
var listKeys = map[string]bool{"SystemCallFilter": true}

// ParseUnit reads a unit file into its directives, in file order. It refuses a line that ends in a backslash, a
// directive before a section, a key that a section holds twice, and a list key ([listKeys]) with an empty value. A
// refusal names the line.
func ParseUnit(raw []byte) ([]Directive, error) {
	var (
		out     []Directive
		section string
		seen    = map[[2]string]bool{}
	)
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		var err error
		switch {
		case strings.HasSuffix(line, `\`):
			err = errContinuation
		case line == "" || line[0] == '#' || line[0] == ';':
		case line[0] == '[':
			if name, ok := strings.CutSuffix(line[1:], "]"); ok && name != "" && !strings.ContainsAny(name, "[]=") {
				section = name
			} else {
				err = errSyntax
			}
		default:
			key, value, ok := strings.Cut(line, "=")
			key = strings.TrimSpace(key)
			switch {
			case !ok || key == "":
				err = errSyntax
			case section == "":
				err = errNoSection
			case listKeys[key] && strings.TrimSpace(value) == "":
				err = errListReset
			case seen[[2]string{section, key}] && !listKeys[key]:
				err = errRepeatedKey
			default:
				seen[[2]string{section, key}] = true
				out = append(out, Directive{Section: section, Key: key, Value: strings.TrimSpace(value)})
			}
		}
		if err != nil {
			return nil, fmt.Errorf("unit line %d: %w", i+1, err)
		}
	}
	return out, nil
}

func ReadUnit(name string) ([]Directive, error) {
	raw, err := systemd.ReadFile("systemd/" + name)
	if err != nil {
		return nil, fmt.Errorf("read unit: %w", err)
	}
	units, err := ParseUnit(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return units, nil
}

// Value is the value of key in section, and whether the unit has it. For a list key that repeats, it is the first line's;
// [Values] has them all.
func Value(directives []Directive, section, key string) (string, bool) {
	for _, d := range directives {
		if d.Section == section && d.Key == key {
			return d.Value, true
		}
	}
	return "", false
}

func Values(directives []Directive, section, key string) []string {
	var out []string
	for _, d := range directives {
		if d.Section == section && d.Key == key {
			out = append(out, d.Value)
		}
	}
	return out
}
