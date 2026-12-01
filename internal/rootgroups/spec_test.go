package rootgroups

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

const specSection = "## The groups that reach root"

func TestTheSpecTableIsThePackagesTable(t *testing.T) {
	raw, err := os.ReadFile("../../spec/bundle.md")
	if err != nil {
		t.Fatal(err)
	}
	got, err := specTable(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	for family, groups := range families {
		if !slices.Equal(got[family], groups) {
			t.Errorf("spec/bundle.md lists %q for %s, and the package lists %q", got[family], family, groups)
		}
	}
	for family := range got {
		if _, ok := families[family]; !ok {
			t.Errorf("spec/bundle.md lists the family %s, which the package has no list for", family)
		}
	}
}

// specTable reads the table under specSection. A section that is missing or holds no row is an error, so a renamed
// heading fails the test rather than passing with nothing compared.
func specTable(doc string) (map[Family][]string, error) {
	_, after, found := strings.Cut(doc, "\n"+specSection+"\n")
	if !found {
		return nil, errNoSection
	}
	table := map[Family][]string{}
	for _, line := range strings.Split(after, "\n") {
		if strings.HasPrefix(line, "## ") {
			break
		}
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if len(cells) != 2 || !strings.HasPrefix(strings.TrimSpace(cells[0]), "`") {
			continue
		}
		var groups []string
		for _, g := range strings.Split(cells[1], ",") {
			groups = append(groups, strings.Trim(strings.TrimSpace(g), "`"))
		}
		family := Family(strings.Trim(strings.TrimSpace(cells[0]), "`"))
		if _, twice := table[family]; twice {
			return nil, fmt.Errorf("spec/bundle.md lists the family %s twice under %s", family, specSection)
		}
		table[family] = groups
	}
	if len(table) == 0 {
		return nil, errNoSection
	}
	return table, nil
}

var errNoSection = errors.New("spec/bundle.md holds no table under " + specSection)
