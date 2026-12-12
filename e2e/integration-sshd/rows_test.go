package integrationsshd

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/testvectors"
)

const rowNames = "debian-11,ubuntu-24.04,upstream"

type traits struct {
	noPAM bool
}

var rowTraits = map[string]traits{
	"upstream": {noPAM: true},
}

// rowsEnv names the rows that a run covers, as a comma-separated list of services of rowNames. Unset or empty, the run
// covers every row.
const rowsEnv = "INTEGRATION_SSHD_ROWS"

// selectRows is the rows of all that spec names, in their order. An empty spec is every row, and a name that is not a row
// of all is an error, so that a renamed row stops a run instead of leaving it with fewer rows.
func selectRows(all []testvectors.Version, spec string) ([]testvectors.Version, error) {
	if spec == "" {
		return all, nil
	}
	want := map[string]bool{}
	for name := range strings.SplitSeq(spec, ",") {
		want[strings.TrimSpace(name)] = true
	}
	var out []testvectors.Version
	for _, v := range all {
		if want[v.Service] {
			out = append(out, v)
			delete(want, v.Service)
		}
	}
	if len(want) > 0 {
		unknown := slices.Sorted(maps.Keys(want))
		var rows []string
		for _, v := range all {
			rows = append(rows, v.Service)
		}
		return nil, fmt.Errorf("the row names %q are not among the rows %q", unknown, rows)
	}
	return out, nil
}

func integrationSshdRows() ([]testvectors.Version, error) {
	all, err := testvectors.Versions()
	if err != nil {
		return nil, err
	}
	return selectRows(all, rowNames)
}

func rowsToRun(t *testing.T) []testvectors.Version {
	t.Helper()
	all, err := integrationSshdRows()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := selectRows(all, os.Getenv(rowsEnv))
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestSelectRowsTakesTheNamedRowsAndRefusesAnUnknownOne(t *testing.T) {
	all := []testvectors.Version{{Service: "debian-11"}, {Service: "rocky-10"}, {Service: "upstream"}}
	for _, c := range []struct {
		name string
		spec string
		want []string
		err  string
	}{
		{"an empty spec is every row", "", []string{"debian-11", "rocky-10", "upstream"}, ""},
		{"named rows come in the corpus's order", "upstream, debian-11", []string{"debian-11", "upstream"}, ""},
		{"a name that is not a row", "debian-11,debian-12", nil, `"debian-12"`},
		{"an empty name is not a row", "debian-11,", nil, `""`},
	} {
		t.Run(c.name, func(t *testing.T) {
			rows, err := selectRows(all, c.spec)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("selectRows(%q) error = %v, want one containing %s", c.spec, err, c.err)
				}
				return
			}
			var got []string
			for _, r := range rows {
				got = append(got, r.Service)
			}
			if err != nil || !slices.Equal(got, c.want) {
				t.Errorf("selectRows(%q) = %v, %v; want %v", c.spec, got, err, c.want)
			}
		})
	}
}
