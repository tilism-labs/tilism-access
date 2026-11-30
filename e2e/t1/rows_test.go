package t1

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/testvectors"
)

type traits struct {
	init lab.Init
	// refusedID is the os-release ID that the platform refuses to enrol, and "" for a row whose host enrols. Such a row is
	// built, started and version-checked, and asserted refused.
	refusedID  string
	belowFloor bool
	noPAM      bool
}

var rowTraits = map[string]traits{
	"ubuntu-20.04": {belowFloor: true},
	"upstream":     {noPAM: true},
	"rocky-10":     {refusedID: "rocky"},
	"alpine-3.24":  {init: lab.OpenRC, refusedID: "alpine"},
}

// rowsEnv names the rows that a run covers, as a comma-separated list of services. Unset or empty, the run covers every
// row.
const rowsEnv = "T1_ROWS"

// selectRows is the rows of the corpus that spec names, in the corpus's order. An empty spec is every row, and a name that is
// not a row of the corpus is an error, so that a renamed row stops a run instead of leaving it with fewer rows.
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
		return nil, fmt.Errorf("%s names %q, which is not a row of testvectors/README.md", rowsEnv, unknown)
	}
	return out, nil
}

func rowsToRun(t *testing.T) []testvectors.Version {
	t.Helper()
	all, err := testvectors.Versions()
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
