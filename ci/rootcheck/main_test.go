package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunFailsOnASkipAFailOrNoTestOfThePrefixAndPassesAPackageSkip(t *testing.T) {
	const (
		rootPass    = `{"Action":"pass","Package":"example.test/a","Test":"TestRootX","Elapsed":0.01}` + "\n"
		t1Pass      = `{"Action":"pass","Package":"example.test/a","Test":"TestT1X","Elapsed":0.01}` + "\n"
		t1Sub       = `{"Action":"pass","Package":"example.test/a","Test":"TestT1X/row","Elapsed":0.01}` + "\n"
		journeyPass = `{"Action":"pass","Package":"example.test/j","Test":"TestJourneyX","Elapsed":0.01}` + "\n"
		pkgPass     = `{"Action":"pass","Package":"example.test/a","Elapsed":0.02}` + "\n"
	)
	for _, c := range []struct {
		name   string
		prefix string
		input  string
		want   int
	}{
		{"a test that skipped", "TestRoot", rootPass + `{"Action":"skip","Package":"example.test/a","Test":"TestRootY","Elapsed":0}` + "\n" + pkgPass, 1},
		{"a package that failed with no test", "TestRoot", rootPass + `{"Action":"fail","Package":"example.test/b","Elapsed":0.1}` + "\n", 1},
		{"no TestRoot run", "TestRoot", `{"Action":"pass","Package":"example.test/a","Test":"TestOther","Elapsed":0}` + "\n" + pkgPass, 1},
		{"a TestRoot pass and a package with no test files", "TestRoot", rootPass + `{"Action":"skip","Package":"example.test/c","Elapsed":0}` + "\n" + pkgPass, 0},
		{"a TestT1 test that skipped", "TestT1", t1Pass + `{"Action":"skip","Package":"example.test/a","Test":"TestT1Y","Elapsed":0}` + "\n" + pkgPass, 1},
		{"a subtest of TestT1 that skipped", "TestT1", t1Pass + `{"Action":"skip","Package":"example.test/a","Test":"TestT1Y/row","Elapsed":0}` + "\n" + pkgPass, 1},
		{"only TestRoot passed under the TestT1 prefix", "TestT1", rootPass + pkgPass, 1},
		{"only a subtest of TestT1 passed", "TestT1", t1Sub + pkgPass, 1},
		{"a TestT1 pass", "TestT1", t1Pass + pkgPass, 0},
		{"a journey that skipped, as one with no coordinator does", "TestJourney", journeyPass + `{"Action":"skip","Package":"example.test/j","Test":"TestJourneyY","Elapsed":0}` + "\n" + pkgPass, 1},
		{"a journey pass", "TestJourney", journeyPass + pkgPass, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out, errw bytes.Buffer
			if got := run(strings.NewReader(c.input), &out, &errw, c.prefix); got != c.want {
				t.Errorf("exit %d, want %d (%s)", got, c.want, errw.String())
			}
		})
	}
}
