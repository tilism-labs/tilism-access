package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunFailsOnASkipAFailOrNoTestOfThePrefixAndPassesAPackageSkip(t *testing.T) {
	const (
		rootPass            = `{"Action":"pass","Package":"example.test/a","Test":"TestRootX","Elapsed":0.01}` + "\n"
		integrationSshdPass = `{"Action":"pass","Package":"example.test/a","Test":"TestIntegrationSshdX","Elapsed":0.01}` + "\n"
		integrationSshdSub  = `{"Action":"pass","Package":"example.test/a","Test":"TestIntegrationSshdX/row","Elapsed":0.01}` + "\n"
		journeyPass         = `{"Action":"pass","Package":"example.test/j","Test":"TestJourneyX","Elapsed":0.01}` + "\n"
		pkgPass             = `{"Action":"pass","Package":"example.test/a","Elapsed":0.02}` + "\n"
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
		{"a TestIntegrationSshd test that skipped", "TestIntegrationSshd", integrationSshdPass + `{"Action":"skip","Package":"example.test/a","Test":"TestIntegrationSshdY","Elapsed":0}` + "\n" + pkgPass, 1},
		{"a subtest of TestIntegrationSshd that skipped", "TestIntegrationSshd", integrationSshdPass + `{"Action":"skip","Package":"example.test/a","Test":"TestIntegrationSshdY/row","Elapsed":0}` + "\n" + pkgPass, 1},
		{"only TestRoot passed under the TestIntegrationSshd prefix", "TestIntegrationSshd", rootPass + pkgPass, 1},
		{"only a subtest of TestIntegrationSshd passed", "TestIntegrationSshd", integrationSshdSub + pkgPass, 1},
		{"a TestIntegrationSshd pass", "TestIntegrationSshd", integrationSshdPass + pkgPass, 0},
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
